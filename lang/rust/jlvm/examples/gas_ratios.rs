//! The Rust half of the gas calibration (`lang/scala/benchmarks/.../GasRatios.scala`, `docs/specs/jlvm.md` section 7): the same
//! cases (from `GasRatios export <file>`) and the same rounds, printed in the same raw form for `tools/gas/ratios.py`.
//!
//! A round is `probe, s1, s2, reference, s2, s1, probe`, with `(s1, s2)` either (anchor, case) or (case, anchor) at
//! random: a palindrome, so drift linear across the round cancels in every ratio. Each occurrence of a unit (anchor,
//! case or reference) times its program once and its baseline twice, and prints all three gross batches; `ratios.py`
//! takes the net and requires the two baselines to agree. The probe is a fixed xorshift64 chain, the core's speed
//! during the round. After sizing a case and before its first round, [`CLEAN_BATCHES`] batches of each unit's baseline
//! alone, each row after a probe, are its clean baselines: work that both baselines of an occurrence carry in most
//! rounds cannot move them. Before the first case, the process warms up ([`Bench::warm_up`]): a probe and an anchor
//! occurrence per step until the probe's level settles, so the first case's rounds meet the probe at the speed the
//! last case's do; only how the warm-up ended is printed.
//!
//! A case's seventh field names what it times (`GasCases.Work`): an evaluation, or a node's work on an evaluation's
//! inputs (a program's text or canonical form parsed or decoded and compiled, the data's encoding or text read) or on
//! its result (its encoded length measured as the result charge measures it, then encoded). Only an evaluation is
//! charged by its gas, under schedule v3's operation charges alone ([`OPS`]); any other case is charged its adjustment,
//! schedule v3's charge for the work.
//!
//! The system allocator defers work: glibc keeps freed small blocks in fastbins and consolidates them only when a later
//! request needs it, so a case that frees millions of small keys hands tens of milliseconds to whichever batch next
//! asks for a large block. Every batch is therefore followed by a settle, one large allocation that forces that work,
//! timed on its own and printed: the analysis adds it to the batch that left the work, never to the next one.
//!
//! `cargo run --release -p dilf4s-jlvm --example gas_ratios -- <cases file> [rounds | check] [substrings, |-separated]`

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stdout,
    clippy::float_arithmetic,
    clippy::many_single_char_names,
    reason = "a benchmark harness: timing arithmetic on measured floats, and it fails by panicking"
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use core::cell::Cell;
use core::num::ParseIntError;
use std::time::Instant;

use dilf4s_core::cbor::{self, TooLarge};
use dilf4s_core::hash::HashError;
use dilf4s_core::{CanonicalError, Preview};
use dilf4s_jlvm::{
    Compiled, Config, CryptoFailure, GasLimit, GasSchedule, Jlvm, JlvmError, JlvmErrorKind, Native, Op, Value, decode,
    parse, parse_value,
};
use num_bigint::Sign;

/// Each batch of a unit takes at least this many nanoseconds (`GasRatios.Target`).
const TARGET: f64 = 2.5e5;
/// Iterations of the probe (`GasRatios.ProbeSteps`).
const PROBE_STEPS: u32 = 1 << 17;
/// The settle's request: past glibc's thread cache (1032 bytes) and its small bins (1024), below its mmap threshold
/// (128 KiB), so the allocator serves it from the large bins, which first consolidates every fastbin.
const SETTLE_BYTES: usize = 4096;
/// Schedule v3's operation charges alone: an evaluation case times a compiled program on a value, never the reading of
/// an input or the encoding of a result, so its charge holds none of the input and result charges. The `io` cases time
/// that work, each charged its adjustment.
const OPS: GasSchedule = {
    let mut s = GasSchedule::V3;
    s.io = None;
    s
};
/// The raw format `ratios.py` reads (`GasRatios.Protocol`).
const PROTOCOL: &str = "gross 4";
/// Clean baseline batches of each unit before a case's first round (`GasRatios.CleanBatches`).
const CLEAN_BATCHES: usize = 15;
/// Untimed probes before a case's clean rows, so their probes run at the speed the rounds' do (`GasRatios.ProbeWarmup`).
const PROBE_WARMUP: usize = 1024;
/// Steps of the process's warm-up (a probe and an anchor occurrence each) judged at a time by their median probe
/// (`GasRatios.WarmUpWindow`).
const WARM_UP_WINDOW: usize = 1024;
/// The warm-up's floor, in windows (`GasRatios.WarmUpFloor`).
const WARM_UP_FLOOR: usize = 16;
/// The windows each side of the stability test (`GasRatios.WarmUpWindows`).
const WARM_UP_WINDOWS: usize = 4;
/// How far, in percent, the last windows' level may move from the level of the ones before (`GasRatios.WarmUpPercent`).
const WARM_UP_PERCENT: u32 = 1;
/// The warm-up's cap in nanoseconds (`GasRatios.WarmUpCap`), checked as each window ends: a warm-up overruns it by
/// less than one window.
const WARM_UP_CAP: u128 = 120_000_000_000;
/// The encoding ceiling, `2^31 - 9` bytes, within which a result is measured and encoded as the result charge measures
/// it.
const MAX_ENCODED_BYTES: usize = dilf4s_core::cbor::MAX_ENCODED_BYTES;

/// How a process's warm-up ended (its `W` row, `GasRatios.Settling`): its probe settled after the floor, or the cap came
/// first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settling {
    Settled,
    Capped,
}

impl Settling {
    const fn label(self) -> &'static str {
        match self {
            Self::Settled => "settled",
            Self::Capped => "capped",
        }
    }
}

/// A process's warm-up (`GasRatios.WarmedUp`): how it ended, its steps, its nanoseconds and the level its last windows
/// reached.
#[derive(Clone, Copy, Debug, PartialEq)]
struct WarmedUp {
    settling: Settling,
    steps: i64,
    nanos: i64,
    level: f64,
}

/// A `W` row's count, its steps or its nanoseconds, as the row holds it: the JVM's `Long` (`ratios.py`'s
/// `WARM_UP_COUNT_LIMIT`), so a larger count is refused, never printed.
fn wire_count(n: u128) -> Result<i64, UsageError> {
    i64::try_from(n).map_err(|cause| UsageError::WarmUpCount(n, cause))
}

/// The highest level a `W` row holds (`ratios.py`'s `WARM_UP_LEVEL_LIMIT`, 2^53): an `f64` holds every whole
/// nanosecond up to it, and not every one past it (`GasRatios.WarmUpLevelLimit`).
const WARM_UP_LEVEL_LIMIT: f64 = 9_007_199_254_740_992.0;

/// A warm-up's level as a `W` row holds it, positive and at most [`WARM_UP_LEVEL_LIMIT`], or refused, never printed
/// (`GasRatios.printable`).
fn wire_level(level: f64) -> Result<f64, UsageError> {
    if level > 0.0 && level <= WARM_UP_LEVEL_LIMIT { Ok(level) } else { Err(UsageError::WarmUpLevel(level)) }
}

impl WarmedUp {
    fn row(&self) -> String {
        format!("W\t{}\t{}\t{}\t{:.1}", self.settling.label(), self.steps, self.nanos, self.level)
    }
}

/// A median: the upper of the middle two of an even count (`GasRatios.level`).
fn level(xs: &[f64]) -> f64 {
    let mut sorted = xs.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[sorted.len() / 2]
}

/// Whether a warm-up whose windows had these levels is done when its last window ends, `elapsed` ns after it began,
/// and how (`GasRatios.settling`): settled when that window ended by the cap, after at least [`WARM_UP_FLOOR`]
/// windows, and the level of the last [`WARM_UP_WINDOWS`] is within [`WARM_UP_PERCENT`]% of the level of the ones
/// before; capped when it ended at or after the cap without settling; still warming (None) otherwise. The levels are
/// whole nanoseconds, so the comparison is exact.
fn settling(levels: &[f64], elapsed: u128) -> Option<Settling> {
    let stable = levels.len() >= WARM_UP_FLOOR && levels.len() >= 2 * WARM_UP_WINDOWS && {
        let (before, last) = levels[levels.len() - 2 * WARM_UP_WINDOWS..].split_at(WARM_UP_WINDOWS);
        100.0 * (level(last) - level(before)).abs() <= f64::from(WARM_UP_PERCENT) * level(before)
    };
    if stable && elapsed <= WARM_UP_CAP {
        Some(Settling::Settled)
    } else if elapsed >= WARM_UP_CAP {
        Some(Settling::Capped)
    } else {
        None
    }
}

/// What a case times (`GasCases.Work`), from its seventh field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Work {
    /// The program, evaluated against the data.
    Evaluate,
    /// The program field, a program's JSON text, parsed and compiled.
    ParseProgram,
    /// The program field, a program's canonical form in hex, decoded and compiled.
    DecodeProgram,
    /// The program field, a value's canonical encoding in hex, decoded.
    DecodeData,
    /// The program field, a value's JSON surface text, parsed.
    ParseData,
    /// The program's value, evaluated once against the data before anything is timed, measured and encoded.
    EncodeResult,
}

fn work(text: &str) -> Result<Work, CaseError> {
    match text {
        "evaluate" => Ok(Work::Evaluate),
        "parse-program" => Ok(Work::ParseProgram),
        "decode-program" => Ok(Work::DecodeProgram),
        "decode-data" => Ok(Work::DecodeData),
        "parse-data" => Ok(Work::ParseData),
        "encode-result" => Ok(Work::EncodeResult),
        other => Err(CaseError::Work(Preview::of(other))),
    }
}

/// One evaluation's work, prepared from a case's program or baseline field as its [`Work`] reads it
/// (`GasRatios.Task`).
enum Task {
    Evaluation(Compiled),
    ProgramText(String),
    ProgramForm(Vec<u8>),
    DataEncoding(Vec<u8>),
    DataText(String),
    Result(Value),
}

/// Why a task's work did not complete: `check` then refuses the case with it.
#[derive(Debug, PartialEq)]
#[allow(dead_code, reason = "the payloads are read through Debug, when the harness panics with them")]
enum Refusal {
    Jlvm(JlvmError),
    Canonical(CanonicalError),
    TooLarge(TooLarge),
}

/// How a deduplication case's values are generated (`DedupInputs.Kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Int,
    Short,
    Prefix,
}

/// The order of a deduplication case's values (`DedupInputs.Order`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    Ascending,
    Descending,
    Permuted,
    Repeated,
}

/// What a deduplication case's program must evaluate to, from its operation: `unique` the first occurrences (its
/// baseline's value), `intersect` true.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expectation {
    FirstOccurrences,
    Holds,
}

/// Why a case's input is refused.
#[derive(Debug, PartialEq)]
#[allow(dead_code, reason = "the payloads are read through Debug, when the harness panics with them")]
enum InputError {
    Surface(JlvmError),
    RecipeFields(usize),
    Count(ParseIntError),
    CountRange(usize),
    NonBijective(usize),
    Kind(Preview),
    Order(Preview),
    Canonical(CanonicalError),
}

/// Why a case line is refused.
#[derive(Debug, PartialEq)]
#[allow(dead_code, reason = "the payloads are read through Debug, when the harness panics with them")]
enum CaseError {
    FieldCount(usize),
    Adjust(ParseIntError),
    Work(Preview),
    Program(JlvmError),
    Baseline(JlvmError),
    Data(InputError),
    DedupGroup(Preview),
    Hex(HashError),
    UnusedData(Work, Preview),
    RecipeWork(Work),
    Unevaluated(JlvmError),
}

/// Why a run is refused.
#[derive(Debug)]
#[allow(dead_code, reason = "the payloads are read through Debug, when the harness panics with them")]
enum UsageError {
    MissingCases,
    Rounds(ParseIntError),
    ZeroRounds,
    Read(std::io::Error),
    // boxed: a JLVM error holding a typed decode failure is large
    Case(usize, Box<CaseError>),
    MissingUnits,
    UnexpectedDedup(Box<Mismatch>),
    // boxed: a canonical refusal holding a typed decode path is large
    Refused(String, Box<Refusal>),
    // boxed, as a refusal's JLVM error is
    FailedBaseline(String, Box<JlvmError>),
    ChargeRange(String),
    Native(CryptoFailure),
    // a warm-up count past a `W` row's (`wire_count`), with the conversion's refusal
    WarmUpCount(u128, core::num::TryFromIntError),
    // a warm-up level no `W` row holds (`wire_level`)
    WarmUpLevel(f64),
}

/// A deduplication case whose program did not evaluate to its exact expected outcome.
#[derive(Debug)]
#[allow(dead_code, reason = "the payloads are read through Debug, when the harness panics with them")]
struct Mismatch {
    case: String,
    expected: Result<Value, JlvmError>,
    actual: Result<Value, JlvmError>,
}

/// What a run does: check every case's charge and outcome, or measure rounds.
enum Mode {
    Check,
    Measure(usize),
}

struct Case {
    name: String,
    group: String,
    adjust: i64,
    program: Task,
    baseline: Task,
    data: Value,
    dedup: Option<Expectation>,
}

fn compile(text: &str) -> Result<Compiled, JlvmError> {
    parse(text).and_then(Compiled::new)
}

/// A case's line, read and prepared as `GasRatios.prepare` prepares it: an evaluation reads its data (a deduplication
/// recipe brings its exact expectation); a result's program and baseline are evaluated here, once, against surface
/// data; an input's work reads its fields alone, and its data must be `null`.
fn case(b: &Bench, line: &str) -> Result<Case, CaseError> {
    let f: Vec<&str> = line.split('\t').collect();
    let [name, group, adjust, program, baseline, data, work_text] = f.as_slice() else {
        return Err(CaseError::FieldCount(f.len()));
    };
    let adjust = adjust.parse().map_err(CaseError::Adjust)?;
    let work = work(work_text)?;
    let recipe = data.strip_prefix("dedup:");
    let input =
        || recipe.map_or_else(|| parse_value(data).map_err(InputError::Surface), dedup_input).map_err(CaseError::Data);
    let unused = || if *data == "null" { Ok(()) } else { Err(CaseError::UnusedData(work, Preview::of(data))) };
    let hex = |text: &str| dilf4s_core::hex::decode(text).map_err(CaseError::Hex);
    let (program, baseline, data, dedup) = match work {
        Work::Evaluate => {
            let dedup = recipe
                .map(|_| match Op::from_wire(group) {
                    Some(Op::Unique) => Ok(Expectation::FirstOccurrences),
                    Some(Op::Intersect) => Ok(Expectation::Holds),
                    _ => Err(CaseError::DedupGroup(Preview::of(group))),
                })
                .transpose()?;
            let p = compile(program).map_err(CaseError::Program)?;
            let q = compile(baseline).map_err(CaseError::Baseline)?;
            (Task::Evaluation(p), Task::Evaluation(q), input()?, dedup)
        }
        Work::EncodeResult => {
            // a recipe is refused from its prefix, before either program is read
            if recipe.is_some() {
                return Err(CaseError::RecipeWork(work));
            }
            let p = compile(program).map_err(CaseError::Program)?;
            let q = compile(baseline).map_err(CaseError::Baseline)?;
            let data = input()?;
            let value = |c: &Compiled| {
                b.jlvm.evaluate_compiled(c, &data, &b.env, &b.config).result.map_err(CaseError::Unevaluated)
            };
            let (v, w) = (value(&p)?, value(&q)?);
            (Task::Result(v), Task::Result(w), Value::Null, None)
        }
        Work::ParseProgram => {
            unused()?;
            (Task::ProgramText((*program).to_owned()), Task::ProgramText((*baseline).to_owned()), Value::Null, None)
        }
        Work::ParseData => {
            unused()?;
            (Task::DataText((*program).to_owned()), Task::DataText((*baseline).to_owned()), Value::Null, None)
        }
        Work::DecodeProgram => {
            unused()?;
            (Task::ProgramForm(hex(program)?), Task::ProgramForm(hex(baseline)?), Value::Null, None)
        }
        Work::DecodeData => {
            unused()?;
            (Task::DataEncoding(hex(program)?), Task::DataEncoding(hex(baseline)?), Value::Null, None)
        }
    };
    Ok(Case { name: (*name).to_owned(), group: (*group).to_owned(), adjust, program, baseline, data, dedup })
}

fn kind(text: &str) -> Result<Kind, InputError> {
    match text {
        "int" => Ok(Kind::Int),
        "short" => Ok(Kind::Short),
        "prefix" => Ok(Kind::Prefix),
        other => Err(InputError::Kind(Preview::of(other))),
    }
}

fn order(text: &str) -> Result<Order, InputError> {
    match text {
        "ascending" => Ok(Order::Ascending),
        "descending" => Ok(Order::Descending),
        "permuted" => Ok(Order::Permuted),
        "repeated" => Ok(Order::Repeated),
        other => Err(InputError::Order(Preview::of(other))),
    }
}

fn index(i: usize, n: usize, order: Order) -> usize {
    match order {
        Order::Ascending => i,
        Order::Descending => n - 1 - i,
        Order::Repeated => i % 32,
        // i < n <= 2^24 and 104729 < 2^17: the product fits a 64-bit host's usize, and the remainder is below n
        Order::Permuted => i * 104_729 % n,
    }
}

/// `kind:count:order` (after `dedup:`), as `DedupInputs.read`: the array as `a0` and `a1`, and for `repeated` its first
/// 32 values as `a2`.
fn dedup_input(recipe: &str) -> Result<Value, InputError> {
    let parts: Vec<_> = recipe.split(':').collect();
    let [kind_text, count, order_text] = parts.as_slice() else { return Err(InputError::RecipeFields(parts.len())) };
    let n: usize = count.parse().map_err(InputError::Count)?;
    if n == 0 || n > (1 << 24) {
        return Err(InputError::CountRange(n));
    }
    if n.is_multiple_of(104_729) {
        return Err(InputError::NonBijective(n));
    }
    let (k, o) = (kind(kind_text)?, order(order_text)?);
    let prefix = if k == Kind::Prefix { "k".repeat(1024) } else { String::new() };
    let values: Vec<Value> = (0..n)
        .map(|i| {
            let v = index(i, n, o);
            if k == Kind::Int { Value::int(v) } else { Value::text(format!("{prefix}{v:08}")) }
        })
        .collect();
    let expected = Value::array(values.iter().take(32).cloned().collect()).map_err(InputError::Canonical)?;
    let array = Value::array(values).map_err(InputError::Canonical)?;
    let fields = [(String::from("a0"), array.clone()), (String::from("a1"), array)]
        .into_iter()
        .chain((o == Order::Repeated).then_some((String::from("a2"), expected)));
    Value::map(fields).map_err(InputError::Canonical)
}

fn xorshift(steps: u32, seed: u64) -> u64 {
    (0..steps).fold(seed, |x, _| {
        let a = x ^ (x << 13);
        let b = a ^ (a >> 7);
        b ^ (b << 17)
    })
}

/// The evaluator, and the batches' sums added together (`sinks`), printed when the process ends (`GasRatios.Bench`):
/// every run's result, read from what it built, reaches output, so no run's work is dead.
struct Bench {
    jlvm: Jlvm<Native>,
    env: BTreeMap<String, Value>,
    config: Config,
    sinks: Cell<u64>,
}

/// A value's digest, read in O(1) from what it holds (`GasRatios.digest`): its kind and weight, and its size or its
/// scalar's own content (a boolean's truth, a number's width and sign, a text's length). So a result's content, not
/// only its existence, reaches a batch's sum: an evaluation whose value is a boolean cannot drop the comparison that
/// chose it.
fn digest(v: &Value) -> u64 {
    let n = |x: usize| x as u64;
    v.weight()
        + match v {
            Value::Null => 1,
            Value::Bool(b) => {
                if *b {
                    3
                } else {
                    2
                }
            }
            Value::Int(i) => 5 + i.as_bigint().bits() + u64::from(i.as_bigint().sign() == Sign::Minus),
            Value::Rational(r) => 7 + r.numerator_bit_length() + r.denominator_bit_length(),
            Value::Text(t) => 11 + n(t.as_str().len()),
            Value::Bytes(b) => 13 + n(b.len()),
            Value::Array(a) => 17 + n(a.len()),
            Value::Map(m) => 19 + n(m.len()),
        }
}

/// An evaluation's outcome, digested (`GasRatios.outcome`): its value's [`digest`], or its error's kind.
fn outcome(result: &Result<Value, JlvmError>) -> u64 {
    match result {
        Ok(v) => digest(v),
        Err(e) => 23 + e.kind() as u64,
    }
}

/// A case with its batch sizes: its program timed over `n` evaluations, its baseline over `n_base`.
struct Timed<'c> {
    c: &'c Case,
    n: u64,
    n_base: u64,
}

/// One timed batch: nanoseconds per evaluation, and the settle after it (nanoseconds in all).
#[derive(Clone, Copy)]
struct Batch {
    per_eval: f64,
    settle: f64,
}

/// One occurrence of a unit: its program, then its baseline twice.
struct Occurrence {
    program: Batch,
    baseline1: Batch,
    baseline2: Batch,
}

impl Batch {
    /// `per_eval settle collections`, as `ratios.py` reads it; Rust has no collector, so 0.
    fn columns(self) -> String {
        format!("{:.1}\t{:.1}\t0", self.per_eval, self.settle)
    }
}

impl Occurrence {
    /// The program's columns, then each baseline's.
    fn columns(&self) -> String {
        [self.program, self.baseline1, self.baseline2].map(Batch::columns).join("\t")
    }
}

/// Forces the allocator's deferred consolidation, so it is paid here and timed, not by the next batch.
fn settle() -> f64 {
    let start = Instant::now();
    let block: Vec<u8> = Vec::with_capacity(core::hint::black_box(SETTLE_BYTES));
    core::hint::black_box(&block);
    drop(block);
    start.elapsed().as_nanos() as f64
}

impl Bench {
    /// What `task` does once (`GasRatios.perform`), as a number read from what the work built, with every artifact
    /// passed through `black_box`, so each is built in full and its content reaches the batches' sum: an evaluation's
    /// gas used plus its outcome's digest ([`outcome`]); a decoded value's [`digest`]; an encoding's length and last
    /// byte. A compiled program is `black_box`ed whole: its syntax tree has no O(1) public digest here.
    fn perform(&self, c: &Case, task: &Task) -> Result<u64, Refusal> {
        let compiled = |p: Compiled| {
            core::hint::black_box(&p);
            1
        };
        match task {
            Task::Evaluation(p) => {
                let o = core::hint::black_box(self.jlvm.evaluate_compiled(p, &c.data, &self.env, &self.config));
                Ok(o.gas_used.value().wrapping_add(outcome(&o.result)))
            }
            Task::ProgramText(text) => parse(text).and_then(Compiled::new).map(compiled).map_err(Refusal::Jlvm),
            Task::ProgramForm(bytes) => decode(bytes).and_then(Compiled::new).map(compiled).map_err(Refusal::Jlvm),
            Task::DataEncoding(bytes) => {
                cbor::decode(bytes).map(|v| digest(&core::hint::black_box(v))).map_err(Refusal::Canonical)
            }
            Task::DataText(text) => parse_value(text).map(|v| digest(&core::hint::black_box(v))).map_err(Refusal::Jlvm),
            Task::Result(v) => cbor::encoded_len_within(v, MAX_ENCODED_BYTES)
                .and_then(|n| {
                    cbor::encode_within(v, MAX_ENCODED_BYTES).map(|e| {
                        let e = core::hint::black_box(e);
                        n + e.len() + usize::from(e.last().copied().unwrap_or(0))
                    })
                })
                .map(|n| n as u64)
                .map_err(Refusal::TooLarge),
        }
    }

    /// Both of a case's tasks completed once, and its charge taken, before any is timed (`GasRatios.preflight`): a
    /// refused task would time its refusal, and a failed baseline ([`UsageError::FailedBaseline`]) a partial evaluation.
    fn preflight(&self, c: &Case) -> Result<(), UsageError> {
        self.perform(c, &c.program)
            .and_then(|_| self.perform(c, &c.baseline))
            .map_err(|e| UsageError::Refused(c.name.clone(), Box::new(e)))?;
        self.charged(c).map(|_| ())
    }

    /// An evaluation's charge is its gas used net of its baseline's, plus the adjustment; any other work's is the
    /// adjustment. A baseline that fails is [`UsageError::FailedBaseline`], with its error: its gas is a partial
    /// evaluation's, so the net would charge, and its time would leave in the case's, the work after the point it failed
    /// at. Outside 64 signed bits the charge is [`UsageError::ChargeRange`] (`GasRatios.Prepared.charged` refuses both
    /// alike).
    fn charged(&self, c: &Case) -> Result<i64, UsageError> {
        match (&c.program, &c.baseline) {
            (Task::Evaluation(p), Task::Evaluation(q)) => {
                let base = self.jlvm.evaluate_compiled(q, &c.data, &self.env, &self.config);
                if let Err(e) = base.result {
                    return Err(UsageError::FailedBaseline(c.name.clone(), Box::new(e)));
                }
                let gas = self.jlvm.evaluate_compiled(p, &c.data, &self.env, &self.config).gas_used.value();
                let total = i128::from(gas) - i128::from(base.gas_used.value()) + i128::from(c.adjust);
                i64::try_from(total).map_err(|_| UsageError::ChargeRange(c.name.clone()))
            }
            _ => Ok(c.adjust),
        }
    }

    /// A batch of `n`, then its settle. A run refused mid-batch (none after the preflight: the work is fixed) stops the
    /// harness with its typed cause, as every other refusal does.
    fn batch(&self, c: &Case, p: &Task, n: u64) -> Batch {
        let start = Instant::now();
        let sink = (0..n).try_fold(0u64, |s, _| self.perform(c, p).map(|v| s.wrapping_add(v)));
        let ns = start.elapsed().as_nanos() as f64;
        match sink {
            Ok(sink) => self.sinks.set(self.sinks.get().wrapping_add(core::hint::black_box(sink))),
            Err(e) => panic!("{:?}", UsageError::Refused(c.name.clone(), Box::new(e))),
        }
        Batch { per_eval: ns / n as f64, settle: settle() }
    }

    fn probe() -> f64 {
        let start = Instant::now();
        core::hint::black_box(xorshift(core::hint::black_box(PROBE_STEPS), 0x9e37_79b9_7f4a_7c15));
        start.elapsed().as_nanos() as f64
    }

    /// The batch size that takes at least `target` nanoseconds, doubling from 1, judged by the fastest of three
    /// batches at each size (`tries`, as `GasRatios.size`): one interrupted batch cannot stop the doubling early. The
    /// warm-up only needs the work done, once per size.
    fn size(&self, c: &Case, p: &Task, target: f64, tries: usize) -> u64 {
        let mut n = 1u64;
        while (0..tries).map(|_| self.batch(c, p, n).per_eval).fold(f64::INFINITY, f64::min) * (n as f64) < target
            && n < (1 << 24)
        {
            n *= 2;
        }
        n
    }

    fn timed<'c>(&self, c: &'c Case) -> Timed<'c> {
        Timed { c, n: self.size(c, &c.program, TARGET, 3), n_base: self.size(c, &c.baseline, TARGET, 3) }
    }

    /// A `B` row's columns: the probe, then one clean batch of each unit's baseline alone, anchor, case and reference,
    /// then the row's collections (`GasRatios.clean`): Rust has none, so 0.
    fn clean(&self, units: [&Timed<'_>; 3]) -> String {
        let p = Self::probe();
        let batches = units.map(|t| self.batch(t.c, &t.c.baseline, t.n_base).columns()).join("\t");
        format!("{p:.1}\t{batches}\t0")
    }

    /// Before a process's first case: windows of [`WARM_UP_WINDOW`] steps, each a probe and then an anchor occurrence
    /// timed as a round times it, until [`settling`] says the warm-up is done (`GasRatios.warmUntilSettled`). Nothing
    /// it times is recorded but its `W` row.
    fn warm_up(&self, a: &Timed<'_>) -> Result<WarmedUp, UsageError> {
        let start = Instant::now();
        let mut levels = Vec::new();
        loop {
            let probes: Vec<f64> = (0..WARM_UP_WINDOW)
                .map(|_| {
                    let p = Self::probe();
                    core::hint::black_box(self.occurrence(a));
                    p
                })
                .collect();
            // the window ends with its last step: its time is read before its level is computed, as the JVM reads it
            let elapsed = start.elapsed().as_nanos();
            levels.push(level(&probes));
            if let Some(settling) = settling(&levels, elapsed) {
                let last = &levels[levels.len().saturating_sub(WARM_UP_WINDOWS)..];
                let steps = wire_count((levels.len() * WARM_UP_WINDOW) as u128)?;
                return Ok(WarmedUp { settling, steps, nanos: wire_count(elapsed)?, level: wire_level(level(last))? });
            }
        }
    }

    fn occurrence(&self, t: &Timed<'_>) -> Occurrence {
        Occurrence {
            program: self.batch(t.c, &t.c.program, t.n),
            baseline1: self.batch(t.c, &t.c.baseline, t.n_base),
            baseline2: self.batch(t.c, &t.c.baseline, t.n_base),
        }
    }

    /// One round: the probes, then the occurrences anchor1, anchor2, case1, case2, reference, then the round's
    /// collections (`GasRatios.round`): Rust has none, so 0.
    fn round(&self, a: &Timed<'_>, x: &Timed<'_>, r: &Timed<'_>, anchor_first: bool) -> String {
        let (s1, s2) = if anchor_first { (a, x) } else { (x, a) };
        let p1 = Self::probe();
        let u1 = self.occurrence(s1);
        let u2 = self.occurrence(s2);
        let rf = self.occurrence(r);
        let v2 = self.occurrence(s2);
        let v1 = self.occurrence(s1);
        let p2 = Self::probe();
        let (anchor, case) = if anchor_first { ([u1, v1], [u2, v2]) } else { ([u2, v2], [u1, v1]) };
        let units: Vec<String> = anchor.iter().chain(case.iter()).chain([&rf]).map(Occurrence::columns).collect();
        format!("{p1:.1}\t{p2:.1}\t{}\t0", units.join("\t"))
    }
}

/// What `check` prints for a case (`GasRatios.checked`): an evaluation's outcome (`ok`, `false` or its error kind), held
/// to a deduplication recipe's exact expectation; any other work's `ok`, once its program's and its baseline's work
/// both complete. Work that is refused fails the check with its typed cause. `check` then takes the case's charge,
/// which refuses an evaluation whose baseline fails ([`Bench::charged`]).
/// A case's outcome as `check` prints it (`GasRatios.Shown`): `ok`, `false`, or an evaluation's error kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    Ok,
    False,
    Failed(JlvmErrorKind),
}

impl Shown {
    fn render(self) -> String {
        match self {
            Self::Ok => String::from("ok"),
            Self::False => String::from("false"),
            Self::Failed(kind) => format!("error {kind}"),
        }
    }
}

fn checked(b: &Bench, c: &Case) -> Result<Shown, UsageError> {
    let (Task::Evaluation(program), Task::Evaluation(baseline)) = (&c.program, &c.baseline) else {
        b.preflight(c)?;
        return Ok(Shown::Ok);
    };
    let o = b.jlvm.evaluate_compiled(program, &c.data, &b.env, &b.config);
    if let Some(expectation) = c.dedup {
        let expected = match expectation {
            Expectation::FirstOccurrences => b.jlvm.evaluate_compiled(baseline, &c.data, &b.env, &b.config).result,
            Expectation::Holds => Ok(Value::Bool(true)),
        };
        if o.result != expected {
            return Err(UsageError::UnexpectedDedup(Box::new(Mismatch {
                case: c.name.clone(),
                expected,
                actual: o.result,
            })));
        }
    }
    Ok(o.result
        .as_ref()
        .map_or_else(|e| Shown::Failed(e.kind()), |v| if *v == Value::Bool(false) { Shown::False } else { Shown::Ok }))
}

fn check(b: &Bench, cases: &[Case]) -> Result<(), UsageError> {
    for c in cases {
        let result = checked(b, c)?.render();
        println!("{}\t{}\t{result}", c.name, b.charged(c)?);
    }
    Ok(())
}

fn measure(b: &Bench, cases: &[Case], rounds: usize, filter: &str) -> Result<(), UsageError> {
    let [anchor, reference, rest @ ..] = cases else { return Err(UsageError::MissingUnits) };
    let chosen: Vec<(usize, &Case)> = rest
        .iter()
        .enumerate()
        .map(|(i, c)| (i + 2, c))
        .filter(|(_, c)| filter.split('|').any(|f| c.name.contains(f)))
        .collect();
    println!("# backend Rust; {} cases; {rounds} rounds; probe {PROBE_STEPS} steps", chosen.len());
    println!(
        "# protocol {PROTOCOL}; target {TARGET:.0} ns; warm-up of a probe and an anchor occurrence per step, in windows of {WARM_UP_WINDOW}, settled after at least {WARM_UP_FLOOR} windows once the median probe of the last {WARM_UP_WINDOWS} windows is within {WARM_UP_PERCENT}% of the {WARM_UP_WINDOWS} before, in a window ending by {:.0} s, else capped, the cap checked as each window ends from the first; {CLEAN_BATCHES} clean baselines per unit after {PROBE_WARMUP} probes before each case's rounds; program, baseline, baseline per occurrence; settle {SETTLE_BYTES}-byte allocation after every batch",
        WARM_UP_CAP as f64 / 1e9
    );
    let (anchor_gas, reference_gas) = (b.charged(anchor)?, b.charged(reference)?);
    // every unit's and chosen case's work completes before anything is timed: a refused task would time its refusal
    for c in [anchor, reference].into_iter().chain(chosen.iter().map(|(_, c)| *c)) {
        b.preflight(c)?;
    }
    println!("# anchor {anchor_gas}; reference {reference_gas}");
    for c in [anchor, reference].into_iter().chain(chosen.iter().map(|(_, c)| *c)) {
        b.size(c, &c.program, 5e7, 1);
        b.size(c, &c.baseline, 5e7, 1);
    }
    let a = b.timed(anchor);
    let r = b.timed(reference);
    println!("U\tanchor\t{}\t{}", a.n, a.n_base);
    println!("U\treference\t{}\t{}", r.n, r.n_base);
    // after both units are sized, before the first case: its rounds meet the probe at the speed it keeps
    println!("{}", b.warm_up(&a)?.row());
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for (i, c) in chosen {
        // the charge evaluates the case outside any batch: before sizing, whose batches settle what it leaves
        let charged = b.charged(c)?;
        let x = b.timed(c);
        println!("C\t{i}\t{}\t{}\t{charged}\t{}\t{}", c.name, c.group, x.n, x.n_base);
        // after the case's sizing, so every unit's baseline runs warm, and before any round it judges
        for _ in 0..PROBE_WARMUP {
            Bench::probe();
        }
        for k in 0..CLEAN_BATCHES {
            println!("B\t{i}\t{k}\t{}", b.clean([&a, &x, &r]));
        }
        for k in 0..rounds {
            state = xorshift(1, state);
            let anchor_first = (state >> 33) & 1 == 1;
            let row = b.round(&a, &x, &r, anchor_first);
            println!("G\t{i}\t{k}\t{}\t{row}", if anchor_first { "AXA" } else { "XAX" });
        }
    }
    println!("# sink {:016x}", b.sinks.get());
    Ok(())
}

fn run(args: &[String]) -> Result<(), UsageError> {
    let path = args.get(1).ok_or(UsageError::MissingCases)?;
    let mode = match args.get(2).map(String::as_str) {
        Some("check") => Mode::Check,
        Some(r) => match r.parse().map_err(UsageError::Rounds)? {
            0 => return Err(UsageError::ZeroRounds),
            n => Mode::Measure(n),
        },
        None => Mode::Measure(101),
    };
    let filter = args.get(3).cloned().unwrap_or_default();
    let text = std::fs::read_to_string(path).map_err(UsageError::Read)?;
    let b = Bench {
        jlvm: Jlvm::new(Native::new().map_err(UsageError::Native)?),
        env: BTreeMap::new(),
        config: Config { limit: GasLimit::MAX, schedule: OPS },
        sinks: Cell::new(0),
    };
    let cases: Vec<Case> = text
        .lines()
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(i, l)| case(&b, l).map_err(|e| UsageError::Case(i + 1, Box::new(e))))
        .collect::<Result<_, _>>()?;
    // what each case is charged, and what its program evaluates to: a case that fails early times no operation
    match mode {
        Mode::Check => check(&b, &cases),
        Mode::Measure(rounds) => measure(&b, &cases, rounds, &filter),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Err(e) = run(&args) {
        panic!("usage: gas_ratios <cases file> [rounds | check] [substrings]: {e:?}");
    }
}

/// The same cases and exact outcomes as `GasRatiosReferenceSuite`'s, run here by `cargo test --example gas_ratios`.
#[cfg(test)]
mod tests {
    use dilf4s_core::error::JsonSyntaxReason;
    use dilf4s_jlvm::{ArithmeticReason, JlvmErrorKind, LimitReason, MAX_SIZE, MalformedReason, Site};

    use super::*;

    fn bench() -> Bench {
        let Ok(native) = Native::new() else { panic!("native crypto") };
        Bench {
            jlvm: Jlvm::new(native),
            env: BTreeMap::new(),
            config: Config { limit: GasLimit::MAX, schedule: OPS },
            sinks: Cell::new(0),
        }
    }

    fn io(group: &str, work: &str, program: &str, baseline: &str, data: &str) -> String {
        format!("io\t{group}\t17\t{program}\t{baseline}\t{data}\t{work}")
    }

    fn prepared(b: &Bench, line: &str) -> Case {
        match case(b, line) {
            Ok(c) => c,
            Err(e) => panic!("{e:?}"),
        }
    }

    fn refused(b: &Bench, line: &str) -> CaseError {
        match case(b, line) {
            Ok(_) => panic!("expected a refusal of {line}"),
            Err(e) => e,
        }
    }

    #[test]
    fn a_case_line_reports_its_exact_invalid_field() {
        let b = bench();
        assert_eq!(refused(&b, "name\tgroup"), CaseError::FieldCount(2));
        assert_eq!(refused(&b, "name\tgroup\t0\tprogram\tbaseline\tdata"), CaseError::FieldCount(6));
        assert!(matches!(refused(&b, "n\tg\tx\t1\t1\tnull\tevaluate"), CaseError::Adjust(_)));
        assert_eq!(refused(&b, "n\tg\t0\t1\t1\tnull\tencode"), CaseError::Work(Preview::of("encode")));
        let c = prepared(&b, "n\tg\t-2\t1\t1\tnull\tevaluate");
        assert_eq!((c.adjust, c.dedup), (-2, None));
        for (text, expected) in [
            ("evaluate", Work::Evaluate),
            ("parse-program", Work::ParseProgram),
            ("decode-program", Work::DecodeProgram),
            ("decode-data", Work::DecodeData),
            ("parse-data", Work::ParseData),
            ("encode-result", Work::EncodeResult),
        ] {
            assert_eq!(work(text), Ok(expected));
        }
    }

    #[test]
    fn each_work_prepares_its_exact_tasks_and_is_charged_its_adjustment() {
        let b = bench();
        let c = prepared(&b, &io("programByte", "parse-program", "[1,2]", "1", "null"));
        assert!(
            matches!((&c.program, &c.baseline), (Task::ProgramText(p), Task::ProgramText(q)) if p == "[1,2]" && q == "1")
        );
        let Ok(bytes) = parse("[1,2]").and_then(|p| p.encode()) else { panic!("form") };
        let form = dilf4s_core::hex::encode(&bytes);
        let c = prepared(&b, &io("programByte", "decode-program", &form, "80", "null"));
        assert!(matches!(&c.program, Task::ProgramForm(p) if *p == bytes));
        let c = prepared(&b, &io("dataByte", "decode-data", "AB", "80", "null"));
        assert!(
            matches!((&c.program, &c.baseline), (Task::DataEncoding(p), Task::DataEncoding(q)) if p == &[0xab] && q == &[0x80])
        );
        let c = prepared(&b, &io("dataByte", "parse-data", "[1]", "[]", "null"));
        assert!(matches!((&c.program, &c.baseline), (Task::DataText(p), Task::DataText(q)) if p == "[1]" && q == "[]"));
        let c =
            prepared(&b, &io("resultByte", "encode-result", r#"[{"var":"a0"},{"var":"a0"}]"#, "null", r#"{"a0":3}"#));
        let Ok(three) = Value::array(vec![Value::int(3), Value::int(3)]) else { panic!("array") };
        assert!(matches!((&c.program, &c.baseline), (Task::Result(v), Task::Result(Value::Null)) if *v == three));
        assert!(matches!(b.charged(&c), Ok(17)));
        let c = prepared(&b, &io("dataByte", "decode-data", "820102", "80", "null"));
        assert_eq!(b.perform(&c, &c.program), Ok(3 + 17 + 2));
        assert!(matches!(b.charged(&c), Ok(17)));
    }

    #[test]
    fn input_work_refuses_in_order_with_its_exact_cause() {
        let b = bench();
        assert_eq!(
            refused(&b, &io("dataByte", "parse-data", "[1]", "[]", "{}")),
            CaseError::UnusedData(Work::ParseData, Preview::of("{}"))
        );
        // the data's refusal comes first, before an input field is read
        assert_eq!(
            refused(&b, &io("dataByte", "decode-data", "8g", "80", "1")),
            CaseError::UnusedData(Work::DecodeData, Preview::of("1"))
        );
        for text in ["8g", "0x80", "80 ", "801"] {
            assert!(
                matches!(refused(&b, &io("dataByte", "decode-data", text, "80", "null")), CaseError::Hex(_)),
                "{text}"
            );
        }
        assert_eq!(
            refused(&b, &io("resultByte", "encode-result", r#"{"var""#, "null", "dedup:int:5:ascending")),
            CaseError::RecipeWork(Work::EncodeResult)
        );
        assert!(matches!(
            refused(&b, &io("resultByte", "encode-result", r#"{"/":[1,0]}"#, "null", "{}")),
            CaseError::Unevaluated(JlvmError::Arithmetic { op: Site::JlvmOp(Op::Div), .. })
        ));
        assert_eq!(
            refused(&b, "dedup/sha256\tsha256\t0\t1\t1\tdedup:int:5:ascending\tevaluate"),
            CaseError::DedupGroup(Preview::of("sha256"))
        );
        assert_eq!(refused(&b, "u\tunique\t0\t1\t1\tdedup:x\tevaluate"), CaseError::Data(InputError::RecipeFields(1)));
    }

    #[test]
    fn check_and_the_preflight_refuse_work_that_does_not_complete() {
        let b = bench();
        let c = prepared(&b, &io("dataByte", "decode-data", "80", "0000", "null"));
        let trailing = Refusal::Canonical(CanonicalError::TrailingBytes { offset: 1 });
        assert!(matches!(b.preflight(&c), Err(UsageError::Refused(name, r)) if name == "io" && *r == trailing));
        assert!(matches!(checked(&b, &c), Err(UsageError::Refused(name, r)) if name == "io" && *r == trailing));
        let big = format!("[{}]", vec!["1"; 200_000].join(","));
        let c = prepared(&b, &io("programByte", "parse-program", &big, "1", "null"));
        let size = Refusal::Jlvm(JlvmError::Limit(LimitReason::ProgramSize(MAX_SIZE)));
        assert!(matches!(b.preflight(&c), Err(UsageError::Refused(name, r)) if name == "io" && *r == size));
        // the shared fixture's `refused:jlvm:Malformed` line, with its whole payload (`GasRatiosReferenceSuite`)
        let c = prepared(&b, &io("programByte", "parse-program", "{", "1", "null"));
        let syntax = CanonicalError::JsonSyntax { offset: 1, reason: JsonSyntaxReason::ExpectedMemberName };
        let malformed = Refusal::Jlvm(JlvmError::Malformed(MalformedReason::Canonical(syntax)));
        assert!(matches!(b.preflight(&c), Err(UsageError::Refused(name, r)) if name == "io" && *r == malformed));
        let c = prepared(&b, &io("dataByte", "decode-data", "820102", "80", "null"));
        assert!(matches!(checked(&b, &c), Ok(Shown::Ok)));
        let c = prepared(&b, "e\t/\t0\t{\"/\":[1,0]}\t1\tnull\tevaluate");
        assert!(matches!(checked(&b, &c), Ok(Shown::Failed(JlvmErrorKind::Arithmetic))));
        assert_eq!(Shown::Failed(JlvmErrorKind::Arithmetic).render(), "error Arithmetic");
        // a baseline that fails is refused with its whole error, by the charge `check` takes and by the preflight, though
        // its program evaluates (the shared fixture's `refused:baseline:Arithmetic` line)
        let c = prepared(&b, "b\t/\t0\t1\t{\"/\":[1,0]}\tnull\tevaluate");
        let division = JlvmError::Arithmetic { op: Site::JlvmOp(Op::Div), reason: ArithmeticReason::DivisionByZero };
        assert!(matches!(checked(&b, &c), Ok(Shown::Ok)));
        assert!(matches!(b.charged(&c), Err(UsageError::FailedBaseline(name, e)) if name == "b" && *e == division));
        assert!(matches!(b.preflight(&c), Err(UsageError::FailedBaseline(name, e)) if name == "b" && *e == division));
        assert!(matches!(check(&b, &[c]), Err(UsageError::FailedBaseline(name, e)) if name == "b" && *e == division));
    }

    #[test]
    fn every_runs_result_reaches_its_value_and_every_batch_reaches_the_sink() {
        let b = bench();
        let eq = |a1: &str| {
            prepared(
                &b,
                &format!(
                    "eq\t==\t0\t{{\"==\":[{{\"var\":\"a0\"}},{{\"var\":\"a1\"}}]}}\t1\t{{\"a0\":\"abcd\",\"a1\":\"{a1}\"}}\tevaluate"
                ),
            )
        };
        let gas = |c: &Case| match &c.program {
            Task::Evaluation(p) => b.jlvm.evaluate_compiled(p, &c.data, &b.env, &b.config).gas_used.value(),
            _ => panic!("an evaluation"),
        };
        let (same, other) = (eq("abcd"), eq("abce"));
        // equal and unequal texts of one length cost the same gas, and differ in the value each run returns
        assert_eq!(gas(&same), gas(&other));
        assert_eq!(b.perform(&same, &same.program), Ok(gas(&same) + 1 + 3));
        assert_eq!(b.perform(&other, &other.program), Ok(gas(&other) + 1 + 2));
        let failed = prepared(&b, "e\t/\t0\t{\"/\":[1,0]}\t1\tnull\tevaluate");
        assert_eq!(b.perform(&failed, &failed.program), Ok(gas(&failed) + 23 + JlvmErrorKind::Arithmetic as u64));
        // each value's digest: its weight, its kind, and its size or content
        let values = [
            "null",
            "true",
            "false",
            "1",
            "-18446744073709551616",
            "0.5",
            "\"abc\"",
            "\"0x0102\"",
            "[1,1]",
            "{\"k\":1}",
        ];
        let digests: Vec<_> = values.iter().map(|t| parse_value(t).map(|v| digest(&v))).collect();
        assert_eq!(
            digests,
            [2, 4, 3, 1 + 5 + 1, 2 + 5 + 65 + 1, 2 + 7 + 1 + 2, 4 + 11 + 3, 3 + 13 + 2, 3 + 17 + 2, 4 + 19 + 1].map(Ok)
        );
        // a decoded, a parsed and an encoded value, each read from its content
        for (input, want) in [("f5", 4), ("f4", 3)] {
            let c = prepared(&b, &io("dataByte", "decode-data", input, "80", "null"));
            assert_eq!(b.perform(&c, &c.program), Ok(want));
        }
        for (input, want) in [("true", 4), ("false", 3)] {
            let c = prepared(&b, &io("dataByte", "parse-data", input, "[]", "null"));
            assert_eq!(b.perform(&c, &c.program), Ok(want));
        }
        for (input, last) in [("true", 0xf5), ("false", 0xf4)] {
            let c = prepared(&b, &io("resultByte", "encode-result", input, "null", "{}"));
            assert_eq!(b.perform(&c, &c.program), Ok(2 + last));
        }
        // every run of a batch is summed into the sink: 3 runs of the program, 2 of the baseline
        let c = prepared(&b, &io("dataByte", "decode-data", "820102", "80", "null"));
        b.sinks.set(0);
        b.batch(&c, &c.program, 3);
        b.batch(&c, &c.baseline, 2);
        assert_eq!(b.sinks.get(), 3 * (3 + 17 + 2) + 2 * (1 + 17));
    }

    /// Why a fixture line is refused before anything runs, as `GasRatiosReferenceSuite.Reason` names it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Reason {
        Adjust,
        Work,
        FieldCount,
        Program,
        Baseline,
        Data,
        DedupGroup,
        Hex,
        UnusedData,
        RecipeWork,
        Unevaluated,
    }

    /// A fixture line's outcome, typed (`GasRatiosReferenceSuite.Expected`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Expected {
        Checked(Shown, i64),
        RefusedCanonical(String, CanonicalError, i64),
        RefusedJlvm(String, JlvmErrorKind, i64),
        RefusedBaseline(String, JlvmErrorKind),
        Invalid(Reason),
    }

    /// A decoding refusal the fixture names, as `<variant>:<payload>`, built as this harness's typed value: the variants
    /// the fixture uses (`GasRatiosReferenceSuite.canonical` builds the same).
    fn canonical(text: &str) -> Option<CanonicalError> {
        match text.split_once(':') {
            Some(("TrailingBytes", offset)) => {
                offset.parse().ok().map(|offset| CanonicalError::TrailingBytes { offset })
            }
            _ => None,
        }
    }

    fn kind(text: &str) -> Option<JlvmErrorKind> {
        <JlvmErrorKind as dilf4s_core::codec::Model>::from_value(&Value::text(text)).ok()
    }

    fn reason(text: &str) -> Option<Reason> {
        match text {
            "adjust" => Some(Reason::Adjust),
            "work" => Some(Reason::Work),
            "program" => Some(Reason::Program),
            "baseline" => Some(Reason::Baseline),
            "data" => Some(Reason::Data),
            "dedup-group" => Some(Reason::DedupGroup),
            "hex" => Some(Reason::Hex),
            "unused-data" => Some(Reason::UnusedData),
            "recipe-work" => Some(Reason::RecipeWork),
            "unevaluated" => Some(Reason::Unevaluated),
            _ => None,
        }
    }

    fn expected(outcome: &str, charge: &str, name: &str) -> Option<Expected> {
        let charge = charge.parse::<i64>().ok();
        match (outcome.split_once(':'), charge) {
            (None, Some(c)) if outcome == "ok" => Some(Expected::Checked(Shown::Ok, c)),
            (None, Some(c)) if outcome == "false" => Some(Expected::Checked(Shown::False, c)),
            (Some(("error", k)), Some(c)) => kind(k).map(|k| Expected::Checked(Shown::Failed(k), c)),
            (Some(("refused", rest)), Some(c)) => match rest.split_once(':') {
                Some(("canonical", cause)) => {
                    canonical(cause).map(|e| Expected::RefusedCanonical(name.to_owned(), e, c))
                }
                Some(("jlvm", k)) => kind(k).map(|k| Expected::RefusedJlvm(name.to_owned(), k, c)),
                _ => None,
            },
            (Some(("refused", rest)), None) => match rest.split_once(':') {
                Some(("baseline", k)) => kind(k).map(|k| Expected::RefusedBaseline(name.to_owned(), k)),
                _ => None,
            },
            (Some(("invalid", r)), None) => reason(r).map(Expected::Invalid),
            _ => None,
        }
    }

    /// A case refusal's reason (`GasRatiosReferenceSuite.reason`), over every refusal a line can meet.
    fn refusal(e: &CaseError) -> Reason {
        match e {
            CaseError::FieldCount(_) => Reason::FieldCount,
            CaseError::Adjust(_) => Reason::Adjust,
            CaseError::Work(_) => Reason::Work,
            CaseError::Program(_) => Reason::Program,
            CaseError::Baseline(_) => Reason::Baseline,
            CaseError::Data(_) => Reason::Data,
            CaseError::DedupGroup(_) => Reason::DedupGroup,
            CaseError::Hex(_) => Reason::Hex,
            CaseError::UnusedData(_, _) => Reason::UnusedData,
            CaseError::RecipeWork(_) => Reason::RecipeWork,
            CaseError::Unevaluated(_) => Reason::Unevaluated,
        }
    }

    fn outcome(b: &Bench, line: &str) -> Option<Expected> {
        match case(b, line) {
            Err(e) => Some(Expected::Invalid(refusal(&e))),
            // as `check` takes them: the outcome, then the charge
            Ok(c) => match (checked(b, &c), b.charged(&c)) {
                (Ok(shown), Ok(charge)) => Some(Expected::Checked(shown, charge)),
                (Err(UsageError::Refused(name, r)), Ok(charge)) => match *r {
                    Refusal::Jlvm(e) => Some(Expected::RefusedJlvm(name, e.kind(), charge)),
                    Refusal::Canonical(e) => Some(Expected::RefusedCanonical(name, e, charge)),
                    Refusal::TooLarge(_) => None,
                },
                (Ok(_), Err(UsageError::FailedBaseline(name, e))) => Some(Expected::RefusedBaseline(name, e.kind())),
                _ => None,
            },
        }
    }

    /// `GasRatiosReferenceSuite`'s warm-up test, value for value.
    #[test]
    fn the_warm_up_settles_after_its_floor_once_its_last_windows_level_holds_and_is_capped_otherwise() {
        const CAP: u128 = WARM_UP_CAP;
        let steady = |tail: &[f64]| [vec![100.0; 12], tail.to_vec()].concat();
        assert_eq!(
            (WARM_UP_WINDOW, WARM_UP_FLOOR, WARM_UP_WINDOWS, WARM_UP_PERCENT, CAP, PROTOCOL),
            (1024, 16, 4, 1, 120_000_000_000, "gross 4")
        );
        assert_eq!(level(&[4.0, 1.0, 3.0, 2.0]), 3.0);
        assert_eq!(level(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(settling(&[100.0; 15], 0), None);
        assert_eq!(settling(&[100.0; 15], CAP), Some(Settling::Capped));
        assert_eq!(settling(&[100.0; 16], 0), Some(Settling::Settled));
        assert_eq!(settling(&steady(&[101.0; 4]), 0), Some(Settling::Settled));
        assert_eq!(settling(&steady(&[99.0; 4]), 0), Some(Settling::Settled));
        let wide = |tail: f64| [vec![200_000.0; 12], vec![tail; 4]].concat();
        assert_eq!(settling(&wide(202_000.0), 0), Some(Settling::Settled));
        assert_eq!(settling(&wide(202_001.0), 0), None);
        assert_eq!(settling(&wide(197_999.0), 0), None);
        assert_eq!(settling(&steady(&[101.5; 4]), 0), None);
        assert_eq!(settling(&steady(&[98.5; 4]), 0), None);
        assert_eq!(settling(&steady(&[100.0, 130.0, 100.0, 100.0]), 0), Some(Settling::Settled));
        assert_eq!(settling(&steady(&[100.0, 130.0, 130.0, 100.0]), 0), None);
        assert_eq!(settling(&steady(&[98.5; 4]), CAP - 1), None);
        assert_eq!(settling(&steady(&[98.5; 4]), CAP), Some(Settling::Capped));
        assert_eq!(settling(&[100.0; 16], CAP), Some(Settling::Settled));
        assert_eq!(settling(&[100.0; 16], CAP + 1), Some(Settling::Capped));
        assert_eq!([Settling::Settled, Settling::Capped].map(Settling::label), ["settled", "capped"]);
        let settled = WarmedUp { settling: Settling::Settled, steps: 16384, nanos: 16_123_456_789, level: 221_612.0 };
        assert_eq!(settled.row(), "W\tsettled\t16384\t16123456789\t221612.0");
        let capped = WarmedUp { settling: Settling::Capped, steps: 122_880, nanos: 120_000_000_001, level: 229_000.0 };
        assert_eq!(capped.row(), "W\tcapped\t122880\t120000000001\t229000.0");
        // a row's counts are a Long's: its most is printed, one more refused
        assert_eq!(wire_count(i64::MAX as u128).ok(), Some(i64::MAX));
        let past = i64::try_from(1u128 << 63).expect_err("2^63 is past a Long");
        assert!(
            matches!(wire_count(i64::MAX as u128 + 1), Err(UsageError::WarmUpCount(n, cause)) if n == 1 << 63 && cause == past)
        );
        let longest = WarmedUp { settling: Settling::Capped, steps: 1024, nanos: i64::MAX, level: 1.0 };
        assert_eq!(longest.row(), "W\tcapped\t1024\t9223372036854775807\t1.0");
        // and its level positive and at most 2^53
        assert_eq!(wire_level(WARM_UP_LEVEL_LIMIT).ok(), Some(9_007_199_254_740_992.0));
        let most =
            WarmedUp { settling: Settling::Capped, steps: 1024, nanos: 120_000_000_000, level: WARM_UP_LEVEL_LIMIT };
        assert_eq!(most.row(), "W\tcapped\t1024\t120000000000\t9007199254740992.0");
        for past in [9_007_199_254_740_994.0, 0.0, f64::NAN] {
            let refused = wire_level(past);
            assert!(
                matches!(refused, Err(UsageError::WarmUpLevel(l)) if l.to_bits() == past.to_bits()),
                "{past}: {refused:?}"
            );
        }
    }

    #[test]
    fn both_harnesses_read_the_shared_cases_alike() {
        let b = bench();
        let rows: Vec<(&str, &str, String)> = include_str!("../../../../tools/gas/harness-cases.tsv")
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let mut f = l.splitn(3, '\t');
                (f.next().unwrap_or_default(), f.next().unwrap_or_default(), f.next().unwrap_or_default().to_owned())
            })
            .collect();
        assert_eq!(rows.len(), 27);
        for (out, charge, line) in rows {
            let want = expected(out, charge, line.split('\t').next().unwrap_or_default());
            assert!(want.is_some(), "unreadable outcome {out} {charge}");
            assert_eq!(outcome(&b, &line), want, "{line}");
        }
    }
}
