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
//! inputs (a program's text or canonical form read and compiled as an evaluation given it reads it, a program held as a
//! value evaluated as an evaluation given it is, the data's encoding or text read as an evaluation given it reads it)
//! or on its result (its encoded length measured as the result charge measures it, then encoded). Only an evaluation is
//! charged by its gas, under schedule v3's operation charges alone ([`OPS`]); any other case is charged its adjustment,
//! schedule v3's charge for the work, an input's read too, whose evaluation runs as its baseline's does.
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
    Compiled, Config, CryptoFailure, GasLimit, GasSchedule, Input, Jlvm, JlvmError, JlvmErrorKind, Native, Op, Outcome,
    Program, Refused, Value, parse, parse_value,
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
    /// The program field, a program's JSON text, parsed and compiled as an evaluation given that text reads it.
    ParseProgram,
    /// The program field, a program's canonical form in hex, decoded and compiled as an evaluation given that encoding
    /// reads it.
    DecodeProgram,
    /// The program field, a program's JSON text, parsed before anything is timed and held as a value, then evaluated
    /// against `null` as an evaluation given a program as a value is ([`Jlvm::evaluate`]).
    ValueProgram,
    /// The program field, a value's canonical encoding in hex, read as an evaluation given data as that encoding reads
    /// it, the data of [`DATA_READER`] ([`Jlvm::evaluate_compiled_input`]).
    DecodeData,
    /// The program field, a value's JSON surface text, read as an evaluation given data as that text reads it, the data
    /// of [`DATA_READER`].
    ParseData,
    /// The program's value, evaluated once against the data before anything is timed, measured and encoded.
    EncodeResult,
}

fn work(text: &str) -> Result<Work, CaseError> {
    match text {
        "evaluate" => Ok(Work::Evaluate),
        "parse-program" => Ok(Work::ParseProgram),
        "decode-program" => Ok(Work::DecodeProgram),
        "value-program" => Ok(Work::ValueProgram),
        "decode-data" => Ok(Work::DecodeData),
        "parse-data" => Ok(Work::ParseData),
        "encode-result" => Ok(Work::EncodeResult),
        other => Err(CaseError::Work(Preview::of(other))),
    }
}

/// The program a data case evaluates its data with (`GasRatios.DataReader`): the whole data, `""`, returned as read.
/// Its run is one read, charged alike whatever the data, and at the harness's schedule its result is not measured, so a
/// data case's evaluation and its baseline's differ in the data's read alone.
const DATA_READER: &str = r#"{"var":""}"#;

/// One evaluation's work, prepared from a case's program or baseline field as its [`Work`] reads it
/// (`GasRatios.Task`).
enum Task {
    Evaluation(Compiled),
    ProgramText(String),
    ProgramForm(Vec<u8>),
    ProgramValue(Program),
    DataEncoding(Vec<u8>, Compiled),
    DataText(String, Compiled),
    Result(Value),
}

/// Why a task's work did not complete: `check` then refuses the case with it. An input's read is refused whole
/// ([`Refused`]: its error and the gas its charges took); a result, by the encoding's bound.
#[derive(Debug, PartialEq)]
#[allow(dead_code, reason = "the payloads are read through Debug, when the harness panics with them")]
enum Refusal {
    Read(Refused),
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
    /// A held program's run and its baseline's use different gas: each one's.
    UnequalRuns(u64, u64),
    Reader(JlvmError),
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
/// data; an input's work reads its fields alone (a value program's parsed here, data read by [`DATA_READER`], compiled
/// here), and its data must be `null`.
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
    let reader = || compile(DATA_READER).map_err(CaseError::Reader);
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
            let (p, q) = ((*program).to_owned(), (*baseline).to_owned());
            (Task::DataText(p, reader()?), Task::DataText(q, reader()?), Value::Null, None)
        }
        Work::DecodeProgram => {
            unused()?;
            (Task::ProgramForm(hex(program)?), Task::ProgramForm(hex(baseline)?), Value::Null, None)
        }
        Work::ValueProgram => {
            unused()?;
            let p = parse(program).map_err(CaseError::Program)?;
            let q = parse(baseline).map_err(CaseError::Baseline)?;
            // a held program that compiles runs here once, as its baseline does, at the schedule that charges no input:
            // the case is charged its input's adjustment alone, so the two must complete and use the same gas
            // (`GasRatios.prepare`). One that does not compile is its evaluation's read refusal, which `check` reports
            let ops = Config { limit: GasLimit::MAX, schedule: OPS };
            let ran = |held: &Program| match Compiled::new(held.clone()) {
                Err(_) => Ok(None),
                Ok(c) => {
                    let o = b.jlvm.evaluate_compiled(&c, &Value::Null, &b.env, &ops);
                    o.result.map(|_| Some(o.gas_used.value())).map_err(CaseError::Unevaluated)
                }
            };
            // the program first: one that does not compile is refused by its read before its baseline is run
            if let Some(x) = ran(&p)?
                && let Some(y) = ran(&q)?
                && x != y
            {
                return Err(CaseError::UnequalRuns(x, y));
            }
            (Task::ProgramValue(p), Task::ProgramValue(q), Value::Null, None)
        }
        Work::DecodeData => {
            unused()?;
            let (p, q) = (hex(program)?, hex(baseline)?);
            (Task::DataEncoding(p, reader()?), Task::DataEncoding(q, reader()?), Value::Null, None)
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

/// An evaluation timed for its read of an input, whose run cannot fail (`GasRatios.completed`): its gas used plus its
/// value's [`digest`]; or its error, its read's, refused whole with the gas it used.
fn completed(o: Outcome) -> Result<u64, Refusal> {
    let o = core::hint::black_box(o);
    match o.result {
        Ok(v) => Ok(o.gas_used.value().wrapping_add(digest(&v))),
        Err(error) => Err(Refusal::Read(Refused { error, gas_used: o.gas_used })),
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
    /// A program given as its text or its canonical encoding, read, checked and compiled as an evaluation given it
    /// reads it ([`Compiled::read`], `GasRatios.read`), at the limit and schedule the harness evaluates with: its length
    /// measured, each exponent or rational counted as the reader reaches it (none priced), and its canonical form never
    /// built, which only a program given as a value needs.
    fn read(&self, program: Input<'_>) -> Result<Compiled, Refused> {
        Compiled::read(program, self.config.limit, self.config.schedule)
    }

    /// What `task` does once (`GasRatios.perform`), as a number read from what the work built, with every artifact
    /// passed through `black_box`, so each is built in full and its content reaches the batches' sum: an evaluation's
    /// gas used plus its outcome's digest ([`outcome`]), an input's read refused whole if its evaluation fails
    /// ([`completed`]); an encoding's length and last byte. A compiled program ([`Bench::read`]) is `black_box`ed whole:
    /// its syntax tree has no O(1) public digest here.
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
            Task::ProgramText(text) => self.read(Input::Text(text)).map(compiled).map_err(Refusal::Read),
            Task::ProgramForm(bytes) => self.read(Input::Cbor(bytes)).map(compiled).map_err(Refusal::Read),
            Task::ProgramValue(p) => completed(self.jlvm.evaluate(p, &Value::Null, &self.env, &self.config)),
            Task::DataEncoding(bytes, reader) => {
                completed(self.jlvm.evaluate_compiled_input(reader, Input::Cbor(bytes), &self.env, &self.config))
            }
            Task::DataText(text, reader) => {
                completed(self.jlvm.evaluate_compiled_input(reader, Input::Text(text), &self.env, &self.config))
            }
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
    /// adjustment, an input's read too, though it is timed as an evaluation: its program's and its baseline's runs are
    /// alike, and the harness's schedule charges no input. A baseline that fails is [`UsageError::FailedBaseline`], with
    /// its error: its gas is a partial evaluation's, so the net would charge, and its time would leave in the case's,
    /// the work after the point it failed at. Outside 64 signed bits the charge is [`UsageError::ChargeRange`]
    /// (`GasRatios.Prepared.charged` refuses both alike).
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
    use dilf4s_core::codec::Model;
    use dilf4s_core::error::{DecodeFailure, JsonSyntaxReason};
    use dilf4s_core::json;
    use dilf4s_jlvm::{
        ArithmeticReason, ChargeBasis, Gas, IoCharges, JlvmErrorKind, JlvmErrorView, LimitReason, MAX_SIZE,
        MalformedReason, Site,
    };

    use super::*;

    fn bench() -> Bench {
        let native = Native::new().unwrap_or_else(|e| panic!("native crypto: {e:?}"));
        Bench {
            jlvm: Jlvm::new(native),
            env: BTreeMap::new(),
            config: Config { limit: GasLimit::MAX, schedule: OPS },
            sinks: Cell::new(0),
        }
    }

    /// The canonical form of the program `1`, in hex: the program cases' baseline.
    const ONE_FORM: &str = "a26465787072a1636c697401646a6c766d01";

    fn io(group: &str, work: &str, program: &str, baseline: &str, data: &str) -> String {
        format!("io\t{group}\t17\t{program}\t{baseline}\t{data}\t{work}")
    }

    fn program(text: &str) -> Program {
        parse(text).unwrap_or_else(|e| panic!("{text}: {e:?}"))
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
            ("value-program", Work::ValueProgram),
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
        let bytes = program("[1,2]").encode().unwrap_or_else(|e| panic!("[1,2]: {e:?}"));
        let form = dilf4s_core::hex::encode(&bytes);
        let c = prepared(&b, &io("programByte", "decode-program", &form, "80", "null"));
        assert!(matches!(&c.program, Task::ProgramForm(p) if *p == bytes));
        let (held_pair, held_one) = (r#"{"if":[false,[1,2],1]}"#, r#"{"if":[false,1,1]}"#);
        let c = prepared(&b, &io("programByte", "value-program", held_pair, held_one, "null"));
        let (pair, one) = (program(held_pair), program(held_one));
        assert!(
            matches!((&c.program, &c.baseline), (Task::ProgramValue(p), Task::ProgramValue(q)) if *p == pair && *q == one)
        );
        // data's tasks each hold its input and the reader, compiled from `{"var":""}`, the whole data
        let reader = program(DATA_READER);
        assert_eq!(DATA_READER, r#"{"var":""}"#);
        let c = prepared(&b, &io("dataByte", "decode-data", "AB", "80", "null"));
        assert!(matches!(
            (&c.program, &c.baseline),
            (Task::DataEncoding(p, r), Task::DataEncoding(q, s))
                if p == &[0xab] && q == &[0x80] && *r.program() == reader && *s.program() == reader
        ));
        let c = prepared(&b, &io("dataByte", "parse-data", "[1]", "[]", "null"));
        assert!(matches!(
            (&c.program, &c.baseline),
            (Task::DataText(p, r), Task::DataText(q, s))
                if p == "[1]" && q == "[]" && *r.program() == reader && *s.program() == reader
        ));
        let c =
            prepared(&b, &io("resultByte", "encode-result", r#"[{"var":"a0"},{"var":"a0"}]"#, "null", r#"{"a0":3}"#));
        let three = Value::array(vec![Value::int(3), Value::int(3)]).unwrap_or_else(|e| panic!("[3,3]: {e:?}"));
        assert!(matches!((&c.program, &c.baseline), (Task::Result(v), Task::Result(Value::Null)) if *v == three));
        assert!(matches!(b.charged(&c), Ok(17)));
        // the reader's one read of the whole data, then the value's digest
        let c = prepared(&b, &io("dataByte", "decode-data", "820102", "80", "null"));
        assert_eq!(b.perform(&c, &c.program), Ok(70 + 3 + 17 + 2));
        assert!(matches!(b.charged(&c), Ok(17)));
        let c = prepared(&b, &io("dataByte", "parse-data", "[1,2,3]", "[]", "null"));
        assert!(matches!(b.charged(&c), Ok(17)));
        let c = prepared(
            &b,
            &io("programByte", "value-program", r#"{"if":[false,[1,2],1]}"#, r#"{"if":[false,1,1]}"#, "null"),
        );
        assert!(matches!(b.charged(&c), Ok(17)));
    }

    #[test]
    fn a_value_program_is_evaluated_as_given_and_data_read_as_an_evaluation_reads_it() {
        let b = bench();
        let pair = program("[1,2]");
        let reader = compile(DATA_READER).unwrap_or_else(|e| panic!("{DATA_READER}: {e:?}"));
        let reader_bytes = reader.basis().bytes * 208;
        let gas_used = |t: &Task| match t {
            Task::ProgramValue(p) => b.jlvm.evaluate(p, &Value::Null, &b.env, &b.config).gas_used.value(),
            Task::DataEncoding(bytes, r) => {
                b.jlvm.evaluate_compiled_input(r, Input::Cbor(bytes), &b.env, &b.config).gas_used.value()
            }
            Task::DataText(text, r) => {
                b.jlvm.evaluate_compiled_input(r, Input::Text(text), &b.env, &b.config).gas_used.value()
            }
            _ => panic!("an input's read"),
        };
        let digest_of = |text: &str| parse_value(text).map_or_else(|e| panic!("{text}: {e:?}"), |v| digest(&v));
        let form = pair.encode().unwrap_or_else(|e| panic!("[1,2]: {e:?}"));
        assert_eq!((form.len(), reader.basis().bytes), (30, 18));
        // a held program and its baseline run alike: an `if` (20), its `false` and `1` (10 each) and its untaken branch
        // (11); the reader's one read of any data (70)
        let held = |p: &str| format!(r#"{{"if":[false,{p},1]}}"#);
        let c = prepared(&b, &io("programByte", "value-program", &held("[1,2]"), &held("1"), "null"));
        assert_eq!((gas_used(&c.program), gas_used(&c.baseline)), (51, 51));
        let c = prepared(&b, &io("dataByte", "parse-data", "[1,2,3]", "[]", "null"));
        assert_eq!((gas_used(&c.program), gas_used(&c.baseline)), (70, 70));
        // run as written: the `if`, its `false` and `1`, its untaken branch, then its value's digest
        let c = prepared(&b, &io("programByte", "value-program", &held("[1,2]"), &held("1"), "null"));
        assert_eq!(b.perform(&c, &c.program), Ok(51 + digest_of("1")));
        let held_form = program(&held("[1,2]")).encode().unwrap_or_else(|e| panic!("held [1,2]: {e:?}"));
        assert_eq!(held_form.len(), 55);
        // priced at schedule v3's input charges: a held program below its canonical form's charge (55 bytes at 208) is
        // refused at that charge, the whole limit used; data past the 300 the reader leaves, by its bytes' charge at 49
        let refused = |required: u64, limit: u64| {
            Err(Refusal::Read(Refused {
                error: JlvmError::OutOfGas { required, available: limit },
                gas_used: Gas::new(limit),
            }))
        };
        let at = |limit: u64| Bench {
            config: Config { limit: GasLimit(Gas::new(limit)), schedule: GasSchedule::V3 },
            ..bench()
        };
        let (held_limit, data_limit) = (at(5000), at(reader_bytes + 300));
        assert_eq!(held_limit.perform(&c, &c.program), refused(55 * 208, 5000));
        let result = IoCharges::V3.result(1, 1).value();
        let c = prepared(&data_limit, &io("dataByte", "parse-data", "[1,2,3]", "[]", "null"));
        assert_eq!(data_limit.perform(&c, &c.program), refused(reader_bytes + 7 * 49, reader_bytes + 300));
        assert_eq!(data_limit.perform(&c, &c.baseline), Ok(reader_bytes + 2 * 49 + 70 + result + digest_of("[]")));
        let c = prepared(&data_limit, &io("dataByte", "decode-data", "8801020304050607", "80", "null"));
        assert_eq!(data_limit.perform(&c, &c.program), refused(reader_bytes + 8 * 49, reader_bytes + 300));
        assert_eq!(data_limit.perform(&c, &c.baseline), Ok(reader_bytes + 49 + 70 + result + digest_of("[]")));
    }

    #[test]
    fn a_program_case_reads_checks_and_compiles_its_program_as_an_evaluation_given_it_does() {
        let b = bench();
        let basis = |c: Result<Compiled, Refused>| c.map(|c| c.basis());
        // text: its bytes as given and its exponents' units, never its canonical form's length or its rationals' units
        let text = r#"{"literal":[7e-9,1]}"#;
        let parsed = parse(text).unwrap_or_else(|e| panic!("{text}: {e:?}"));
        assert_eq!(b.read(Input::Text(text)).map(|c| c.program().clone()), Ok(parsed.clone()));
        assert_eq!(
            basis(b.read(Input::Text(text))),
            Ok(ChargeBasis { bytes: 20, rational_units: 0, exponent_units: 9 })
        );
        let form = parsed.encode().unwrap_or_else(|e| panic!("{text}: {e:?}"));
        // (a program held as a value is charged its canonical form's: 7/10^9's parts are 0 and 4 bytes wide, 64 units)
        assert_eq!(IoCharges::rational_units(0, 4), 64);
        let by_value = Compiled::new(parsed).map(|c| c.basis());
        assert_eq!(by_value, Ok(ChargeBasis { bytes: form.len() as u64, rational_units: 64, exponent_units: 0 }));
        // an encoding: its bytes as given and its non-integer rationals' units, (GCD_LIMBS + 0 + 0)^2 for 1/2
        let half = parse("[0.5,1]").and_then(|p| p.encode()).unwrap_or_else(|e| panic!("[0.5,1]: {e:?}"));
        assert_eq!(IoCharges::rational_units(0, 0), 64);
        assert_eq!(
            basis(b.read(Input::Cbor(&half))),
            Ok(ChargeBasis { bytes: half.len() as u64, rational_units: 64, exponent_units: 0 })
        );
        // both tasks run the read, keep the compiled program whole and return 1
        for line in [
            io("programByte", "parse-program", text, "1", "null"),
            io("programByte", "decode-program", &dilf4s_core::hex::encode(&half), ONE_FORM, "null"),
        ] {
            let c = prepared(&b, &line);
            assert_eq!((b.perform(&c, &c.program), b.perform(&c, &c.baseline)), (Ok(1), Ok(1)), "{line}");
        }
        // at schedule v3's input charges and a limit of 1000, which pays for 4 bytes at 208, each run is refused by its
        // read at its bytes' charge, the whole limit used (a text's length is known here, unlike the JVM's): `1`'s one
        // byte of text fits, its 18-byte form does not
        let priced = Bench { config: Config { limit: GasLimit(Gas::new(1000)), schedule: GasSchedule::V3 }, ..bench() };
        assert_eq!(GasSchedule::V3.io.map(|io| io.program_byte), Some(Gas::new(208)));
        let out_of_gas = |bytes: u64| {
            Err(Refusal::Read(Refused {
                error: JlvmError::OutOfGas { required: bytes * 208, available: 1000 },
                gas_used: Gas::new(1000),
            }))
        };
        let runs = |line: &str| {
            let c = prepared(&priced, line);
            (priced.perform(&c, &c.program), priced.perform(&c, &c.baseline))
        };
        assert_eq!(runs(&io("programByte", "parse-program", text, "1", "null")), (out_of_gas(20), Ok(1)));
        let decoding = io("programByte", "decode-program", &dilf4s_core::hex::encode(&half), ONE_FORM, "null");
        assert_eq!(runs(&decoding), (out_of_gas(half.len() as u64), out_of_gas(18)));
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
        // refused at the first byte that is not a hex digit, or at the length of an odd number of digits
        for (text, offset) in [("8g", 1), ("0x80", 1), ("80 ", 2), ("801", 3)] {
            assert_eq!(
                refused(&b, &io("dataByte", "decode-data", text, "80", "null")),
                CaseError::Hex(HashError::InvalidHex { offset }),
                "{text}"
            );
        }
        // a value program's data first, then its program's text, then its baseline's
        let syntax = CanonicalError::JsonSyntax { offset: 1, reason: JsonSyntaxReason::ExpectedMemberName };
        let malformed = JlvmError::Malformed(MalformedReason::Canonical(syntax));
        assert_eq!(
            refused(&b, &io("programByte", "value-program", "{", "1", "{}")),
            CaseError::UnusedData(Work::ValueProgram, Preview::of("{}"))
        );
        assert_eq!(
            refused(&b, &io("programByte", "value-program", "{", "{", "null")),
            CaseError::Program(malformed.clone())
        );
        assert_eq!(refused(&b, &io("programByte", "value-program", "1", "{", "null")), CaseError::Baseline(malformed));
        // a held program that compiles runs once here, as its baseline does: both complete, with the same gas
        let division = JlvmError::Arithmetic { op: Site::JlvmOp(Op::Div), reason: ArithmeticReason::DivisionByZero };
        assert_eq!(
            refused(&b, &io("programByte", "value-program", "[1,2]", "1", "null")),
            CaseError::UnequalRuns(52, 10)
        );
        assert_eq!(
            refused(&b, &io("programByte", "value-program", r#"{"/":[1,0]}"#, "1", "null")),
            CaseError::Unevaluated(division.clone())
        );
        assert_eq!(
            refused(&b, &io("programByte", "value-program", "1", r#"{"/":[1,0]}"#, "null")),
            CaseError::Unevaluated(division)
        );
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
        // an input's read is refused whole: its error, and the gas its charges took, none at the harness's schedule
        let read = |error| Refusal::Read(Refused { error, gas_used: Gas::ZERO });
        let trailing = read(JlvmError::Malformed(MalformedReason::Data(CanonicalError::TrailingBytes { offset: 1 })));
        assert!(matches!(b.preflight(&c), Err(UsageError::Refused(name, r)) if name == "io" && *r == trailing));
        assert!(matches!(checked(&b, &c), Err(UsageError::Refused(name, r)) if name == "io" && *r == trailing));
        let big = format!("[{}]", vec!["1"; 200_000].join(","));
        let c = prepared(&b, &io("programByte", "parse-program", &big, "1", "null"));
        let size = read(JlvmError::Limit(LimitReason::ProgramSize(MAX_SIZE)));
        assert!(matches!(b.preflight(&c), Err(UsageError::Refused(name, r)) if name == "io" && *r == size));
        // the shared fixture's `refused:read` lines, with their whole payloads (`GasRatiosReferenceSuite`)
        let c = prepared(&b, &io("programByte", "parse-program", "{", "1", "null"));
        let syntax = CanonicalError::JsonSyntax { offset: 1, reason: JsonSyntaxReason::ExpectedMemberName };
        let malformed = read(JlvmError::Malformed(MalformedReason::Canonical(syntax.clone())));
        assert!(matches!(b.preflight(&c), Err(UsageError::Refused(name, r)) if name == "io" && *r == malformed));
        let c = prepared(&b, &io("programByte", "decode-program", ONE_FORM, "0000", "null"));
        let trailing_form =
            read(JlvmError::Malformed(MalformedReason::Canonical(CanonicalError::TrailingBytes { offset: 1 })));
        assert!(matches!(checked(&b, &c), Err(UsageError::Refused(name, r)) if name == "io" && *r == trailing_form));
        // data's text, read as an evaluation reads it, is refused as data
        let c = prepared(&b, &io("dataByte", "parse-data", "{", "[]", "null"));
        let data = read(JlvmError::Malformed(MalformedReason::Data(syntax)));
        assert!(matches!(checked(&b, &c), Err(UsageError::Refused(name, r)) if name == "io" && *r == data));
        // a held program that does not compile, refused by its evaluation (the fixture's `value-program` refusal): a
        // data path that starts with a name its `let` binds
        let c = prepared(&b, &io("programByte", "value-program", r#"{"let":[[["x",1]],{"var":"x"}]}"#, "1", "null"));
        let shadow = read(JlvmError::Malformed(MalformedReason::BindingShadow {
            path: Preview::of("x"),
            name: Preview::of("x"),
        }));
        assert!(matches!(checked(&b, &c), Err(UsageError::Refused(name, r)) if name == "io" && *r == shadow));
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
        // a decoded, a parsed and an encoded value, each read from its content (data by the reader's one read, 70)
        for (input, want) in [("f5", 4), ("f4", 3)] {
            let c = prepared(&b, &io("dataByte", "decode-data", input, "80", "null"));
            assert_eq!(b.perform(&c, &c.program), Ok(70 + want));
        }
        for (input, want) in [("true", 4), ("false", 3)] {
            let c = prepared(&b, &io("dataByte", "parse-data", input, "[]", "null"));
            assert_eq!(b.perform(&c, &c.program), Ok(70 + want));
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
        assert_eq!(b.sinks.get(), 3 * (70 + 3 + 17 + 2) + 2 * (70 + 1 + 17));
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
        Reader,
        UnequalRuns,
    }

    /// What an `invalid` line states beside its reason (`GasRatiosReferenceSuite.Detail`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Detail {
        Named,
        /// A program's error, whole, in its wire form.
        Error(JlvmErrorView),
        /// A held program's run and its baseline's, each one's gas.
        Runs(u64, u64),
    }

    /// A fixture line's outcome, typed (`GasRatiosReferenceSuite.Expected`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Expected {
        Checked(Shown, i64),
        RefusedRead(String, JlvmErrorView, u64, i64),
        RefusedBaseline(String, JlvmErrorKind),
        Invalid(Reason, Detail),
    }

    /// Why a fixture line's outcome does not read: its text, and the typed cause where a decoder gives one
    /// (`GasRatiosReferenceSuite.Unreadable`).
    #[derive(Debug)]
    #[allow(dead_code, reason = "the payloads are read through Debug, when the test fails with them")]
    enum Unreadable {
        Outcome(String, String),
        /// A charge (a column that is not `-` either) or a gas count past its type's range, or not a number.
        Number(String, ParseIntError),
        /// A gas count that is not ASCII digits alone: no sign.
        Count(String),
        /// A charge column that is neither `-` nor an optional `-` and ASCII digits.
        Charge(String),
        // boxed: a typed decode failure, with its path, is large
        Kind(String, Box<DecodeFailure>),
        ErrorJson(String, Box<CanonicalError>),
        ErrorSchema(String, Box<DecodeFailure>),
    }

    fn kind(text: &str) -> Result<JlvmErrorKind, Unreadable> {
        JlvmErrorKind::from_value(&Value::text(text)).map_err(|e| Unreadable::Kind(text.to_owned(), Box::new(e)))
    }

    /// An error's whole wire form (shared/schemas/jlvm-errors.cddl), as the fixture writes it: canonical JSON.
    fn view(text: &str) -> Result<JlvmErrorView, Unreadable> {
        let value = json::parse(text).map_err(|e| Unreadable::ErrorJson(text.to_owned(), Box::new(e)))?;
        JlvmErrorView::from_value(&value).map_err(|e| Unreadable::ErrorSchema(text.to_owned(), Box::new(e)))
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
            "reader" => Some(Reason::Reader),
            "unequal-runs" => Some(Reason::UnequalRuns),
            _ => None,
        }
    }

    fn expected(outcome: &str, charge: &str, name: &str) -> Result<Expected, Unreadable> {
        let unreadable = || Unreadable::Outcome(outcome.to_owned(), charge.to_owned());
        let named = |text: &str| reason(text).ok_or_else(unreadable);
        // an `invalid` line's detail: two runs' gas for unequal runs, else a program's whole error
        // a gas count: digits alone, as `GasRatiosReferenceSuite` reads it, then a u64
        let number = |n: &str| {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Unreadable::Count(n.to_owned()));
            }
            n.parse::<u64>().map_err(|e| Unreadable::Number(n.to_owned(), e))
        };
        let detail = |r: Reason, text: &str| match r {
            Reason::UnequalRuns => {
                let (p, q) = text.split_once(':').ok_or_else(unreadable)?;
                Ok(Detail::Runs(number(p)?, number(q)?))
            }
            _ => view(text).map(Detail::Error),
        };
        // the charge column: `-` for none, else the charge, an optional `-` and ASCII digits alone, as
        // `GasRatiosReferenceSuite` reads it
        let charge = match charge {
            "-" => None,
            text => {
                let digits = text.strip_prefix('-').unwrap_or(text);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Unreadable::Charge(text.to_owned()));
                }
                Some(text.parse::<i64>().map_err(|e| Unreadable::Number(text.to_owned(), e))?)
            }
        };
        match (outcome.split_once(':'), charge) {
            (None, Some(c)) if outcome == "ok" => Ok(Expected::Checked(Shown::Ok, c)),
            (None, Some(c)) if outcome == "false" => Ok(Expected::Checked(Shown::False, c)),
            (Some(("error", k)), Some(c)) => kind(k).map(|k| Expected::Checked(Shown::Failed(k), c)),
            (Some(("refused", rest)), Some(c)) => match rest.split_once(':') {
                Some(("read", cause)) => {
                    let (gas, error) = cause.split_once(':').ok_or_else(unreadable)?;
                    let gas = number(gas)?;
                    view(error).map(|e| Expected::RefusedRead(name.to_owned(), e, gas, c))
                }
                _ => Err(unreadable()),
            },
            (Some(("refused", rest)), None) => match rest.split_once(':') {
                Some(("baseline", k)) => kind(k).map(|k| Expected::RefusedBaseline(name.to_owned(), k)),
                _ => Err(unreadable()),
            },
            (Some(("invalid", rest)), None) => match rest.split_once(':') {
                None => named(rest).map(|r| Expected::Invalid(r, Detail::Named)),
                Some((r, text)) => named(r).and_then(|r| detail(r, text).map(|d| Expected::Invalid(r, d))),
            },
            _ => Err(unreadable()),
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
            CaseError::UnequalRuns(_, _) => Reason::UnequalRuns,
            CaseError::Reader(_) => Reason::Reader,
        }
    }

    /// A refused line as the fixture states it (`GasRatiosReferenceSuite.invalid`): a program's error whole, a held
    /// program's unequal runs by their gas, any other refusal by its reason.
    fn invalid(e: &CaseError) -> Expected {
        let detail = match e {
            CaseError::Program(error)
            | CaseError::Baseline(error)
            | CaseError::Unevaluated(error)
            | CaseError::Reader(error) => Detail::Error(error.view()),
            CaseError::UnequalRuns(p, q) => Detail::Runs(*p, *q),
            _ => Detail::Named,
        };
        Expected::Invalid(refusal(e), detail)
    }

    fn outcome(b: &Bench, line: &str) -> Option<Expected> {
        match case(b, line) {
            Err(e) => Some(invalid(&e)),
            // as `check` takes them: the outcome, then the charge
            Ok(c) => match (checked(b, &c), b.charged(&c)) {
                (Ok(shown), Ok(charge)) => Some(Expected::Checked(shown, charge)),
                (Err(UsageError::Refused(name, r)), Ok(charge)) => match *r {
                    Refusal::Read(r) => Some(Expected::RefusedRead(name, r.error.view(), r.gas_used.value(), charge)),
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
        assert_eq!(rows.len(), 37);
        for (out, charge, line) in rows {
            let want = expected(out, charge, line.split('\t').next().unwrap_or_default())
                .unwrap_or_else(|e| panic!("{line}: unreadable outcome: {e:?}"));
            assert_eq!(outcome(&b, &line), Some(want), "{line}");
        }
    }
}
