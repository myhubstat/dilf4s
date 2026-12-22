//! The dilf4s JLVM: a strict, deterministic, gas-metered expression language for ledgers, written in `JsonLogic`
//! syntax (language version 1, gas schedule version 3).
//!
//! The normative specification is `docs/specs/jlvm.md`; the conformance vectors `shared/vectors/jlvm_v5.json` are part
//! of it, and the Scala implementation (`lang/scala/jlvm/`) is the reference. A result is a function of the program, the input
//! data, the host bindings, the gas limit, the language version and the gas schedule; an evaluation reports the gas it
//! used whether it succeeds or fails.
//!
//! - [`parse`] reads a program's JSON surface into a [`Program`], bounded in size and depth, with exactly one canonical
//!   form, and [`render`] writes that surface back exactly; [`from_canonical`] and [`decode`] read the canonical form
//!   back, from its value or its CBOR; [`Compiled::new`] checks its special forms, and [`Compiled::read`] reads and
//!   checks a program as given ([`Input`]), metered as an evaluation's read of it is.
//! - [`Jlvm::evaluate_input`] reads a program and data as given and runs the program on an explicit continuation
//!   stack, charging every input byte, literal exponent and rational, every unit of work and the result before each
//!   is read, done or returned; [`Jlvm::evaluate`] and [`Jlvm::evaluate_compiled`] take values, charged as their
//!   canonical encodings would be.
//! - The cryptographic operations go through a [`CryptoBackend`]; [`Native`] implements it on `dilf4s-signing` and
//!   `dilf4s-proofs`.
//! - [`proved::statement`] computes a proved call's statement, what the SP1 guest commits for it, and
//!   [`proved::check_statement`] checks a proof's public values against a call (`docs/specs/zk-jlvm.md`).
//!
//! The crate is `no_std` (it needs `alloc`), pure Rust, and never panics on any input. Nothing it does recurses on
//! program or data structure beyond the bounds those are checked against first (see the module docs).

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::many_single_char_names,
    reason = "operations name their arguments as the reference and the specification do (k, m, s, a, b, ...)"
)]

extern crate alloc;

mod ast;
mod canonical;
mod crypto;
mod error;
mod gas;
mod io_charges;
mod machine;
mod native;
mod node;
mod op;
mod ops;
pub mod proved;
mod radix;
mod ratio;
mod reading;
mod render;
mod surface;
mod values;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub use ast::{MAX_CANONICAL_WEIGHT, MAX_DEPTH, MAX_SIZE, MAX_SURFACE_DEPTH, PROGRAM_TAG, Program, VERSION};
pub use canonical::{decode, from_canonical};
pub use crypto::{
    CryptoBackend, CryptoFailure, KeyMode, MAX_FIXED_KEY_BYTES, MAX_VARIABLE_KEY_BYTES, MerkleLeaf, MerkleProfile,
    TrieEntry,
};
pub use dilf4s_core::Value;
pub use error::{
    ArgumentCount, ArithmeticReason, AtSite, CallName, Construct, CryptoCause, CryptoCauseKind, CryptoReason,
    DomainReason, ErrorSite, JlvmError, JlvmErrorKind, JlvmErrorView, LimitReason, MalformedReason, NUMBER,
    OperationForm, PathRefusal, RemovedOp, Role, Site, TreeHead, TypeReason, ValueKind, family_error, kind_of,
};
pub use gas::{GCD_LIMBS, Gas, GasLimit, GasSchedule, Merging, OpCost, RENDER_LIMBS, Rate, Search, SizeUnit};
pub use io_charges::IoCharges;
pub use machine::{MAX_WARNINGS, Warning};
pub use native::Native;
pub use op::{Op, OpClass};
pub use radix::InvalidIndex;
pub use reading::{ChargeBasis, GivenData, GivenProgram, Input, Refused};
pub use render::{MAX_RENDER_BYTES, render};
pub use surface::{parse, parse_value};
pub use values::{MAX_DEDUP_ELEMENTS, MAX_NUMBER_BITS, MAX_WEIGHT};

/// How to evaluate: the gas limit and the schedule.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The gas limit.
    pub limit: GasLimit,
    /// The gas schedule.
    pub schedule: GasSchedule,
}

impl Default for Config {
    fn default() -> Self {
        Self { limit: GasLimit::DEFAULT, schedule: GasSchedule::LATEST }
    }
}

/// The result of an evaluation: the gas it used, whether it succeeded or failed; the value or the error; and the
/// warnings. Out of gas, the whole limit is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The gas used.
    pub gas_used: Gas,
    /// The value, or the error.
    pub result: Result<Value, JlvmError>,
    /// Lint warnings, distinct, at most [`MAX_WARNINGS`].
    pub warnings: Vec<Warning>,
}

/// A program checked for evaluation: its special forms are well-formed. It keeps what its read was charged
/// ([`ChargeBasis`]), which every evaluation of it charges again.
#[derive(Debug)]
pub struct Compiled {
    program: Program,
    checked: node::Checked,
    basis: ChargeBasis,
}

impl Compiled {
    /// Checks a program's special forms (`if`, `let`, the callbacks), its `let` names, and its spreads. Its basis is its
    /// canonical form's: that encoding's length, and its non-integer rationals' units, as a read of the encoding would
    /// charge them (jlvm.md section 7).
    pub fn new(program: Program) -> Result<Self, JlvmError> {
        let checked = node::compile(&program)?;
        let form = program.canonical()?;
        let bytes = dilf4s_core::metering::encoded_len_within(&form, u64::MAX).unwrap_or_else(|over| over);
        let basis = ChargeBasis { bytes, rational_units: reading::rational_units(&form), exponent_units: 0 };
        Ok(Self { program, checked, basis })
    }

    /// Reads and checks a program as given, metered as an evaluation's read of it is (jlvm.md section 7): a limit over
    /// [`GasLimit::MAX`] is `Limit`, with no gas used; then the program's bytes are charged from its length, before any
    /// is read (`OutOfGas` past the limit); then each literal's exponent (text) or non-integer rational (an encoding)
    /// as the reader reaches it; then the program's checks and its compilation. A refusal keeps the gas the charges
    /// before it took. The result keeps the units charged, which each evaluation of it charges again.
    ///
    /// # Errors
    /// The limit, the program, or a charge past the limit, with the gas used.
    pub fn read(program: Input<'_>, limit: GasLimit, schedule: GasSchedule) -> Result<Self, Refused> {
        if let Some(error) = limit.refusal() {
            return Err(Refused { error, gas_used: Gas::ZERO });
        }
        let mut meter = reading::Meter::new(schedule.io, limit.0);
        let bytes = reading::source_bytes(&mut meter, program)?;
        let program = reading::source(&mut meter, program)?;
        match node::compile(&program) {
            Ok(checked) => Ok(Self { program, checked, basis: meter.basis(bytes) }),
            Err(e) => Err(meter.refused(e)),
        }
    }

    /// The program.
    pub const fn program(&self) -> &Program {
        &self.program
    }

    /// What its read was charged, which each evaluation of it charges again.
    pub const fn basis(&self) -> ChargeBasis {
        self.basis
    }
}

/// The JLVM, over a cryptographic backend.
#[derive(Clone, Debug, Default)]
pub struct Jlvm<B> {
    backend: B,
}

impl<B: CryptoBackend> Jlvm<B> {
    /// An evaluator whose cryptographic operations run on `backend`.
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// The backend.
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Evaluates `compiled` against `data`. `env` holds the host bindings, read as `$name`; `let` and callback bindings
    /// shadow them; they are never charged. The order of an evaluation is jlvm.md section 7's: a limit over
    /// [`GasLimit::MAX`] is `Limit`, with no gas used; then the inputs' charges and reads, then the run, then the
    /// result's charge. Data given as a value is charged as its canonical encoding would be: that length, and its
    /// non-integer rationals; a compiled program, its [`ChargeBasis`]. Out of gas, the whole limit is used.
    pub fn evaluate_compiled(
        &self,
        compiled: &Compiled,
        data: &Value,
        env: &BTreeMap<String, Value>,
        config: &Config,
    ) -> Outcome {
        self.evaluated(reading::GivenProgram::Compiled(compiled), reading::GivenData::Value(data), env, config)
    }

    /// Evaluates `compiled` against data as given ([`Input`]), charged as given (jlvm.md section 7).
    pub fn evaluate_compiled_input(
        &self,
        compiled: &Compiled,
        data: Input<'_>,
        env: &BTreeMap<String, Value>,
        config: &Config,
    ) -> Outcome {
        self.evaluated(reading::GivenProgram::Compiled(compiled), reading::GivenData::Input(data), env, config)
    }

    /// Reads, compiles and evaluates a program as given against data as given, each charged as given (jlvm.md section
    /// 7): a refusal of either, or of the program's compilation, keeps the gas taken before it.
    pub fn evaluate_input(
        &self,
        program: Input<'_>,
        data: Input<'_>,
        env: &BTreeMap<String, Value>,
        config: &Config,
    ) -> Outcome {
        self.evaluated(reading::GivenProgram::Input(program), reading::GivenData::Input(data), env, config)
    }

    /// Compiles and evaluates a program the host holds as a value, charged as its canonical encoding would be, against
    /// data charged the same way; a program that does not compile uses the input charges taken before its compilation.
    pub fn evaluate(&self, program: &Program, data: &Value, env: &BTreeMap<String, Value>, config: &Config) -> Outcome {
        self.evaluated(reading::GivenProgram::Program(program), reading::GivenData::Value(data), env, config)
    }

    /// Evaluates a program as given against data as given, each charged as given: the general form of the other
    /// entries. One evaluation, in jlvm.md section 7's order: the limit, with no gas used; the program's bytes and then
    /// the data's, from their lengths; the program read, then the data, each charge as its reader reaches it; the
    /// program compiled; the run; the result's charge. Each refusal keeps the gas taken before it.
    pub fn evaluate_given(
        &self,
        program: GivenProgram<'_>,
        data: GivenData<'_>,
        env: &BTreeMap<String, Value>,
        config: &Config,
    ) -> Outcome {
        self.evaluated(program, data, env, config)
    }

    fn evaluated(
        &self,
        program: GivenProgram<'_>,
        data: GivenData<'_>,
        env: &BTreeMap<String, Value>,
        config: &Config,
    ) -> Outcome {
        if let Some(e) = config.limit.refusal() {
            return refused(Refused { error: e, gas_used: Gas::ZERO });
        }
        let mut meter = reading::Meter::new(config.schedule.io, config.limit.0);
        let read = reading::program_bytes(&mut meter, program).and_then(|(measured, _)| {
            reading::data_bytes(&mut meter, &data)?;
            let read = reading::program(&mut meter, measured)?;
            reading::data(&mut meter, data).map(|value| (read, value))
        });
        match read {
            Err(r) => refused(r),
            Ok((reading::ProgramRead::Ready(c), value)) => self.run(&c.checked, &value, env, config, meter.used()),
            Ok((reading::ProgramRead::Read(p), value)) => self.compile_and_run(&p, &value, env, config, &meter),
            Ok((reading::ProgramRead::Value(p), value)) => self.compile_and_run(p, &value, env, config, &meter),
        }
    }

    /// The program compiled (step 7), then run: a program that does not compile keeps the input charges taken.
    fn compile_and_run(
        &self,
        program: &Program,
        data: &Value,
        env: &BTreeMap<String, Value>,
        config: &Config,
        meter: &reading::Meter,
    ) -> Outcome {
        match node::compile(program) {
            Ok(checked) => self.run(&checked, data, env, config, meter.used()),
            Err(e) => refused(meter.refused(e)),
        }
    }

    fn run(
        &self,
        program: &node::Checked,
        data: &Value,
        env: &BTreeMap<String, Value>,
        config: &Config,
        inputs: Gas,
    ) -> Outcome {
        let ran = machine::Machine::run(config.schedule, &self.backend, program, data, env, config.limit.0, inputs);
        let (gas_used, result) = io_charges::charged(config.schedule.io, config.limit.0, ran.used, ran.result);
        Outcome { gas_used, result, warnings: ran.warnings }
    }
}

/// An evaluation refused before its run, with the gas the charges before the refusal took.
fn refused(r: Refused) -> Outcome {
    Outcome { gas_used: r.gas_used, result: Err(r.error), warnings: Vec::new() }
}
