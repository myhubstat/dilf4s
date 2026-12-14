//! The JLVM call guest from the command line (`README.md`, "Proving a JLVM call"):
//!
//! ```text
//! dilf4s-zk-jlvm vkey
//! dilf4s-zk-jlvm execute (--case NAME | --call FILE)
//! dilf4s-zk-jlvm prove (--case NAME | --call FILE) --mode core|compressed|groth16 --out DIR [--cpu]
//! dilf4s-zk-jlvm vector [--proof NAME=FILE]... [--check]
//! ```
//!
//! A call is a row of `zk_jlvm_v3.json` by name (`--case`), or a JSON file `{"program": text, "data": text, "env":
//! {name: text}, "gasLimit": n}`, each text JLVM surface as `jlvm_v3.json` holds it; the host parses the texts and
//! writes the guest's stdin in canonical form (`Call::of_surface`). `prove` uses the CUDA prover when
//! built with the `cuda` feature, unless `--cpu`; `vector` rewrites `shared/vectors/zk_jlvm_v3.json`, taking each
//! `--proof` file (`proof-groth16.bin` from `prove`) for the call it names, or with `--check` only compares.
//!
//! The command line is parsed once, into typed values ([`Invocation`]): a word that is no flag of the command, a flag
//! of another command, a flag given twice that takes one value, a flag where a value belongs, a value a flag does not
//! take, and a `--proof` for no call of the file or for one already given are refused ([`Usage`]) before anything runs.

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "a command-line tool reports by printing")]

use core::fmt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dilf4s_core::{CanonicalError, Value};
use dilf4s_jlvm::proved::{Undecodable, decode_statement};
use dilf4s_zk_cases::call::{Call, Unparsed};
use dilf4s_zk_host::prove::{self, Backend, Mode, ProveError, WriteError};
use dilf4s_zk_host::vector::VectorError;
use dilf4s_zk_host::{Foreign, GuestError, execute_call, guest_key, vector};
use sp1_sdk::SP1ProofWithPublicValues;

/// A command, by its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// `vkey`.
    Vkey,
    /// `execute`.
    Execute,
    /// `prove`.
    Prove,
    /// `vector`.
    Vector,
}

impl Command {
    const ALL: [Self; 4] = [Self::Vkey, Self::Execute, Self::Prove, Self::Vector];

    const fn word(self) -> &'static str {
        match self {
            Self::Vkey => "vkey",
            Self::Execute => "execute",
            Self::Prove => "prove",
            Self::Vector => "vector",
        }
    }

    fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.word() == word)
    }
}

/// A flag, by its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flag {
    /// `--case NAME`.
    Case,
    /// `--call FILE`.
    Call,
    /// `--mode core|compressed|groth16`.
    Mode,
    /// `--out DIR`.
    Out,
    /// `--cpu`.
    Cpu,
    /// `--proof NAME=FILE`.
    Proof,
    /// `--check`.
    Check,
}

impl Flag {
    const ALL: [Self; 7] = [Self::Case, Self::Call, Self::Mode, Self::Out, Self::Cpu, Self::Proof, Self::Check];

    const fn word(self) -> &'static str {
        match self {
            Self::Case => "--case",
            Self::Call => "--call",
            Self::Mode => "--mode",
            Self::Out => "--out",
            Self::Cpu => "--cpu",
            Self::Proof => "--proof",
            Self::Check => "--check",
        }
    }

    fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.word() == word)
    }

    /// Whether `word` has a flag's form, `--` and a name, so it is no flag's value, whether a flag or a mistyped one.
    fn form(word: &str) -> bool {
        word.starts_with("--")
    }

    const fn usage(self) -> &'static str {
        match self {
            Self::Case => "--case NAME",
            Self::Call => "--call FILE",
            Self::Mode => "--mode core|compressed|groth16",
            Self::Out => "--out DIR",
            Self::Cpu => "--cpu",
            Self::Proof => "--proof NAME=FILE",
            Self::Check => "--check",
        }
    }

    /// Whether it takes a value, the word after it.
    const fn takes_value(self) -> bool {
        !matches!(self, Self::Cpu | Self::Check)
    }

    /// Whether it may be given more than once.
    const fn repeats(self) -> bool {
        matches!(self, Self::Proof)
    }

    /// Whether it is one of `command`'s flags.
    const fn of_command(self, command: Command) -> bool {
        matches!(
            (self, command),
            (Self::Case | Self::Call, Command::Execute | Command::Prove)
                | (Self::Mode | Self::Out | Self::Cpu, Command::Prove)
                | (Self::Proof | Self::Check, Command::Vector)
        )
    }
}

/// A command line that is not one of the four commands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Usage {
    /// No command, or another word.
    Command,
    /// A word where a flag of the command belongs that is no flag (the word).
    NotAFlag(String),
    /// Another command's flag.
    NotFor {
        /// The flag.
        flag: Flag,
        /// The command given.
        command: Command,
    },
    /// A flag that takes one value, given twice.
    Repeated(Flag),
    /// A flag that takes a value, last on the line or followed by a word in a flag's form ([`Flag::form`]).
    Missing(Flag),
    /// A value the flag does not take (the value).
    Invalid {
        /// The flag.
        flag: Flag,
        /// The value given.
        value: String,
    },
    /// A flag the command needs, not given.
    Required(Flag),
    /// Not exactly one of `--case` and `--call`.
    OneCall,
    /// A `--proof` for a call the file does not hold (the name).
    NoCall(String),
    /// Two `--proof`s for one call (its name).
    TwoProofs(String),
}

/// A call to run: a row of `zk_jlvm_v3.json` by its name, or a call file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CallSource {
    /// `--case NAME`.
    Case(String),
    /// `--call FILE`.
    File(PathBuf),
}

/// A `--proof NAME=FILE`: a Groth16 proof file for the call of that name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProofFile {
    /// The call's name.
    name: String,
    /// The proof file (`proof-groth16.bin` from `prove`).
    file: PathBuf,
}

/// What `vector` does with the file it renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VectorMode {
    /// Writes it.
    Write,
    /// `--check`: compares it with the committed file.
    Check,
}

/// A command line, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Invocation {
    /// `vkey`.
    Vkey,
    /// `execute`.
    Execute(CallSource),
    /// `prove`.
    Prove {
        /// The call.
        call: CallSource,
        /// The proof's kind.
        mode: Mode,
        /// The directory the proof's files go to.
        out: PathBuf,
        /// The prover: the CUDA one when built with the `cuda` feature, unless `--cpu`.
        backend: Backend,
    },
    /// `vector`.
    Vector {
        /// The proofs to take, each for another call of the file.
        proofs: Vec<ProofFile>,
        /// Write or compare.
        mode: VectorMode,
    },
}

/// The flags after the command word, each with its value if it takes one, in order.
struct Flags<'a>(Vec<(Flag, Option<&'a str>)>);

impl<'a> Flags<'a> {
    /// `command`'s flags in `words`, each once unless it repeats.
    fn of(command: Command, words: &'a [String]) -> Result<Self, Usage> {
        let mut out: Vec<(Flag, Option<&'a str>)> = Vec::new();
        let mut words = words.iter().peekable();
        while let Some(word) = words.next() {
            let flag = Flag::of(word).ok_or_else(|| Usage::NotAFlag(word.clone()))?;
            if !flag.of_command(command) {
                return Err(Usage::NotFor { flag, command });
            }
            if !flag.repeats() && out.iter().any(|(f, _)| *f == flag) {
                return Err(Usage::Repeated(flag));
            }
            // a word in a flag's form is never a value, a flag or not: `--out --cpu` and `--out --cpuu` give no
            // directory, rather than one named `--cpu` or `--cpuu`
            let value = if flag.takes_value() {
                Some(words.next_if(|w| !Flag::form(w)).ok_or(Usage::Missing(flag))?.as_str())
            } else {
                None
            };
            out.push((flag, value));
        }
        Ok(Self(out))
    }

    fn has(&self, flag: Flag) -> bool {
        self.0.iter().any(|(f, _)| *f == flag)
    }

    /// The values given to `flag`, in order.
    fn values(&self, flag: Flag) -> impl Iterator<Item = &'a str> {
        self.0.iter().filter(move |(f, _)| *f == flag).filter_map(|(_, v)| *v)
    }

    /// The value of a flag the command needs.
    fn required(&self, flag: Flag) -> Result<&'a str, Usage> {
        self.values(flag).next().ok_or(Usage::Required(flag))
    }

    fn call(&self) -> Result<CallSource, Usage> {
        match (self.values(Flag::Case).next(), self.values(Flag::Call).next()) {
            (Some(name), None) => Ok(CallSource::Case(name.to_string())),
            (None, Some(path)) => Ok(CallSource::File(PathBuf::from(path))),
            (Some(_), Some(_)) | (None, None) => Err(Usage::OneCall),
        }
    }
}

impl Invocation {
    /// The command line after the program's name.
    fn parse(args: &[String]) -> Result<Self, Usage> {
        let (word, rest) = args.split_first().ok_or(Usage::Command)?;
        let command = Command::of(word).ok_or(Usage::Command)?;
        let flags = Flags::of(command, rest)?;
        Ok(match command {
            Command::Vkey => Self::Vkey,
            Command::Execute => Self::Execute(flags.call()?),
            Command::Prove => {
                let mode = flags.required(Flag::Mode)?;
                Self::Prove {
                    call: flags.call()?,
                    mode: Mode::from_name(mode)
                        .ok_or_else(|| Usage::Invalid { flag: Flag::Mode, value: mode.to_string() })?,
                    out: PathBuf::from(flags.required(Flag::Out)?),
                    backend: if cfg!(feature = "cuda") && !flags.has(Flag::Cpu) { Backend::Cuda } else { Backend::Cpu },
                }
            }
            Command::Vector => Self::Vector {
                proofs: flags.values(Flag::Proof).try_fold(Vec::new(), |mut proofs: Vec<ProofFile>, spec| {
                    let proof = ProofFile::of(spec)?;
                    if proofs.iter().any(|p| p.name == proof.name) {
                        return Err(Usage::TwoProofs(proof.name));
                    }
                    proofs.push(proof);
                    Ok(proofs)
                })?,
                mode: if flags.has(Flag::Check) { VectorMode::Check } else { VectorMode::Write },
            },
        })
    }
}

impl ProofFile {
    /// `NAME=FILE`, split at the first `=`: both parts non-empty, and the name one of the file's calls
    /// ([`vector::CALLS`]).
    fn of(spec: &str) -> Result<Self, Usage> {
        let (name, file) = spec
            .split_once('=')
            .filter(|(name, file)| !name.is_empty() && !file.is_empty())
            .ok_or_else(|| Usage::Invalid { flag: Flag::Proof, value: spec.to_string() })?;
        if !vector::CALLS.iter().any(|c| c.name == name) {
            return Err(Usage::NoCall(name.to_string()));
        }
        Ok(Self { name: name.to_string(), file: PathBuf::from(file) })
    }
}

/// A text field of a call file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallField {
    /// `program`.
    Program,
    /// `data`.
    Data,
}

impl CallField {
    const fn key(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Data => "data",
        }
    }
}

/// Why a call file is not a call.
#[derive(Debug)]
enum CallFileError {
    /// It could not be read.
    Read(std::io::Error),
    /// It is not JSON text the data model holds.
    Json(CanonicalError),
    /// It is not a JSON object.
    NotAnObject,
    /// It has no text `program` or `data`.
    Text(CallField),
    /// Its `env` is not an object.
    Env,
    /// A binding's value is not text.
    Binding(String),
    /// It has no `gasLimit` from 0 to 2^64 - 1.
    GasLimit,
    /// Its texts are not a call (boxed, as `Failed::Statement`: large and rare).
    NotACall(Box<Unparsed>),
}

impl fmt::Display for CallFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "{e}"),
            Self::Json(e) => write!(f, "{e}"),
            Self::NotAnObject => f.write_str("not a JSON object"),
            Self::Text(field) => write!(f, "the call file has no text {}", field.key()),
            Self::Env => f.write_str("env is not an object"),
            Self::Binding(name) => write!(f, "binding {name}"),
            Self::GasLimit => f.write_str("no gasLimit"),
            Self::NotACall(e) => write!(f, "not a call: {e}"),
        }
    }
}

/// Why the command failed.
#[derive(Debug)]
enum Failed {
    /// The command line.
    Usage(Usage),
    /// The call file.
    CallFile {
        /// Its path.
        path: PathBuf,
        /// Why.
        cause: CallFileError,
    },
    /// The vectors.
    Vector(VectorError),
    /// The guest.
    Guest(GuestError),
    /// Proving.
    Prove(ProveError),
    /// Writing the proof's files.
    Write(WriteError),
    /// The guest refuses the call: it exited with this code.
    Refused(u64),
    /// The guest's public values are not a statement.
    Statement(Box<Undecodable>),
    /// The proof's public values differ from the execution's.
    PublicValues,
    /// A `--proof` file that SP1 cannot load.
    Load {
        /// The file.
        file: PathBuf,
        /// SP1's error.
        cause: Foreign,
    },
    /// A `--proof` file that gives no Groth16 proof's bytes.
    ProofBytes {
        /// The file.
        file: PathBuf,
        /// Why.
        cause: vector::ProofBytesError,
    },
    /// `--check`: the committed file is not what it must be.
    Stale(PathBuf),
    /// The vector file could not be written.
    WriteVector {
        /// The file.
        path: PathBuf,
        /// Why.
        cause: std::io::Error,
    },
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(u) => write!(f, "{u}"),
            Self::CallFile { path, cause } => write!(f, "{}: {cause}", path.display()),
            Self::Vector(e) => write!(f, "{e}"),
            Self::Guest(e) => write!(f, "{e}"),
            Self::Prove(e) => write!(f, "{e}"),
            Self::Write(e) => write!(f, "{e}"),
            Self::Refused(code) => write!(f, "the guest refuses the call (exit code {code})"),
            Self::Statement(e) => write!(f, "{e}"),
            Self::PublicValues => f.write_str("the proof's public values differ from the execution's"),
            Self::Load { file, cause } => write!(f, "{}: {cause}", file.display()),
            Self::ProofBytes { file, cause } => write!(f, "{}: {cause}", file.display()),
            Self::Stale(path) => write!(f, "{} is stale", path.display()),
            Self::WriteVector { path, cause } => write!(f, "{}: {cause}", path.display()),
        }
    }
}

impl fmt::Display for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command => {
                f.write_str("usage: dilf4s-zk-jlvm vkey | execute | prove | vector (see the source's header)")
            }
            Self::NotAFlag(word) => write!(f, "{word}: not a flag"),
            Self::NotFor { flag, command } => write!(f, "{} is not a flag of {}", flag.word(), command.word()),
            Self::Repeated(flag) => write!(f, "{} given twice", flag.usage()),
            Self::Missing(flag) => write!(f, "{}: no value", flag.usage()),
            Self::Invalid { flag, value } => write!(f, "{}: not {value}", flag.usage()),
            Self::Required(flag) => write!(f, "{} is required", flag.usage()),
            Self::OneCall => write!(f, "give exactly one of {} and {}", Flag::Case.usage(), Flag::Call.usage()),
            Self::NoCall(name) => write!(f, "{}: {name} is no call of the file", Flag::Proof.usage()),
            Self::TwoProofs(name) => write!(f, "{}: two proofs of {name}", Flag::Proof.usage()),
        }
    }
}

impl From<VectorError> for Failed {
    fn from(e: VectorError) -> Self {
        Self::Vector(e)
    }
}

impl From<GuestError> for Failed {
    fn from(e: GuestError) -> Self {
        Self::Guest(e)
    }
}

fn text(m: &dilf4s_core::value::Map, field: CallField) -> Result<String, CallFileError> {
    m.get(field.key()).and_then(Value::as_str).map(String::from).ok_or(CallFileError::Text(field))
}

fn call_file(path: &Path) -> Result<Call, CallFileError> {
    let body = std::fs::read_to_string(path).map_err(CallFileError::Read)?;
    let Value::Map(m) = dilf4s_core::json::parse(&body).map_err(CallFileError::Json)? else {
        return Err(CallFileError::NotAnObject);
    };
    let env = match m.get("env") {
        None => Vec::new(),
        Some(Value::Map(env)) => env
            .entries()
            .map(|(k, v)| {
                v.as_str().map(|t| (k.to_string(), t.to_string())).ok_or_else(|| CallFileError::Binding(k.to_string()))
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(CallFileError::Env),
    };
    let gas_limit =
        m.get("gasLimit").and_then(Value::as_int).and_then(|n| u64::try_from(n).ok()).ok_or(CallFileError::GasLimit)?;
    Call::of_surface(&text(&m, CallField::Program)?, &text(&m, CallField::Data)?, &env, gas_limit)
        .map_err(|e| CallFileError::NotACall(Box::new(e)))
}

fn the_call(source: &CallSource) -> Result<Call, Failed> {
    match source {
        CallSource::Case(name) => Ok(vector::call(name)?),
        CallSource::File(path) => call_file(path).map_err(|cause| Failed::CallFile { path: path.clone(), cause }),
    }
}

async fn execute(source: &CallSource) -> Result<(), Failed> {
    let call = the_call(source)?;
    let run = execute_call(&call).await?;
    println!("exit code {}, {} cycles, gas {:?}", run.exit_code, run.cycles(), run.report.gas());
    if run.exit_code == 0 {
        let s = decode_statement(&run.public_values).map_err(|e| Failed::Statement(Box::new(e)))?;
        println!("statement {:?}", vector::statement_hex(&s));
        println!("public values {}", dilf4s_core::hex::encode(&run.public_values));
    }
    Ok(())
}

async fn prove(source: &CallSource, mode: Mode, out: &Path, backend: Backend) -> Result<(), Failed> {
    let call = the_call(source)?;
    let executed = execute_call(&call).await?;
    if executed.exit_code != 0 {
        return Err(Failed::Refused(executed.exit_code));
    }
    println!(
        "proving {} ({} cycles in execute mode) with the {} prover",
        mode.name(),
        executed.cycles(),
        backend.name()
    );
    let proved = prove::prove(&call, mode, backend).await.map_err(Failed::Prove)?;
    if proved.proof.public_values.as_slice() != executed.public_values.as_slice() {
        return Err(Failed::PublicValues);
    }
    prove::write(out, mode, &proved).map_err(Failed::Write)?;
    println!("vkey {}, written to {}", proved.key.vkey, out.display());
    Ok(())
}

async fn write_vector(files: &[ProofFile], mode: VectorMode) -> Result<(), Failed> {
    let key = guest_key().await?;
    let mut proofs = BTreeMap::new();
    for ProofFile { name, file } in files {
        let proof =
            SP1ProofWithPublicValues::load(file).map_err(|e| Failed::Load { file: file.clone(), cause: e.into() })?;
        let bytes = vector::groth16_bytes(&proof).map_err(|cause| Failed::ProofBytes { file: file.clone(), cause })?;
        proofs.insert(name.clone(), bytes);
    }
    let committed = vector::committed()?;
    let expected = vector::expected(&key, committed.as_ref(), &proofs)?;
    let text = vector::render(&expected)?;
    let path = vector::path();
    match mode {
        VectorMode::Check => {
            // an absent file is stale; any other read failure keeps its cause
            match std::fs::read_to_string(&path) {
                Ok(now) if now == text => Ok(()),
                Ok(_) => Err(Failed::Stale(path)),
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Err(Failed::Stale(path)),
                Err(cause) => Err(Failed::Vector(vector::VectorError::Read { path, cause })),
            }
        }
        VectorMode::Write => {
            if let Err(cause) = std::fs::write(&path, text) {
                return Err(Failed::WriteVector { path, cause });
            }
            let proved = expected.calls.iter().filter(|c| c.proof_bytes.is_some()).count();
            println!("{}: {} calls, {proved} proved, vkey {}", path.display(), expected.calls.len(), key.vkey);
            Ok(())
        }
    }
}

async fn run(args: &[String]) -> Result<(), Failed> {
    match Invocation::parse(args).map_err(Failed::Usage)? {
        Invocation::Vkey => {
            let k = guest_key().await?;
            println!("vkey {}\nelf sha256 {}", k.vkey, k.elf_sha256);
            Ok(())
        }
        Invocation::Execute(call) => execute(&call).await,
        Invocation::Prove { call, mode, out, backend } => prove(&call, mode, &out, backend).await,
        Invocation::Vector { proofs, mode } => write_vector(&proofs, mode).await,
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(words: &[&str]) -> Result<Invocation, Usage> {
        Invocation::parse(&words.iter().map(|w| (*w).to_string()).collect::<Vec<_>>())
    }

    const CASE: &str = "contract multisig_wallet: 2 of 3 owners sign";
    const VESTING: &str = "contract vesting: release at 1333";

    /// The command lines `README.md` gives parse into the values they name.
    #[test]
    fn the_documented_command_lines_parse() {
        let backend = if cfg!(feature = "cuda") { Backend::Cuda } else { Backend::Cpu };
        let case = || CallSource::Case(CASE.to_string());
        assert_eq!(parse(&["vkey"]), Ok(Invocation::Vkey));
        assert_eq!(parse(&["execute", "--case", CASE]), Ok(Invocation::Execute(case())));
        assert_eq!(parse(&["execute", "--call", "c.json"]), Ok(Invocation::Execute(CallSource::File("c.json".into()))));
        assert_eq!(
            parse(&["prove", "--case", CASE, "--mode", "groth16", "--out", "/tmp/o"]),
            Ok(Invocation::Prove { call: case(), mode: Mode::Groth16, out: "/tmp/o".into(), backend })
        );
        assert_eq!(
            parse(&["prove", "--out", "o", "--cpu", "--mode", "core", "--call", "c.json"]),
            Ok(Invocation::Prove {
                call: CallSource::File("c.json".into()),
                mode: Mode::Core,
                out: "o".into(),
                backend: Backend::Cpu
            })
        );
        assert_eq!(parse(&["vector"]), Ok(Invocation::Vector { proofs: Vec::new(), mode: VectorMode::Write }));
        let proof = format!("{CASE}=/tmp/o/proof-groth16.bin");
        // split at the first `=`: a file's name may hold one
        let other = format!("{VESTING}=c=d");
        assert_eq!(
            parse(&["vector", "--proof", &proof, "--proof", &other, "--check"]),
            Ok(Invocation::Vector {
                proofs: vec![
                    ProofFile { name: CASE.to_string(), file: "/tmp/o/proof-groth16.bin".into() },
                    ProofFile { name: VESTING.to_string(), file: "c=d".into() },
                ],
                mode: VectorMode::Check
            })
        );
    }

    /// Each way a command line is not one is refused with its own typed case, before anything runs.
    #[test]
    fn a_command_line_that_is_not_one_is_refused_by_its_case() {
        let twice = format!("{CASE}=a");
        let cases: [(&[&str], Usage); 26] = [
            (&[], Usage::Command),
            (&["verify"], Usage::Command),
            (&["--case", CASE], Usage::Command),
            (&["vkey", "--check"], Usage::NotFor { flag: Flag::Check, command: Command::Vkey }),
            (&["execute", "--case", CASE, "--cpu"], Usage::NotFor { flag: Flag::Cpu, command: Command::Execute }),
            (&["vector", "--case", CASE], Usage::NotFor { flag: Flag::Case, command: Command::Vector }),
            (&["vector", "check"], Usage::NotAFlag(String::from("check"))),
            // a flag that takes no value takes no word after it
            (&["vector", "--check", "check"], Usage::NotAFlag(String::from("check"))),
            (&["execute", "--case"], Usage::Missing(Flag::Case)),
            (&["execute", "--case", "a", "--case", "b"], Usage::Repeated(Flag::Case)),
            (&["vector", "--check", "--check"], Usage::Repeated(Flag::Check)),
            (&["execute"], Usage::OneCall),
            (&["execute", "--case", "a", "--call", "b"], Usage::OneCall),
            (&["prove", "--case", "a", "--out", "o"], Usage::Required(Flag::Mode)),
            (
                &["prove", "--case", "a", "--mode", "plonk", "--out", "o"],
                Usage::Invalid { flag: Flag::Mode, value: String::from("plonk") },
            ),
            (&["vector", "--proof", "a"], Usage::Invalid { flag: Flag::Proof, value: String::from("a") }),
            // a flag where a value belongs is no value: no file named `--cpu`, and `--cpu` is not taken from `prove`
            (&["execute", "--call", "--cpu"], Usage::Missing(Flag::Call)),
            (&["prove", "--case", "a", "--mode", "core", "--out", "--cpu"], Usage::Missing(Flag::Out)),
            (&["execute", "--call", "--review-unknown-flag"], Usage::Missing(Flag::Call)),
            (&["prove", "--case", "a", "--mode", "core", "--out", "--cpuu"], Usage::Missing(Flag::Out)),
            (&["vector", "--proof", "--check"], Usage::Missing(Flag::Proof)),
            (&["vector", "--proof", "=f"], Usage::Invalid { flag: Flag::Proof, value: String::from("=f") }),
            (
                &["vector", "--proof", &format!("{CASE}=")],
                Usage::Invalid { flag: Flag::Proof, value: format!("{CASE}=") },
            ),
            (&["vector", "--proof", "nope=f"], Usage::NoCall(String::from("nope"))),
            (&["vector", "--proof", &twice, "--proof", &twice], Usage::TwoProofs(CASE.to_string())),
            (&["vector", "--proof", &twice, "--proof", &format!("{CASE}=b")], Usage::TwoProofs(CASE.to_string())),
        ];
        for (words, usage) in cases {
            assert_eq!(parse(words), Err(usage), "{words:?}");
        }
        assert_eq!(parse(&["prove", "--case", "a", "--mode", "core"]), Err(Usage::Required(Flag::Out)));
    }

    /// Every flag's word parses back to it, and no other word does.
    #[test]
    fn flags_and_commands_parse_from_their_words() {
        for flag in Flag::ALL {
            assert_eq!(Flag::of(flag.word()), Some(flag));
        }
        for command in Command::ALL {
            assert_eq!(Command::of(command.word()), Some(command));
        }
        assert_eq!(Flag::of("--Case"), None);
        assert_eq!(Command::of("Vkey"), None);
    }
}
