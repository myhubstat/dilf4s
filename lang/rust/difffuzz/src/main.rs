//! The Rust runner of the JLVM differential fuzzing harness (`tools/difffuzz/README.md`). It reads cases as JSON
//! lines, from a file named as its one argument or from standard input, and writes one record line per case to
//! standard output, flushed per record, so a driver can stream to it.
//!
//! A case is a `jlvm_v3.json` input case, every text as the hex of its UTF-8 (so no transport parser reads it before
//! the JLVM's own parser does): `name`; `program` (surface text) or `form` (a canonical form's CBOR, read by
//! [`decode`]); `data`; `dataCbor`, the data's canonical encoding given in place of its text; `env`, `[name, text]`
//! pairs; `built`, `[name, built-value]` pairs; `gasLimit`. It is run as the reference's `JlvmVectors.run` runs a
//! vector case: each binding in order, the first that fails the outcome, with no gas. Then the bindings built with
//! shared parts are added, and the program as given (its text, or its form's CBOR) and the data as given are evaluated
//! with the case's limit (2^24 when absent), the latest schedule and the native backend, so the evaluation reads and
//! charges them (jlvm.md section 7).
//!
//! A record holds what the vectors pin, and what is as normative: `program`, the canonical CBOR of the program, if it
//! reads, whatever the outcome (its identity, jlvm.md section 1); `outcome`, the vectors' `jlvm-outcome` (a value's
//! CBOR, or the whole typed error, jlvm-errors.cddl); `gasUsed`; and `warnings`, each path preview as `[head, length]`.
//! A line that cannot be read is a [`Fault`]: the runner says why on standard error, the only place a fault is
//! rendered, and exits non-zero.

extern crate alloc;

use alloc::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use dilf4s_core::built::{self, BuildError, Step};
use dilf4s_core::codec::{Model, ToCborError};
use dilf4s_core::generated::jlvm_vectors::{BuiltStep, BuiltValue, JlvmError as VectorError, JlvmOutcome, JlvmValue};
use dilf4s_core::hash::HashError;
use dilf4s_core::json::RenderError;
use dilf4s_core::{CanonicalError, DecodeFailure, cbor, hex, json};
use dilf4s_jlvm::{
    Config, Gas, GasLimit, GasSchedule, Input, Jlvm, JlvmError, Native, Outcome, Value, Warning, decode, parse,
    parse_value,
};

/// A field of a case line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Name,
    Program,
    Form,
    Data,
    DataCbor,
    Env,
    Built,
}

impl core::fmt::Display for Field {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Name => "name",
            Self::Program => "program",
            Self::Form => "form",
            Self::Data => "data",
            Self::DataCbor => "dataCbor",
            Self::Env => "env",
            Self::Built => "built",
        })
    }
}

/// Why a line is no case, or a case's record cannot be made: the runner's own faults, never a case's outcome. Each
/// keeps the refusal that caused it.
#[derive(Debug)]
enum Fault {
    /// The line is not canonical JSON.
    Json(CanonicalError),
    /// The line is not a map.
    NotAMap,
    /// A required field is absent.
    Missing(Field),
    /// A field that must be text is not.
    NotText(Field),
    /// A field that must be hex is not.
    Hex(Field, HashError),
    /// A field's bytes are not well-formed UTF-8.
    Utf8(Field, alloc::string::FromUtf8Error),
    /// `env` or `built` is not an array of `[name, x]` pairs.
    NotPairs(Field),
    /// Not exactly one of `program` and `form`.
    SourceChoice { program: bool, form: bool },
    /// `gasLimit` is not a `u64`.
    GasLimit,
    /// A `built` binding that is not a `built-value`.
    BuiltShape { binding: String, cause: Box<DecodeFailure> },
    /// A recipe's leaf or template that is not hex.
    RecipeHex { binding: String, cause: HashError },
    /// A recipe that does not build.
    Recipe { binding: String, cause: BuildError },
    /// The record's value could not be built.
    Record(CanonicalError),
    /// The outcome's value could not be built.
    Outcome(ToCborError),
    /// The record could not be rendered.
    Render(RenderError),
    /// The result's encoding passes the encoding ceiling.
    Encode(cbor::TooLarge),
    /// The input could not be read.
    Read(std::io::Error),
}

/// The fault as the runner says it on standard error: the one place a fault is rendered.
impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Json(e) => write!(f, "not canonical JSON: {e}"),
            Self::NotAMap => f.write_str("a case is a map"),
            Self::Missing(field) => write!(f, "no {field}"),
            Self::NotText(field) => write!(f, "{field} is not text"),
            Self::Hex(field, e) => write!(f, "{field}: {e}"),
            Self::Utf8(field, e) => write!(f, "{field}: ill-formed UTF-8: {e}"),
            Self::NotPairs(field) => write!(f, "{field} is not an array of [name, x] pairs"),
            Self::SourceChoice { program, form } => {
                write!(f, "exactly one of program and form (program: {program}, form: {form})")
            }
            Self::GasLimit => f.write_str("gasLimit is not a u64"),
            Self::BuiltShape { binding, cause } => write!(f, "built {binding}: {cause}"),
            Self::RecipeHex { binding, cause } => write!(f, "built {binding}: {cause}"),
            Self::Recipe { binding, cause } => write!(f, "built {binding}: recipe: {cause}"),
            Self::Record(e) => write!(f, "the record: {e}"),
            Self::Outcome(e) => write!(f, "the outcome: {e}"),
            Self::Render(e) => write!(f, "rendering the record: {e}"),
            Self::Encode(e) => write!(f, "encoding the result: {e}"),
            Self::Read(e) => write!(f, "reading: {e}"),
        }
    }
}

/// A fault's cause: the refusal it keeps, where it has one.
impl core::error::Error for Fault {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Json(e) | Self::Record(e) => Some(e),
            Self::Outcome(e) => Some(e),
            Self::Hex(_, e) | Self::RecipeHex { cause: e, .. } => Some(e),
            Self::Utf8(_, e) => Some(e),
            Self::BuiltShape { cause, .. } => Some(cause.as_ref()),
            Self::Recipe { cause, .. } => Some(cause),
            Self::Render(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Read(e) => Some(e),
            Self::NotAMap
            | Self::Missing(_)
            | Self::NotText(_)
            | Self::NotPairs(_)
            | Self::SourceChoice { .. }
            | Self::GasLimit => None,
        }
    }
}

/// What the program is read from.
enum Source {
    /// Surface text.
    Surface(String),
    /// A canonical form's CBOR.
    Form(Vec<u8>),
}

/// One case, read from its line.
struct Case {
    name: String,
    source: Source,
    data: String,
    /// The data given as its canonical encoding in place of its text, as a vector row's `dataCbor` gives it.
    data_cbor: Option<Vec<u8>>,
    env: Vec<(String, String)>,
    built: Vec<(String, BuiltValue)>,
    gas_limit: Option<u64>,
}

fn field<'a>(m: &'a dilf4s_core::value::Map, key: &str) -> Option<&'a Value> {
    m.get(key)
}

fn text(v: &Value, what: Field) -> Result<&str, Fault> {
    v.as_str().ok_or(Fault::NotText(what))
}

/// Hex of UTF-8 back to text: ill-formed UTF-8 is refused, never replaced.
fn utf8(v: &Value, what: Field) -> Result<String, Fault> {
    let bytes = hex::decode(text(v, what)?).map_err(|e| Fault::Hex(what, e))?;
    String::from_utf8(bytes).map_err(|e| Fault::Utf8(what, e))
}

/// `[name, x]` pairs, in order.
fn pairs(v: Option<&Value>, what: Field) -> Result<Vec<(String, &Value)>, Fault> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let Value::Array(items) = v else { return Err(Fault::NotPairs(what)) };
    items
        .items()
        .iter()
        .map(|p| match p {
            Value::Array(kv) => match kv.items() {
                [k, x] => Ok((utf8(k, what)?, x)),
                _ => Err(Fault::NotPairs(what)),
            },
            _ => Err(Fault::NotPairs(what)),
        })
        .collect()
}

fn read(line: &str) -> Result<Case, Fault> {
    let value = json::parse(line).map_err(Fault::Json)?;
    let Value::Map(m) = &value else { return Err(Fault::NotAMap) };
    let name = text(field(m, "name").ok_or(Fault::Missing(Field::Name))?, Field::Name)?.to_owned();
    let source = match (field(m, "program"), field(m, "form")) {
        (Some(p), None) => Source::Surface(utf8(p, Field::Program)?),
        (None, Some(f)) => Source::Form(hex::decode(text(f, Field::Form)?).map_err(|e| Fault::Hex(Field::Form, e))?),
        (p, f) => return Err(Fault::SourceChoice { program: p.is_some(), form: f.is_some() }),
    };
    let data = utf8(field(m, "data").ok_or(Fault::Missing(Field::Data))?, Field::Data)?;
    let data_cbor = field(m, "dataCbor")
        .map(|d| hex::decode(text(d, Field::DataCbor)?).map_err(|e| Fault::Hex(Field::DataCbor, e)))
        .transpose()?;
    let env = pairs(field(m, "env"), Field::Env)?
        .into_iter()
        .map(|(k, v)| utf8(v, Field::Env).map(|t| (k, t)))
        .collect::<Result<Vec<_>, _>>()?;
    let built = pairs(field(m, "built"), Field::Built)?
        .into_iter()
        .map(|(k, v)| match BuiltValue::from_value(v) {
            Ok(b) => Ok((k, b)),
            Err(cause) => Err(Fault::BuiltShape { binding: k, cause: Box::new(cause) }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let gas_limit = field(m, "gasLimit")
        .map(|g| g.as_int().and_then(|n| u64::try_from(n).ok()).ok_or(Fault::GasLimit))
        .transpose()?;
    Ok(Case { name, source, data, data_cbor, env, built, gas_limit })
}

/// A recipe that does not build is a broken case file, never an outcome.
fn build(binding: &str, b: &BuiltValue) -> Result<Value, Fault> {
    let hex_of = |t: &str| hex::decode(t).map_err(|cause| Fault::RecipeHex { binding: binding.to_owned(), cause });
    let leaf = hex_of(&b.leaf)?;
    let templates = b
        .steps
        .iter()
        .flatten()
        .map(|s| match s {
            BuiltStep::BuiltWrap(w) => hex_of(&w.template),
            BuiltStep::BuiltCopies(_) => Ok(Vec::new()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let steps: Vec<Step<'_>> = b
        .steps
        .iter()
        .flatten()
        .zip(&templates)
        .map(|(s, t)| match s {
            BuiltStep::BuiltWrap(w) => Step::Wrap { template: t, times: w.times },
            BuiltStep::BuiltCopies(c) => Step::Copies(c.copies),
        })
        .collect();
    built::build(&leaf, &steps).map_err(|cause| Fault::Recipe { binding: binding.to_owned(), cause })
}

/// The record of one case: `Err` only for a broken recipe.
fn run(jlvm: &Jlvm<Native>, case: &Case) -> Result<(Option<String>, Outcome), Fault> {
    let failed = |e: JlvmError| Outcome { gas_used: Gas::ZERO, result: Err(e), warnings: Vec::new() };
    let (program, given) = match &case.source {
        Source::Surface(t) => (parse(t), Input::Text(t)),
        Source::Form(b) => (decode(b), Input::Cbor(b)),
    };
    let form = program.ok().and_then(|p| p.encode().ok()).map(|b| hex::encode(&b));
    let mut env = BTreeMap::new();
    for (k, v) in &case.env {
        match parse_value(v) {
            Ok(x) => {
                env.insert(k.clone(), x);
            }
            Err(e) => return Ok((form, failed(e))),
        }
    }
    for (k, b) in &case.built {
        env.insert(k.clone(), build(k, b)?);
    }
    // a limit past the largest is named by its own bit length, before a Gas would saturate it
    match GasLimit::requested(case.gas_limit.unwrap_or(GasLimit::DEFAULT.0.value())) {
        Ok(limit) => {
            let config = Config { limit, schedule: GasSchedule::LATEST };
            let data = case.data_cbor.as_deref().map_or(Input::Text(&case.data), Input::Cbor);
            Ok((form, jlvm.evaluate_input(given, data, &env, &config)))
        }
        Err(reason) => Ok((form, failed(JlvmError::Limit(reason)))),
    }
}

fn record(name: &str, form: Option<String>, o: &Outcome) -> Result<String, Fault> {
    let outcome = match &o.result {
        Ok(v) => JlvmOutcome::JlvmValue(JlvmValue {
            cbor: hex::encode(&cbor::encode(v).map_err(Fault::Encode)?),
            json: None,
        }),
        Err(e) => JlvmOutcome::JlvmError(VectorError { error: e.view() }),
    };
    let warnings = o
        .warnings
        .iter()
        .map(|w| match w {
            Warning::AmbiguousPath { path } => Value::array(vec![Value::text(path.head()), Value::int(path.length())]),
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(Fault::Record)?;
    let mut fields = vec![
        ("name".to_owned(), Value::text(name)),
        ("outcome".to_owned(), outcome.to_value().map_err(Fault::Outcome)?),
        ("gasUsed".to_owned(), Value::int(o.gas_used.value())),
        ("warnings".to_owned(), Value::array(warnings).map_err(Fault::Record)?),
    ];
    if let Some(f) = form {
        fields.push(("program".to_owned(), Value::text(f)));
    }
    let value = Value::map(fields).map_err(Fault::Record)?;
    json::render_within(&value, usize::MAX).map_err(Fault::Render)
}

fn line(jlvm: &Jlvm<Native>, text: &str) -> Result<String, Fault> {
    let case = read(text)?;
    let (form, outcome) = run(jlvm, &case)?;
    record(&case.name, form, &outcome)
}

fn main() -> ExitCode {
    let backend = match Native::new() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("runner: the native backend: {e:?}");
            return ExitCode::FAILURE;
        }
    };
    let jlvm = Jlvm::new(backend);
    let input: Box<dyn BufRead> = match std::env::args().nth(1) {
        Some(path) => match std::fs::File::open(&path) {
            Ok(f) => Box::new(std::io::BufReader::new(f)),
            Err(e) => {
                eprintln!("runner: {path}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => Box::new(std::io::BufReader::new(std::io::stdin())),
    };
    let mut out = std::io::stdout().lock();
    for l in input.lines() {
        let reply =
            l.map_err(Fault::Read).and_then(|t| if t.is_empty() { Ok(None) } else { line(&jlvm, &t).map(Some) });
        match reply {
            Ok(None) => {}
            Ok(Some(r)) => {
                if let Err(e) = writeln!(out, "{r}").and_then(|()| out.flush()) {
                    eprintln!("runner: writing: {e}");
                    return ExitCode::FAILURE;
                }
            }
            Err(e) => {
                eprintln!("runner: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(name: &str, program: &str, data: &str, extra: &str) -> String {
        format!(
            r#"{{"name":"{name}","program":"{}","data":"{}"{extra}}}"#,
            hex::encode(program.as_bytes()),
            hex::encode(data.as_bytes())
        )
    }

    const SUM: &str = r#"{"+": [1, {"var": "x"}]}"#;
    const SUM_FORM: &str = "a26465787072a2626f70612b646172677382a1636c697401a1637661726178646a6c766d01";
    /// The form cut by its last byte: the canonical decoder's refusal, whole, after its 36 bytes' charge and the
    /// data's 8 (208 × 36 + 49 × 8).
    const CUT_FORM_RECORD: &str = concat!(
        r#"{"gasUsed":7880,"name":"d","outcome":{"error":{"kind":"Malformed","reason":"#,
        r#"{"cause":{"kind":"UnexpectedEnd","offset":36},"kind":"Canonical"}}},"warnings":[]}"#
    );
    /// A one-byte key: the signing family's refusal, whole, as `jlvm_v3.json` holds it for the row
    /// `dilf4s ed25519_verify: 3 × bytes`. The gas is this text's: the run's 20,036, the program's 44 bytes and the
    /// data's 4 (208 × 44 + 49 × 4).
    const ED25519_RECORD: &str = concat!(
        r#"{"gasUsed":29384,"name":"f","outcome":{"error":{"cause":{"error":{"kind":"InvalidEncoding","reason":"#,
        r#"{"actual":1,"expected":32,"kind":"Width"},"subject":{"kind":"VerifyingKey","scheme":"Ed25519"}},"#,
        r#""kind":"Signing"},"kind":"Crypto","op":"ed25519_verify","reason":{"kind":"Refused","role":"#,
        r#"{"kind":"Argument"}}}},"#,
        r#""program":"a26465787072a2626f706e656432353531395f766572696679646172677383a1636c69744100a1636c69744101a1636c69744102646a6c766d01","#,
        r#""warnings":[]}"#
    );

    #[test]
    fn a_case_gives_its_record_and_out_of_gas_its_whole_error() {
        let jlvm = Jlvm::new(Native::new().unwrap());
        let done = line(&jlvm, &case("a", SUM, r#"{"x": 2}"#, "")).unwrap();
        // The run's 212, the program's 24 bytes, the data's 8 and the result's 1: 208 × 24 + 49 × 8 + 27.
        let want =
            format!(r#"{{"gasUsed":5623,"name":"a","outcome":{{"cbor":"03"}},"program":"{SUM_FORM}","warnings":[]}}"#);
        assert_eq!(done, want);
        let starved = line(&jlvm, &case("b", SUM, r#"{"x": 2}"#, r#","gasLimit":5"#)).unwrap();
        let want = format!(
            r#"{{"gasUsed":5,"name":"b","outcome":{{"error":{{"available":5,"kind":"OutOfGas"}}}},"program":"{SUM_FORM}","warnings":[]}}"#
        );
        assert_eq!(starved, want);
    }

    #[test]
    fn a_form_is_decoded_and_a_refusal_is_its_whole_error() {
        let jlvm = Jlvm::new(Native::new().unwrap());
        let data = hex::encode(br#"{"x": 2}"#);
        let decoded = line(&jlvm, &format!(r#"{{"name":"c","form":"{SUM_FORM}","data":"{data}"}}"#)).unwrap();
        // The run's 212, the form's 37 bytes, the data's 8 and the result's 1: 208 × 37 + 49 × 8 + 27.
        let want =
            format!(r#"{{"gasUsed":8327,"name":"c","outcome":{{"cbor":"03"}},"program":"{SUM_FORM}","warnings":[]}}"#);
        assert_eq!(decoded, want);
        let cut = SUM_FORM.get(..SUM_FORM.len() - 2).unwrap();
        let refused = line(&jlvm, &format!(r#"{{"name":"d","form":"{cut}","data":"{data}"}}"#)).unwrap();
        assert_eq!(refused, CUT_FORM_RECORD);
    }

    #[test]
    fn a_warning_is_its_preview_and_a_crypto_refusal_holds_its_whole_cause() {
        let jlvm = Jlvm::new(Native::new().unwrap());
        let warned =
            line(&jlvm, &case("e", r#"{"map": [{"literal": [{"x": 1}]}, {"var": "x"}]}"#, r#"{"x": 2}"#, "")).unwrap();
        assert!(warned.ends_with(r#""warnings":[["x",1]]}"#), "{warned}");
        let refused = line(&jlvm, &case("f", r#"{"ed25519_verify": ["0x00", "0x01", "0x02"]}"#, "null", "")).unwrap();
        assert_eq!(refused, ED25519_RECORD);
    }

    #[test]
    fn a_line_that_is_not_a_case_is_a_typed_fault_with_its_cause() {
        let jlvm = Jlvm::new(Native::new().unwrap());
        match line(&jlvm, "not json") {
            Err(Fault::Json(e)) => assert_eq!(Some(e), json::parse("not json").err()),
            other => panic!("not JSON: {other:?}"),
        }
        match line(&jlvm, r#"{"name":"g","data":"6e756c6c"}"#) {
            Err(Fault::SourceChoice { program: false, form: false }) => {}
            other => panic!("no program: {other:?}"),
        }
        match line(&jlvm, r#"{"name":"g","program":"31","form":"01","data":"6e756c6c"}"#) {
            Err(Fault::SourceChoice { program: true, form: true }) => {}
            other => panic!("both: {other:?}"),
        }
        match line(&jlvm, r#"{"name":"g","program":"ff","data":"6e756c6c"}"#) {
            Err(Fault::Utf8(Field::Program, e)) => assert_eq!(e.as_bytes(), [0xff]),
            other => panic!("not UTF-8: {other:?}"),
        }
        let broken = r#","built":[["61",{"leaf":"ff"}]]"#;
        match line(&jlvm, &case("h", SUM, "null", broken)) {
            Err(Fault::Recipe { binding, cause }) => {
                assert_eq!(binding, "a");
                assert_eq!(Some(cause), built::build(&[0xff], &[]).err());
            }
            other => panic!("a recipe that does not build: {other:?}"),
        }
    }
}
