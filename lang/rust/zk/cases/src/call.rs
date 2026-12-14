//! One JLVM call as the SP1 guest `dilf4s-zk-jlvm-call` reads it, and the statement it commits for it
//! (`docs/specs/zk-jlvm.md`, `shared/schemas/zk-jlvm.cddl`). The guest and the host decode a call with this same code,
//! and compute its statement with the JLVM SDK's (`dilf4s_jlvm::proved`), which every verifier's check uses too.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dilf4s_core::cbor::TooLarge;
use dilf4s_core::generated::zk_jlvm::ZkJlvmStatement;
use dilf4s_core::{CanonicalError, Preview, cbor};
use dilf4s_jlvm::proved::{self, NoStatement};
use dilf4s_jlvm::{CryptoFailure, Jlvm, JlvmError, Native, decode, parse, parse_value};
use serde::{Deserialize, Serialize};

/// The statement's canonical CBOR, which the guest commits as its public values.
pub use dilf4s_jlvm::proved::public_values;

/// The tag of the input data's digest.
pub const INPUT_TAG: &str = "dilf4s/zk/jlvm/input/v1";
/// The tag of one host binding's digest.
pub const BINDING_TAG: &str = "dilf4s/zk/jlvm/binding/v1";
/// The tag of the host bindings' digest.
pub const BINDINGS_TAG: &str = "dilf4s/zk/jlvm/bindings/v1";
/// The tag of a result value's digest.
pub const RESULT_TAG: &str = "dilf4s/zk/jlvm/result/v1";

/// One JLVM call, as the guest reads it (`docs/specs/zk-jlvm.md` section 1): the program's canonical form and the
/// input data and each host binding's value, each as its canonical CBOR, and the gas limit. It runs under the latest
/// gas schedule. [`Call::of_surface`] makes one from JSON surface texts, as `jlvm_v3.json` holds them.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The program's canonical CBOR (jlvm.md section 1).
    #[serde(with = "bytes")]
    pub program: Vec<u8>,
    /// The input data's canonical CBOR.
    #[serde(with = "bytes")]
    pub data: Vec<u8>,
    /// The host bindings, in order and never merged.
    pub env: Vec<Binding>,
    /// The gas limit.
    pub gas_limit: u64,
}

/// One host binding of a [`Call`]: its name and its value's canonical CBOR.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// The name.
    pub name: String,
    /// The value's canonical CBOR.
    #[serde(with = "bytes")]
    pub value: Vec<u8>,
}

/// A byte string as serde's bytes, not a sequence of `u8`: SP1's stdin (bincode) writes a length and the bytes either
/// way, and reads bytes in one copy rather than one element at a time.
mod bytes {
    use alloc::vec::Vec;
    use core::fmt;

    use serde::de::{Error, Visitor};
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }

    struct Bytes;

    impl Visitor<'_> for Bytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("bytes")
        }

        fn visit_bytes<E: Error>(self, b: &[u8]) -> Result<Vec<u8>, E> {
            Ok(b.to_vec())
        }

        fn visit_byte_buf<E: Error>(self, b: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(b)
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        d.deserialize_byte_buf(Bytes)
    }
}

/// Why surface texts are not a call: the program, the input data or a binding's value does not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unparsed {
    /// The program does not parse.
    Program(JlvmError),
    /// The input data does not parse.
    Data(JlvmError),
    /// A binding's value does not parse.
    // boxed: a JLVM error holding a typed decode failure is large
    Binding(String, Box<JlvmError>),
    /// The input data's encoding passes the encoding ceiling.
    DataEncoding(TooLarge),
    /// A binding value's encoding passes the encoding ceiling.
    BindingEncoding(String, TooLarge),
}

impl fmt::Display for Unparsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(e) => write!(f, "the program does not parse: {e}"),
            Self::Data(e) => write!(f, "the input data does not parse: {e}"),
            Self::Binding(name, e) => write!(f, "binding {name:?} does not parse: {e}"),
            Self::DataEncoding(e) => write!(f, "the input data: {e}"),
            Self::BindingEncoding(name, e) => write!(f, "binding {name:?}: {e}"),
        }
    }
}

impl core::error::Error for Unparsed {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Program(e) | Self::Data(e) => Some(e),
            Self::Binding(_, e) => Some(e.as_ref()),
            Self::DataEncoding(e) | Self::BindingEncoding(_, e) => Some(e),
        }
    }
}

impl Call {
    /// The call surface texts write (the program, the input data and each binding's value, as `jlvm_v3.json` holds
    /// them), parsed as the conformance vectors are run and written in canonical form. The bindings keep their order,
    /// a name given twice included: the guest refuses that call.
    pub fn of_surface(program: &str, data: &str, env: &[(String, String)], gas_limit: u64) -> Result<Self, Unparsed> {
        let program = parse(program).and_then(|p| p.encode()).map_err(Unparsed::Program)?;
        let data = parse_value(data).map_err(Unparsed::Data)?;
        let data = cbor::encode(&data).map_err(Unparsed::DataEncoding)?;
        let env = env
            .iter()
            .map(|(name, text)| {
                let value = parse_value(text).map_err(|e| Unparsed::Binding(name.clone(), Box::new(e)))?;
                let value = cbor::encode(&value).map_err(|e| Unparsed::BindingEncoding(name.clone(), e))?;
                Ok(Binding { name: name.clone(), value })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { program, data, env, gas_limit })
    }
}

/// Why a call has no statement: an input that does not decode, a binding named twice, or a digest past the encoding
/// ceiling ([`NoStatement`]). The guest then exits with a non-zero code, so no proof of it verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
    /// The program's bytes are not a program's canonical form (`dilf4s_jlvm::decode`).
    Program(JlvmError),
    /// The input data's bytes are not canonical CBOR.
    Data(CanonicalError),
    /// A binding's bytes are not canonical CBOR.
    Binding(String, CanonicalError),
    /// A binding is named twice.
    Duplicate(String),
    /// A digest the statement holds passes the encoding ceiling.
    NoStatement(NoStatement),
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(e) => write!(f, "the program is not a program's canonical form: {e}"),
            Self::Data(e) => write!(f, "the input data is not canonical CBOR: {e}"),
            Self::Binding(name, e) => write!(f, "binding {name:?} is not canonical CBOR: {e}"),
            Self::Duplicate(name) => write!(f, "binding {name:?} is named twice"),
            Self::NoStatement(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for Rejected {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Program(e) => Some(e),
            Self::Data(e) | Self::Binding(_, e) => Some(e),
            Self::NoStatement(e) => Some(e),
            Self::Duplicate(_) => None,
        }
    }
}

/// The call decoded: the program, the data and the bindings by name, refused as the guest refuses it.
fn decode_call(call: &Call) -> Result<proved::Call, Rejected> {
    // each binding's name against the ceiling first, from its length: O(1) each, before any of the call is decoded or a
    // name is copied
    for Binding { name, .. } in &call.env {
        cbor::encodable_text(name)
            .map_err(|cause| Rejected::NoStatement(NoStatement::BindingName { name: Preview::of(name), cause }))?;
    }
    let program = decode(&call.program).map_err(Rejected::Program)?;
    let data = cbor::decode(&call.data).map_err(Rejected::Data)?;
    let mut env = BTreeMap::new();
    for Binding { name, value } in &call.env {
        let value = cbor::decode(value).map_err(|e| Rejected::Binding(name.clone(), e))?;
        if env.insert(name.clone(), value).is_some() {
            return Err(Rejected::Duplicate(name.clone()));
        }
    }
    Ok(proved::Call { program, data, env, gas_limit: call.gas_limit })
}

/// Decodes `call` and builds its statement with the JLVM SDK's [`proved::statement`]. `Err` only for a call that has
/// none ([`Rejected`]); an evaluation that fails is a statement of that failure.
pub fn statement(jlvm: &Jlvm<Native>, call: &Call) -> Result<ZkJlvmStatement, Rejected> {
    proved::statement(jlvm, &decode_call(call)?).map_err(Rejected::NoStatement)
}

/// The JLVM the statement evaluates with; `Err` when the backend cannot start (its Groth16 verifying key).
pub fn jlvm() -> Result<Jlvm<Native>, CryptoFailure> {
    Native::new().map(Jlvm::new)
}
