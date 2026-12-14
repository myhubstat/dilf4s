//! Typed values across the guest's boundary. The guest reads its request and commits its response with serde (SP1's
//! bincode), and the SDK's generated types have no serde: a [`Wire`] is a value's canonical CBOR, which serde moves as
//! bytes and nothing more. A value becomes one through its own codec ([`Wire::new`], refused as the codec refuses it)
//! and is read back through it ([`Wire::decode`]), each refusal typed, so serde never encodes, decodes or reports a
//! model. [`scheme`], [`suite`] and [`hash`] carry a signature scheme, a VRF suite and a hash by the name the vectors
//! spell, parsed into the closed type on each side.

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use dilf4s_core::codec::{Model, ModelError, ToCborError};
use serde::de::Visitor;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A generated model's value as its canonical CBOR: the same bytes on both sides, which only the model's own codec
/// writes and reads. Two are equal exactly when their values are, as canonical CBOR is one encoding per value.
pub struct Wire<T> {
    cbor: Vec<u8>,
    model: PhantomData<fn() -> T>,
}

impl<T: Model> Wire<T> {
    /// `value`'s canonical CBOR, refused as its codec refuses it (a field outside its schema, a depth past the bound) or
    /// as the encoder refuses an encoding past the ceiling.
    pub fn new(value: &T) -> Result<Self, ToCborError> {
        value.to_cbor().map(|cbor| Self { cbor, model: PhantomData })
    }

    /// The value, read back through its codec: bytes that are not canonical CBOR, or not the model's shape, are refused.
    pub fn decode(&self) -> Result<T, ModelError> {
        T::from_cbor(&self.cbor)
    }
}

impl<T> Wire<T> {
    /// The canonical CBOR.
    pub fn cbor(&self) -> &[u8] {
        &self.cbor
    }
}

impl<T> Clone for Wire<T> {
    fn clone(&self) -> Self {
        Self { cbor: self.cbor.clone(), model: PhantomData }
    }
}

impl<T> PartialEq for Wire<T> {
    fn eq(&self, other: &Self) -> bool {
        self.cbor == other.cbor
    }
}

impl<T> Eq for Wire<T> {}

/// The value it decodes to, or the decoder's refusal and the bytes.
impl<T: Model + fmt::Debug> fmt::Debug for Wire<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.decode() {
            Ok(value) => f.debug_tuple("Wire").field(&value).finish(),
            Err(refusal) => f
                .debug_struct("Wire")
                .field("refusal", &refusal)
                .field("cbor", &dilf4s_core::hex::encode(&self.cbor))
                .finish(),
        }
    }
}

impl<T> Serialize for Wire<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.cbor)
    }
}

impl<'de, T> Deserialize<'de> for Wire<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_byte_buf(Bytes).map(|cbor| Self { cbor, model: PhantomData })
    }
}

/// Bytes, read in one copy.
struct Bytes;

impl Visitor<'_> for Bytes {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a model's canonical CBOR")
    }

    fn visit_bytes<E: serde::de::Error>(self, b: &[u8]) -> Result<Vec<u8>, E> {
        Ok(b.to_vec())
    }

    fn visit_byte_buf<E: serde::de::Error>(self, b: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(b)
    }
}

/// A closed type spelled by a name: written as its name, read back through `parse`, which refuses any other.
struct Named<T> {
    what: &'static str,
    parse: fn(&str) -> Option<T>,
}

impl<T> Visitor<'_> for Named<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
        (self.parse)(v).ok_or_else(|| E::invalid_value(serde::de::Unexpected::Str(v), &self))
    }
}

/// A signature scheme by its name (`SchemeId::name`).
pub(crate) mod scheme {
    use dilf4s_signing::SchemeId;
    use serde::{Deserializer, Serializer};

    use super::Named;

    #[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's `with` passes a reference")]
    pub(crate) fn serialize<S: Serializer>(id: &SchemeId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(id.name())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SchemeId, D::Error> {
        d.deserialize_str(Named { what: "a signature scheme's name", parse: SchemeId::from_name })
    }
}

/// A VRF suite by its name (`SuiteId::name`).
pub(crate) mod suite {
    use dilf4s_signing::vrf::SuiteId;
    use serde::{Deserializer, Serializer};

    use super::Named;

    #[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's `with` passes a reference")]
    pub(crate) fn serialize<S: Serializer>(id: &SuiteId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(id.name())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SuiteId, D::Error> {
        d.deserialize_str(Named { what: "a VRF suite's name", parse: SuiteId::from_name })
    }
}

/// A hash by its name (`HashAlgorithm::wire`).
pub(crate) mod hash {
    use dilf4s_core::hash::HashAlgorithm;
    use serde::{Deserializer, Serializer};

    use super::Named;

    #[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's `with` passes a reference")]
    pub(crate) fn serialize<S: Serializer>(h: &HashAlgorithm, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(h.wire())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<HashAlgorithm, D::Error> {
        d.deserialize_str(Named { what: "a hash's name", parse: HashAlgorithm::from_wire })
    }
}
