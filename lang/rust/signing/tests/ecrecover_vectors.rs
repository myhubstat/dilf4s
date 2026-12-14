//! The `ecrecover` section of `shared/vectors/signing_v3.json` (`jlvm.md` §6), without the `sign` feature (the SP1
//! guest's build): every recovery gives the row's address, `noKey` or its whole refusal, and so does every public key's
//! address.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::{bytes, load};
use dilf4s_core::generated::crypto_errors::{
    CryptoEncodingReason, CryptoKeyReason, EcrecoverErrorKind, EcrecoverKeyFaultKind,
};
use dilf4s_core::generated::signing_vectors::{
    CryptoRefusal, EcrecoverAddress, EcrecoverKeyResult, EcrecoverRecovered, SigningVectors,
};
use dilf4s_core::hex;
use dilf4s_signing::ecrecover::{ADDRESS_BYTES, address_of_key, recover};
use dilf4s_signing::{CryptoError, EcrecoverError};

fn address(a: &[u8; ADDRESS_BYTES]) -> EcrecoverAddress {
    EcrecoverAddress { address: hex::encode(a) }
}

/// A recovery as a row records it.
fn recovered(r: Result<Option<[u8; ADDRESS_BYTES]>, CryptoError>) -> EcrecoverRecovered {
    match r {
        Ok(Some(a)) => EcrecoverRecovered::EcrecoverAddress(address(&a)),
        Ok(None) => EcrecoverRecovered::NoKey,
        Err(error) => EcrecoverRecovered::CryptoRefusal(CryptoRefusal { error }),
    }
}

/// A public key's address as a row records it.
fn key_result(r: Result<[u8; ADDRESS_BYTES], CryptoError>) -> EcrecoverKeyResult {
    match r {
        Ok(a) => EcrecoverKeyResult::EcrecoverAddress(address(&a)),
        Err(error) => EcrecoverKeyResult::CryptoRefusal(CryptoRefusal { error }),
    }
}

/// The ecrecover reason a refusal carries, if it is one.
const fn reason(e: &CryptoError) -> Option<&EcrecoverError> {
    match e {
        CryptoError::InvalidEncoding { reason: CryptoEncodingReason::Recovery { error }, .. }
        | CryptoError::InvalidKey { reason: CryptoKeyReason::Recovery { error } } => Some(error),
        CryptoError::InvalidEncoding { .. } | CryptoError::InvalidKey { .. } | CryptoError::BackendFailure { .. } => {
            None
        }
    }
}

#[test]
fn recoveries() {
    let v: SigningVectors = load("signing_v3.json");
    let rows = &v.ecrecover.recoveries;
    assert_eq!(rows.len(), 38, "recovery rows");
    for row in rows {
        assert_eq!(recovered(recover(&bytes(&row.digest), &bytes(&row.signature))), row.result, "{}", row.name);
    }
    let count = |want: fn(&EcrecoverRecovered) -> bool| rows.iter().filter(|r| want(&r.result)).count();
    assert_eq!(count(|r| matches!(r, EcrecoverRecovered::EcrecoverAddress(_))), 16, "rows that recover an address");
    assert_eq!(count(|r| matches!(r, EcrecoverRecovered::NoKey)), 9, "rows that recover no key");
    assert_eq!(count(|r| matches!(r, EcrecoverRecovered::CryptoRefusal(_))), 13, "refused rows");
}

#[test]
fn public_keys() {
    let v: SigningVectors = load("signing_v3.json");
    let rows = &v.ecrecover.public_keys;
    assert_eq!(rows.len(), 34, "public-key rows");
    for row in rows {
        assert_eq!(key_result(address_of_key(&bytes(&row.public_key))), row.result, "{}", row.name);
    }
    // a key's two forms have one address
    for pair in rows.iter().take(8).collect::<Vec<_>>().chunks(2) {
        assert_eq!(pair[0].result, pair[1].result, "{} and {}", pair[0].name, pair[1].name);
    }
}

/// Every kind of `ecrecover-error`, and of its key fault, has a row.
#[test]
fn every_ecrecover_refusal_kind_has_a_row() {
    let v: SigningVectors = load("signing_v3.json");
    let refusals: Vec<&EcrecoverError> = v
        .ecrecover
        .recoveries
        .iter()
        .filter_map(|r| match &r.result {
            EcrecoverRecovered::CryptoRefusal(c) => reason(&c.error),
            EcrecoverRecovered::EcrecoverAddress(_) | EcrecoverRecovered::NoKey => None,
        })
        .chain(v.ecrecover.public_keys.iter().filter_map(|r| match &r.result {
            EcrecoverKeyResult::CryptoRefusal(c) => reason(&c.error),
            EcrecoverKeyResult::EcrecoverAddress(_) => None,
        }))
        .collect();
    for kind in EcrecoverErrorKind::ALL {
        assert!(refusals.iter().any(|e| e.kind() == kind), "no row pins {kind:?}");
    }
    for kind in EcrecoverKeyFaultKind::ALL {
        assert!(
            refusals.iter().any(|e| matches!(e, EcrecoverError::InvalidPublicKey { fault } if fault.kind() == kind)),
            "no row pins the key fault {kind:?}"
        );
    }
}
