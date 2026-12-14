//! Where a map key that is not text is refused: the offset every implementation reports.

#![allow(clippy::panic, reason = "tests fail by panicking")]

use dilf4s_core::error::UnsupportedItem;
use dilf4s_core::{CanonicalError, cbor, hex};

/// The key's start, or, for a key that closes a container, where that container ends: `canonical_encoding_v3.json`'s
/// `cborRejections` pin the kind of the two container-key rows, and this the offset.
#[test]
fn a_non_text_key_is_refused_at_the_same_offset_in_every_language() {
    let refused_at = |input: &[u8]| match cbor::decode(input) {
        Err(CanonicalError::Unsupported { offset, item: UnsupportedItem::NonTextKey }) => offset,
        other => panic!("{}: {other:?}", hex::encode(input)),
    };
    assert_eq!(refused_at(&[0xa1, 0x01, 0x01]), 1);
    assert_eq!(refused_at(&[0xa1, 0x80, 0x00]), 1);
    assert_eq!(refused_at(&[0xa1, 0x81, 0x00, 0x00]), 3);
    assert_eq!(refused_at(&[0xa1, 0xa1, 0x61, 0x61, 0x00, 0x00]), 5);
    assert_eq!(refused_at(&[0xa1, 0x81, 0x81, 0x00, 0x00]), 4);
}
