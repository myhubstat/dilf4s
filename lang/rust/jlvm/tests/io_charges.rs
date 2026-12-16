//! Schedule v3's input and result charges as `docs/specs/jlvm.md` section 7 states them: the reference generates the
//! line from its own constants (`IoChargesSuite.scala`), so Rust's agree with it and with the spec.

#![allow(clippy::panic, reason = "tests fail by panicking")]

use dilf4s_jlvm::{Gas, IoCharges};

const BEGIN: &str = "<!-- io-charges: generated from IoCharges.V3 by IoChargesGen; do not edit -->";
const END: &str = "<!-- io-charges: end -->";

fn render(io: &IoCharges) -> String {
    let rates = [
        ("programByte", io.program_byte),
        ("dataByte", io.data_byte),
        ("inputRationalLimbs2", io.input_rational_limbs2),
        ("literalExponent", io.literal_exponent),
        ("resultNode", io.result_node),
        ("resultByte", io.result_byte),
    ];
    let line = rates.iter().map(|(k, g)| format!("`{k}` {}", g.value())).collect::<Vec<_>>().join(", ");
    [
        BEGIN.to_owned(),
        String::new(),
        format!("Schedule v3, inputs and results: {line}."),
        String::new(),
        END.to_owned(),
    ]
    .join("\n")
}

#[test]
fn the_specs_input_and_result_charges_are_these() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../docs/specs/jlvm.md");
    let spec = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (Some(b), Some(e)) = (spec.find(BEGIN), spec.find(END)) else { panic!("{path} has no io-charges markers") };
    let block = spec.get(b..e.saturating_add(END.len())).unwrap_or_default();
    assert_eq!(block, render(&IoCharges::V3), "the spec's io-charges block and the Rust constants disagree");
}

#[test]
fn a_program_and_the_data_pay_per_byte_each_at_its_own_rate() {
    assert_eq!(IoCharges::V3.program(0), Gas::ZERO);
    assert_eq!(IoCharges::V3.program(4096), Gas::new(208 * 4096));
    assert_eq!(IoCharges::V3.program(u64::MAX), Gas::MAX);
    assert_eq!(IoCharges::V3.data(0), Gas::ZERO);
    assert_eq!(IoCharges::V3.data(4096), Gas::new(49 * 4096));
    assert_eq!(IoCharges::V3.data(u64::MAX), Gas::MAX);
}

#[test]
fn a_rational_pays_per_squared_limb_none_for_a_heads_part_a_bignums_rounded_up() {
    // (numerator bytes, denominator bytes, limbs): a part of at most 8 bytes, in its head, counts 0 limbs; a bignum's
    // payload of 8k + 1 to 8k + 8 bytes k + 1 (at least 9 bytes, 2 limbs); a maximal rational's two 33,219-bit parts,
    // 4,153 bytes each, 520 each. Scala's and TypeScript's tests pin the same edges, and a length below 0, which a u64
    // cannot hold
    let edges: [(u64, u64, u64); 16] = [
        (0, 0, 8),
        (1, 0, 8),
        (2, 0, 8),
        (4, 0, 8),
        (8, 0, 8),
        (8, 8, 8),
        (9, 0, 10),
        (16, 0, 10),
        (17, 0, 11),
        (0, 9, 10),
        (8, 9, 10),
        (9, 16, 12),
        (16, 17, 13),
        (4152, 4152, 1046),
        (4153, 4153, 1048),
        (4160, 4160, 1048),
    ];
    for (n, d, limbs) in edges {
        assert_eq!((n, d, IoCharges::V3.rational(n, d)), (n, d, Gas::new(5 * limbs * limbs)));
    }
    assert_eq!(IoCharges::V3.rational(u64::MAX, u64::MAX), Gas::MAX);
}

#[test]
fn literals_pay_per_unit_of_exponent() {
    assert_eq!(IoCharges::V3.exponents(503 * 9999), Gas::new(6 * 503 * 9999));
    assert_eq!(IoCharges::V3.exponents(u64::MAX), Gas::MAX);
}

#[test]
fn a_result_pays_per_node_and_per_byte_of_its_encoding() {
    assert_eq!(IoCharges::V3.result(0, 0), Gas::ZERO);
    assert_eq!(IoCharges::V3.result(1, 1), Gas::new(27));
    assert_eq!(IoCharges::V3.result(1, 1_048_581), Gas::new(25 + 2 * 1_048_581));
    assert_eq!(IoCharges::V3.result(257_025, 257_027), Gas::new(25 * 257_025 + 2 * 257_027));
    assert_eq!(IoCharges::V3.result(165_000_000, 165_000_000), Gas::new(27 * 165_000_000));
    assert_eq!(IoCharges::V3.result(u64::MAX, 0), Gas::MAX);
    assert_eq!(IoCharges::V3.result(0, u64::MAX), Gas::MAX);
}
