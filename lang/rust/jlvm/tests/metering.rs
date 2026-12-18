//! Denial-of-service regressions, ported from the reference's `MeteringSuite`: every unit of work is charged before it
//! is done, bounded by the gas limit, and nothing hashes or recurses on attacker-chosen input. The reference's timed
//! comparisons are replaced by what they guard that is deterministic: results, error kinds, gas gaps, and equal gas
//! for colliding and ordinary inputs.

#![allow(clippy::panic, reason = "tests fail by panicking")]

extern crate alloc;

use alloc::collections::BTreeMap;
use std::sync::OnceLock;

use dilf4s_core::BigInt;
use dilf4s_core::cbor::TooLarge;
use dilf4s_core::generated::proofs_errors::PoseidonMerkleError;
use dilf4s_jlvm::{
    Compiled, Config, Construct, CryptoCause, CryptoReason, Gas, GasLimit, GasSchedule, Jlvm, JlvmError, LimitReason,
    MAX_DEDUP_ELEMENTS, MAX_WEIGHT, Native, Op, Outcome, Role, Site, TypeReason, Value, ValueKind, Warning, parse,
    parse_value,
};

/// Schedule v3's operation costs without its input and result charges: these tests pin what the operations charge,
/// which the inputs' and the result's charges (`io_charges.rs` and the vectors) only add to.
const S: GasSchedule = {
    let mut s = GasSchedule::V3;
    s.io = None;
    s
};

fn t(s: &str) -> Value {
    Value::text(s)
}

fn int(n: i64) -> Value {
    Value::int(n)
}

fn arr(vs: Vec<Value>) -> Value {
    Value::array(vs).unwrap_or_else(|e| panic!("{e}"))
}

fn obj(kvs: Vec<(&str, Value)>) -> Value {
    Value::map(kvs.into_iter().map(|(k, v)| (String::from(k), v))).unwrap_or_else(|e| panic!("{e}"))
}

/// One evaluator for every test: building the backend decodes SP1's Groth16 key.
fn jlvm() -> &'static Jlvm<Native> {
    static JLVM: OnceLock<Jlvm<Native>> = OnceLock::new();
    JLVM.get_or_init(|| Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}"))))
}

fn eval_limit(program: &str, data: &Value, limit: u64) -> Outcome {
    let p = parse(program).unwrap_or_else(|e| panic!("{program}: {e}"));
    let config = Config { limit: GasLimit(Gas::new(limit)), schedule: S };
    jlvm().evaluate(&p, data, &BTreeMap::new(), &config)
}

fn eval(program: &str, data: &Value) -> Outcome {
    eval_limit(program, data, GasLimit::DEFAULT.0.value())
}

fn gas(o: &Outcome) -> u64 {
    o.gas_used.value()
}

fn is_limit(o: &Outcome) -> bool {
    matches!(o.result, Err(JlvmError::Limit { .. }))
}

/// `2^k` distinct strings of length `2k` with one Java hash code: every combination of "Aa" and "BB".
fn colliding(k: u32) -> Vec<String> {
    combinations(k, "Aa", "BB")
}

/// As many strings, as long, from "Aa" and "Ac", whose hash codes differ.
fn control(k: u32) -> Vec<String> {
    combinations(k, "Aa", "Ac")
}

fn combinations(k: u32, a: &str, b: &str) -> Vec<String> {
    (0..k).fold(vec![String::new()], |acc, _| acc.into_iter().flat_map(|s| [s.clone() + a, s + b]).collect())
}

// ---- 1. join

#[test]
fn join_charges_its_output_before_building_it() {
    let p = r#"{"join": [{"var": "xs"}, {"var": "sep"}]}"#;
    let fits = eval(p, &obj(vec![("xs", arr(vec![Value::Null; 1000])), ("sep", t(&"x".repeat(1000)))]));
    let out = fits.result.as_ref().map(Value::weight).unwrap();
    assert!(gas(&fits) >= S.cost(Op::Join).per_unit * out, "gas {} pays for the output's weight {out}", gas(&fits));
    let oversized = eval(p, &obj(vec![("xs", arr(vec![Value::Null; 5000])), ("sep", t(&"x".repeat(5000)))]));
    assert!(is_limit(&oversized), "25 MB of separators is Limit: {:?}", oversized.result);
    assert!(gas(&oversized) < S.cost(Op::Join).per_unit * 4999 * 5000, "rejected before its output is charged");
}

#[test]
fn cat_of_byte_strings_checks_their_summed_length_before_copying() {
    // n bytes weigh n + 1: arguments of MAX_WEIGHT - 1 bytes in all make the heaviest result, and one byte more is
    // refused at the weight bound. The gas is the size charge, paid before `cat` runs: these are the amounts from
    // before the summed length was checked first. Far past the bound, one shared 8 MiB string 2^20 times would copy
    // 8 TiB had the copy come before the check, which no allocation can hold; the refusal is the same
    let half = usize::try_from(MAX_WEIGHT / 2).unwrap();
    let p = r#"{"cat": {"var": "xs"}}"#;
    let run = |xs: Vec<Value>| eval_limit(p, &obj(vec![("xs", arr(xs))]), GasLimit::MAX.0.value());
    let over = Err(JlvmError::Limit(LimitReason::ValueWeight { at: Construct::Operation(Op::Cat), max: MAX_WEIGHT }));
    let ones = Value::bytes(vec![1u8; half]);
    let fits = run(vec![ones.clone(), Value::bytes(vec![2u8; half - 1])]);
    let mut joined = vec![1u8; half];
    joined.resize(2 * half - 1, 2);
    assert_eq!(fits.result, Ok(Value::bytes(joined)), "MAX_WEIGHT - 1 bytes fit");
    assert_eq!(gas(&fits), 16_777_414, "gas at the bound");
    let past = run(vec![ones.clone(), Value::bytes(vec![2u8; half])]);
    assert_eq!(past.result, over, "MAX_WEIGHT bytes weigh one past the bound");
    assert_eq!(gas(&past), 16_777_415, "gas one byte past the bound");
    let far = run(vec![ones; 1 << 20]);
    assert_eq!(far.result, over, "2^20 shared strings of MAX_WEIGHT / 2 bytes");
    assert_eq!(gas(&far), 8_796_124_479_627, "gas far past the bound");
}

#[test]
fn cat_and_join_charge_for_rendering_numbers() {
    let fifth = Value::number(&BigInt::from(1), &num_traits::pow(BigInt::from(5), 1764)).unwrap();
    let half = Value::number(&BigInt::from(1), &(BigInt::from(1) << 4095)).unwrap();
    for (p, v) in [
        (r#"{"cat": {"var": "xs"}}"#, &fifth),
        (r#"{"cat": {"var": "xs"}}"#, &half),
        (r#"{"join": [{"var": "xs"}, ""]}"#, &fifth),
    ] {
        let o = eval(p, &obj(vec![("xs", arr(vec![v.clone(); 20]))]));
        let out = o.result.as_ref().map_or_else(|e| panic!("renders: {e}"), Value::weight);
        assert!(gas(&o) >= out, "at least 1 gas per output character: {} for {out}", gas(&o));
    }
    let ints = arr((0..1000).map(|i| int(i * 1_000_003)).collect());
    let words = arr(vec![t("w"); 1000]);
    let cat = r#"{"cat": {"var": "xs"}}"#;
    let gas_ints = gas(&eval(cat, &obj(vec![("xs", ints)])));
    let gas_words = gas(&eval(cat, &obj(vec![("xs", words)])));
    assert!(gas_ints > gas_words, "1000 rendered integers ({gas_ints}) cost more than 1000 letters ({gas_words})");
}

// ---- 2. variadic arithmetic

#[test]
fn add_and_mul_bound_every_intermediate() {
    let mut twos = vec![int(2); 10000];
    twos.push(int(0));
    assert!(is_limit(&eval(r#"{"*": {"var": "xs"}}"#, &obj(vec![("xs", arr(twos))]))), "spread");
    let strict = format!(r#"{{"*": [{}, 0]}}"#, vec!["2"; 5000].join(", "));
    assert!(is_limit(&eval(&strict, &Value::Null)), "strict");
    let sum = format!(r#"{{"+": [{}, 0]}}"#, vec!["1"; 5000].join(", "));
    assert_eq!(eval(&sum, &Value::Null).result, Ok(int(5000)));
}

#[test]
fn each_step_pays_for_its_accumulator() {
    let o = eval(r#"{"*": {"var": "xs"}}"#, &obj(vec![("xs", arr(vec![int(2); 4000]))]));
    assert_eq!(o.result, Ok(Value::integer(BigInt::from(1) << 4000).unwrap()));
    let accumulators: u64 = (1..4000u64).map(|i| 1 + i / 64).sum();
    assert!(gas(&o) >= S.cost(Op::Mul).per_unit * accumulators, "gas {}", gas(&o));
}

#[test]
fn min_and_max_pay_one_per_unit_of_the_accumulators_weight_for_each_comparison_after_the_first() {
    // a wide rational stays the accumulator (the largest for max, the smallest for min): each operand after it adds its
    // literal, its size charge and one comparison, which pays the operation's own rate on it and not `<`'s rational rate
    let wide = |sign: i64| {
        Value::number(&(((BigInt::from(1) << 4000) + 1) * BigInt::from(sign)), &BigInt::from(3))
            .unwrap_or_else(|e| panic!("{e:?}"))
    };
    let (largest, smallest) = (wide(1), wide(-1));
    let data = obj(vec![("max", largest.clone()), ("min", smallest.clone())]);
    let run =
        |op: &str, ones: usize| gas(&eval(&format!(r#"{{"{op}": [{{"var": "{op}"}}{}]}}"#, ", 1".repeat(ones)), &data));
    let step = |op: Op, acc: &Value| S.literal.value() + S.sized(op, [&int(1)]).value() + S.compared(op, acc).value();
    assert_eq!(S.compared(Op::Max, &largest).value(), largest.weight());
    assert_eq!(S.compared(Op::Min, &smallest).value(), smallest.weight());
    assert_eq!(S.compared(Op::Max, &largest).value(), S.sized(Op::Lt, [&largest]).value() - 14 * largest.weight());
    assert_eq!(run("max", 3) - run("max", 2), step(Op::Max, &largest));
    assert_eq!(run("min", 3) - run("min", 2), step(Op::Min, &smallest));
    assert_eq!(run("max", 1) - run("max", 0), S.literal.value() + S.sized(Op::Max, [&int(1)]).value());
}

/// Schedule v3's walks (jlvm.md section 7, "Walks"): each argument pays per node at the slowest layout and per unit of
/// weight for its payload, so a value without payload pays the sum of the two per node, schedule v2's rate per unit of
/// weight, and a text's bytes pay the weight rate alone. `merkle_verify` charges its claim (argument 1) so, and its head
/// and proof at the sum per unit of weight.
#[test]
fn walks_pay_per_node_and_per_unit_of_weight() {
    let long = t(&"x".repeat(64_000));
    let short = t("x");
    let tree = arr(vec![int(1), arr(vec![int(2), int(3)])]);
    let record = obj(vec![("owner", t(&"a".repeat(42))), ("amount", int(7))]);
    let texts = arr(vec![short.clone(); 16]);
    assert_eq!((long.nodes(), long.weight()), (1, 64_001));
    assert_eq!((short.nodes(), short.weight()), (1, 2));
    assert_eq!((tree.nodes(), tree.weight()), (5, 5));
    assert_eq!((texts.nodes(), texts.weight()), (17, 33));
    assert_eq!(record.nodes(), 5);
    let walk = |v: &Value, per_node: u64, per_weight: u64| per_node * v.nodes() + per_weight * v.weight();
    for op in [Op::Eq, Op::Ne, Op::StrictEq, Op::StrictNe] {
        assert_eq!(S.sized(op, [&long, &long]).value(), 2 * (11 + 64_001), "{op:?}: a text's bytes pay 1 each");
        assert_eq!(S.sized(op, [&tree, &tree]).value(), 2 * 12 * 5, "{op:?}: without payload, 12 a node");
        assert_eq!(S.sized(op, [&record, &tree]).value(), walk(&record, 11, 1) + walk(&tree, 11, 1), "{op:?}");
    }
    assert_eq!(S.sized(Op::In, [&short, &texts]).value(), (17 + 2 + 1) + (17 * 17 + 33 + 16), "in");
    assert_eq!(S.sized(Op::In, [&long, &long]).value(), 2 * (17 + 64_001 + 1), "in, text in text");
    assert_eq!(S.sized(Op::Unique, [&texts]).value(), 711 * 16 + 20 * 17 + 4 * 33, "unique");
    assert_eq!(
        S.sized(Op::Intersect, [&texts, &tree]).value(),
        (462 * 16 + 20 * 17 + 4 * 33) + (462 * 2 + 20 * 5 + 4 * 5),
        "intersect"
    );
    let (head, proof) = (obj(vec![("root", t("r")), ("size", int(1))]), arr(vec![]));
    assert_eq!(
        S.sized(Op::MerkleVerify, [&head, &record, &proof]).value(),
        13 * head.weight() + walk(&record, 5, 8) + 13 * proof.weight(),
        "merkle_verify: the claim per node and per unit of weight, the head and the proof per unit of weight"
    );
    // in an evaluation: two equal texts 63,999 bytes longer cost that many units of weight more, and no more nodes
    let run =
        |v: &Value| gas(&eval(r#"{"==":[{"var":"a"},{"var":"b"}]}"#, &obj(vec![("a", v.clone()), ("b", v.clone())])));
    assert_eq!(run(&long) - run(&short), 2 * 63_999);
}

// ---- 3. unique and intersect

#[test]
fn unique_and_intersect_cost_the_same_for_colliding_strings() {
    // unique within the default limit; intersect keys both arrays of 2^13 strings, past it at its weight rate
    let limited = |p: &str, d: &Value| eval_limit(p, d, 1 << 25);
    let same = arr(colliding(13).iter().map(|s| t(s)).collect());
    let other = arr(control(13).iter().map(|s| t(s)).collect());
    let unique = r#"{"unique": {"var": "xs"}}"#;
    let intersect = r#"{"intersect": [{"var": "xs"}, {"var": "xs"}]}"#;
    let u = eval(unique, &obj(vec![("xs", same.clone())]));
    assert_eq!(u.result.as_ref(), Ok(&same));
    assert_eq!(gas(&u), gas(&eval(unique, &obj(vec![("xs", other.clone())]))));
    let i = limited(intersect, &obj(vec![("xs", same)]));
    assert_eq!(i.result, Ok(Value::Bool(true)));
    assert_eq!(gas(&i), gas(&limited(intersect, &obj(vec![("xs", other)]))));
}

#[test]
fn unique_keeps_first_occurrences_and_intersect_is_a_subset_test() {
    let run = |p: &str| eval(p, &Value::Null).result;
    let ok = |j: &str| Ok(parse_value(j).unwrap());
    assert_eq!(
        run(
            r#"{"unique": [[3, "a", 1, 3, [1], {"literal": {"k": 1}}, "a", 2, [1], {"literal": {"k": 1}}, null, 2, null]]}"#
        ),
        ok(r#"[3, "a", 1, [1], {"k": 1}, 2, null]"#)
    );
    assert_eq!(run(r#"{"unique": [[1, 2.5, 1, 2.5]]}"#), ok("[1, 2.5]"));
    assert_eq!(run(r#"{"intersect": [[2, [1], "x"], [[1], 1, 2, "x"]]}"#), ok("true"));
    assert_eq!(run(r#"{"intersect": [[2, [1, 2]], [[1], 1, 2]]}"#), ok("false"));
}

#[test]
fn an_array_past_the_dedup_bound_is_refused_from_its_length_before_any_key() {
    assert_eq!(MAX_DEDUP_ELEMENTS, 1 << 22);
    let bound = usize::try_from(MAX_DEDUP_ELEMENTS).unwrap();
    // an element whose key is refused from its weight (its encoding would pass the ceiling): keyed first, it would be
    // ValueEncoding, so DedupElements shows that no element was keyed
    let heavy = arr(vec![arr(vec![Value::Null; 1 << 20]); 1 << 12]);
    let over = arr(core::iter::once(heavy.clone()).chain(core::iter::repeat_n(int(0), bound)).collect());
    let one = arr(vec![int(0)]);
    // nulls, whose keys hold no bytes: an array at the bound keyed whole, as no shared vector does
    let nothing = arr(vec![Value::Null]);
    let at_bound = arr(vec![Value::Null; bound]);
    let run = |p: &str, data: Vec<(&str, Value)>| eval_limit(p, &obj(data), 1 << 40).result;
    let refused = |op| Err(JlvmError::Limit(LimitReason::DedupElements { op, max: MAX_DEDUP_ELEMENTS }));
    let unique = r#"{"unique": {"var": "a"}}"#;
    let intersect = r#"{"intersect": [{"var": "a"}, {"var": "b"}]}"#;
    assert_eq!(run(unique, vec![("a", over.clone())]), refused(Op::Unique));
    // the second array holds a key that is refused: keyed before the first array's length, it would show
    assert_eq!(run(intersect, vec![("a", over.clone()), ("b", arr(vec![heavy.clone()]))]), refused(Op::Intersect));
    assert_eq!(run(intersect, vec![("a", one.clone()), ("b", over.clone())]), refused(Op::Intersect));
    assert_eq!(run(intersect, vec![("a", over.clone()), ("b", over.clone())]), refused(Op::Intersect));
    // the kinds come first, and null is the empty set
    assert_eq!(
        run(r#"{"intersect": [{"var": "a"}, "x"]}"#, vec![("a", over.clone())]),
        Err(JlvmError::Type {
            op: Site::JlvmOp(Op::Intersect),
            reason: TypeReason::Expected {
                expected: &[ValueKind::Array],
                actual: ValueKind::Text,
                role: Role::Argument
            },
        })
    );
    assert_eq!(run(r#"{"intersect": [{"var": "a"}, null]}"#, vec![("a", over.clone())]), Ok(Value::Bool(false)));
    assert_eq!(run(r#"{"intersect": [null, {"var": "b"}]}"#, vec![("b", over)]), Ok(Value::Bool(true)));
    // within the bound the heavy element is keyed, and refused
    let ceiling = usize::try_from((1u64 << 31) - 9).unwrap();
    assert_eq!(
        run(unique, vec![("a", arr(vec![heavy]))]),
        Err(JlvmError::Limit(LimitReason::ValueEncoding { op: Op::Unique, cause: TooLarge { limit: ceiling } }))
    );
    // at the bound, unique's array and intersect's second are keyed whole
    assert_eq!(run(unique, vec![("a", at_bound.clone())]), Ok(nothing.clone()));
    assert_eq!(run(intersect, vec![("a", nothing), ("b", at_bound)]), Ok(Value::Bool(true)));
}

// ---- 4. missing and missing_some

#[test]
fn lookups_pay_for_the_path_text_before_resolving_it() {
    let long = t(&vec!["a"; 50001].join("."));
    for p in [r#"{"missing_some": [0, [{"var": "p"}]]}"#, r#"{"missing": [{"var": "p"}]}"#] {
        let gap = gas(&eval(p, &obj(vec![("p", long.clone())]))) - gas(&eval(p, &obj(vec![("p", t("a"))])));
        assert!(gap >= long.weight(), "{p}: {gap} more gas for weight {}", long.weight());
    }
}

#[test]
fn inside_callbacks_missing_pays_for_every_frame() {
    let data = obj(vec![("ks", arr((0..50).map(|i| t(&format!("k{i}"))).collect()))]);
    let one = gas(&eval(r#"{"map": [[1], {"missing": {"var": [["ks"]]}}]}"#, &data));
    let two = gas(&eval(r#"{"map": [[1], {"map": [[1], {"missing": {"var": [["ks"]]}}]}]}"#, &data));
    let one_var = gas(&eval(r#"{"map": [[1], {"var": "k0"}]}"#, &data));
    let two_var = gas(&eval(r#"{"map": [[1], {"map": [[1], {"var": "k0"}]}]}"#, &data));
    let (frames, var_frame) = (two - one, two_var - one_var);
    let seg = S.per_path_segment.value();
    assert!(frames - var_frame >= 50 * seg - seg, "{frames} vs {var_frame} for one more frame");
}

#[test]
fn each_frame_a_read_searches_pays_for_its_first_keys_length() {
    // every frame's element holds a 96-character key the query shares all but its last character with
    let held = format!("{}b", "k".repeat(95));
    let data = obj(vec![("xs", arr(vec![obj(vec![(held.as_str(), t("v"))])]))]);
    let nested = |frames: usize, key: &str| {
        (0..frames)
            .fold(format!(r#"{{"var": "{key}"}}"#), |inner, _| format!(r#"{{"map": [{{"var": "xs"}}, {inner}]}}"#))
    };
    let long = format!("{}a", "k".repeat(95));
    // a 96-character key counts 4 segments where a 1-character key counts 1: 3 more, once itself and once per frame
    let extra = 3 * S.per_path_segment.value();
    // and each frame's one-entry map is searched as `get` searches, over its 2 levels: `get`'s per-block rate for each
    let per_block = S.cost(Op::Get).search.map_or(0, |s| s.per_block);
    let searched = 3 * per_block * 2;
    for frames in 1..=3u64 {
        let n = usize::try_from(frames).unwrap_or_else(|e| panic!("{e}"));
        let delta = gas(&eval(&nested(n, &long), &data)) - gas(&eval(&nested(n, "a"), &data));
        assert_eq!(delta, extra * (1 + frames) + searched * frames, "{frames} frames");
    }
}

// ---- 5. computed paths

#[test]
fn a_computed_path_is_charged_by_its_size_before_it_is_parsed() {
    // a trailing '.' makes the path malformed: parsing it is the only way to find out
    let malformed = t(&(vec!["a"; 50001].join(".") + "."));
    let read = S.var_access.value() + S.per_path_segment.value();
    let starved = eval_limit(r#"{"var": {"var": "p"}}"#, &obj(vec![("p", malformed)]), read + 15);
    assert!(matches!(starved.result, Err(JlvmError::OutOfGas { .. })), "{:?}", starved.result);
}

#[test]
fn integer_path_segments_are_bounded_before_they_are_rendered() {
    let p = r#"{"var": [["m", {"var": "i"}]]}"#;
    let data = obj(vec![("m", obj(vec![("-1", int(7)), ("12", int(8))])), ("i", int(-1))]);
    assert_eq!(eval(p, &data).result, Ok(int(7)));
    assert_eq!(eval(p, &obj(vec![("m", obj(vec![("12", int(8))])), ("i", int(12))])).result, Ok(int(8)));
    let huge =
        obj(vec![("m", obj(vec![("-1", int(7))])), ("i", Value::integer((BigInt::from(1) << 4095) + 1).unwrap())]);
    assert!(matches!(eval(p, &huge).result, Err(JlvmError::Domain { op: Site::Var, .. })));
}

#[test]
fn a_computed_array_path_pays_for_the_length_of_its_segments() {
    let p = r#"{"var": [[{"var": "k"}]]}"#;
    let long = "k".repeat(50000);
    let gap = gas(&eval(p, &obj(vec![("k", t(&long))]))) - gas(&eval(p, &obj(vec![("k", t("k"))])));
    assert!(gap >= 50000 / 32, "{gap} more gas for a 50,000-character segment");
}

// ---- 6. object keys and let names

#[test]
fn object_literals_evaluate_with_long_keys() {
    let key = "k".repeat(50000);
    let p = format!(r#"{{"count": [{{"var": "xs"}}, {{"object": {{"{key}": 1}}}}]}}"#);
    assert_eq!(eval(&p, &obj(vec![("xs", arr(vec![int(1); 1000]))])).result, Ok(int(1000)));
}

fn lets(n: usize, names: &[String]) -> String {
    let pairs: Vec<String> = names.iter().take(n).map(|x| format!(r#"["{x}", 1]"#)).collect();
    format!(
        r#"{{"let": [[{}], {{"var": "${}"}}]}}"#,
        pairs.join(", "),
        names.get(n.saturating_sub(1)).map_or("", String::as_str)
    )
}

#[test]
fn let_compiles_thousands_of_bindings() {
    let names: Vec<String> = (0..8000).map(|i| format!("n{i}")).collect();
    let o = eval(&lets(8000, &names), &Value::Null);
    assert_eq!(o.result, Ok(int(1)));
}

#[test]
fn let_and_reads_cost_the_same_for_colliding_names() {
    let bound = eval(&lets(1024, &colliding(10)), &Value::Null);
    let unbound = eval(&lets(1024, &control(10)), &Value::Null);
    assert_eq!(bound.result, Ok(int(1)));
    assert_eq!(gas(&bound), gas(&unbound));
}

#[test]
fn a_let_pays_for_the_length_of_its_names() {
    let prefix = "n".repeat(100_000);
    let two = |p: &str| format!(r#"{{"let": [[["{p}a", 1], ["{p}b", 2]], 3]}}"#);
    let gap = gas(&eval(&two(&prefix), &Value::Null)) - gas(&eval(&two(""), &Value::Null));
    let blocks = 2 * ((u64::try_from(prefix.len()).unwrap() + 1) / 32);
    assert!(gap >= S.element.value() * blocks, "{gap} more gas for two names of {} characters", prefix.len() + 1);
}

#[test]
fn set_unset_and_merge_update_a_large_map_in_place() {
    // a host map of 100,000 entries updated 2,000 times: each update is O(log n) and shares the rest, so the run is
    // quick; rebuilding the map per update would copy 200 million entries
    let m = obj((0..100_000)
        .map(|i| (format!("k{i}"), int(i)))
        .collect::<Vec<_>>()
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect());
    let data = obj(vec![("xs", arr(vec![int(1); 2000])), ("m", m)]);
    let start = std::time::Instant::now();
    let set = eval(
        r#"{"reduce": [{"var": "xs"}, {"set": [{"var": "$accumulator"}, {"cat": ["n", {"var": "$index"}]}, 1]}, {"var": "m"}]}"#,
        &data,
    );
    assert_eq!(eval(r#"{"length": {"var": "m"}}"#, &data).result, Ok(int(100_000)));
    assert!(set.result.is_ok(), "{:?}", set.result.err());
    let unset = eval(
        r#"{"length": {"reduce": [{"var": "xs"}, {"unset": [{"var": "$accumulator"}, {"cat": ["k", {"var": "$index"}]}]}, {"var": "m"}]}}"#,
        &data,
    );
    assert_eq!(unset.result, Ok(int(98_000)));
    let merged = eval(r#"{"length": {"merge": [{"var": "m"}, {"object": {"k1": 2, "new": 3}}]}}"#, &data);
    assert_eq!(merged.result, Ok(int(100_001)));
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn get_has_set_and_unset_pay_for_long_keys() {
    let long = "k".repeat(1 << 20);
    let build = r#"{"reduce": [{"var": "xs"}, {"set": [{"var": "$accumulator"}, {"var": "k"}, {"var": "$index"}]}, {"object": {}}]}"#;
    let lookup = r#"{"count": [{"var": "xs"}, {"get": [{"var": "m"}, {"var": "k"}]}]}"#;
    let data = |k: &str| obj(vec![("xs", arr(vec![int(1); 200])), ("k", t(k)), ("m", obj(vec![(k, int(1))]))]);
    assert!(eval(build, &data(&long)).result.is_ok());
    assert_eq!(eval(lookup, &data(&long)).result, Ok(int(200)));
    // every search pays per SearchBlock (128 units) of its key at each of its levels: 2 for a map of one entry
    let per_block = S.cost(Op::Get).search.map_or(0, |s| s.per_block);
    let gap = gas(&eval(lookup, &data(&long))) - gas(&eval(lookup, &data("k")));
    assert!(per_block > 0, "get searches");
    assert_eq!(gap, 200 * per_block * ((1 << 20) / 128) * 2, "get pays per block of its key at each level");
}

// ---- 7. programs are bounded before compilation

#[test]
fn programs_are_bounded_in_size_before_compilation() {
    let limit = |text: &str| matches!(parse(text), Err(JlvmError::Limit { .. }));
    let nulls = |n: usize| format!("[{}]", vec!["null"; n].join(","));
    // each element counts once, and the array itself once
    assert!(limit(&nulls(1 << 18)), "one past the bound");
    assert!(parse(&nulls((1 << 18) / 4)).is_ok(), "within the bound");
    let x = "x".repeat((1 << 18) + 1);
    assert!(limit(&format!(r#"{{"var": "{x}"}}"#)), "a path segment counts its length");
    assert!(limit(&format!(r#"{{"var": "${x}"}}"#)), "a binding name counts its length");
    let shared = vec!["y".repeat(1000); 300].join(".");
    assert!(limit(&format!(r#"{{"var": "{shared}"}}"#)), "a long path is bounded before it is rendered");
}

// ---- structure: nothing recurses on program or data

#[test]
fn deep_programs_and_data_run_on_the_explicit_stack() {
    // 127 nested operations: each takes two canonical levels
    let mut p = String::from("1");
    for _ in 0..127 {
        p = format!(r#"{{"+": [{p}, 1]}}"#);
    }
    assert_eq!(eval(&p, &Value::Null).result, Ok(int(128)));
    let too_deep = format!(r#"{{"+": [{p}, 1]}}"#);
    assert!(
        matches!(parse(&too_deep), Err(JlvmError::Limit { .. })),
        "128 nested operations exceed the canonical depth"
    );
    // data 255 arrays deep, read whole and compared
    let mut d = String::from("1");
    for _ in 0..255 {
        d = format!("[{d}]");
    }
    let data = parse_value(&format!(r#"{{"d": {d}}}"#)).unwrap();
    let o = eval(r#"{"==": [{"var": "d"}, {"var": "d"}]}"#, &data);
    assert_eq!(o.result, Ok(Value::Bool(true)));
}

#[test]
fn ambiguous_paths_warn_once_and_never_change_gas() {
    let data = parse_value(r#"{"a": 1, "xs": [{"a": 2}]}"#).unwrap();
    let plain = eval(r#"{"map": [{"var": "xs"}, {"var": "a"}]}"#, &data);
    assert_eq!(plain.result, Ok(parse_value("[2]").unwrap()));
    assert_eq!(plain.warnings.len(), 1);
    let explicit = eval(r#"{"map": [{"var": "xs"}, {"var": "$current.a"}]}"#, &data);
    assert_eq!(explicit.warnings, Vec::<Warning>::new());
}

#[test]
fn host_bindings_are_shadowed_by_let_and_callbacks() {
    let p = parse(
        r#"{"let": [[["x", {"var": "$ordinal"}]], {"map": [[10], {"+": [{"var": "$x"}, {"var": "$current"}]}]}]}"#,
    )
    .unwrap();
    let env: BTreeMap<String, Value> = [(String::from("ordinal"), int(5))].into_iter().collect();
    let o = jlvm().evaluate(&p, &Value::Null, &env, &Config::default());
    assert_eq!(o.result, Ok(parse_value("[15]").unwrap()));
    let unbound = eval(r#"{"var": "$nope"}"#, &Value::Null);
    assert!(matches!(unbound.result, Err(JlvmError::Malformed { .. })));
}

#[test]
fn lower_and_upper_change_only_ascii_letters() {
    let data = obj(vec![("s", t("AzΣσİßé\u{301}e\u{301}\u{10D50}\u{1D400}[`@{"))]);
    let lower = eval(r#"{"lower": {"var": "s"}}"#, &data);
    assert_eq!(lower.result, Ok(t("azΣσİßé\u{301}e\u{301}\u{10D50}\u{1D400}[`@{")));
    let upper = eval(r#"{"upper": {"var": "s"}}"#, &data);
    assert_eq!(upper.result, Ok(t("AZΣσİßé\u{301}E\u{301}\u{10D50}\u{1D400}[`@{")));
}

/// Not a regression test: measures the gas rate of reading large data values and of building results from them, which
/// share structure. Run with `--release -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not an assertion"]
#[allow(clippy::print_stdout, reason = "reports the measurement")]
fn measure_the_copy_cost_of_reading_large_values() {
    let big = t(&"b".repeat(1 << 20));
    for (name, n, p) in [
        ("typeof of a 1 MiB text", 1000, r#"{"count": [{"var": "xs"}, {"typeof": {"var": "big"}}]}"#),
        ("typeof of $current", 1000, r#"{"count": [{"var": "xs"}, {"typeof": {"var": "$current"}}]}"#),
        ("map to a 1 MiB text, 10k times", 10_000, r#"{"map": [{"var": "xs"}, {"var": "big"}]}"#),
        ("filter 10k copies of a 1 MiB text", 10_000, r#"{"filter": [{"var": "xs"}, true]}"#),
    ] {
        let xs = if name.starts_with("filter") { vec![big.clone(); n] } else { vec![int(1); n] };
        let data = obj(vec![("xs", arr(xs)), ("big", big.clone())]);
        // the backend (which decodes SP1's Groth16 key) and the program are built outside the timing
        let compiled = parse(p).and_then(Compiled::new).unwrap_or_else(|e| panic!("{e}"));
        let start = std::time::Instant::now();
        let o = jlvm().evaluate_compiled(&compiled, &data, &BTreeMap::new(), &Config::default());
        let micros = start.elapsed().as_secs_f64() * 1e6;
        let rate = f64::from(u32::try_from(gas(&o)).unwrap()) / micros;
        println!(
            "{name}: {} gas in {micros:.0} us = {rate:.2} gas/us (calibrated: 150), {:?}",
            gas(&o),
            o.result.err()
        );
    }
}

// ---- shared values: logical size is not memory

#[test]
fn charges_are_computed_in_constant_time_per_argument_and_only_as_far_as_payable() {
    // 1,000 references to one 1 MiB text as a computed path, under a limit of 20: the path's read is 19, and its
    // segment charge is counted from each text's cached UTF-16 length, stopping once it exceeds the gas left
    let big = t(&"k".repeat(1 << 20));
    let data = obj(vec![("p", arr(vec![big.clone(); 1000])), ("m", obj(vec![("k", int(1))])), ("k", big)]);
    let start = std::time::Instant::now();
    let path = eval_limit(r#"{"var": {"var": "p"}}"#, &data, 20);
    assert!(matches!(path.result, Err(JlvmError::OutOfGas { .. })), "{:?}", path.result);
    // 100 of them at the default limit: each segment is a 1 MiB key, priced by its blocks
    let few = obj(vec![("p", arr(vec![t(&"k".repeat(1 << 20)); 100]))]);
    let paid = eval(r#"{"var": {"var": "p"}}"#, &few);
    assert_eq!(paid.result, Ok(Value::Null));
    // get, has, set and unset price a long key from its cached length too
    for p in [
        r#"{"get": [{"var": "m"}, {"var": "k"}]}"#,
        r#"{"has": [{"var": "m"}, {"var": "k"}]}"#,
        r#"{"set": [{"var": "m"}, {"var": "k"}, 1]}"#,
        r#"{"unset": [{"var": "m"}, {"var": "k"}]}"#,
    ] {
        let o = eval_limit(p, &data, 100);
        assert!(matches!(o.result, Err(JlvmError::OutOfGas { .. })), "{p}: {:?}", o.result);
    }
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}

#[test]
fn object_literals_with_long_common_prefix_keys_build_without_comparing_them() {
    // two 130,000-byte keys differing in their last byte, built into a map 60 times: the keys' order was found once,
    // at compilation, and each map is built from it in O(n), sharing the keys
    let prefix = "k".repeat(130_000);
    let p = format!(r#"{{"map": [{{"var": "xs"}}, {{"object": {{"{prefix}a": 1, "{prefix}b": 2}}}}]}}"#);
    let start = std::time::Instant::now();
    let o = eval(&p, &obj(vec![("xs", arr(vec![int(1); 60]))]));
    let Ok(Value::Array(maps)) = o.result else { panic!("{:?}", o.result.err()) };
    let firsts: Vec<*const u8> = maps
        .items()
        .iter()
        .filter_map(|m| match m {
            Value::Map(m) => m.keys().next().map(|k| k.as_str().as_ptr()),
            _ => None,
        })
        .collect();
    assert_eq!(firsts.len(), 60);
    assert!(firsts.windows(2).all(|w| w.first() == w.get(1)), "every map shares the keys");
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}

#[test]
fn object_literals_share_their_compiled_keys_across_evaluations() {
    // a 200,000-byte key, built into a map 50 times (within the weight bound): every map holds the program's one copy
    // of the key
    let key = "k".repeat(200_000);
    let p = format!(r#"{{"map": [{{"var": "xs"}}, {{"object": {{"{key}": {{"var": "$index"}}}}}}]}}"#);
    let o = eval(&p, &obj(vec![("xs", arr(vec![int(1); 50]))]));
    let Ok(Value::Array(maps)) = o.result else { panic!("{:?}", o.result.err()) };
    let keys: Vec<*const u8> = maps
        .items()
        .iter()
        .filter_map(|m| match m {
            Value::Map(m) => m.keys().next().map(|k| k.as_str().as_ptr()),
            _ => None,
        })
        .collect();
    assert_eq!(keys.len(), 50);
    assert!(keys.windows(2).all(|w| w.first() == w.get(1)), "every map shares the key");
}

#[test]
fn a_starved_charge_copies_nothing_it_has_not_paid_for() {
    // a 64 MiB computed path, a 1,000,000-element spread, a 1,000,000-bit number for abs (charged by its base only):
    // each charge fails, or the bound is found, before the input is copied
    let path = t(&"a".repeat(64 << 20));
    let start = std::time::Instant::now();
    let read = eval_limit(r#"{"var": {"var": "p"}}"#, &obj(vec![("p", path)]), 20);
    assert!(matches!(read.result, Err(JlvmError::OutOfGas { .. })), "{:?}", read.result);
    let spread = eval_limit(r#"{"+": {"var": "xs"}}"#, &obj(vec![("xs", arr(vec![int(1); 1_000_000]))]), 200);
    assert!(matches!(spread.result, Err(JlvmError::OutOfGas { .. })), "{:?}", spread.result);
    // the widest integers a value holds (MAX_INTEGER_BITS), far past the number bound
    let huge = Value::integer((BigInt::from(1) << dilf4s_core::MAX_INTEGER_BITS) - 1).unwrap();
    let abs = eval(r#"{"abs": {"var": "n"}}"#, &obj(vec![("n", huge.clone())]));
    assert!(is_limit(&abs), "{:?}", abs.result);
    // -2^33219: its bit length is cached, so neither abs nor pow (both charged by their base) scans or copies it
    let negative = Value::integer(-(BigInt::from(1) << dilf4s_core::MAX_INTEGER_BITS)).unwrap();
    for p in [r#"{"abs": {"var": "n"}}"#, r#"{"pow": [{"var": "n"}, 2]}"#, r#"{"round": {"var": "n"}}"#] {
        let o = eval(p, &obj(vec![("n", negative.clone())]));
        assert!(is_limit(&o), "{p}: {:?}", o.result);
    }
    // a pmt_verify index of 33219 bits, charged as one element, is refused before it is copied or rendered
    let zero = format!("0x{}", "00".repeat(32));
    let pmt = eval(
        &format!(r#"{{"pmt_verify": ["{zero}", "{zero}", {{"var": "n"}}, ["{zero}"], 1]}}"#),
        &obj(vec![("n", huge.clone())]),
    );
    assert_eq!(
        pmt.result,
        Err(JlvmError::Crypto {
            op: Site::JlvmOp(Op::PmtVerify),
            reason: CryptoReason::Refused {
                cause: Box::new(CryptoCause::PoseidonMerkle {
                    error: PoseidonMerkleError::Position { negative: false, position_bits: 33219, depth: 1 }
                }),
                role: Role::Index,
            },
        })
    );
    // and a depth of 33219 bits is refused by its range, named by its bit length, before any sibling is read
    let deep = eval(
        &format!(r#"{{"pmt_verify": ["{zero}", "{zero}", 0, ["{zero}"], {{"var": "n"}}]}}"#),
        &obj(vec![("n", huge)]),
    );
    assert_eq!(
        deep.result,
        Err(JlvmError::Crypto {
            op: Site::JlvmOp(Op::PmtVerify),
            reason: CryptoReason::Refused {
                cause: Box::new(CryptoCause::PoseidonMerkle {
                    error: PoseidonMerkleError::Depth { negative: false, depth_bits: 33219 }
                }),
                role: Role::Depth,
            },
        })
    );
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}

#[test]
fn a_map_to_a_large_value_shares_it_and_stops_at_the_weight_bound() {
    // 10,000 references to one 1 MiB text: about 10 GiB of logical weight in 10,000 pointers. The result is past the
    // weight bound, which is checked from the cached weights as it is built, so the run ends with Limit, within its
    // gas, without expanding the text
    let data = obj(vec![("xs", arr(vec![int(1); 10_000])), ("big", t(&"b".repeat(1 << 20)))]);
    let start = std::time::Instant::now();
    let o = eval(r#"{"map": [{"var": "xs"}, {"var": "big"}]}"#, &data);
    assert_eq!(
        o.result,
        Err(JlvmError::Limit(LimitReason::ValueWeight { at: Construct::Operation(Op::Map), max: MAX_WEIGHT }))
    );
    assert!(gas(&o) < 2_000_000, "{} gas", gas(&o));
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    // the same text kept by a filter is shared too
    let kept = eval(
        r#"{"length": {"filter": [{"var": "xs"}, true]}}"#,
        &obj(vec![("xs", arr(vec![t(&"b".repeat(1 << 20)); 15]))]),
    );
    assert_eq!(kept.result, Ok(int(15)));
}

/// `[x, x]` nested `k` deep: `2^k` leaves in `k` allocations.
fn doubling(k: u32) -> Value {
    (0..k).fold(t("leaf"), |x, _| arr(vec![x.clone(), x]))
}

#[test]
fn doubling_data_is_charged_by_its_logical_weight_before_any_walk() {
    for k in [40, 200] {
        let d = doubling(k);
        assert!(d.weight() > 1 << 40, "k = {k}: weight {}", d.weight());
        let data = obj(vec![("d", d.clone()), ("e", doubling(k))]);
        let starved = |p: &str| {
            let o = eval(p, &data);
            assert!(matches!(o.result, Err(JlvmError::OutOfGas { .. })), "k = {k}: {p}: {:?}", o.result);
            assert_eq!(gas(&o), GasLimit::DEFAULT.0.value());
        };
        // comparing, deduplicating, encoding, hashing and committing all pay by weight before they walk
        starved(r#"{"==": [{"var": "d"}, {"var": "e"}]}"#);
        starved(r#"{"in": [1, {"var": "d"}]}"#);
        starved(r#"{"unique": {"var": "d"}}"#);
        starved(r#"{"intersect": [{"var": "d"}, {"var": "e"}]}"#);
        starved(r#"{"flatten": {"var": "d"}}"#);
        starved(r#"{"sha256": {"var": "d"}}"#);
        starved(r#"{"cat": [{"var": "d"}, {"var": "e"}]}"#);
        starved(r#"{"merge": [{"var": "d"}]}"#);
        starved(r#"{"sigma_verify": [{"var": "d"}, "0x00", "0x00"]}"#);
        starved(r#"{"merkle_verify": [{"object": {"root": {"var": "x"}, "size": 1}}, {"var": "d"}, {"var": "d"}]}"#);
        // building a value from it is bounded by the cached weight at once
        let built = eval(r#"[{"var": "d"}]"#, &data);
        assert!(is_limit(&built), "k = {k}: {:?}", built.result);
        // reading it, or asking its kind, walks nothing
        assert_eq!(eval(r#"{"var": "d"}"#, &data).result, Ok(d.clone()));
        assert_eq!(eval(r#"{"typeof": {"var": "d"}}"#, &data).result, Ok(t("array")));
    }
}

/// conformance.md section 2: a rational with no decimal form is named by its size, never its digits.
#[test]
fn cat_and_join_name_a_non_terminating_rational_by_its_size() {
    let third = Value::number(&(num_traits::pow(BigInt::from(10), 1000) + 1), &BigInt::from(3)).unwrap();
    for p in [r#"{"cat": {"var": "xs"}}"#, r#"{"join": [{"var": "xs"}, ""]}"#] {
        let Err(e) = eval(p, &obj(vec![("xs", arr(vec![third.clone()]))])).result else { panic!("{p} renders") };
        let rendered = format!("{e}{e:?}");
        assert!(!rendered.contains("0000000000"), "{p}: no digits in {rendered}");
        assert!(rendered.contains("a rational of 3322/2 bits"), "{p}: {rendered}");
    }
}

/// conformance.md section 8: a long ambiguous path is held as a preview.
#[test]
fn an_ambiguous_long_path_warns_with_a_preview() {
    let k = "x".repeat(4096);
    let data = obj(vec![(k.as_str(), int(1)), ("items", arr(vec![obj(vec![(k.as_str(), int(2))])]))]);
    let o = eval(&format!("{{\"map\": [{{\"var\": \"items\"}}, {{\"var\": \"{k}\"}}]}}"), &data);
    assert_eq!(o.warnings, vec![Warning::AmbiguousPath { path: dilf4s_core::Preview::of(&k) }]);
    assert!(format!("{:?}", o.warnings).len() <= 256, "{:?}", o.warnings);
}

/// conformance.md section 8: a refusal previews a 1 MiB name or path, never echoes it.
#[test]
fn refusals_preview_a_huge_name_or_path() {
    let huge = "q".repeat(1 << 20);
    let programs = [
        ("an unknown operation", format!("{{\"{huge}\": 1}}")),
        ("an empty path segment", format!("{{\"var\": \"{huge}..x\"}}")),
        ("an empty binding name", format!("{{\"var\": \"$.{huge}\"}}")),
        ("an unbindable name", format!("{{\"let\": [[[\"{huge}.x\", 1]], 1]}}")),
    ];
    for (what, program) in programs {
        let Err(e) = parse(&program) else { panic!("{what} is refused") };
        let rendered = format!("{e}{e:?}");
        assert!(rendered.len() <= 2048, "{what} renders {} bytes", rendered.len());
    }
}

/// A limit of 2^53 - 1 is metered like any other; a larger one is `Limit` with no gas used, before compiling, through
/// both entry points.
#[test]
fn the_largest_gas_limit_is_metered_and_a_larger_one_is_limit() {
    let max = GasLimit::MAX.0.value();
    assert_eq!(max, 9_007_199_254_740_991);
    let sum = r#"{"+": [1, 2]}"#;
    let at_max = eval_limit(sum, &Value::Null, max);
    assert_eq!(at_max.result, Ok(int(3)));
    assert_eq!(gas(&at_max), gas(&eval(sum, &Value::Null)), "the gas used at the maximum is exact");
    let short = eval_limit(sum, &Value::Null, gas(&at_max).saturating_sub(1));
    assert!(matches!(short.result, Err(JlvmError::OutOfGas { .. })), "one gas short is out of gas");
    let compiled = Compiled::new(parse(sum).unwrap_or_else(|e| panic!("{e}"))).unwrap_or_else(|e| panic!("{e}"));
    for limit in [max.saturating_add(1), i64::MAX.unsigned_abs(), u64::MAX] {
        let config = Config { limit: GasLimit(Gas::new(limit)), schedule: S };
        let direct = jlvm().evaluate_compiled(&compiled, &Value::Null, &BTreeMap::new(), &config);
        let twice = eval_limit(r#"{"let": [[["x", 1], ["x", 2]], 1]}"#, &Value::Null, limit);
        for o in [eval_limit(sum, &Value::Null, limit), twice, direct] {
            assert!(is_limit(&o), "a limit of {limit} is Limit, got {:?}", o.result);
            assert_eq!(gas(&o), 0, "a limit of {limit} uses no gas");
            assert!(o.warnings.is_empty(), "a limit of {limit} warns nothing");
        }
    }
}

/// jlvm.md section 5.4: `keys`, `values` and `entries` list a map in code-point order of its keys, derived from the
/// map's canonical order in time linear in its weight (`Map::code_point_entries`, whose own tests count the bytes it
/// reads). Here: 64 lengths of key under a 256-byte shared prefix, every length interleaving with every other.
#[test]
fn keys_values_and_entries_list_interleaved_lengths_under_a_long_prefix_in_code_point_order() {
    let p = "p".repeat(256);
    let mut keys: Vec<String> = (0..64u8)
        .flat_map(|c| {
            let p = p.clone();
            (0..64).map(move |j| format!("{p}{}{}", char::from(b'b'.saturating_add(c)), "a".repeat(j)))
        })
        .collect();
    let m = Value::map(keys.iter().enumerate().map(|(i, k)| (k.clone(), int(i64::try_from(i).unwrap_or(0))))).unwrap();
    keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let data = obj(vec![("m", m.clone())]);
    let listed = |op: &str| match eval(&format!(r#"{{"{op}": {{"var": "m"}}}}"#), &data).result {
        Ok(Value::Array(a)) => a.items().to_vec(),
        other => panic!("{op}: {other:?}"),
    };
    let Value::Map(map) = &m else { panic!("a map") };
    let value = |k: &str| map.get(k).cloned().unwrap_or(Value::Null);
    assert_eq!(listed("keys"), keys.iter().map(|k| t(k)).collect::<Vec<_>>());
    assert_eq!(listed("values"), keys.iter().map(|k| value(k)).collect::<Vec<_>>());
    assert_eq!(listed("entries"), keys.iter().map(|k| arr(vec![t(k), value(k)])).collect::<Vec<_>>());
}

#[test]
fn production_dedup_keys_preserve_unsigned_bytes_unicode_and_first_occurrences() {
    let values = vec![
        Value::bytes(vec![0]),
        Value::bytes(vec![0x7f]),
        Value::bytes(vec![0x80]),
        Value::bytes(vec![0xff]),
        t("\u{0}"),
        t("\u{ff}"),
        t("\u{100}"),
        t("\u{10000}"),
    ];
    let duplicates = values.iter().chain(values.iter().rev()).cloned().collect();
    let data = obj(vec![("xs", arr(duplicates)), ("ys", arr(values.clone()))]);
    assert_eq!(eval_limit(r#"{"unique":{"var":"xs"}}"#, &data, 1 << 24).result, Ok(arr(values)));
    assert_eq!(
        eval_limit(r#"{"intersect":[{"var":"xs"},{"var":"ys"}]}"#, &data, 1 << 24).result,
        Ok(Value::Bool(true))
    );
    assert_eq!(
        eval_limit(r#"{"intersect":[["0x00"],["0x80"]]}"#, &Value::Null, 1 << 24).result,
        Ok(Value::Bool(false))
    );
    assert_eq!(eval_limit(r#"{"intersect":[["ÿ"],["Ā"]]}"#, &Value::Null, 1 << 24).result, Ok(Value::Bool(false)));
}

/// The backend, called directly, checks the verifier's depth and the path's length before it reads the index or a
/// sibling: an index of 1 on the empty path at depth 1 is `DepthMismatch`, never a `Position` of depth 0.
#[test]
fn the_backend_checks_the_depth_before_the_index() {
    use dilf4s_jlvm::{CryptoBackend, CryptoFailure};
    let native = Native::new().unwrap();
    let zero = [0u8; 32];
    let cause = |r: Result<bool, CryptoFailure>| r.err().and_then(|f| f.cause().cloned());
    assert_eq!(
        cause(native.pmt_verify(&zero, &zero, &BigInt::from(1), &[], 1)),
        Some(CryptoCause::PoseidonMerkle { error: PoseidonMerkleError::DepthMismatch { expected: 1, actual: 0 } })
    );
    assert_eq!(
        cause(native.pmt_verify(&zero, &zero, &BigInt::from(1), &[&[0xff; 32]], 0)),
        Some(CryptoCause::PoseidonMerkle { error: PoseidonMerkleError::Depth { negative: false, depth_bits: 0 } })
    );
    assert_eq!(native.pmt_verify(&zero, &zero, &BigInt::from(0), &[&zero], 1), Ok(false));
}

/// The backend, called directly, checks the index against the depth before it decodes any element (conformance.md's
/// decoding order): a sibling not below `r` is never read when the index is outside `[0, 2^depth)`.
#[test]
fn the_backend_checks_the_index_before_any_element() {
    use dilf4s_core::generated::proofs_errors::PoseidonError;
    use dilf4s_jlvm::{CryptoBackend, CryptoFailure};
    let native = Native::new().unwrap();
    let zero = [0u8; 32];
    let not_below_r =
        dilf4s_core::hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    let cause = |r: Result<bool, CryptoFailure>| r.err().and_then(|f| f.cause().cloned());
    let position = |negative, position_bits| {
        Some(CryptoCause::PoseidonMerkle { error: PoseidonMerkleError::Position { negative, position_bits, depth: 2 } })
    };
    for sibling in [&not_below_r[..], &zero[..]] {
        assert_eq!(cause(native.pmt_verify(&zero, &zero, &BigInt::from(4), &[sibling, &zero], 2)), position(false, 3));
        assert_eq!(cause(native.pmt_verify(&zero, &zero, &BigInt::from(-1), &[sibling, &zero], 2)), position(true, 1));
        assert_eq!(cause(native.pmt_verify(&zero, &zero, &BigInt::from(-4), &[sibling, &zero], 2)), position(true, 3));
    }
    // not before the root or the leaf either
    assert_eq!(
        cause(native.pmt_verify(&not_below_r, &not_below_r, &BigInt::from(4), &[&zero, &zero], 2)),
        position(false, 3)
    );
    // within [0, 2^depth) the sibling is decoded, and refused by its own fault
    assert_eq!(
        cause(native.pmt_verify(&zero, &zero, &BigInt::from(3), &[&not_below_r, &zero], 2)),
        Some(CryptoCause::Poseidon { error: PoseidonError::NonCanonical { negative: false, bits: 254 } })
    );
}
