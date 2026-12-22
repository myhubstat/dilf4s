//! `$name` bindings and computed paths, read as evaluation reads them: a binding by its name's number, the innermost
//! first at any depth (`let`s, callbacks, the host's last), and a computed array path as its own values, never rendered
//! to be walked. Each case pins its value or typed refusal, its gas and its warnings exactly: what the walks they
//! replaced gave.

#![allow(clippy::panic, reason = "tests fail by panicking")]

extern crate alloc;

use alloc::collections::BTreeMap;
use std::sync::OnceLock;

use dilf4s_core::{BigInt, Preview};
use dilf4s_jlvm::{
    Config, DomainReason, Gas, GasLimit, GasSchedule, Jlvm, JlvmError, MalformedReason, Native, Outcome, Role, Site,
    TypeReason, Value, ValueKind, Warning, parse, parse_value,
};

/// Schedule v3's operation costs without its input and result charges.
const S: GasSchedule = {
    let mut s = GasSchedule::V3;
    s.io = None;
    s
};

fn jlvm() -> &'static Jlvm<Native> {
    static JLVM: OnceLock<Jlvm<Native>> = OnceLock::new();
    JLVM.get_or_init(|| Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}"))))
}

fn value(text: &str) -> Value {
    parse_value(text).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn eval_with(program: &str, data: &Value, env: &[(&str, Value)]) -> Outcome {
    let p = parse(program).unwrap_or_else(|e| panic!("{program}: {e}"));
    let env: BTreeMap<String, Value> = env.iter().map(|(k, v)| (String::from(*k), v.clone())).collect();
    jlvm().evaluate(&p, data, &env, &Config { limit: GasLimit::DEFAULT, schedule: S })
}

/// The outcome, exactly: the value or refusal, the gas, and the warnings' paths.
#[track_caller]
fn assert_outcome(o: &Outcome, result: &Result<Value, JlvmError>, gas: u64, warnings: &[&str]) {
    assert_eq!(&o.result, result, "result");
    assert_eq!(o.gas_used, Gas::new(gas), "gas");
    let expected: Vec<Warning> = warnings.iter().map(|p| Warning::AmbiguousPath { path: Preview::of(p) }).collect();
    assert_eq!(o.warnings, expected, "warnings");
}

#[track_caller]
fn check(program: &str, data: &str, env: &[(&str, Value)], result: &str, gas: u64, warnings: &[&str]) {
    assert_outcome(&eval_with(program, &value(data), env), &Ok(value(result)), gas, warnings);
}

#[track_caller]
fn refused(program: &str, data: &str, env: &[(&str, Value)], error: &JlvmError, gas: u64) {
    assert_outcome(&eval_with(program, &value(data), env), &Err(error.clone()), gas, &[]);
}

fn unbound(name: &str) -> JlvmError {
    JlvmError::Malformed(MalformedReason::UnboundBinding(Preview::of(name)))
}

fn segment_type(actual: ValueKind) -> JlvmError {
    JlvmError::Type {
        op: Site::Var,
        reason: TypeReason::Expected { expected: &[ValueKind::Text, ValueKind::Int], actual, role: Role::Segment },
    }
}

const SEGMENT_WIDTH: JlvmError = JlvmError::Domain { op: Site::Var, reason: DomainReason::PathSegmentWidth };

fn text(s: &str) -> Value {
    Value::text(s)
}

/// `k` nested `let`s around `body`, `x0` the outermost: `x{i}` is bound to `i`.
fn nested_lets(k: usize, body: &str) -> String {
    (0..k).rev().fold(String::from(body), |b, i| format!(r#"{{"let": [[["x{i}", {i}]], {b}]}}"#))
}

// ---- `$name`

#[test]
fn the_outermost_of_125_nested_lets_is_read_in_a_map_body() {
    let reads = vec![r#"{"var": "$x0"}"#; 16].join(", ");
    let program = nested_lets(125, &format!(r#"{{"map": [[1, 2, 3], [{reads}]]}}"#));
    let row = format!("[{}]", vec!["0"; 16].join(", "));
    check(&program, "null", &[], &format!("[{row}, {row}, {row}]"), 10_706, &[]);
}

#[test]
fn every_one_of_125_nested_lets_reads_its_own_value() {
    let reads: Vec<String> = (0..125).map(|i| format!(r#"{{"var": "$x{i}"}}"#)).collect();
    let program = nested_lets(125, &format!("[{}]", reads.join(", ")));
    let expected: Vec<String> = (0..125).map(|i| i.to_string()).collect();
    check(&program, "null", &[], &format!("[{}]", expected.join(", ")), 17_010, &[]);
}

#[test]
fn lets_and_callbacks_nested_in_turn_each_read_their_own_bindings() {
    // a let, then a map, 40 times: each map binds `$current` to its level, each let `y{i}` to its level too
    let program = (0..40).rev().fold(
        String::from(
            r#"[{"var": "$y0"}, {"var": "$y39"}, {"var": "$current"}, {"var": "$index"}, {"var": {"cat": ["$", "y20"]}}]"#,
        ),
        |b, i| format!(r#"{{"let": [[["y{i}", {i}]], {{"map": [[{i}], {b}]}}]}}"#),
    );
    let inner = "[0, 39, 39, 0, 20]";
    let nested = (0..40).fold(String::from(inner), |b, _| format!("[{b}]"));
    check(&program, "null", &[], &nested, 6_912, &[]);
}

#[test]
fn a_let_shadows_a_callbacks_current_and_index_until_it_ends() {
    check(
        r#"{"map": [[10, 20], [{"let": [[["current", 1], ["index", 2]], [{"var": "$current"}, {"var": "$index"}]]}, {"var": "$current"}, {"var": "$index"}]]}"#,
        "null",
        &[],
        "[[[1, 2], 10, 0], [[1, 2], 20, 1]]",
        1_050,
        &[],
    );
}

#[test]
fn a_callback_shadows_a_lets_current_until_its_run_ends() {
    check(
        r#"{"let": [[["current", "outer"]], [{"map": [[1, 2], {"var": "$current"}]}, {"var": "$current"}]]}"#,
        "null",
        &[],
        r#"[[1, 2], "outer"]"#,
        469,
        &[],
    );
}

#[test]
fn a_binding_sees_the_bindings_before_it_and_not_itself_or_those_after() {
    let program = r#"{"let": [[["a", {"var": "$b"}], ["b", {"cat": [{"var": "$a"}, "!"]}], ["c", {"var": ["$c", "no c"]}]], [{"var": "$a"}, {"var": "$b"}, {"var": "$c"}]]}"#;
    check(program, "null", &[("b", text("host b"))], r#"["host b", "host b!", "no c"]"#, 670, &[]);
    check(
        program,
        "null",
        &[("b", text("host b")), ("c", text("host c"))],
        r#"["host b", "host b!", "host c"]"#,
        670,
        &[],
    );
    refused(program, "null", &[], &unbound("b"), 137);
}

#[test]
fn an_inner_let_that_rebinds_a_name_ends_and_the_outer_binding_is_back() {
    check(
        r#"{"let": [[["x", 1]], [{"let": [[["x", 2]], {"var": "$x"}]}, {"var": "$x"}, {"let": [[["x", 3]], {"var": "$x"}]}, {"var": "$x"}]]}"#,
        "null",
        &[],
        "[2, 1, 3, 1]",
        503,
        &[],
    );
}

#[test]
fn sibling_lets_binding_one_name_never_see_each_other() {
    let program = r#"[{"let": [[["x", 1]], {"var": "$x"}]}, {"var": ["$x", "unbound"]}, {"let": [[["x", 2]], {"var": "$x"}]}, {"var": ["$x", "unbound"]}]"#;
    check(program, "null", &[], r#"[1, "unbound", 2, "unbound"]"#, 452, &[]);
    check(program, "null", &[("x", text("host"))], r#"[1, "host", 2, "host"]"#, 452, &[]);
}

#[test]
fn a_read_before_any_let_binds_its_name_is_the_hosts() {
    let program = r#"[{"var": ["$y", "first"]}, {"let": [[["y", 1]], {"var": "$y"}]}, {"var": ["$y", "last"]}]"#;
    check(program, "null", &[], r#"["first", 1, "last"]"#, 316, &[]);
    check(program, "null", &[("y", text("h"))], r#"["h", 1, "h"]"#, 316, &[]);
}

#[test]
fn a_let_in_a_callback_body_is_bound_again_at_every_run() {
    check(
        r#"{"map": [[1, 2, 3], {"let": [[["d", {"*": [{"var": "$current"}, 2]}]], [{"var": "$d"}, {"var": "$index"}]]}]}"#,
        "null",
        &[],
        "[[2, 0], [4, 1], [6, 2]]",
        1_556,
        &[],
    );
}

#[test]
fn reduce_binds_its_accumulator_through_the_callbacks_inside_it() {
    check(
        r#"{"reduce": [[1, 2], {"map": [[7], [{"var": "$accumulator"}, {"var": "$current"}, {"var": "$index"}]]}, "a"]}"#,
        "null",
        &[],
        r#"[[[["a", 7, 0]], 7, 0]]"#,
        898,
        &[],
    );
    // a let rebinding the accumulator inside the body, and the reduce's accumulator again after it
    check(
        r#"{"reduce": [[1, 2], [{"let": [[["accumulator", 5]], {"var": "$accumulator"}]}, {"var": "$accumulator"}], 0]}"#,
        "null",
        &[],
        "[5, [5, 0]]",
        616,
        &[],
    );
}

#[test]
fn callback_names_outside_their_callbacks_are_the_hosts() {
    check(r#"{"map": [[1], {"var": ["$accumulator", "none"]}]}"#, "null", &[], r#"["none"]"#, 181, &[]);
    check(r#"{"map": [[1], {"var": "$accumulator"}]}"#, "null", &[("accumulator", Value::int(5))], "[5]", 181, &[]);
    check(
        r#"[{"var": ["$current", "none"]}, {"var": ["$index", "none"]}]"#,
        "null",
        &[],
        r#"["none", "none"]"#,
        180,
        &[],
    );
    refused(r#"{"var": "$current"}"#, "null", &[], &unbound("current"), 74);
    check(r#"{"var": "$current"}"#, "null", &[("current", Value::Null)], "null", 74, &[]);
}

#[test]
fn a_bindings_path_is_walked_from_its_value() {
    check(
        r#"{"let": [[["o", {"var": "d"}]], [{"var": "$o.a.1"}, {"var": ["$o.b", 0]}]]}"#,
        r#"{"d": {"a": [5, 6]}}"#,
        &[],
        "[6, 0]",
        307,
        &[],
    );
}

#[test]
fn a_computed_name_reads_the_innermost_binding_of_that_name() {
    let computed = r#"{"var": {"cat": ["$", "x"]}}"#;
    check(&format!(r#"{{"let": [[["x", 1]], {{"let": [[["x", 2]], {computed}]}}]}}"#), "null", &[], "2", 319, &[]);
    check(
        &format!(r#"{{"let": [[["x", 1]], [{{"let": [[["x", 2]], 0]}}, {computed}]]}}"#),
        "null",
        &[],
        "[0, 1]",
        361,
        &[],
    );
    check(
        r#"{"map": [[5, 6], [{"var": {"cat": ["$", "current"]}}, {"var": {"cat": ["$", "index"]}}]]}"#,
        "null",
        &[],
        "[[5, 0], [6, 1]]",
        1_236,
        &[],
    );
    check(
        r#"{"let": [[["o", {"var": "d"}]], {"var": {"cat": ["$o.", "a.1"]}}]}"#,
        r#"{"d": {"a": [5, 6]}}"#,
        &[],
        "6",
        368,
        &[],
    );
}

#[test]
fn a_computed_name_no_binding_in_scope_holds_is_the_hosts() {
    let program = r#"[{"let": [[["z", 1]], 0]}, {"var": [{"cat": ["$", "z"]}, "unbound"]}]"#;
    check(program, "null", &[], r#"[0, "unbound"]"#, 310, &[]);
    check(program, "null", &[("z", text("h"))], r#"[0, "h"]"#, 310, &[]);
    refused(r#"{"var": {"cat": ["$", "nope"]}}"#, "null", &[], &unbound("nope"), 238);
}

#[test]
fn a_let_that_never_runs_binds_nothing() {
    let untaken = r#"{"if": [true, [{"var": ["$x", "unbound"]}, {"var": [{"cat": ["$", "x"]}, "unbound"]}], {"let": [[["x", 1]], 0]}]}"#;
    check(untaken, "null", &[], r#"["unbound", "unbound"]"#, 364, &[]);
    check(untaken, "null", &[("x", text("h"))], r#"["h", "h"]"#, 364, &[]);
    // inside a callback, where bindings are in scope, a computed name the program numbers but never bound
    let unbound_here =
        r#"{"map": [[1], [{"var": [{"cat": ["$", "x"]}, "u"]}, {"if": [false, {"let": [[["x", 1]], 0]}, 0]}]]}"#;
    check(unbound_here, "null", &[], r#"[["u", 0]]"#, 407, &[]);
    check(unbound_here, "null", &[("x", text("h"))], r#"[["h", 0]]"#, 407, &[]);
}

#[test]
fn a_computed_name_in_a_callback_reads_the_lets_around_it_and_then_the_hosts() {
    let around = r#"{"let": [[["x", 1]], {"map": [[0], {"var": {"cat": ["$", "x"]}}]}]}"#;
    check(around, "null", &[("x", text("h"))], "[1]", 375, &[]);
    let shadowing = r#"{"map": [[5], [{"let": [[["current", 9]], {"var": {"cat": ["$", "current"]}}]}, {"var": {"cat": ["$", "current"]}}]]}"#;
    check(shadowing, "null", &[], "[[9, 5]]", 708, &[]);
    let after =
        r#"{"map": [[5], [{"let": [[["y", 1]], {"var": {"cat": ["$", "y"]}}]}, {"var": [{"cat": ["$", "y"]}, "u"]}]]}"#;
    check(after, "null", &[], r#"[[1, "u"]]"#, 624, &[]);
    check(after, "null", &[("y", text("h"))], r#"[[1, "h"]]"#, 624, &[]);
}

// ---- computed array paths

/// `depth` nested one-element arrays, or one-key maps of `k`, around `1`.
fn chain(depth: usize, maps: bool) -> String {
    (0..depth).fold(String::from("1"), |x, _| if maps { format!(r#"{{"k": {x}}}"#) } else { format!("[{x}]") })
}

/// `["c", s, s, ...]`, `depth` times `s`.
fn path_down(depth: usize, s: &str) -> String {
    format!(r#"["c", {}]"#, vec![s; depth].join(", "))
}

#[test]
fn computed_paths_walk_240_nested_arrays_and_maps() {
    let read = r#"{"var": [{"var": "p"}]}"#;
    let arrays = chain(240, false);
    let maps = chain(240, true);
    check(read, &format!(r#"{{"c": {arrays}, "p": {}}}"#, path_down(240, "0")), &[], "1", 1_108, &[]);
    check(read, &format!(r#"{{"c": {arrays}, "p": {}}}"#, path_down(240, r#""0""#)), &[], "1", 1_108, &[]);
    check(read, &format!(r#"{{"c": {maps}, "p": {}}}"#, path_down(240, r#""k""#)), &[], "1", 1_108, &[]);
    // one segment past the end of the chain, and one short of it
    check(read, &format!(r#"{{"c": {arrays}, "p": {}}}"#, path_down(241, "0")), &[], "null", 1_112, &[]);
    check(read, &format!(r#"{{"c": {maps}, "p": {}}}"#, path_down(239, r#""k""#)), &[], r#"{"k": 1}"#, 1_104, &[]);
}

#[test]
fn an_integer_segment_indexes_an_array_from_0_to_999999999() {
    let read = |i: &str| format!(r#"{{"var": [["a", {i}]]}}"#);
    let data = r#"{"a": [10, 11]}"#;
    check(&read("0"), data, &[], "10", 130, &[]);
    check(&read("1"), data, &[], "11", 130, &[]);
    for absent in ["2", "-1", "999999999", "1000000000", "9223372036854775807", "-9223372036854775808"] {
        check(&read(absent), data, &[], "null", 130, &[]);
    }
}

#[test]
fn a_text_segment_indexes_an_array_only_as_a_decimal_without_leading_zeros() {
    let read = |i: &str| format!(r#"{{"var": [["a", "{i}"]]}}"#);
    let data = r#"{"a": [10, 11]}"#;
    check(&read("1"), data, &[], "11", 130, &[]);
    for absent in ["01", "00", "-0", "+1", " 1", "1.0", "", "999999999", "1000000000"] {
        check(&read(absent), data, &[], "null", 130, &[]);
    }
}

#[test]
fn an_integer_segment_is_its_decimal_key_in_a_map_up_to_twenty_characters() {
    let data =
        r#"{"m": {"-1": "a", "0": "b", "9223372036854775807": "max", "-9223372036854775808": "min", "01": "lead"}}"#;
    let read = |i: &str| format!(r#"{{"var": [["m", {i}]]}}"#);
    check(&read("-1"), data, &[], r#""a""#, 130, &[]);
    check(&read("0"), data, &[], r#""b""#, 130, &[]);
    check(&read("9223372036854775807"), data, &[], r#""max""#, 130, &[]);
    check(&read("-9223372036854775808"), data, &[], r#""min""#, 130, &[]);
    check(&read("1"), data, &[], "null", 130, &[]);
}

#[test]
fn an_integer_segment_wider_than_64_bits_is_refused() {
    let data = |i: &BigInt| {
        let mut m = BTreeMap::new();
        m.insert(String::from("i"), Value::integer(i.clone()).unwrap_or_else(|e| panic!("{e}")));
        Value::map(m).unwrap_or_else(|e| panic!("{e}"))
    };
    let read = r#"{"var": [["a", {"var": "i"}]]}"#;
    let past = BigInt::from(i64::MAX) + 1;
    let below = BigInt::from(i64::MIN) - 1;
    assert_outcome(&eval_with(read, &data(&past), &[]), &Err(SEGMENT_WIDTH), 194, &[]);
    assert_outcome(&eval_with(read, &data(&below), &[]), &Err(SEGMENT_WIDTH), 194, &[]);
}

#[test]
fn the_first_value_that_is_no_segment_is_refused_whatever_the_walk_met() {
    let wide = "18446744073709551616";
    // the first key is absent, so the walk has stopped before either refusal
    refused(&format!(r#"{{"var": [["x", true, {wide}]]}}"#), "{}", &[], &segment_type(ValueKind::Bool), 155);
    refused(&format!(r#"{{"var": [["x", {wide}, true]]}}"#), "{}", &[], &SEGMENT_WIDTH, 155);
    // the walk has reached a number
    refused(r#"{"var": [["a", null]]}"#, r#"{"a": 5}"#, &[], &segment_type(ValueKind::Null), 130);
    refused(r#"{"var": [[1.5]]}"#, "{}", &[], &segment_type(ValueKind::Rational), 105);
    refused(r#"{"var": [[{"var": "m"}]]}"#, r#"{"m": {}}"#, &[], &segment_type(ValueKind::Map), 169);
    refused(r#"{"var": [[{"var": "m"}]]}"#, r#"{"m": []}"#, &[], &segment_type(ValueKind::Array), 169);
}

#[test]
fn a_10000_segment_path_whose_first_key_is_absent_checks_every_segment() {
    let zeros = vec!["0"; 9999].join(", ");
    let read = r#"{"var": [{"var": "p"}]}"#;
    check(read, &format!(r#"{{"p": ["x", {zeros}]}}"#), &[], "null", 40_144, &[]);
    refused(read, &format!(r#"{{"p": ["x", {zeros}, false]}}"#), &[], &segment_type(ValueKind::Bool), 40_148);
}

#[test]
fn the_empty_computed_path_reads_the_data_or_the_innermost_element() {
    check(r#"{"var": [[]]}"#, r#"{"a": 1}"#, &[], r#"{"a": 1}"#, 80, &[]);
    check(r#"{"map": [[1, 2], {"var": [[]]}]}"#, "{}", &[], "[1, 2]", 324, &[]);
    check(r#"{"reduce": [[1, 2], {"var": [[]]}, 0]}"#, "{}", &[], "2", 314, &[]);
}

#[test]
fn a_computed_paths_first_key_is_found_in_the_frames_as_its_decimal_form() {
    let program = r#"{"map": [{"var": "xs"}, {"var": [[5, 0]]}]}"#;
    check(program, r#"{"xs": [{"5": [9]}]}"#, &[], "[9]", 292, &[]);
    // the data binds "5" too: the element's is read, and the path is noted
    check(program, r#"{"xs": [{"5": [9]}], "5": [1]}"#, &[], "[9]", 292, &["5.0"]);
    // the data's element 0 is null: not a binding, so nothing is noted; any other value is
    let zero = r#"{"map": [{"var": "1"}, {"var": [[0, 0]]}]}"#;
    check(zero, r#"[null, [{"0": [9]}]]"#, &[], "[9]", 292, &[]);
    check(zero, r#"[[1], [{"0": [9]}]]"#, &[], "[9]", 292, &["0.0"]);
    // an element that is not a map binds no key, even one with an element 5: the data is read
    check(program, r#"{"xs": [[0, 0, 0, 0, 0, [7]]], "5": [1]}"#, &[], "[1]", 284, &[]);
}

#[test]
fn a_computed_path_bound_by_two_frames_reads_the_inner_and_is_noted_once() {
    let program = r#"{"map": [{"var": "xs"}, {"map": [{"var": "$current.ys"}, {"var": [["a", 0]]}]}]}"#;
    check(program, r#"{"xs": [{"a": [1], "ys": [{"a": [2]}, {"b": 3}]}]}"#, &[], "[[2, 1]]", 656, &["a.0"]);
}

#[test]
fn reduce_frames_bind_current_and_accumulator_to_computed_paths() {
    check(
        r#"{"reduce": [[1, 2], [{"var": [["current"]]}, {"var": [["accumulator"]]}], 0]}"#,
        "{}",
        &[],
        "[2, [1, 0]]",
        654,
        &[],
    );
    // an integer is never `current` or `accumulator`: the data is read
    check(r#"{"reduce": [[1], {"var": [[0]]}, null]}"#, r#"["d0"]"#, &[], r#""d0""#, 216, &[]);
}

#[test]
fn missing_reads_its_keys_as_written_paths() {
    check(
        r#"{"missing": ["a", "a.b", "a..b", "", "c.0", "c.1", "x"]}"#,
        r#"{"a": {"b": 1, "": {"b": 2}}, "c": [5]}"#,
        &[],
        r#"["c.1", "x"]"#,
        407,
        &[],
    );
    // inside a callback the element's keys are found too, and "" is never missing
    check(
        r#"{"map": [{"var": "xs"}, {"missing": ["k", "", "z", "y"]}]}"#,
        r#"{"xs": [{"k": 1}, {}], "z": 1}"#,
        &[],
        r#"[["y"], ["k", "y"]]"#,
        708,
        &[],
    );
}
