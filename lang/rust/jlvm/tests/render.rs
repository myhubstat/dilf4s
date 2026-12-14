//! Rendering is exact (`Parser.render`, jlvm.md section 1): parsing a program's rendered text gives the same program,
//! for every program of the conformance vectors, and rendering that is a fixed point; what has no surface form is
//! refused, by its typed reason. As the TypeScript SDK's `render.test.ts` runs it.

#![allow(clippy::panic, clippy::unwrap_used, reason = "tests fail by panicking")]

extern crate alloc;

#[path = "common/programs.rs"]
mod programs;

use std::path::PathBuf;

use dilf4s_core::codec::Model;
use dilf4s_core::error::NotJson;
use dilf4s_core::generated::codec_errors::RenderError;
use dilf4s_core::generated::jlvm::{JlvmArray, JlvmExpr, JlvmLit, JlvmProgram, JlvmVarAt};
use dilf4s_core::generated::jlvm_errors::{JlvmMalformedReason, JlvmMalformedReasonKind};
use dilf4s_core::generated::jlvm_vectors::JlvmVectors;
use dilf4s_core::{BigInt, CanonicalError, json};
use dilf4s_jlvm::{JlvmError, JlvmErrorView, MalformedReason, Program, Value, from_canonical, parse, render};

fn load() -> JlvmVectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../shared/vectors/jlvm_v3.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let value = json::parse(&text).unwrap_or_else(|e| panic!("jlvm_v3.json is not canonical JSON: {e}"));
    JlvmVectors::from_value(&value).unwrap_or_else(|e| panic!("jlvm_v3.json does not fit its schema: {e}"))
}

/// Every program of the vectors that parses (the refused ones exactly `jlvm_parse_refusals_v3.tsv`'s, and each alias
/// row's two texts): its rendering parses back to the same program, with the same canonical encoding, and rendering
/// that program gives the same text.
#[test]
fn every_vector_program_reads_back_from_its_rendering() {
    let programs = programs::read(&load(), |text| parse(text).map_err(|e| e.kind()));
    let mut rendered = 0usize;
    for program in &programs {
        let surface = render(program).unwrap_or_else(|e| panic!("{program:?}: {e}"));
        let back = parse(&surface).unwrap_or_else(|e| panic!("{surface:.80}: {e}"));
        assert_eq!(&back, program, "{surface:.80}: reads back as the same program");
        assert_eq!(back.encode().unwrap(), program.encode().unwrap(), "{surface:.80}: the same encoding");
        assert_eq!(render(&back).unwrap(), surface, "rendering is a fixed point");
        rendered += 1;
    }
    assert_eq!(rendered, 3494, "programs rendered, aliases included");
}

#[test]
fn single_key_maps_are_objects_data_headed_by_a_call_is_quoted_and_bytes_are_hex_text() {
    let cases = [
        (r#"{"object": {"if": 1}}"#, r#"{"object":{"if":1}}"#),
        (r#"{"_result": 1}"#, r#"{"_result":1}"#),
        (r#"[{"literal": "+"}, 1]"#, r#"[{"literal":"+"},1]"#),
        (r#"{"literal": [1, {"a": 2}]}"#, r#"{"literal":[1,{"a":2}]}"#),
        (r#""0x00ff""#, r#""0x00ff""#),
        (r#"{"var": ["a", {"literal": {"k": 1}}]}"#, r#"{"var":["a",{"literal":{"k":1}}]}"#),
        (r#"{"var": {"cat": ["a", "b"]}}"#, r#"{"var":{"cat":["a","b"]}}"#),
        (r#"{"var": [["a.b", 0]]}"#, r#"{"var":[["a.b",0]]}"#),
        (r#"{"+": {"var": "xs"}}"#, r#"{"+":{"var":"xs"}}"#),
        (r#"{"let": [{"b": 1, "a": 2}, {"var": "$a"}]}"#, r#"{"let":[{"a":2,"b":1},{"var":"$a"}]}"#),
        (r#"{"size": ["x"]}"#, r#"{"length":["x"]}"#),
        (r#"{"var": {"literal": null}}"#, r#"{"var":{"literal":null}}"#),
        (r#"{"var": [{"literal": null}, 1]}"#, r#"{"var":[{"literal":null},1]}"#),
        (r#"{"var": [{"literal": "a.b"}, 1]}"#, r#"{"var":[{"literal":"a.b"},1]}"#),
        (r#"{"let": [[["if", 1]], {"var": "$if"}]}"#, r#"{"let":[[["if",1]],{"var":"$if"}]}"#),
        (r#"{"var": [{"literal": [1, 2]}]}"#, r#"{"var":{"literal":[1,2]}}"#),
        (r#"{"merge": []}"#, r#"{"merge":[]}"#),
    ];
    for (text, surface) in cases {
        let program = parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(render(&program).unwrap_or_else(|e| panic!("{text}: {e}")), surface, "{text}");
        assert_eq!(parse(surface).unwrap(), program, "{surface} reads back");
    }
}

fn program_of(expr: JlvmExpr) -> Program {
    from_canonical(&JlvmProgram { expr }.to_value().unwrap()).unwrap()
}

fn lit(v: Value) -> JlvmExpr {
    JlvmExpr::JlvmLit(JlvmLit { lit: v })
}

fn malformed(reason: &JlvmError) -> MalformedReason {
    match reason {
        JlvmError::Malformed(reason) => reason.clone(),
        other => panic!("not Malformed: {other:?}"),
    }
}

/// A tree whose literal has no surface form is no program (jlvm.md section 1, "Every program has a surface form"):
/// reading it is refused by the typed reason rendering it would give. `0x`-hex text is `HexTextSurface`; a
/// non-terminating rational, and one past the JSON bounds, `Render` with core's own refusal of its rendering; and a
/// value with both is refused for its rendering, which comes first. Of a path and its default, the path is rendered
/// first, as the reference writes them.
#[test]
fn a_literal_with_no_surface_form_is_refused_by_its_reason() {
    let hex_text = Value::text("0xab");
    let third = Value::number(&BigInt::from(1), &BigInt::from(3)).unwrap();
    let unrendered = RenderError::Canonical {
        cause: CanonicalError::NotJsonRepresentable { what: NotJson::NonTerminatingRational },
    };
    assert_eq!(json::render_within(&third, usize::MAX), Err(unrendered.clone()), "core cannot render 1/3");
    // 10,001 decimal places: one past the scale JSON reads
    let fine = Value::number(&BigInt::from(1), &(BigInt::from(1) << 10_001u32)).unwrap();
    let over_long =
        RenderError::Canonical { cause: CanonicalError::NotJsonRepresentable { what: NotJson::OverLongNumber } };

    let refusal = |expr| malformed(&from_canonical(&JlvmProgram { expr }.to_value().unwrap()).unwrap_err());
    assert_eq!(refusal(lit(hex_text.clone())), MalformedReason::HexTextSurface, "0x text");
    assert_eq!(refusal(lit(third.clone())), MalformedReason::Render(unrendered.clone()), "1/3");
    assert_eq!(refusal(lit(fine)), MalformedReason::Render(over_long), "1/2^10001");
    let both = Value::array(vec![hex_text.clone(), third.clone()]).unwrap();
    assert_eq!(refusal(lit(both)), MalformedReason::Render(unrendered.clone()), "both: the rendering first");
    // hex text in a map's value is refused; in a key, never
    let valued = Value::map([(String::from("k"), hex_text.clone())]).unwrap();
    assert_eq!(refusal(lit(valued)), MalformedReason::HexTextSurface, "a map value of 0x text");
    let keyed = program_of(lit(Value::map([(String::from("0xab"), Value::int(1))]).unwrap()));
    assert_eq!(render(&keyed).unwrap(), r#"{"literal":{"0xab":1}}"#, "a 0x key is text");
    // a computed path's literal is rendered before its default
    let var_at = |path: Value, default: Value| {
        JlvmExpr::JlvmVarAt(JlvmVarAt { path: Box::new(lit(path)), default: Some(default) })
    };
    assert_eq!(refusal(var_at(hex_text.clone(), third.clone())), MalformedReason::HexTextSurface, "the path first");
    assert_eq!(
        refusal(var_at(third.clone(), hex_text.clone())),
        MalformedReason::Render(unrendered.clone()),
        "the path first"
    );
    // and an expression's: a program's literals are rendered, and refused, in its order
    let computed = |path: Value, default: Value| {
        let path = JlvmExpr::JlvmArray(JlvmArray { arr: vec![lit(path)] });
        JlvmExpr::JlvmVarAt(JlvmVarAt { path: Box::new(path), default: Some(default) })
    };
    assert_eq!(
        refusal(computed(hex_text.clone(), third.clone())),
        MalformedReason::HexTextSurface,
        "an expression path first"
    );
    assert_eq!(refusal(computed(third, hex_text)), MalformedReason::Render(unrendered), "an expression path first");

    // the wire view names the reasons, with core's refusal as the cause
    let view = JlvmError::Malformed(MalformedReason::HexTextSurface).view();
    assert_eq!(view, JlvmErrorView::Malformed { reason: JlvmMalformedReason::HexTextSurface });
    let JlvmErrorView::Malformed { reason } =
        JlvmError::Malformed(MalformedReason::Render(RenderError::TooLarge { limit: 7 })).view()
    else {
        panic!("Malformed")
    };
    assert_eq!(reason.kind(), JlvmMalformedReasonKind::Render);
    assert_eq!(reason, JlvmMalformedReason::Render { cause: RenderError::TooLarge { limit: 7 } });
}
