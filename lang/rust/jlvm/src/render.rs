//! A program's surface text (`Parser.render`, docs/specs/jlvm.md section 1): exact, so [`crate::parse`] reads it back
//! as the same program. A single-key map expression is written `{"object": ...}`, a literal array or map, a literal
//! path and an array or map default are quoted (`{"literal": ...}`). A literal holding `0x`-hex text (which reads back
//! as bytes) or a rational with no terminating decimal within the JSON bounds has no surface form, and a tree holding
//! one is no program: [`Program`]'s constructor refuses it ([`check`]), so rendering a program never fails.
//!
//! The text is written as the tree is walked, in the reference's order (an operation's arguments, a map's fields and a
//! `let`'s pairs from the first; a path before its default), so the first literal that has no surface form is the one
//! refused. [`check`] takes the same walk and writes nothing. The walk recurses on the expression, whose depth
//! [`Program`]'s bound has limited to [`crate::MAX_DEPTH`]; values are rendered by core's non-recursive renderer.

use alloc::string::String;
use alloc::vec::Vec;

use dilf4s_core::generated::codec_errors::RenderError;
use dilf4s_core::{CanonicalError, Value, json};

use crate::ast::{Expr, Program};
use crate::error::{JlvmError, MalformedReason as M, Raise};
use crate::op::{Op, call_name};
use crate::values::{hex_bytes, map_leaves};

/// The longest rendering of one value, in UTF-8 bytes: core's rendering ceiling, 2^29 - 24
/// (`canonical-max-render-bytes`), the same in every SDK. A program's literals are far lighter (a program's size bounds
/// their weight), so no program reaches it.
pub const MAX_RENDER_BYTES: usize = json::MAX_RENDER_BYTES;

/// The surface text of `program` (`Parser.render`): [`crate::parse`] reads it back as the same program, and rendering
/// that is a fixed point. Every program has one: [`Program`]'s constructor refuses a tree without one ([`check`]).
pub fn render(program: &Program) -> Result<String, JlvmError> {
    let mut out = String::new();
    expr(&mut out, &program.expr)?;
    Ok(out)
}

/// That every literal and default of `e` has a surface form (`Parser.surface`; jlvm.md section 1, "Every program has a
/// surface form"), refusing the first the text writes as [`render`] would refuse it, and writing nothing: a literal or
/// default with no JSON rendering (a non-terminating rational, or a number past the JSON bounds) is `Malformed`
/// `Render`, with core's refusal of its rendering; one holding `0x`-hex text is `Malformed` `HexTextSurface`; a value
/// with both is refused for its rendering. No digit is produced ([`surface`]).
pub(crate) fn check(e: &Expr) -> Result<(), JlvmError> {
    expr(&mut Check, e)
}

/// Where the walk goes: the program's text, or nowhere, each literal only checked to have a surface form. One walk for
/// both, so [`check`] refuses the literal [`render`] would.
trait Sink {
    fn put(&mut self, s: &str);

    /// A name, key or path as a JSON string (`Parser.text`): never searched for hex text, since it never reads back as
    /// bytes.
    fn text(&mut self, s: &str) -> Result<(), JlvmError>;

    /// A value as written: [`literal`] or [`surface`].
    fn value(&mut self, v: &Value) -> Result<(), JlvmError>;
}

impl Sink for String {
    fn put(&mut self, s: &str) {
        self.push_str(s);
    }

    fn text(&mut self, s: &str) -> Result<(), JlvmError> {
        self.push_str(&json::render_within(&Value::text(s), MAX_RENDER_BYTES).map_err(refused)?);
        Ok(())
    }

    fn value(&mut self, v: &Value) -> Result<(), JlvmError> {
        self.push_str(&literal(v)?);
        Ok(())
    }
}

/// The walk that writes nothing ([`check`]). A name, key or path is never refused: its rendering is never past the
/// bound, which a program's size keeps it far under.
struct Check;

impl Sink for Check {
    fn put(&mut self, _: &str) {}

    fn text(&mut self, _: &str) -> Result<(), JlvmError> {
        Ok(())
    }

    fn value(&mut self, v: &Value) -> Result<(), JlvmError> {
        surface(v)
    }
}

fn refused(e: RenderError) -> JlvmError {
    JlvmError::malformed(M::Render(e))
}

/// `{"name":`, a member whose argument the caller writes before closing it.
fn open<S: Sink>(out: &mut S, name: &str) -> Result<(), JlvmError> {
    out.put("{");
    out.text(name)?;
    out.put(":");
    Ok(())
}

/// A value as JSON text that reads back as the same value (`JsonSurface.render`): bytes in `0x`-hex form. Its rendering
/// is bounded by [`MAX_RENDER_BYTES`], refused from the weight when the weight is over it; a non-terminating rational
/// has none; and neither has text in `0x`-hex form, looked for once the rendering is written.
fn literal(v: &Value) -> Result<String, JlvmError> {
    let limit = dilf4s_core::generated::limits::as_u32::CANONICAL_MAX_RENDER_BYTES;
    if v.weight() > u64::from(limit) {
        return Err(refused(RenderError::TooLarge { limit }));
    }
    let surface = map_leaves(v.clone(), &|x| match x {
        Value::Bytes(b) => {
            let mut s = String::from("0x");
            s.push_str(&dilf4s_core::hex::encode(&b));
            Value::text(s)
        }
        other => other,
    })
    .map_err(|cause| refused(RenderError::Canonical { cause }))?;
    let rendered = json::render_within(&surface, MAX_RENDER_BYTES).map_err(refused)?;
    if has_hex_text(v) {
        return Err(JlvmError::malformed(M::HexTextSurface));
    }
    Ok(rendered)
}

/// That `v` has a surface form, refused as [`literal`] refuses it, without writing it (`JsonSurface.check`): its
/// weight against the rendering bound, then each number in the order its rendering writes them (a map's values in
/// code-point order of their keys), refused as core's rendering refuses the first with no decimal within the JSON
/// bounds ([`json::has_decimal`], which writes no digit), then its text for the `0x`-hex form. Linear in its weight; a
/// rendering past the bound for its length alone, which a program's size bound keeps every literal far under, is not
/// looked for.
fn surface(v: &Value) -> Result<(), JlvmError> {
    let limit = dilf4s_core::generated::limits::as_u32::CANONICAL_MAX_RENDER_BYTES;
    if v.weight() > u64::from(limit) {
        return Err(refused(RenderError::TooLarge { limit }));
    }
    let mut todo: Vec<&Value> = alloc::vec![v];
    while let Some(x) = todo.pop() {
        match x {
            Value::Rational(r) => json::has_decimal(r).map_err(|what| {
                refused(RenderError::Canonical { cause: CanonicalError::NotJsonRepresentable { what } })
            })?,
            Value::Array(a) => todo.extend(a.items().iter().rev()),
            Value::Map(m) => todo.extend(m.code_point_entries().into_iter().rev().map(|(_, x)| x)),
            _ => {}
        }
    }
    if has_hex_text(v) {
        return Err(JlvmError::malformed(M::HexTextSurface));
    }
    Ok(())
}

/// Whether a text value in `v` (a map's values included, never its keys) has the `0x`-hex form. An explicit stack.
fn has_hex_text(v: &Value) -> bool {
    let mut todo: Vec<&Value> = alloc::vec![v];
    while let Some(x) = todo.pop() {
        match x {
            Value::Text(s) if hex_bytes(s).is_some() => return true,
            Value::Array(a) => todo.extend(a.items()),
            Value::Map(m) => todo.extend(m.values()),
            _ => {}
        }
    }
    false
}

/// `{"literal": v}`.
fn quoted<S: Sink>(out: &mut S, v: &Value) -> Result<(), JlvmError> {
    open(out, "literal")?;
    out.value(v)?;
    out.put("}");
    Ok(())
}

/// A default as written: an array or map is quoted, anything else plain.
fn default<S: Sink>(out: &mut S, d: &Value) -> Result<(), JlvmError> {
    match d {
        Value::Array(_) | Value::Map(_) => quoted(out, d),
        other => out.value(other),
    }
}

/// Items between `[` and `]`, each written by `write`.
fn items<S: Sink, T>(
    out: &mut S,
    xs: impl IntoIterator<Item = T>,
    mut write: impl FnMut(&mut S, T) -> Result<(), JlvmError>,
) -> Result<(), JlvmError> {
    out.put("[");
    for (i, x) in xs.into_iter().enumerate() {
        if i > 0 {
            out.put(",");
        }
        write(out, x)?;
    }
    out.put("]");
    Ok(())
}

/// Recursion is bounded by [`crate::MAX_DEPTH`], which [`Program`] has checked.
fn expr<S: Sink>(out: &mut S, e: &Expr) -> Result<(), JlvmError> {
    match e {
        Expr::Lit(v @ (Value::Array(_) | Value::Map(_))) => quoted(out, v),
        Expr::Lit(v) => out.value(v),
        Expr::Var(r, d) => {
            open(out, "var")?;
            match d {
                None => out.text(&r.render())?,
                Some(d) => {
                    out.put("[");
                    out.text(&r.render())?;
                    out.put(",");
                    default(out, d)?;
                    out.put("]");
                }
            }
            out.put("}");
            Ok(())
        }
        Expr::VarAt(path, d) => {
            // a literal path is quoted, or it would read as a static one; an object path with no default is written
            // bare, so a computed path adds one JSON level, as in the canonical form; a bare array would read as
            // [path, default]
            let bare = d.is_none() && !matches!(**path, Expr::Arr(_));
            open(out, "var")?;
            if !bare {
                out.put("[");
            }
            match &**path {
                Expr::Lit(v) => quoted(out, v)?,
                other => expr(out, other)?,
            }
            if let Some(d) = d {
                out.put(",");
                default(out, d)?;
            }
            if !bare {
                out.put("]");
            }
            out.put("}");
            Ok(())
        }
        Expr::Apply(Op::Let, args) if matches!(args.as_slice(), [Expr::Arr(_), _]) => {
            let (pairs, body) = match args.as_slice() {
                [Expr::Arr(pairs), body] => (pairs.as_slice(), body),
                _ => (&[][..], e),
            };
            open(out, Op::Let.wire())?;
            out.put("[");
            // binding names are written plainly: the parser reads them back as names, whatever they spell
            items(out, pairs, |out, pair| match pair {
                Expr::Arr(nx) if matches!(nx.as_slice(), [Expr::Lit(Value::Text(_)), _]) => items(out, nx, expr),
                other => expr(out, other),
            })?;
            out.put(",");
            expr(out, body)?;
            out.put("]}");
            Ok(())
        }
        Expr::Apply(op, args) => {
            open(out, op.wire())?;
            items(out, args, expr)?;
            out.put("}");
            Ok(())
        }
        Expr::Spread(op, arg) => {
            open(out, op.wire())?;
            expr(out, arg)?;
            out.put("}");
            Ok(())
        }
        Expr::Arr(xs) => items(out, xs.iter().enumerate(), |out, (i, x)| match x {
            // a leading text naming a call is quoted: unquoted, the array would not parse
            Expr::Lit(t @ Value::Text(s)) if i == 0 && call_name(s) => quoted(out, t),
            other => expr(out, other),
        }),
        Expr::Obj(fields) => match fields.as_slice() {
            [(k, x)] if !k.starts_with('_') => {
                open(out, "object")?;
                open(out, k)?;
                expr(out, x)?;
                out.put("}}");
                Ok(())
            }
            fs => {
                out.put("{");
                for (i, (k, x)) in fs.iter().enumerate() {
                    if i > 0 {
                        out.put(",");
                    }
                    out.text(k)?;
                    out.put(":");
                    expr(out, x)?;
                }
                out.put("}");
                Ok(())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test values are built from constants")]

    use alloc::string::String;
    use alloc::vec;

    use dilf4s_core::{BigInt, Value};

    use super::{literal, surface};

    /// The check refuses what rendering refuses, with the same reason, and nothing else: numbers at and past the
    /// digit and scale bounds, `0x`-hex text, and values with several faults, whose first number is the one the
    /// rendering writes first (a map's values in code-point order of their keys, which is not their canonical order).
    #[test]
    fn a_value_is_checked_as_its_rendering_refuses_it() {
        let number = |n: BigInt, d: BigInt| Value::number(&n, &d).unwrap();
        let one = BigInt::from(1u8);
        let third = number(one.clone(), BigInt::from(3u8));
        let past_scale = number(one.clone(), one.clone() << 10_001u32);
        let at_scale = number(one.clone(), one.clone() << 10_000u32);
        let ten_to = |k: u32| num_traits::pow(BigInt::from(10u8), usize::try_from(k).unwrap());
        // 10,000 significant digits, then 10,001: 5 10^9998 + 1/2, then 10^9999 + 1/2
        let at_digits = number(ten_to(9_999) + 1u8, BigInt::from(2u8));
        let past_digits = number(BigInt::from(2u8) * ten_to(9_999) + 1u8, BigInt::from(2u8));
        let hex_text = Value::text("0xab");
        let map = |entries: [(&str, Value); 2]| Value::map(entries.map(|(k, v)| (String::from(k), v))).unwrap();
        let values = [
            third.clone(),
            past_scale.clone(),
            at_scale,
            at_digits,
            past_digits,
            hex_text.clone(),
            Value::text("0xAB"),
            Value::text("0xabc"),
            Value::bytes(vec![0xab]),
            Value::int(7),
            Value::number(&(one.clone() << 33_218u32), &one).unwrap(),
            Value::array(vec![hex_text.clone(), third.clone()]).unwrap(),
            Value::array(vec![Value::array(vec![past_scale.clone()]).unwrap(), third.clone()]).unwrap(),
            map([("b", past_scale.clone()), ("aa", third.clone())]),
            map([("b", third), ("aa", past_scale)]),
            map([("0xab", Value::int(1)), ("k", hex_text)]),
        ];
        let refused = values.iter().filter(|v| literal(v).is_err()).count();
        for v in &values {
            assert_eq!(surface(v), literal(v).map(|_| ()), "{v:?}");
        }
        assert_eq!(refused, 9, "the values refused");
    }
}
