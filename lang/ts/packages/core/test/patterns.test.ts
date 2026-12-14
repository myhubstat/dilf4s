import { describe, expect, test } from "vitest";

import { codec, DomainTag, models, Preview, Value } from "../src/index.js";
import { expectOk } from "./vectors.js";

const PATTERNS = ["([0-9a-f]{2})*", "0x([0-9a-f]{2})*", "0|[1-9][0-9]*", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*"] as const satisfies readonly codec.TextPattern[];

// the references: each grammar as a regular expression, whole, read only on short text here
const reference = (p: codec.TextPattern): RegExp => new RegExp(`^(?:${p})$`);
const DOMAIN_TAG = /^[a-z0-9]+(\/[a-z0-9][a-z0-9._-]*)*\/v[0-9]+$/;

/** Every text of at most `n` characters over `alphabet`. */
function texts(alphabet: string, n: number): string[] {
  const out: string[] = [""];
  let layer: string[] = [""];
  for (let i = 0; i < n; i++) {
    layer = layer.flatMap((s) => Array.from(alphabet, (c) => s + c));
    for (const s of layer) out.push(s);
  }
  return out;
}

// every class the grammars name, their separators, and characters outside them: upper case, a line end, non-ASCII, a
// lone surrogate
const ODD = ["é", "\n", "\ud800", "A", " "];

/** A million and one characters: `a`, then 500,000 times `/a`; then the same past V8's backtracking stack. */
const many = "a" + "/a".repeat(500_000);
const past = "a" + "/a".repeat(4_000_000);

describe("the profile patterns read text in one pass", { timeout: 120_000 }, () => {
  test("each validator accepts exactly its grammar's language on every short text over its alphabet", () => {
    const all = [...texts("0x1fga/._-", 4), ...ODD.flatMap((c) => ["a" + c, c + "a", "0x" + c, "a/" + c, c])];
    for (const p of PATTERNS) {
      const re = reference(p);
      const disagreements = all.filter((s) => codec.matches(p, s) !== re.test(s));
      expect(disagreements, p).toEqual([]);
    }
  });

  test("a state key of a million characters, and of eight million, is matched without a RangeError", () => {
    const p = "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*";
    expect(codec.matches(p, many), "well formed").toBe(true);
    expect(codec.matches(p, many.slice(0, -1) + "A"), "its last character outside the grammar").toBe(false);
    expect(codec.matches(p, many + "/"), "an empty last segment").toBe(false);
    expect(codec.matches(p, past), "eight million, well formed").toBe(true);
    expect(codec.matches(p, past.slice(0, -1) + "A"), "eight million, its last character outside the grammar").toBe(false);
  });

  test("the pattern's own codec refuses an eight-million-character key that breaks it, whole", () => {
    const p = "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*";
    const bad = past.slice(0, -1) + "A";
    const matching = codec.matching(p);
    expect(matching.encode(bad)).toEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "PatternMismatch", pattern: p, actual: Preview.of(bad) } } });
    expect(matching.decode(expectOk(Value.text(bad), "text"))).toEqual({ ok: false, error: { path: [], reason: { kind: "PatternMismatch", pattern: p, actual: Preview.of(bad) } } });
  });

  test("the schema's state key refuses an over-long key by its size, before its pattern reads it", () => {
    const { StateKey } = models.versionedTrie;
    for (const key of [many, many.slice(0, -1) + "A", past]) {
      const bySize = { kind: "TextLength", actual: key.length, lower: 1, upper: 256 } as const;
      expect(StateKey.encode(key), `${String(key.length)} characters`).toEqual({ ok: false, error: { kind: "TypeMismatch", reason: bySize } });
      expect(StateKey.decode(expectOk(Value.text(key), "text")), `${String(key.length)} characters`).toEqual({ ok: false, error: { path: [], reason: bySize } });
    }
  });
});

describe("the domain tag grammar is read in one pass", { timeout: 120_000 }, () => {
  test("DomainTag.of accepts exactly the grammar's language on every short text over its alphabet", () => {
    const all = [...texts("a0v1/._-", 6), ...ODD.flatMap((c) => ["a/v1" + c, c + "/v1", "a/" + c + "/v1", "a/v" + c])];
    expect(all.filter((s) => DomainTag.of(s).ok !== DOMAIN_TAG.test(s))).toEqual([]);
  });

  test("a tag of four million segments is read without a RangeError", () => {
    const tag = "dilf4s" + "/seg".repeat(4_000_000);
    expect(DomainTag.of(tag + "/v1").ok, "with its version").toBe(true);
    expect(DomainTag.of(tag + "/v"), "without its version's number").toEqual({ ok: false, error: { kind: "InvalidDomainTag", tag: Preview.of(tag + "/v") } });
  });
});
