/**
 * The section 6 operations on arguments the machine built: the vectors pass their arguments as data, literals and host
 * bindings (core's values), and only a few build one at run time. Here every `jlvm_v3.json` case that reaches an
 * operation taking a map or an array is run again with each of the operation's arguments rebuilt by the machine (a map
 * merged with itself, an array and each array or map in it rebuilt by `map` and `merge`), so its heads, modes, entries,
 * keys, pairs and proofs are containers built at run time (a merged map holds the tree its updates built, never the
 * one it was decoded with). The outcome (the value, or the whole error) must be the vector's; the gas differs, since
 * rebuilding costs. A case refused `OutOfGas`, `Limit` or `Malformed` is not rebuilt, since rebuilding can reach a
 * limit first; it runs as the vector runs it, and its whole refusal must be the vector's.
 */
import { models } from "@kd5ujc/dilf4s-core";
import { poseidon } from "@kd5ujc/dilf4s-proofs";
import { describe, expect, it } from "vitest";

import { Bindings, evaluate, MAX_GAS_LIMIT, messageOf, parse, parseValue, siteOf, toWire, type Outcome } from "../src/index.js";
import { built, compared, expected as expectedOf, expectErr, expectOk, loadVectors, readBindings, run as runCase, same, shown, type Compared } from "./vectors.js";

type Case = models.jlvmVectors.JlvmCase;

const vectors = loadVectors("jlvm_v3.json", models.jlvmVectors.JlvmVectors);

/** The operations whose arguments are, or hold, maps and arrays. */
const CONTAINERS = ["merkle_verify", "merkle_consistency_verify", "trie_verify", "trie_prefix_verify", "trie_range_verify", "bls_aggregate_verify", "bn254_pairing", "pmt_verify", "poseidon", "ecvrf_verify", "sigma_verify"] as const;

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

const current: Json = { var: "$current" };
const is = (x: Json, kind: string): Json => ({ "==": [{ typeof: [x] }, kind] });

/** `x` rebuilt by the machine when it is a map (merged with itself) or an array (mapped), its elements likewise; else itself. */
function rebuilt(x: Json): Json {
  const element: Json = { if: [is(current, "array"), { merge: [current] }, is(current, "object"), { merge: [current, current] }, current] };
  return { if: [is(x, "object"), { merge: [x, x] }, is(x, "array"), { map: [x, element] }, x] };
}

/** The program with every argument of every container operation rebuilt (tests may recurse: the programs are small). */
function rewrite(x: Json): Json {
  if (Array.isArray(x)) return x.map(rewrite);
  if (x === null || typeof x !== "object") return x;
  const out: Record<string, Json> = {};
  for (const [k, v] of Object.entries(x)) {
    const inner = rewrite(v);
    out[k] = (CONTAINERS as readonly string[]).includes(k) && Array.isArray(inner) ? inner.map(rebuilt) : inner;
  }
  return out;
}

const outcome = compared;

const expected = (c: Case): Compared => expectedOf(c.outcome);

function run(c: Case, program: string): Outcome {
  const p = expectOk(parse(program), `${c.name}: program`);
  const d = expectOk(parseValue(c.data), `${c.name}: data`);
  const pairs = [...expectOk(readBindings(c), `${c.name}: bindings`), ...[...(c.built ?? [])].map(([k, b]) => [k, built(b)] as const)];
  return expectOk(evaluate(p, d, { env: expectOk(Bindings.of(pairs), "env"), gasLimit: MAX_GAS_LIMIT }), "evaluates");
}

describe("section 6 operations on containers the machine built", { timeout: 600_000 }, () => {
  it("give every reaching case's outcome", () => {
    expect(vectors.cases).toHaveLength(3563);
    const skipped = { refusal: 0, scope: 0, longNumber: 0 };
    let checked = 0;
    const failures: string[] = [];
    for (const c of vectors.cases) {
      const o = c.outcome;
      // a case decided by its gas limit, or a limit the rebuilding can reach first, says nothing of rebuilt arguments: it
      // runs as the vector runs it and gives its whole refusal, and is not rebuilt
      if ("error" in o && (o.error.kind === "OutOfGas" || o.error.kind === "Limit" || o.error.kind === "Malformed")) {
        const refusal = compared(runCase(c, vectors.gasLimit));
        if (!same(refusal, expected(c))) failures.push(`${c.name}: want ${shown(expected(c))}, got ${shown(refusal)}`);
        skipped.refusal++;
        continue;
      }
      if (c.gasLimit !== undefined || !CONTAINERS.some((op) => c.program.includes(`"${op}"`))) {
        skipped.scope++;
        continue;
      }
      // JSON.parse reads numbers as doubles: a program with a long integer is not round-tripped here
      if (/\d{16,}/.test(c.program)) {
        skipped.longNumber++;
        continue;
      }
      const original = run(c, c.program);
      expect(outcome(original), `${c.name}: original`).toEqual(expected(c));
      const again = run(c, JSON.stringify(rewrite(JSON.parse(c.program) as Json)));
      if (!same(outcome(again), expected(c))) failures.push(`${c.name}: want ${shown(expected(c))}, got ${shown(outcome(again))}`);
      checked++;
    }
    expect(failures).toEqual([]);
    expect(skipped, "cases not rebuilt: refusals (each compared whole), out of scope, long numbers").toEqual({ refusal: 288, scope: 2806, longNumber: 51 });
    expect(checked, "cases rerun on machine-built arguments").toBe(418);
  });
});

describe("pmt_verify binds the program's depth", () => {
  const fr = (n: bigint): poseidon.Fr => expectOk(poseidon.Fr.of(n), "fr");
  const lit = (x: poseidon.Fr): string => `"0x${x.value.toString(16).padStart(64, "0")}"`;
  const leaf = fr(5n);
  const right = fr(9n);
  const sibling = fr(11n);
  const inner = expectOk(poseidon.compress(leaf, right), "inner node");
  const root = expectOk(poseidon.compress(inner, sibling), "root");

  const evalProgram = (program: string): Outcome => expectOk(evaluate(expectOk(parse(program), "program"), expectOk(parseValue("{}"), "data"), { gasLimit: MAX_GAS_LIMIT }), "evaluates");
  const pmt = (args: string): Outcome => evalProgram(`{"pmt_verify":[${args}]}`);
  const value = (o: Outcome): unknown => (o.result.ok ? o.result.value : o.result.error);
  const refusal = (o: Outcome): unknown => (o.result.ok ? o.result.value : { kind: o.result.error.kind, op: siteOf(o.result.error), cause: "cause" in o.result.error ? o.result.error.cause : undefined });
  const merkleCause = (error: unknown): unknown => ({ kind: "Crypto", op: "pmt_verify", cause: { kind: "PoseidonMerkle", error } });

  it("a path of the given depth verifies, and folds to another root as false", () => {
    expect(value(pmt(`${lit(root)}, ${lit(leaf)}, 0, [${lit(sibling)}, ${lit(right)}], 2`))).toEqual(value(evalProgram("true")));
    expect(value(pmt(`${lit(inner)}, ${lit(leaf)}, 0, [${lit(sibling)}, ${lit(right)}], 2`))).toEqual(value(evalProgram("false")));
  });

  it("a shorter or longer path is DepthMismatch, the inner node as a leaf and the root on an empty path included", () => {
    expect(refusal(pmt(`${lit(root)}, ${lit(leaf)}, 0, [${lit(sibling)}, ${lit(right)}], 1`))).toEqual(merkleCause({ kind: "DepthMismatch", expected: 1, actual: 2n }));
    expect(refusal(pmt(`${lit(root)}, ${lit(leaf)}, 0, [${lit(sibling)}, ${lit(right)}], 3`))).toEqual(merkleCause({ kind: "DepthMismatch", expected: 3, actual: 2n }));
    expect(refusal(pmt(`${lit(root)}, ${lit(inner)}, 0, [${lit(sibling)}], 2`)), "an inner node as a leaf").toEqual(merkleCause({ kind: "DepthMismatch", expected: 2, actual: 1n }));
    expect(refusal(pmt(`${lit(root)}, ${lit(root)}, 0, [], 2`)), "the root as a leaf").toEqual(merkleCause({ kind: "DepthMismatch", expected: 2, actual: 0n }));
    // the count is checked before any sibling is decoded: a non-canonical sibling on a path of the wrong length
    expect(refusal(pmt(`${lit(root)}, ${lit(leaf)}, 0, ["0x${"ff".repeat(32)}"], 2`))).toEqual(merkleCause({ kind: "DepthMismatch", expected: 2, actual: 1n }));
  });

  it("an index outside [0, 2^depth) is Position, about the index, before any sibling is decoded", () => {
    const notBelowR = `"0x${poseidon.FR_MODULUS.toString(16).padStart(64, "0")}"`;
    for (const sibling of [notBelowR, '"x"']) {
      // by sign and magnitude's bit length (conformance.md section 8): -1 has 1 bit, -4 has 3
      for (const [index, negative, positionBits] of [["4", false, 3], ["-1", true, 1], ["-4", true, 3]] as const) {
        const e = expectErr(pmt(`${lit(root)}, ${lit(leaf)}, ${index}, [${sibling}, ${lit(right)}], 2`).result, `index ${index} before ${sibling}`);
        const cause = { kind: "PoseidonMerkle", error: { kind: "Position", negative, positionBits, depth: 2 } } as const;
        expect(e).toStrictEqual({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused", role: { kind: "Index" } }, cause });
      }
    }
    // within [0, 2^depth) the index passes, and the sibling is refused by its own fault
    const text = expectErr(pmt(`${lit(root)}, ${lit(leaf)}, 3, ["x", ${lit(right)}], 2`).result, "a text sibling");
    expect(text).toStrictEqual({ kind: "Type", op: "pmt_verify", reason: { kind: "Expected", expected: ["bytes"], actual: "text", role: { kind: "Sibling", index: 0 } } });
    expect(messageOf(text)).toBe("sibling[0]: expected bytes, got a string");
  });

  it("a depth outside 1..256 is Depth, named by its sign and bit length, before the siblings are counted", () => {
    const depths = [
      ["0", false, 0],
      ["-1", true, 1],
      ["-256", true, 9],
      ["257", false, 9],
      ["18446744073709551616", false, 65],
      ["-18446744073709551616", true, 65],
      [(1n << 100n).toString(), false, 101],
      [(-(1n << 100n)).toString(), true, 101],
    ] as const;
    for (const [d, negative, depthBits] of depths) {
      const out = pmt(`${lit(root)}, ${lit(leaf)}, 0, [${lit(sibling)}], ${d}`);
      const error = { kind: "Depth", negative, depthBits } as const;
      expect(refusal(out), d).toEqual(merkleCause(error));
      // refused about the depth, never the siblings
      expect(expectErr(out.result, d), d).toStrictEqual({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused", role: { kind: "Depth" } }, cause: { kind: "PoseidonMerkle", error } });
    }
  });

  it("a depth that is not an integer is Type, and four arguments are Arity", () => {
    const text = pmt(`${lit(root)}, ${lit(leaf)}, 0, [], "2"`);
    expect(refusal(text)).toEqual({ kind: "Type", op: "pmt_verify", cause: undefined });
    const four = pmt(`${lit(root)}, ${lit(leaf)}, 0, [${lit(sibling)}, ${lit(right)}]`);
    expect(refusal(four)).toEqual({ kind: "Arity", op: "pmt_verify", cause: undefined });
    // the native payloads: the kind the depth must have and the role it is checked in; the count taken and given
    const notInteger = expectErr(text.result, "a text depth");
    expect(notInteger).toStrictEqual({ kind: "Type", op: "pmt_verify", reason: { kind: "Expected", expected: ["int"], actual: "text", role: { kind: "Depth" } } });
    const count = expectErr(four.result, "four arguments");
    expect(count).toStrictEqual({ kind: "Arity", op: "pmt_verify", expected: { kind: "Exactly", count: 5 }, actual: 4 });
  });
});

describe("cheap checks first (conformance.md, decoding order)", () => {
  it("refuses an rfc6962 leaf that is not bytes before the proof is decoded", () => {
    const head = { object: { root: { unhex: `0x${"00".repeat(32)}` }, size: 1 } };
    const p = expectOk(parse(JSON.stringify({ merkle_verify: [head, "a", 1, "rfc6962"] })), "program");
    const o = expectOk(evaluate(p, expectOk(parseValue("null"), "data"), { gasLimit: MAX_GAS_LIMIT }), "evaluates");
    // the native payload: the leaf's kind in its role, never the proof's Merkle Encoding
    const e = expectErr(o.result, "a text rfc6962 leaf");
    expect(e).toStrictEqual({ kind: "Type", op: "merkle_verify", reason: { kind: "Expected", expected: ["bytes"], actual: "text", role: { kind: "Rfc6962Leaf" } } });
    expect(toWire(e)).toStrictEqual(e);
    expect(messageOf(e)).toBe("an rfc6962 leaf: expected bytes, got a string");
  });
});
