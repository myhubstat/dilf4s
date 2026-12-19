// Groth16 and SP1's wrapper (zk.md section 2) against zk_v3.json, as the Rust SDK's zk tests run them: every sp1Groth16
// and groth16 row gives the row's verdict or whole refusal. Then what the rows leave implicit: the key's checks, the
// general verifier on the rows' own proofs, the reference's refusal order where two refusals meet, and what is not of
// its type.
import { runInNewContext } from "node:vm";

import { json, models, Preview, type Result, type TypeMismatch } from "@kd5ujc/dilf4s-core";
import { bn254 } from "@noble/curves/bn254.js";
import { describe, expect, it } from "vitest";

import { zk } from "../src/index.js";
import { bytes, expectOk, loadVectors, refusedArg } from "./vectors.js";

const { groth16 } = zk;
const { sp1 } = groth16;

const vectors = loadVectors("zk_v3.json", models.zkVectors.ZkVectors);
const rows = vectors.sp1Groth16;

type Got = { ok: true; value: undefined } | { ok: false; error: { kind: string } };
/** A refusal's kind, or `verified`: for what is not of its type (a `TypeMismatch`, whose reason is core's) and for verdicts. */
const outcome = (r: Got): string => (r.ok ? "verified" : r.error.kind);
/** A call's outcome as a vector row holds it: `verified`, or the whole refusal. */
const rowOutcome = (r: Result<unknown, zk.groth16.Groth16Error | TypeMismatch>): models.zkVectors.ZkGroth16Result | { readonly error: unknown } =>
  r.ok ? "verified" : { error: r.error };
/** The whole refusal, which names the check that refused, so a test can pin their order. */
const refusalOf = (r: Result<unknown, zk.groth16.Groth16Error | TypeMismatch>): zk.groth16.Groth16Error | TypeMismatch | undefined => (r.ok ? undefined : r.error);
const malformed = (reason: models.cryptoErrors.Groth16MalformedReason): zk.groth16.Groth16Error => ({ kind: "Malformed", reason });
const invalidProof = (reason: models.cryptoErrors.Groth16InvalidReason): zk.groth16.Groth16Error => ({ kind: "InvalidProof", reason });
const width = (subject: models.cryptoErrors.Groth16Subject, expected: number, actual: number, index?: number) =>
  malformed(index === undefined ? { kind: "Width", subject, expected: BigInt(expected), actual: BigInt(actual) } : { kind: "Width", subject, index, expected: BigInt(expected), actual: BigInt(actual) });
const inputCount = (expected: number, actual: number) => malformed({ kind: "InputCount", expected, actual });
const notInField = (index: number) => invalidProof({ kind: "InputNotInField", index });
const curve = (reason: models.cryptoErrors.ZkMalformedReason) => malformed({ kind: "Curve", reason });
const curvePoint = (reason: models.cryptoErrors.ZkPointReason) => invalidProof({ kind: "Curve", reason });
/** A row's refusal kind, or `verified`. */
const rowKind = (r: models.zkVectors.ZkGroth16Result): string => (typeof r === "string" ? r : r.error.kind);
/** A `groth16` row's input as the verifier takes it: the schema's `zk-word` is 64 hex digits, a 32-byte word. */
const inputWord = (x: models.zkVectors.ZkWord): bigint => BigInt(`0x${x}`);

const P = bn254.fields.Fp.ORDER;
const R = bn254.fields.Fr.ORDER;
const be32 = (n: bigint): string => n.toString(16).padStart(64, "0");
const G1 = bytes(be32(1n) + be32(2n));
const q = bn254.G2.Point.BASE.toAffine();
const G2 = bytes(be32(q.x.c1) + be32(q.x.c0) + be32(q.y.c1) + be32(q.y.c0));
const ZERO64 = new Uint8Array(64);
const ZERO128 = new Uint8Array(128);

const vk = expectOk(sp1.verifyingKey(), "SP1's verifying key");
const [premium] = rows;
if (premium === undefined) throw new Error("zk_v3.json has sp1Groth16 rows");

/** A row's proof (its last 256 bytes) and the public inputs SP1 derives for it. */
function general(row: models.zkVectors.ZkSp1Groth16): { proof: Uint8Array; inputs: bigint[] } {
  const framed = bytes(row.proofBytes);
  const word = (i: number): bigint => BigInt(`0x${row.proofBytes.slice(8 + 64 * i, 8 + 64 * (i + 1))}`);
  const digest = expectOk(sp1.hashPublicValues(bytes(row.publicValues)), "the public values' digest");
  return { proof: framed.subarray(100), inputs: [BigInt(`0x${row.programVKey}`), digest, word(0), word(1), word(2)] };
}

/** `b` with `bytes` written at `at`. */
function patched(b: Uint8Array, at: number, with_: Uint8Array): Uint8Array {
  const out = new Uint8Array(b);
  out.set(with_, at);
  return out;
}

describe("zk_v3.json sp1Groth16", { timeout: 120_000 }, () => {
  it("every row, under a key built once", () => {
    expect(rows).toHaveLength(31);
    expect(vk.publicInputs).toBe(5);
    for (const c of rows) expect(rowOutcome(sp1.verifyWith(vk, bytes(c.programVKey), bytes(c.publicValues), bytes(c.proofBytes))), c.name).toEqual(c.result);
  });

  it("sp1.verify builds its own key", () => {
    expect(sp1.verify(bytes(premium.programVKey), bytes(premium.publicValues), bytes(premium.proofBytes))).toEqual({ ok: true, value: undefined });
  });

  it("every Groth16Error kind has a row, and a row verifies", () => {
    const shape = models.cryptoErrors.Groth16ErrorKind.shape;
    const kinds = shape.kind === "union" ? shape.texts : [];
    expect(kinds).toEqual(["Malformed", "InvalidProof", "PairingCheckFailed", "Rejected"]);
    for (const k of kinds) expect(rows.some((c) => rowKind(c.result) === k), `a row with ${k}`).toBe(true);
    expect(rows.some((c) => c.result === "verified")).toBe(true);
  });

  it("the public values' digest is below 2^253, and its constants are SP1's", () => {
    const h = expectOk(sp1.hashPublicValues(new TextEncoder().encode("any public values")), "a digest");
    expect(h < 1n << 253n).toBe(true);
    expect(sp1.SELECTOR).toBe(0x4388a21c);
    expect(sp1.PROOF_BYTES).toBe(356);
    expect(sp1.VK_ROOT).toBe(0x002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352n);
    expect(premium.proofBytes.slice(0, 8)).toBe(sp1.SELECTOR.toString(16));
  });
});

describe("zk_v3.json groth16", { timeout: 120_000 }, () => {
  it("every row: the key built from its points, then the proof verified for the row's inputs", () => {
    expect(vectors.groth16).toHaveLength(17);
    for (const c of vectors.groth16) {
      const key = groth16.VerifyingKey.of(bytes(c.key.alpha), bytes(c.key.beta), bytes(c.key.gamma), bytes(c.key.delta), c.key.ic.map((p) => bytes(p)));
      const got = key.ok ? groth16.verify(key.value, bytes(c.proof), c.inputs.map(inputWord)) : key;
      expect(rowOutcome(got), c.name).toEqual(c.result);
    }
  });

  it("an input of any width but 32 bytes does not fit the schema: refused at its path, by its length, before it is read", () => {
    const { ZkGroth16 } = models.zkVectors;
    const [row] = vectors.groth16;
    if (row === undefined) throw new Error("zk_v3.json has groth16 rows");
    const text = expectOk(json.renderWithin(expectOk(ZkGroth16.encode(row), "the row"), json.MAX_RENDER_BYTES), "renders");
    const first = `"inputs":["${row.inputs[0] ?? ""}"`;
    expect(text).toContain(first);
    for (const digits of [2, 62, 66]) {
      const changed = expectOk(json.parse(text.replace(first, `"inputs":["${"0".repeat(digits)}"`)), "canonical JSON");
      expect(ZkGroth16.decode(changed), `${String(digits)} hex digits`).toEqual({
        ok: false,
        error: { path: [{ kind: "Key", key: Preview.of("inputs") }, { kind: "Index", index: 0 }], reason: { kind: "TextLength", actual: digits, lower: 64, upper: 64 } },
      });
    }
    expect(ZkGroth16.decode(expectOk(json.parse(text), "canonical JSON"))).toEqual({ ok: true, value: row });
  });
});

describe("groth16.verify", { timeout: 120_000 }, () => {
  it("verifies each row's proof for SP1's public inputs, and refuses as the SP1 rows do", () => {
    for (const c of rows.filter((r) => ["verified", "PairingCheckFailed", "InvalidProof"].includes(rowKind(r.result)))) {
      if (bytes(c.programVKey).length !== 32 || bytes(c.proofBytes).length !== 356) continue;
      const { proof, inputs } = general(c);
      expect(rowOutcome(groth16.verify(vk, proof, inputs)), c.name).toEqual(c.result);
    }
  });

  it("each input must be in [0, r), and there must be one per IC point after IC_0", () => {
    const { proof, inputs } = general(premium);
    const [x0, x1, x2, x3] = inputs as [bigint, bigint, bigint, bigint, bigint];
    expect(refusalOf(groth16.verify(vk, proof, [R, x1, x2, x3, 0n]))).toEqual(notInField(0));
    expect(refusalOf(groth16.verify(vk, proof, [-1n, x1, x2, x3, 0n]))).toEqual(notInField(0));
    expect(refusalOf(groth16.verify(vk, proof, [x0, x1, x2, x3, R]))).toEqual(notInField(4));
    expect(refusalOf(groth16.verify(vk, proof, [x0, x1, x2, x3]))).toEqual(inputCount(5, 4));
    expect(refusalOf(groth16.verify(vk, proof, [...inputs, 0n]))).toEqual(inputCount(5, 6));
    // the count is refused from the length, before any input is read
    const reads: PropertyKey[] = [];
    const counting = new Proxy([1n, 2n, 3n], { get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r) as unknown) });
    expect(refusalOf(groth16.verify(vk, proof, counting))).toEqual(inputCount(5, 3));
    expect(reads).toEqual(["length"]);
  });

  it("refuses in the reference's order where two refusals meet", () => {
    const { proof, inputs } = general(premium);
    const offCurve = patched(proof, 32, bytes(be32(3n)));
    const bNonCanonical = patched(proof, 64, bytes(be32(P)));
    const cNonCanonical = patched(proof, 192, bytes(be32(P)));
    const aAtP = patched(proof, 0, bytes(be32(P)));
    // the proof's width, then the identities, then A's coordinates, all before the inputs
    const aIdentity = invalidProof({ kind: "Identity", point: "a" });
    expect(refusalOf(groth16.verify(vk, proof.subarray(1), [1n]))).toEqual(width("proof", 256, 255));
    expect(refusalOf(groth16.verify(vk, patched(proof, 0, ZERO64), [R]))).toEqual(aIdentity);
    expect(refusalOf(groth16.verify(vk, patched(patched(proof, 0, ZERO64), 64, bytes(be32(P))), inputs))).toEqual(aIdentity);
    expect(refusalOf(groth16.verify(vk, aAtP, [1n]))).toEqual(malformed({ kind: "NonCanonical", coordinate: "aX" }));
    expect(refusalOf(groth16.verify(vk, patched(proof, 32, bytes(be32(P))), [1n]))).toEqual(malformed({ kind: "NonCanonical", coordinate: "aY" }));
    // the inputs before any point is decoded: an input not in Fr before a malformed B
    expect(refusalOf(groth16.verify(vk, bNonCanonical, [R, ...inputs.slice(1)]))).toEqual(notInField(0));
    // -A, then B, then C: A off the curve before a malformed B, a malformed B before a malformed C
    expect(refusalOf(groth16.verify(vk, patched(offCurve, 64, bytes(be32(P))), inputs))).toEqual(curvePoint({ kind: "NotOnCurve", group: "g1" }));
    expect(refusalOf(groth16.verify(vk, bNonCanonical, inputs))).toEqual(curve({ kind: "NonCanonical", coordinate: "g2XImag" }));
    expect(refusalOf(groth16.verify(vk, patched(bNonCanonical, 192, bytes(be32(P))), inputs))).toEqual(curve({ kind: "NonCanonical", coordinate: "g2XImag" }));
    expect(refusalOf(groth16.verify(vk, cNonCanonical, inputs))).toEqual(curve({ kind: "NonCanonical", coordinate: "g1X" }));
  });

  it("a proof is bytes, a key one this module built, the inputs an array of bigints: else a TypeMismatch", () => {
    const { proof, inputs } = general(premium);
    const forged = Reflect.construct(groth16.VerifyingKey, [Symbol("not the token"), {}]) as zk.groth16.VerifyingKey;
    expect(forged.publicInputs).toBe(0);
    expect(groth16.verify(forged, proof, [])).toStrictEqual(refusedArg("groth16VerifyingKey", 0));
    expect(groth16.verify({ publicInputs: 5 } as never, proof, inputs)).toStrictEqual(refusedArg("groth16VerifyingKey", 0));
    expect(groth16.verify(vk, "00" as never, inputs)).toStrictEqual(refusedArg("bytes", 1));
    expect(groth16.verify(vk, proof, inputs.map(Number) as never)).toStrictEqual(refusedArg("integer", 2, 0));
    expect(groth16.verify(vk, proof, [...inputs.slice(0, -1), 5] as never)).toStrictEqual(refusedArg("integer", 2, inputs.length - 1));
    expect(groth16.verify(vk, proof, 5 as never)).toStrictEqual(refusedArg("array", 2));
    const { proxy, revoke } = Proxy.revocable(inputs, {});
    revoke();
    expect(groth16.verify(vk, proof, proxy)).toStrictEqual(refusedArg("array", 2));
  });

  it("bytes are measured by their internal length; another realm's and shared bytes are bytes", () => {
    const { proof, inputs } = general(premium);
    class Liar extends Uint8Array {
      override get length(): number {
        return 256;
      }
    }
    expect(refusalOf(groth16.verify(vk, new Liar(proof.subarray(1)), inputs)), "255 bytes claiming 256").toEqual(width("proof", 256, 255));
    expect(outcome(groth16.verify(vk, new Liar(proof), inputs))).toBe("verified");
    const foreign = runInNewContext(`Uint8Array.of(${[...proof].join(",")})`) as Uint8Array;
    expect(outcome(groth16.verify(vk, foreign, inputs))).toBe("verified");
    const shared = new Uint8Array(new SharedArrayBuffer(356));
    shared.set(bytes(premium.proofBytes));
    expect(outcome(sp1.verifyWith(vk, bytes(premium.programVKey), bytes(premium.publicValues), shared))).toBe("verified");
  });

  it("the proof is copied before the inputs are read: a getter changing it changes nothing", () => {
    const { proof, inputs } = general(premium);
    const mine = new Uint8Array(proof);
    const changing = new Proxy(inputs, {
      get: (t, k, r) => {
        if (k === "0") mine.fill(0);
        return Reflect.get(t, k, r) as unknown;
      },
    });
    expect(outcome(groth16.verify(vk, mine, changing))).toBe("verified");
    expect(mine.every((x) => x === 0)).toBe(true);
  });
});

describe("groth16.VerifyingKey", { timeout: 120_000 }, () => {
  it("finite points make a key; an identity anywhere in it is Malformed", () => {
    const key = expectOk(groth16.VerifyingKey.of(G1, G2, G2, G2, [G1, G1]), "a key of finite points");
    expect(key.publicInputs).toBe(1);
    expect(Object.isFrozen(key)).toBe(true);
    type KeyIdentity = Extract<models.cryptoErrors.Groth16MalformedReason, { readonly kind: "KeyIdentity" }>;
    const cases: readonly (readonly [KeyIdentity, Uint8Array, Uint8Array, Uint8Array, Uint8Array, Uint8Array[]])[] = [
      [{ kind: "KeyIdentity", point: "alpha" }, ZERO64, G2, G2, G2, [G1, G1]],
      [{ kind: "KeyIdentity", point: "beta" }, G1, ZERO128, G2, G2, [G1, G1]],
      [{ kind: "KeyIdentity", point: "gamma" }, G1, G2, ZERO128, G2, [G1, G1]],
      [{ kind: "KeyIdentity", point: "delta" }, G1, G2, G2, ZERO128, [G1, G1]],
      [{ kind: "KeyIdentity", point: "ic", index: 0 }, G1, G2, G2, G2, [ZERO64, G1]],
      [{ kind: "KeyIdentity", point: "ic", index: 1 }, G1, G2, G2, G2, [G1, ZERO64]],
    ];
    for (const [reason, a, b, g, d, ic] of cases) {
      expect(groth16.VerifyingKey.of(a, b, g, d, ic), JSON.stringify(reason)).toEqual({ ok: false, error: malformed(reason) });
    }
    // the key that would accept A = P, B = Q, C = P for every input: alpha, beta, gamma and IC all the identity
    expect(refusalOf(groth16.VerifyingKey.of(ZERO64, ZERO128, ZERO128, G2, [ZERO64, ZERO64]))).toEqual(malformed({ kind: "KeyIdentity", point: "alpha" }));
  });

  it("IC holds IC_0, checked first; a wrong width or a non-canonical coordinate is Malformed, a point off the curve or outside the subgroup InvalidProof", () => {
    expect(groth16.VerifyingKey.of(ZERO64, G2, G2, G2, [])).toEqual({ ok: false, error: malformed({ kind: "EmptyIc" }) });
    expect(refusalOf(groth16.VerifyingKey.of(G1.subarray(1), G2, G2, G2, [G1]))).toEqual(width("alpha", 64, 63));
    expect(refusalOf(groth16.VerifyingKey.of(G1, G2, G2, G2, [new Uint8Array(65)]))).toEqual(width("ic", 64, 65, 0));
    expect(refusalOf(groth16.VerifyingKey.of(G1, G2, G2, G2, [G1, G1, new Uint8Array(63)]))).toEqual(width("ic", 64, 63, 2));
    expect(refusalOf(groth16.VerifyingKey.of(bytes(be32(P) + be32(2n)), G2, G2, G2, [G1]))).toEqual(curve({ kind: "NonCanonical", coordinate: "g1X" }));
    expect(refusalOf(groth16.VerifyingKey.of(bytes(be32(1n) + be32(3n)), G2, G2, G2, [G1]))).toEqual(curvePoint({ kind: "NotOnCurve", group: "g1" }));
    // a point on the twist outside the order-r subgroup (zk_v3.json's "B outside the subgroup" row's B)
    const outside = rows.find((c) => c.name === "B outside the subgroup");
    if (outside === undefined) throw new Error("the row");
    const b = bytes(outside.proofBytes).subarray(164, 292);
    expect(refusalOf(groth16.VerifyingKey.of(G1, b, G2, G2, [G1]))).toEqual(curvePoint({ kind: "NotInSubgroup" }));
  });

  it("what is not bytes, or an array of bytes, is a TypeMismatch", () => {
    expect(groth16.VerifyingKey.of("00" as never, G2, G2, G2, [G1])).toStrictEqual(refusedArg("bytes", 0));
    expect(groth16.VerifyingKey.of(G1, G2, G2, "00" as never, [G1])).toStrictEqual(refusedArg("bytes", 3));
    expect(groth16.VerifyingKey.of(G1, G2, G2, G2, G1 as never)).toStrictEqual(refusedArg("array", 4));
    expect(groth16.VerifyingKey.of(G1, G2, G2, G2, [G1, "00"] as never)).toStrictEqual(refusedArg("bytes", 4, 1));
    const { proxy, revoke } = Proxy.revocable([G1], {});
    revoke();
    expect(groth16.VerifyingKey.of(G1, G2, G2, G2, proxy)).toStrictEqual(refusedArg("array", 4));
  });
});

describe("sp1", { timeout: 120_000 }, () => {
  it("the widths, then the selector, the exit code and the VK root, before the proof", () => {
    const [key, values, framed] = [bytes(premium.programVKey), bytes(premium.publicValues), bytes(premium.proofBytes)];
    const rejected = (framing: models.cryptoErrors.Groth16Framing): zk.groth16.Groth16Error => ({ kind: "Rejected", framing });
    expect(refusalOf(sp1.verifyWith(vk, new Uint8Array(33), values, framed.subarray(1)))).toEqual(width("programVKey", 32, 33));
    expect(refusalOf(sp1.verifyWith(vk, key, values, new Uint8Array(357)))).toEqual(width("proofBytes", 356, 357));
    const noSelector = patched(framed, 0, new Uint8Array(4));
    expect(refusalOf(sp1.verifyWith(vk, key, values, patched(noSelector, 4, Uint8Array.of(1))))).toEqual(rejected("selector"));
    expect(refusalOf(sp1.verifyWith(vk, key, values, patched(patched(framed, 4, Uint8Array.of(1)), 36, new Uint8Array(32))))).toEqual(rejected("exitCode"));
    expect(refusalOf(sp1.verifyWith(vk, key, values, patched(patched(framed, 36, new Uint8Array(32)), 100, ZERO64)))).toEqual(rejected("vkRoot"));
    // a framing that passes, then the proof: a nonce not in Fr is the proof's InvalidProof
    expect(refusalOf(sp1.verifyWith(vk, key, values, patched(framed, 68, bytes(be32(R)))))).toEqual(notInField(4));
    // under a key of another number of inputs, SP1's five are the wrong number
    const other = expectOk(groth16.VerifyingKey.of(G1, G2, G2, G2, [G1, G1]), "a one-input key");
    expect(refusalOf(sp1.verifyWith(other, key, values, framed))).toEqual(inputCount(1, 5));
  });

  it("what is not bytes, or a key, is a TypeMismatch", () => {
    const [key, values, framed] = [bytes(premium.programVKey), bytes(premium.publicValues), bytes(premium.proofBytes)];
    expect(sp1.verifyWith({} as never, key, values, framed)).toStrictEqual(refusedArg("groth16VerifyingKey", 0));
    expect(sp1.verifyWith(vk, "00" as never, values, framed)).toStrictEqual(refusedArg("bytes", 1));
    expect(sp1.verifyWith(vk, key, [1] as never, framed)).toStrictEqual(refusedArg("bytes", 2));
    expect(sp1.verifyWith(vk, key, values, null as never)).toStrictEqual(refusedArg("bytes", 3));
    // the same arguments one place earlier, without the key
    expect(sp1.verify("00" as never, values, framed)).toStrictEqual(refusedArg("bytes", 0));
    expect(sp1.verify(key, [1] as never, framed)).toStrictEqual(refusedArg("bytes", 1));
    expect(sp1.verify(key, values, 5 as never)).toStrictEqual(refusedArg("bytes", 2));
    expect(sp1.hashPublicValues("00" as never)).toStrictEqual(refusedArg("bytes", 0));
  });
});
