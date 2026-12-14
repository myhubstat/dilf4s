/**
 * Bytes of any length are copied only once every check they cannot change has passed: core's byte boundary (`ownCopy`,
 * through which every caller byte argument is copied) records each argument it is given, so a test counts the copies of
 * one caller buffer exactly, whatever the collector has freed since.
 */
import { bn254 } from "@noble/curves/bn254.js";
import { describe, expect, it, vi } from "vitest";

import type * as Internal from "@kd5ujc/dilf4s-core/internal";

import { models, Value, type Result } from "@kd5ujc/dilf4s-core";

import { merkle, trie, zk } from "../src/index.js";
import { bytes, expectOk, loadVectors, valueOf } from "./vectors.js";

const { taken } = vi.hoisted(() => ({ taken: [] as unknown[] }));

vi.mock("@kd5ujc/dilf4s-core/internal", async (original) => {
  const m = await original<typeof Internal>();
  return {
    ...m,
    ownCopy: (x: unknown, max: number) => {
      taken.push(x);
      return m.ownCopy(x, max);
    },
    ownCopyPrefix: (x: unknown, n: number) => {
      taken.push(x);
      return m.ownCopyPrefix(x, n);
    },
  };
});

/** How many times `of` was given to the byte boundary during `f`, and `f`'s result. */
function copiesOf<T>(of: Uint8Array, f: () => T): { readonly result: T; readonly copies: number } {
  taken.length = 0;
  const result = f();
  return { result, copies: taken.splice(0).filter((x) => x === of).length };
}

const refusalOf = <E>(r: Result<unknown, E>): E | undefined => (r.ok ? undefined : r.error);
const bad = (x: unknown): never => x as never;
const notBytes = (position: number): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position } } });

describe("SP1: publicValues is copied only once every check it cannot change has passed", () => {
  const { groth16 } = zk;
  const { sp1 } = groth16;
  const [premium] = loadVectors("zk_v2.json", models.zkVectors.ZkVectors).sp1Groth16;
  if (premium === undefined) throw new Error("zk_v2.json has sp1Groth16 rows");
  const vk = expectOk(sp1.verifyingKey(), "SP1's verifying key");
  const [key, framed] = [bytes(premium.programVKey), bytes(premium.proofBytes)];
  const [P, R] = [bn254.fields.Fp.ORDER, bn254.fields.Fr.ORDER];
  const be32 = (n: bigint): Uint8Array => bytes(n.toString(16).padStart(64, "0"));
  const G1 = Uint8Array.of(...be32(1n), ...be32(2n));
  const q = bn254.G2.Point.BASE.toAffine();
  const G2 = Uint8Array.of(...be32(q.x.c1), ...be32(q.x.c0), ...be32(q.y.c1), ...be32(q.y.c0));
  const patched = (b: Uint8Array, at: number, with_: Uint8Array): Uint8Array => {
    const out = b.slice();
    out.set(with_, at);
    return out;
  };
  const rejected = (framing: models.cryptoErrors.Groth16Framing): zk.groth16.Groth16Error => ({ kind: "Rejected", framing });
  const oneInput = expectOk(groth16.VerifyingKey.of(G1, G2, G2, G2, [G1, G1]), "a one-input key");

  it("no copy for any refusal, the proof's own and the inputs' number and range included", () => {
    const values = bytes(premium.publicValues);
    for (const [name, run, refusal] of [
      ["the selector", () => sp1.verifyWith(vk, key, values, patched(framed, 0, new Uint8Array(4))), rejected("selector")],
      ["the exit code", () => sp1.verifyWith(vk, key, values, patched(framed, 4, Uint8Array.of(1))), rejected("exitCode")],
      ["the VK root", () => sp1.verifyWith(vk, key, values, patched(framed, 36, new Uint8Array(32))), rejected("vkRoot")],
      ["a framing that passes, A all zeros", () => sp1.verifyWith(vk, key, values, patched(framed, 100, new Uint8Array(64))), { kind: "InvalidProof", reason: { kind: "Identity", point: "a" } }],
      ["a framing that passes, A's x not canonical", () => sp1.verifyWith(vk, key, values, patched(framed, 100, be32(P))), { kind: "Malformed", reason: { kind: "NonCanonical", coordinate: "aX" } }],
      ["a nonce not in Fr", () => sp1.verifyWith(vk, key, values, patched(framed, 68, be32(R))), { kind: "InvalidProof", reason: { kind: "InputNotInField", index: 4 } }],
      ["a programVKey not in Fr", () => sp1.verifyWith(vk, be32(R), values, framed), { kind: "InvalidProof", reason: { kind: "InputNotInField", index: 0 } }],
      ["a key of one input", () => sp1.verifyWith(oneInput, key, values, framed), { kind: "Malformed", reason: { kind: "InputCount", expected: 1, actual: 5 } }],
      ["A off the curve", () => sp1.verifyWith(vk, key, values, patched(framed, 100 + 32, be32(3n))), { kind: "InvalidProof", reason: { kind: "Curve", reason: { kind: "NotOnCurve", group: "g1" } } }],
      ["B not canonical", () => sp1.verifyWith(vk, key, values, patched(framed, 100 + 64, be32(P))), { kind: "Malformed", reason: { kind: "Curve", reason: { kind: "NonCanonical", coordinate: "g2XImag" } } }],
      ["C not canonical", () => sp1.verifyWith(vk, key, values, patched(framed, 100 + 192, be32(P))), { kind: "Malformed", reason: { kind: "Curve", reason: { kind: "NonCanonical", coordinate: "g1X" } } }],
      ["the selector, under the built key", () => sp1.verify(key, values, patched(framed, 0, new Uint8Array(4))), rejected("selector")],
    ] as const) {
      const { result, copies } = copiesOf(values, run);
      expect(refusalOf(result), `${name}: refused`).toStrictEqual(refusal);
      expect(copies, `${name}: publicValues not copied`).toBe(0);
    }
  });

  it("a proof every such check passes copies publicValues once, and verifies", () => {
    const values = bytes(premium.publicValues);
    const { result, copies } = copiesOf(values, () => sp1.verifyWith(vk, key, values, framed));
    expect(result, "verified").toStrictEqual({ ok: true, value: undefined });
    expect(copies, "publicValues copied once").toBe(1);
  });
});

describe("a raw Merkle leaf is copied only once the head, its weight and the proof have passed", () => {
  const vectors = loadVectors("merkle_v3.json", models.merkleVectors.MerkleVectors);
  const tree = vectors.trees.find((t) => t.size === 5n);
  if (tree === undefined) throw new Error("merkle_v3.json has a tree of five leaves");
  const rfc = expectOk(merkle.Rfc6962MerkleHashing.of("SHA-256"), "rfc");
  const root = bytes(tree.rfc6962Root);
  const proof = valueOf(tree.rfc6962Inclusion[2] ?? "");

  it("no copy for any refusal, nor for a proof of another size", () => {
    const leaf = bytes(vectors.leaves[2] ?? "");
    for (const [name, run, refusal] of [
      ["a proof that is not a value", () => merkle.merkleVerify(rfc, { root, size: 5n }, leaf, bad("x")), { ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "value", position: 3 } } }],
      [
        "a root of 31 bytes",
        () => merkle.merkleVerify(rfc, { root: root.subarray(1), size: 5n }, leaf, proof),
        { ok: false, error: { kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "Root" }, error: { kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: 31n } } } },
      ],
      ["a negative size", () => merkle.merkleVerify(rfc, { root, size: -1n }, leaf, proof), { ok: false, error: { kind: "Encoding", reason: { kind: "HeadSize", head: "head", negative: true, bits: 1 } } }],
      ["a proof that does not decode", () => merkle.merkleVerify(rfc, { root, size: 5n }, leaf, Value.null), { ok: false, error: { kind: "Encoding", reason: { kind: "Value", cause: { kind: "Decode", reason: { kind: "ExpectedType", expected: ["map"], actual: "null" }, path: [], depth: 0 } } } }],
      ["a proof of another size", () => merkle.merkleVerify(rfc, { root, size: 6n }, leaf, proof), { ok: true, value: false }],
    ] as const) {
      const { result, copies } = copiesOf(leaf, run);
      expect(result, `${name}: its outcome`).toStrictEqual(refusal);
      expect(copies, `${name}: the leaf not copied`).toBe(0);
    }
  });

  it("a proof every such check passes copies the leaf once, and verifies", () => {
    const leaf = bytes(vectors.leaves[2] ?? "");
    const { result, copies } = copiesOf(leaf, () => merkle.merkleVerify(rfc, { root, size: 5n }, leaf, proof));
    expect(result, "verified").toStrictEqual({ ok: true, value: true });
    expect(copies, "the leaf copied once").toBe(1);
  });
});

describe("a node's or branch's digests are copied only once every argument's type has been checked", () => {
  const tagged = expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "tagged");
  const rfc = expectOk(merkle.Rfc6962MerkleHashing.of("SHA-256"), "rfc");
  const T = expectOk(trie.TrieHashing.of("SHA-256"), "hashing");
  const segment = expectOk(trie.Segment.of(8n, Uint8Array.of(0x61)), "a segment");

  it("a Merkle node's right, a trie branch's left or right, not bytes: neither digest copied", () => {
    const digest = new Uint8Array(32).fill(7);
    for (const [name, h] of [["tagged", tagged], ["rfc", rfc]] as const) {
      const { result, copies } = copiesOf(digest, () => h.node(digest, bad("x")));
      expect(result, `${name}: node's right`).toStrictEqual(notBytes(1));
      expect(copies, `${name}: the left not copied`).toBe(0);
    }
    const right = copiesOf(digest, () => T.branchHash(segment, digest, undefined, bad("x")));
    expect(right.result, "branchHash's right").toStrictEqual(notBytes(3));
    expect(right.copies, "the value hash not copied").toBe(0);
    const left = copiesOf(digest, () => T.branchHash(segment, digest, bad(5), digest));
    expect(left.result, "branchHash's left").toStrictEqual(notBytes(2));
    expect(left.copies, "neither the value hash nor the right copied").toBe(0);
  });

  it("all of their types right: each digest copied once, and hashed", () => {
    const [a, b, c] = [new Uint8Array(32).fill(7), new Uint8Array(32).fill(8), new Uint8Array(32).fill(9)];
    for (const [name, h] of [["tagged", tagged], ["rfc", rfc]] as const) {
      const expected = expectOk(h.node(a.slice(), b.slice()), `${name}: a node of copies`);
      expect(copiesOf(a, () => h.node(a, b)).result, `${name}: the node`).toStrictEqual({ ok: true, value: expected });
      expect(copiesOf(a, () => h.node(a, b)).copies, `${name}: the left copied once`).toBe(1);
      expect(copiesOf(b, () => h.node(a, b)).copies, `${name}: the right copied once`).toBe(1);
    }
    const expected = expectOk(T.branchHash(segment, a.slice(), b.slice(), c.slice()), "a branch of copies");
    for (const [name, d] of [["the value hash", a], ["the left", b], ["the right", c]] as const) {
      const { result, copies } = copiesOf(d, () => T.branchHash(segment, a, b, c));
      expect(result, `${name}: the branch hash`).toStrictEqual({ ok: true, value: expected });
      expect(copies, `${name}: copied once`).toBe(1);
    }
  });
});
