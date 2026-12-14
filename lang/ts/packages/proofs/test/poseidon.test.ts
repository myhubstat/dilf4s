import { createHash } from "node:crypto";

import { afterEach, describe, expect, it, vi } from "vitest";

import { cbor, models, Value } from "@kd5ujc/dilf4s-core";

import { poseidon } from "../src/index.js";
import { FULL_ROUNDS, WIDTH2, WIDTH3, WIDTH4, WIDTH5, type PoseidonParams } from "../src/poseidon-constants.js";
import { argMismatch, expectErr, expectOk, loadVectors, readRepoFile } from "./vectors.js";

const vectors = loadVectors("poseidon_v1.json", models.poseidonVectors.PoseidonVectors);
const fr = (d: string | bigint): poseidon.Fr => expectOk(poseidon.Fr.of(BigInt(d)), "field element");

/** A proof's encoding, and the generated `poseidon-merkle-proof` encoder's of the same proof. */
const encodings = (proof: poseidon.PoseidonMerkleProof): [Uint8Array, Uint8Array] => [
  expectOk(cbor.encode(expectOk(proof.encode(), "encodes")), "its encoding"),
  expectOk(cbor.encode(expectOk(models.poseidon.PoseidonMerkleProof.encode({ position: proof.position, siblings: proof.siblings.map((s) => s.value) }), "the generated encoder")), "the generated encoding"),
];
const widths: readonly PoseidonParams[] = [WIDTH2, WIDTH3, WIDTH4, WIDTH5];

describe("poseidon_v1.json", () => {
  it.each(vectors.poseidon.map((v) => [v.inputs.join(","), v] as const))("poseidon(%s)", (_, v) => {
    expect(expectOk(poseidon.hash(v.inputs.map(fr)), "hashes").toString()).toBe(v.output);
  });

  it.each(vectors.builds.map((b) => [b.entries.map((e) => `${e.position}:${e.leaf}`).join(","), b] as const))("a tree built from the entries [%s] in order", (_, b) => {
    const entries = b.entries.map((e) => [BigInt(e.position), fr(e.leaf)] as const);
    expect(expectOk(poseidon.treeRoot(Number(b.depth), entries), "root").toString()).toBe(b.root);
  });

  const m = vectors.merkle;
  const depth = Number(m.depth);
  const root = fr(m.root);
  const leaves = new Map([...m.leaves].map(([p, l]) => [BigInt(p), fr(l)] as const));

  it("the tree root from its leaves", () => {
    expect(expectOk(poseidon.treeRoot(depth, leaves), "root").toString()).toBe(m.root);
  });

  it.each(m.proofs.map((p) => [p.position, p] as const))("the proof of position %s verifies for its leaf and no other", (_, p) => {
    const proof = expectOk(poseidon.PoseidonMerkleProof.of(BigInt(p.position), p.siblings.map(fr)), "proof");
    expect(proof.depth).toBe(depth);
    const leaf = leaves.get(BigInt(p.position)) ?? poseidon.Fr.zero;
    expect(expectOk(poseidon.verifyInclusion(leaf, proof, root, depth), "verifyInclusion")).toBe(true);
    expect(expectOk(poseidon.verifyInclusion(expectOk(poseidon.Fr.reduce(leaf.value + 1n), "Fr.reduce"), proof, root, depth), "verifyInclusion"), "a tampered leaf").toBe(false);
    expect(expectOk(poseidon.verifyAbsence(proof, root, depth), "verifyAbsence"), "absence holds exactly when the leaf is empty").toBe(leaf.equals(poseidon.Fr.zero));
    const siblings = [...proof.siblings];
    siblings[3] = expectOk(poseidon.Fr.reduce((siblings[3]?.value ?? 0n) + 1n), "Fr.reduce");
    expect(expectOk(poseidon.verifyInclusion(leaf, expectOk(poseidon.PoseidonMerkleProof.of(proof.position, siblings), "proof"), root, depth), "verifyInclusion"), "a tampered sibling").toBe(false);
    // the verifier's depth, never the proof's: one level short of the tree, or one past it, is refused
    expect(expectErr(poseidon.verifyInclusion(leaf, proof, root, depth - 1), "shorter")).toEqual({ kind: "DepthMismatch", expected: depth - 1, actual: BigInt(depth) });
    expect(expectErr(poseidon.verifyInclusion(leaf, proof, root, depth + 1), "longer")).toEqual({ kind: "DepthMismatch", expected: depth + 1, actual: BigInt(depth) });
    expect(expectErr(poseidon.verifyAbsence(proof, root, depth + 1), "absence, longer")).toEqual({ kind: "DepthMismatch", expected: depth + 1, actual: BigInt(depth) });
    const [built, generated] = encodings(proof);
    expect(built, "the generated encoder's").toStrictEqual(generated);
    const decoded = expectOk(poseidon.PoseidonMerkleProof.decode(expectOk(proof.encode(), "encodes")), "decodes");
    expect(decoded.position).toBe(proof.position);
    expect(decoded.siblings.map((s) => s.value)).toEqual(proof.siblings.map((s) => s.value));
  });
});

describe("a Poseidon Merkle proof's value", () => {
  it("is built from the parts its type bounds, the generated encoder's value at every size the type allows", () => {
    const largest = fr(poseidon.FR_MODULUS - 1n);
    const widest = expectOk(poseidon.PoseidonMerkleProof.of((1n << BigInt(poseidon.MAX_DEPTH)) - 1n, Array<poseidon.Fr>(poseidon.MAX_DEPTH).fill(largest)), "the widest");
    const narrowest = expectOk(poseidon.PoseidonMerkleProof.of(0n, []), "the narrowest");
    for (const proof of [widest, narrowest]) {
      const [built, generated] = encodings(proof);
      expect(built, `depth ${String(proof.depth)}`).toStrictEqual(generated);
      expect(expectOk(poseidon.PoseidonMerkleProof.decode(expectOk(proof.encode(), "encodes")), "decodes").position).toBe(proof.position);
    }
  });
});

describe("Poseidon Merkle verification binds the verifier's depth", () => {
  const leaf = fr(5n);
  const right = fr(9n);
  const inner = expectOk(poseidon.compress(leaf, right), "inner node");
  const sibling = fr(11n);
  const root = expectOk(poseidon.compress(inner, sibling), "root");
  const proof2 = expectOk(poseidon.PoseidonMerkleProof.of(0n, [sibling, right]), "a depth-2 proof");

  it("a proof of the tree's depth verifies, and folds to another root as false", () => {
    expect(expectOk(poseidon.verifyInclusion(leaf, proof2, root, 2), "verdict")).toBe(true);
    expect(expectOk(poseidon.verifyInclusion(leaf, proof2, inner, 2), "verdict"), "a wrong root").toBe(false);
  });

  it("a shorter or a longer path is DepthMismatch, with the verifier's depth and the proof's", () => {
    const shorter = expectOk(poseidon.PoseidonMerkleProof.of(0n, [right]), "a depth-1 proof");
    expect(expectErr(poseidon.verifyInclusion(leaf, shorter, inner, 2), "shorter")).toEqual({ kind: "DepthMismatch", expected: 2, actual: 1n });
    expect(expectErr(poseidon.verifyInclusion(leaf, proof2, root, 1), "longer")).toEqual({ kind: "DepthMismatch", expected: 1, actual: 2n });
    expect(expectErr(poseidon.verifyAbsence(shorter, inner, 2), "absence, shorter")).toEqual({ kind: "DepthMismatch", expected: 2, actual: 1n });
  });

  it("an inner node presented as a leaf, or the root as a leaf on an empty path, is refused", () => {
    // root R = poseidon(inner, sibling): [R, inner, 0, [sibling]] folds to R, at depth 1, not the tree's 2
    const forged = expectOk(poseidon.PoseidonMerkleProof.of(0n, [sibling]), "a one-level path");
    expect(expectOk(poseidon.computeRoot(inner, forged), "the raw fold").equals(root), "the raw fold still reaches the root").toBe(true);
    expect(expectErr(poseidon.verifyInclusion(inner, forged, root, 2), "inner node")).toEqual({ kind: "DepthMismatch", expected: 2, actual: 1n });
    const empty = expectOk(poseidon.PoseidonMerkleProof.of(0n, []), "an empty path");
    expect(expectErr(poseidon.verifyInclusion(root, empty, root, 2), "root as a leaf")).toEqual({ kind: "DepthMismatch", expected: 2, actual: 0n });
    expect(expectErr(poseidon.verifyInclusion(root, empty, root, 1), "root as a leaf, depth 1")).toEqual({ kind: "DepthMismatch", expected: 1, actual: 0n });
  });

  it("a depth outside 1..MAX_DEPTH is Depth, checked before the proof", () => {
    for (const [d, negative, depthBits] of [[0, false, 0], [-1, true, 1], [-256, true, 9], [poseidon.MAX_DEPTH + 1, false, 9], [2 ** 53, false, 54], [-(2 ** 53), true, 54]] as const) {
      expect(expectErr(poseidon.verifyInclusion(leaf, proof2, root, d), d.toString())).toEqual({ kind: "Depth", negative, depthBits });
      expect(expectErr(poseidon.verifyAbsence(proof2, root, d), d.toString())).toEqual({ kind: "Depth", negative, depthBits });
    }
    for (const d of [Number.NaN, 1.5]) {
      expect(expectErr(poseidon.verifyInclusion(leaf, proof2, root, d), d.toString())).toStrictEqual(argMismatch("int64", 3));
      expect(expectErr(poseidon.verifyAbsence(proof2, root, d), d.toString())).toStrictEqual(argMismatch("int64", 2));
    }
  });
});

describe("Poseidon", () => {
  it("input counts and canonical elements", () => {
    expect(expectErr(poseidon.hash([]), "no inputs")).toEqual({ kind: "InputCount", count: 0, max: 4 });
    expect(expectErr(poseidon.hash([1n, 2n, 3n, 4n, 5n].map(fr)), "five inputs").kind).toBe("InputCount");
    expect(expectErr(poseidon.Fr.of(poseidon.FR_MODULUS), "r")).toStrictEqual({ kind: "NonCanonical", negative: false, bits: 254 });
    expect(expectErr(poseidon.Fr.of(1n << 254n), "2^254")).toStrictEqual({ kind: "NonCanonical", negative: false, bits: 255 });
    // a negative value by its sign and its magnitude's bit length (conformance.md section 8): -1 has 1 bit, -2^k k + 1
    for (const [v, bits] of [[-1n, 1], [-2n, 2], [-255n, 8], [-256n, 9], [-257n, 9], [-(1n << 300n), 301]] as const) {
      expect(expectErr(poseidon.Fr.of(v), v.toString())).toStrictEqual({ kind: "NonCanonical", negative: true, bits });
    }
    for (const v of [0n, 1n]) expect(expectOk(poseidon.Fr.of(v), v.toString()).value).toBe(v);
    // conformance.md section 8: a refused value or position is held by its bit length, never itself
    expect(expectErr(poseidon.Fr.of(1n << 1_000_000n), "huge")).toEqual({ kind: "NonCanonical", negative: false, bits: 1_000_001 });
    expect(expectErr(poseidon.PoseidonMerkleProof.of(1n << 1_000_000n, []), "huge")).toEqual({ kind: "Position", negative: false, positionBits: 1_000_001, depth: 0 });
    // a depth past MAX_DEPTH is refused before 2^depth is built, even for a sparse array of 2^32 - 1 slots
    const sparse: poseidon.Fr[] = [];
    sparse.length = 2 ** 32 - 1;
    expect(expectErr(poseidon.PoseidonMerkleProof.of(0n, sparse), "too deep")).toEqual({ kind: "Position", negative: false, positionBits: 0, depth: 2 ** 32 - 1 });
    expect(expectOk(poseidon.Fr.reduce(poseidon.FR_MODULUS + 5n), "Fr.reduce").value).toBe(5n);
    expect(expectOk(poseidon.compress(fr(1n), fr(2n)), "compress").value).toBe(expectOk(poseidon.hash([fr(1n), fr(2n)]), "hash").value);
  });

  it("zero hashes chain, and the empty tree's root is zero(depth)", () => {
    const z = expectOk(poseidon.zeroHashes(8), "zeros");
    expect(z).toHaveLength(9);
    for (let i = 0; i < 8; i++) expect(expectOk(poseidon.compress(z[i] ?? poseidon.Fr.zero, z[i] ?? poseidon.Fr.zero), "compress").equals(z[i + 1] ?? poseidon.Fr.zero)).toBe(true);
    expect(expectOk(poseidon.treeRoot(8, new Map()), "root").equals(z[8] ?? poseidon.Fr.zero)).toBe(true);
    expect(expectErr(poseidon.zeroHashes(0), "depth 0")).toStrictEqual({ kind: "Depth", negative: false, depthBits: 0 });
    expect(expectErr(poseidon.zeroHashes(257), "depth 257")).toStrictEqual({ kind: "Depth", negative: false, depthBits: 9 });
    expect(expectErr(poseidon.zeroHashes(-3), "depth -3")).toEqual({ kind: "Depth", negative: true, depthBits: 2 });
    expect(expectErr(poseidon.zeroHashes(-4), "depth -4")).toEqual({ kind: "Depth", negative: true, depthBits: 3 });
    // a depth is a signed 64-bit integer: one within it is Depth, by its sign and bit length, any other number a TypeMismatch
    expect(expectErr(poseidon.zeroHashes(2 ** 53), "2^53")).toEqual({ kind: "Depth", negative: false, depthBits: 54 });
    for (const d of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, 1e30, 2 ** 63]) {
      expect(expectErr(poseidon.zeroHashes(d), d.toString())).toStrictEqual(argMismatch("int64", 0));
      expect(expectErr(poseidon.treeRoot(d, []), d.toString())).toStrictEqual(argMismatch("int64", 0));
    }
    expect(expectErr(poseidon.treeRoot(8, new Map([[256n, fr(1n)]])), "position").kind).toBe("Position");
  });

  it("proof decoding: positions within 2^depth, elements below r", () => {
    const encode = (position: bigint, siblings: readonly bigint[]): Value => expectOk(models.poseidon.PoseidonMerkleProof.encode({ position, siblings }), "encodes");
    expect(expectErr(poseidon.PoseidonMerkleProof.decode(encode(4n, [0n, 0n])), "position").kind).toBe("Position");
    expect(expectOk(poseidon.PoseidonMerkleProof.decode(encode(3n, [0n, 0n])), "decodes").position).toBe(3n);
    expect(expectOk(poseidon.PoseidonMerkleProof.decode(encode(0n, [])), "depth 0").depth).toBe(0);
    expect(expectErr(poseidon.PoseidonMerkleProof.decode(Value.null), "not a map")).toEqual({
      kind: "Encoding",
      reason: { kind: "Value", cause: { kind: "Decode", reason: { kind: "ExpectedType", expected: ["map"], actual: "null" }, path: [], depth: 0 } },
    });
    expect(expectErr(poseidon.PoseidonMerkleProof.of(-1n, []), "negative")).toStrictEqual({ kind: "Position", negative: true, positionBits: 1, depth: 0 });
    expect(expectErr(poseidon.PoseidonMerkleProof.of(-4n, [fr(0n), fr(0n)]), "-2^2")).toStrictEqual({ kind: "Position", negative: true, positionBits: 3, depth: 2 });
    expect(expectErr(poseidon.treeRoot(8, new Map([[-256n, fr(1n)]])), "-2^8")).toStrictEqual({ kind: "Position", negative: true, positionBits: 9, depth: 8 });
  });

  it("the tables are Scala's checked-in tables", () => {
    const src = readRepoFile("lang/scala/core/src/main/scala/xyz/kd5ujc/core/hash/PoseidonConstants.scala");
    expect(src).toContain(`val FullRounds: Int = ${FULL_ROUNDS.toString()}`);
    for (const w of widths) {
      const start = src.indexOf(`private object PoseidonWidth${w.t.toString()} {`);
      const end = src.indexOf("\n}", start);
      const body = src.slice(start, end);
      const section = (name: string, next: string | undefined): string => body.slice(body.indexOf(`${name} = Vector(`), next === undefined ? body.length : body.indexOf(`${next} = Vector(`));
      const numbers = (s: string): bigint[] => [...s.matchAll(/BigInt\("(\d+)"\)/g)].map((x) => BigInt(x[1] ?? ""));
      const rows = (s: string): bigint[][] => s.split("Vector(").slice(2).map(numbers);
      expect(body).toContain(`partialRounds = ${w.partialRounds.toString()},`);
      expect(numbers(section("constants", "sparse")), `width ${w.t.toString()} constants`).toEqual(w.constants);
      expect(numbers(section("sparse", "mds")), `width ${w.t.toString()} sparse`).toEqual(w.sparse);
      expect(rows(section("mds", "preSparse")), `width ${w.t.toString()} mds`).toEqual(w.mds);
      expect(rows(section("preSparse", undefined)), `width ${w.t.toString()} preSparse`).toEqual(w.preSparse);
      expect(w.constants).toHaveLength(8 * w.t + w.partialRounds);
      expect(w.sparse).toHaveLength((2 * w.t - 1) * w.partialRounds);
      for (const x of [...w.constants, ...w.sparse, ...w.mds.flat(), ...w.preSparse.flat()]) expect(x < poseidon.FR_MODULUS && x >= 0n).toBe(true);
    }
  });

  it("the tables' digest is pinned", () => {
    const canonical = widths
      .map((w) => [w.t.toString(), w.partialRounds.toString(), w.constants.join(","), w.sparse.join(","), w.mds.flat().join(","), w.preSparse.flat().join(",")].join(";"))
      .join("|");
    expect(createHash("sha256").update(canonical).digest("hex")).toBe("5256c4656304dfef72d933d6daff7a22a363b60d49a723d7146d730b7b99b530");
  });
});

// V8 hashes a bigint by its low 64 bits, with no seed: positions 2^64 apart share a bucket of a `Map` or `Set`, and n
// of them cost O(n^2) to insert. Positions are the caller's, so `treeRoot` must only ever compare them. Nothing here
// measures time: the test watches every `Map` and `Set` lookup and insertion of a bigint instead.
describe("treeRoot: caller-chosen positions are compared, never hashed", () => {
  type Placed = readonly [bigint, poseidon.Fr];

  /** The previous algorithm, a `Map` per level, as the reference. */
  const reference = (depth: number, leaves: readonly Placed[]): poseidon.Fr => {
    const zeros = expectOk(poseidon.zeroHashes(depth), "zeros");
    let level = new Map<bigint, poseidon.Fr>();
    for (const [p, l] of leaves) {
      if (l.equals(poseidon.Fr.zero)) level.delete(p);
      else level.set(p, l);
    }
    for (let i = 0; i < depth; i++) {
      const zero = zeros[i] ?? poseidon.Fr.zero;
      const next = new Map<bigint, poseidon.Fr>();
      for (const p of level.keys()) {
        const parent = p >> 1n;
        if (!next.has(parent)) next.set(parent, expectOk(poseidon.compress(level.get(parent << 1n) ?? zero, level.get((parent << 1n) | 1n) ?? zero), "compress"));
      }
      level = next;
    }
    return level.get(0n) ?? zeros[depth] ?? poseidon.Fr.zero;
  };

  const watch = () => [vi.spyOn(Map.prototype, "get"), vi.spyOn(Map.prototype, "set"), vi.spyOn(Map.prototype, "has"), vi.spyOn(Set.prototype, "add"), vi.spyOn(Set.prototype, "has")];
  const hashed = (spies: ReturnType<typeof watch>): number => spies.reduce((sum, s) => sum + s.mock.calls.filter((args) => typeof args[0] === "bigint").length, 0);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("the watch sees a bigint put in a Map", () => {
    const spies = watch();
    new Map<bigint, number>().set(1n, 1);
    expect(hashed(spies)).toBe(1);
  });

  it("positions 2^64 apart: no Map or Set sees one, and the root is the reference's", () => {
    // depth 69 holds 32 positions 2^64 apart; Poseidon is slow here, so the tree stays small
    const depth = 69;
    const leaves: Placed[] = Array.from({ length: 32 }, (_, i) => [BigInt(i) << 64n, fr(BigInt(i + 1))] as const);
    const expected = reference(depth, leaves);
    const spies = watch();
    const root = expectOk(poseidon.treeRoot(depth, leaves), "root");
    expect(hashed(spies)).toBe(0);
    expect(root.equals(expected)).toBe(true);
  }, 120_000);

  it("entries apply in order: a later entry for a position replaces an earlier one, and a later 0 empties it", () => {
    // a fixed pseudo-random walk over a depth-6 tree, so positions repeat and siblings pair up
    const leaves: Placed[] = Array.from({ length: 200 }, (_, i) => [BigInt((i * 37 + 11) % 64), fr(BigInt(i % 7 === 0 ? 0 : i))] as const);
    for (const n of [0, 1, 2, 3, 63, 64, 65, 200]) {
      const some = leaves.slice(0, n);
      expect(expectOk(poseidon.treeRoot(6, some), "root").equals(reference(6, some)), `the first ${n.toString()} entries`).toBe(true);
    }
    const one = fr(1n);
    const two = fr(2n);
    expect(expectOk(poseidon.treeRoot(6, [[5n, one], [5n, two]]), "replaced").equals(expectOk(poseidon.treeRoot(6, [[5n, two]]), "two"))).toBe(true);
    expect(expectOk(poseidon.treeRoot(6, [[5n, one], [5n, poseidon.Fr.zero]]), "emptied").equals(expectOk(poseidon.zeroHashes(6), "zeros")[6] ?? one)).toBe(true);
    expect(expectErr(poseidon.treeRoot(6, [[5n, one], [64n, one]]), "out of range")).toEqual({ kind: "Position", negative: false, positionBits: 7, depth: 6 });
  });

  it("an iterable that yields one tuple again with new contents builds the tree of what it yielded", () => {
    const one = fr(1n);
    const two = fr(2n);
    function* reused(): Generator<readonly [bigint, poseidon.Fr]> {
      const entry: [bigint, poseidon.Fr] = [0n, one];
      yield entry;
      entry[0] = 1n;
      entry[1] = two;
      yield entry;
    }
    const expected = expectOk(poseidon.treeRoot(2, [[0n, one], [1n, two]]), "independent entries");
    expect(expectOk(poseidon.treeRoot(2, reused()), "reused tuple").equals(expected)).toBe(true);
  });
});

describe("PoseidonMerkleProof.of: the depth is checked before any work in it", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("an over-deep path is refused without reading a sibling or making a 2^depth bigint", () => {
    const reads: PropertyKey[] = [];
    // a sparse array of 2^31 slots costs nothing to make; 2^(2^31) is past V8's largest bigint, so computing it throws
    const deep = new Proxy(new Array<poseidon.Fr>(2 ** 31), {
      get: (target, key, receiver) => {
        if (key !== "length") reads.push(key);
        return Reflect.get(target, key, receiver) as unknown;
      },
    });
    const made = vi.spyOn(globalThis, "BigInt");
    const refused = poseidon.PoseidonMerkleProof.of(0n, deep);
    const largest = made.mock.calls.reduce((max, [x]) => (typeof x === "number" && x > max ? x : max), 0);
    expect(refused).toEqual({ ok: false, error: { kind: "Position", negative: false, positionBits: 0, depth: 2 ** 31 } });
    expect(reads).toEqual([]);
    expect(largest).toBeLessThanOrEqual(poseidon.MAX_DEPTH);
  });

  it("depth MAX_DEPTH is accepted, and one more is refused", () => {
    const zeros = (n: number): poseidon.Fr[] => Array.from({ length: n }, () => poseidon.Fr.zero);
    expect(expectOk(poseidon.PoseidonMerkleProof.of((1n << 256n) - 1n, zeros(256)), "depth 256").depth).toBe(256);
    expect(expectErr(poseidon.PoseidonMerkleProof.of(0n, zeros(257)), "depth 257")).toEqual({ kind: "Position", negative: false, positionBits: 0, depth: 257 });
  });
});
