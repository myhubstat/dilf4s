import { describe, expect, it, vi } from "vitest";

import { models } from "@kd5ujc/dilf4s-core";

// The trie's operations table and its classes are frozen, so a node hash cannot be spied on there: this file's bytes
// module gives a constant tag whose `hash` counts each hash under the trie's leaf and branch tags, the node hashes
const nodeHashes = vi.hoisted(() => ({ count: 0 }));
vi.mock(import("../src/bytes.js"), async (original) => {
  const m = await original();
  const nodeTags: readonly string[] = ["dilf4s/trie/leaf/v1", "dilf4s/trie/branch/v1"];
  class Counting extends m.ConstantTag {
    override hash(message: Uint8Array): Uint8Array {
      if (nodeTags.includes(this.tag)) nodeHashes.count++;
      return super.hash(message);
    }
  }
  return { ...m, ConstantTag: Counting };
});

import { trie } from "../src/index.js";
import { bytes, expectErr, expectOk, hexOf, loadVectors, required, valueOf } from "./vectors.js";

// Verification checks what the mode decides (trie.md section 4, check 2) over the whole partial trie before it hashes a
// node, as Rust does. Work is counted (node hashes), never timed. The refusals and roots are checked against an
// independent reference over the records: the first record in pre-order the mode refuses, else the root the public
// node hashes give, which is what the walk that checked and hashed each node in turn answered.

type Rec = models.trie.TrieRecord;

const T = expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of");
const vectors = loadVectors("trie_v3.json", models.trieVectors.TrieVectors);

const modeOf = (m: models.trieVectors.TrieMode): trie.KeyMode => expectOk("fixed" in m ? trie.KeyMode.fixed(Number(m.fixed)) : trie.KeyMode.variable(Number(m.variable)), "mode");
const wireMode = (mode: trie.KeyMode): models.proofsErrors.TrieKeyMode => (mode.kind === "fixed" ? { kind: "Fixed", bytes: mode.bytes } : { kind: "Variable", maxBytes: mode.bytes });
const invalidProof = (reason: models.proofsErrors.TrieProofReason): trie.TrieError => ({ kind: "InvalidProof", reason });

/** `f`'s result and the node hashes it made. */
function counted<A>(f: () => A): readonly [A, number] {
  nodeHashes.count = 0;
  const a = f();
  return [a, nodeHashes.count];
}

/** The first record in pre-order the mode refuses, each by where its segment ends: the reference's step 2. */
function firstRefusal(mode: trie.KeyMode, rs: readonly Rec[]): trie.TrieError | undefined {
  // the bit each record still to come starts at, the next one's on top
  const starts: number[] = [0];
  for (const r of rs) {
    const depth = starts.pop() ?? 0;
    if ("h" in r) continue;
    const end = depth + Number(r.s.n);
    if (!("c" in r)) {
      const fits = mode.kind === "fixed" ? end === mode.maxBits : end <= mode.maxBits && end % 8 === 0;
      if (!fits) return invalidProof({ kind: "LeafEnd", bit: BigInt(end), mode: wireMode(mode) });
      continue;
    }
    if (r.v !== undefined && (!mode.allowsBranchValues || end % 8 !== 0 || end > mode.maxBits)) return invalidProof({ kind: "BranchValue", bit: BigInt(end), mode: wireMode(mode) });
    if (end + 1 > mode.maxBits) return invalidProof({ kind: "BranchDepth", bit: BigInt(end), mode: wireMode(mode) });
    starts.push(...(r.c === "both" ? [end + 1, end + 1] : [end + 1]));
  }
  return undefined;
}

/** The root the records hash to, through the public node hashes, and how many leaves and branches it hashed. */
function rootOf(rs: readonly Rec[]): readonly [Uint8Array, number] {
  let next = 0;
  let nodes = 0;
  const segment = (s: models.trie.TrieSegment): trie.Segment => expectOk(trie.Segment.of(s.n, s.b), "segment");
  const hashAt = (): Uint8Array => {
    const r = required(rs[next++], "a record");
    if ("h" in r) return r.h;
    nodes++;
    if (!("c" in r)) return expectOk(T.leafHash(segment(r.s), r.v), "leaf");
    const left = r.c === "right" ? undefined : hashAt();
    const right = r.c === "left" ? undefined : hashAt();
    return expectOk(T.branchHash(segment(r.s), r.v, left, right), "branch");
  };
  const root = hashAt();
  return [root, nodes];
}

/** A seeded generator (mulberry32): one seed, one sequence. */
function seeded(seed: number): (n: number) => number {
  let a = seed >>> 0;
  return (n) => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n);
  };
}

/**
 * Records of a random partial trie, in pre-order, that decode: segments zero-padded, a branch's children and value as
 * the decoder requires. Most segments end where `mode` allows, so some proofs verify; the rest end anywhere.
 */
function randomRecords(below: (n: number) => number, mode: trie.KeyMode): Rec[] {
  const out: Rec[] = [];
  const digest = (): Uint8Array => Uint8Array.from({ length: 32 }, () => below(256));
  const segment = (n: number): models.trie.TrieSegment => {
    const b = Uint8Array.from({ length: (n + 7) >> 3 }, () => below(256));
    const tail = n % 8;
    if (tail !== 0) b[b.length - 1] = (b[b.length - 1] ?? 0) & ((0xff << (8 - tail)) & 0xff);
    return { n: BigInt(n), b };
  };
  const fitting = (depth: number): number => (mode.kind === "fixed" ? Math.max(0, mode.maxBits - depth) : (8 - (depth % 8)) % 8);
  const node = (depth: number, level: number): void => {
    const pick = depth >= mode.maxBits || level >= 4 ? below(2) : below(5);
    if (pick === 0) {
      out.push({ h: digest() });
      return;
    }
    if (pick === 1) {
      out.push({ s: segment(below(4) === 0 ? below(12) : fitting(depth)), v: digest() });
      return;
    }
    const room = Math.max(0, mode.maxBits - depth - 1);
    const n = below(4) === 0 ? below(12) : below(Math.min(room, 6) + 1);
    const c = (["left", "right", "both", "both"] as const)[below(4)] ?? "both";
    const valued = c !== "both" || below(3) === 0;
    out.push(valued ? { s: segment(n), v: digest(), c } : { s: segment(n), c });
    if (c !== "right") node(depth + n + 1, level + 1);
    if (c !== "left") node(depth + n + 1, level + 1);
  };
  node(0, 0);
  return out;
}

describe("trie verification checks the whole structure before it hashes a node", () => {
  const segment = (n: bigint, b: number[]): models.trie.TrieSegment => ({ n, b: Uint8Array.from(b) });
  const v = (i: number): Uint8Array => Uint8Array.from({ length: 32 }, () => i);
  const fixed2 = expectOk(trie.KeyMode.fixed(2), "fixed(2)");
  const variable4 = expectOk(trie.KeyMode.variable(4), "variable(4)");
  // fixed(2): under the root, two whole keys on the left, then on the right a leaf ending at bit 16, or at bit 17
  const fixedRecords = (rightBits: bigint): Rec[] => [
    { s: segment(0n, []), c: "both" },
    { s: segment(7n, [0]), c: "both" },
    { s: segment(7n, [0]), v: v(1) },
    { s: segment(7n, [0]), v: v(2) },
    { s: segment(rightBits, [0, 0]), v: v(3) },
  ];

  it("a proof whose last node breaks the mode is refused with no node hashed", () => {
    const good = expectOk(trie.TrieProof.fromRecords(T, fixedRecords(15n)), "decodes");
    const bad = expectOk(trie.TrieProof.fromRecords(T, fixedRecords(16n)), "decodes");
    const [root, nodes] = rootOf(fixedRecords(15n));
    expect(nodes).toBe(5);
    const [verified, hashed] = counted(() => trie.check(T, fixed2, root, good));
    expectOk(verified, "the good proof verifies");
    expect(hashed, "each node of the good proof hashed once").toBe(5);
    const [refused, none] = counted(() => trie.check(T, fixed2, root, bad));
    expect(expectErr(refused, "the bad proof")).toStrictEqual(invalidProof({ kind: "LeafEnd", bit: 17n, mode: { kind: "Fixed", bytes: 2 } }));
    expect(none, "no node hashed, the left subtree's included").toBe(0);
    // variable(4): a whole key on the left, then on the right a branch whose value ends at bit 4
    const valued = expectOk(
      trie.TrieProof.fromRecords(T, [
        { s: segment(0n, []), c: "both" },
        { s: segment(7n, [0]), v: v(1) },
        { s: segment(3n, [0]), v: v(2), c: "left" },
        { s: segment(3n, [0]), v: v(3) },
      ]),
      "decodes",
    );
    const [branch, unhashed] = counted(() => trie.verify(T, variable4, root, valued));
    expect(expectErr(branch, "a branch value off a byte boundary")).toStrictEqual(invalidProof({ kind: "BranchValue", bit: 4n, mode: { kind: "Variable", maxBytes: 4 } }));
    expect(unhashed, "the left leaf is not hashed").toBe(0);
  });

  it("generated proofs: the reference's refusal with no node hashed, or its root with each node hashed once", () => {
    const modes = [fixed2, variable4, expectOk(trie.KeyMode.fixed(1), "fixed(1)"), expectOk(trie.KeyMode.variable(1), "variable(1)")];
    const tally = new Map<string, number>();
    for (let seed = 1; seed <= 400; seed++) {
      const at = `seed ${String(seed)}`;
      const mode = modes[seed % modes.length] ?? fixed2;
      const rs = randomRecords(seeded(seed), mode);
      const proof = expectOk(trie.TrieProof.fromRecords(T, rs), `${at}: the records decode`);
      const [root, nodes] = rootOf(rs);
      const refusal = firstRefusal(mode, rs);
      const [result, hashed] = counted(() => trie.check(T, mode, root, proof));
      if (refusal === undefined) {
        expectOk(result, `${at}: verifies`);
        expect(hashed, `${at}: each node hashed once`).toBe(nodes);
        const other = Uint8Array.from(root, (b, i) => (i === 0 ? b ^ 1 : b));
        expect(expectErr(trie.check(T, mode, other, proof), `${at}: another root`)).toStrictEqual({ kind: "RootMismatch", expected: hexOf(other), computed: hexOf(root) });
      } else {
        expect(expectErr(result, `${at}: refused`), at).toStrictEqual(refusal);
        expect(hashed, `${at}: no node hashed`).toBe(0);
      }
      const key = refusal === undefined ? "verified" : refusal.kind === "InvalidProof" ? refusal.reason.kind : refusal.kind;
      tally.set(key, (tally.get(key) ?? 0) + 1);
    }
    // the corpus reaches every rule a decoded proof can break, and proofs that verify
    expect(Object.fromEntries([...tally].sort(([a], [b]) => a.localeCompare(b)))).toStrictEqual({ BranchDepth: 5, BranchValue: 203, LeafEnd: 32, verified: 160 });
  });

  it("trie_v3.json: each fixture hashes each node once, and each row the mode refuses hashes none", () => {
    const fixtures = vectors.fixtures.map((f) => [f.name, modeOf(f.mode), f.root, f.proof.cbor] as const);
    expect(fixtures.map(([name]) => name)).toStrictEqual(["fixed-2", "fixed-2-prefix", "variable-3", "variable-3-prefix", "fixed-2-range", "variable-3-range", "variable-3-everything", "fixed-2-twins"]);
    for (const [name, mode, root, cbor] of fixtures) {
      const rs = expectOk(models.trie.TrieProof.decode(valueOf(cbor)), `${name}: records`);
      const proof = expectOk(trie.TrieProof.decode(T, valueOf(cbor)), `${name}: decodes`);
      const [computed, nodes] = rootOf(rs);
      expect(hexOf(computed), `${name}: the reference's root`).toBe(root);
      const [result, hashed] = counted(() => trie.check(T, mode, bytes(root), proof));
      expectOk(result, `${name}: verifies`);
      expect(hashed, `${name}: each node hashed once`).toBe(nodes);
    }
    // the decoder refuses these rows (Encoding) before verification: each is named, and refused exactly as its row
    const decoderRows = [
      "branch-one-child-no-value",
      "branch-one-child-no-value-fixed",
      "branch-no-children",
      "branch-children-minus-1",
      "branch-children-4",
      "branch-children-minus-4",
      "non-zero-padding",
      "segment-length-mismatch",
      "short-digest",
      "trailing-record",
      "unfinished-branch",
    ];
    const modeRows = ["fixed-leaf-too-short", "fixed-leaf-too-long", "fixed-branch-value", "fixed-branch-too-deep", "variable-leaf-unaligned", "variable-leaf-too-long", "variable-branch-value-unaligned"];
    const decoded = vectors.malformed.map((m) => [m, trie.TrieProof.decode(T, valueOf(m.cbor))] as const);
    expect(decoded.filter(([, p]) => !p.ok).map(([m]) => m.name)).toStrictEqual(decoderRows);
    for (const [m, p] of decoded) if (!p.ok) expect(p.error, m.name).toStrictEqual(m.error);
    expect(decoded.filter(([, p]) => p.ok).map(([m]) => m.name)).toStrictEqual(modeRows);
    for (const [m, p] of decoded) {
      if (!p.ok) continue;
      const rs = expectOk(models.trie.TrieProof.decode(valueOf(m.cbor)), `${m.name}: records`);
      const [result, hashed] = counted(() => trie.check(T, modeOf(m.mode), bytes(m.root), p.value));
      expect(expectErr(result, m.name), m.name).toStrictEqual(m.error);
      expect(firstRefusal(modeOf(m.mode), rs), m.name).toStrictEqual(m.error);
      expect(hashed, `${m.name}: no node hashed`).toBe(0);
    }
  });
});
