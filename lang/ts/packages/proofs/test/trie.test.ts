import { describe, expect, it } from "vitest";

import { codec, models, Value, type Result, type TypeMismatch } from "@kd5ujc/dilf4s-core";

import { MAX_PROOF_WEIGHT, trie } from "../src/index.js";
import { TRIE } from "../src/trie-internal.js";
import { boolValue, bytes, bytesValue, expectErr, expectOk, int, loadVectors, valueOf, hexOf } from "./vectors.js";

const vectors = loadVectors("trie_v4.json", models.trieVectors.TrieVectors);
const T = expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of");

const modeOf = (m: models.trieVectors.TrieMode): trie.KeyMode =>
  expectOk("fixed" in m ? trie.KeyMode.fixed(Number(m.fixed)) : trie.KeyMode.variable(Number(m.variable)), "mode");

/** The hash family's refusal of a SHA-256 digest of `actual` bytes. */
const width = (actual: number): models.hashErrors.HashError => ({ kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: BigInt(actual) });
const encoding = (reason: models.proofsErrors.TrieEncodingReason): trie.TrieError => ({ kind: "Encoding", reason });
/** A trusted root of `actual` bytes. */
const rootWidth = (actual: number): trie.TrieError => encoding({ kind: "InvalidDigest", subject: { kind: "Root" }, error: width(actual) });
/** A record's digest of `actual` bytes, by the record's pre-order index and its field. */
const recordWidth = (index: number, field: models.proofsErrors.TrieRecordField, actual: number): trie.TrieError => encoding({ kind: "InvalidDigest", subject: { kind: "Record", index, field }, error: width(actual) });
/** A proof whose value does not decode, refused at the root for `reason`. */
const undecoded = (reason: models.codecErrors.DecodeReason): trie.TrieError => encoding({ kind: "Value", cause: { kind: "Decode", reason, path: [], depth: 0 } });
/** A proof over MAX_PROOF_WEIGHT, refused before it is decoded, as its value is. */
const OVER: trie.TrieError = undecoded({ kind: "OverWeight", limit: MAX_PROOF_WEIGHT });
const invalidProof = (reason: models.proofsErrors.TrieProofReason): trie.TrieError => ({ kind: "InvalidProof", reason });
const fixedMode = (bytes: number): models.proofsErrors.TrieKeyMode => ({ kind: "Fixed", bytes });
const variableMode = (maxBytes: number): models.proofsErrors.TrieKeyMode => ({ kind: "Variable", maxBytes });

const listingHex = (l: trie.Listing): unknown => (l.kind === "listed" ? l.entries.map((e) => ({ key: hexOf(e.key), valueHash: hexOf(e.valueHash) })) : "notCovered");

const lookupHex = (l: trie.Lookup): unknown => (l.kind === "present" ? { present: hexOf(l.valueHash) } : l.kind);

const verifiedOf = (mode: trie.KeyMode, root: Uint8Array, proof: trie.TrieProof): trie.VerifiedTrieProof => {
  const v = expectOk(trie.verify(T, mode, root, proof), "verifies");
  if (v === null) throw new Error("root mismatch");
  return v;
};

describe("trie_v4.json", () => {
  it("the empty root", () => {
    expect(hexOf(T.empty)).toBe(vectors.emptyRoot);
  });

  it("node hashes", () => {
    const { leaf, branch } = vectors.nodeHashes;
    const ls = expectOk(trie.Segment.of(leaf.segment.bits, bytes(leaf.segment.bytes)), "segment");
    expect(hexOf(expectOk(T.leafHash(ls, bytes(leaf.valueHash)), "leafHash"))).toBe(leaf.hash);
    const bs = expectOk(trie.Segment.of(branch.segment.bits, bytes(branch.segment.bytes)), "segment");
    expect(hexOf(expectOk(T.branchHash(bs, bytes(branch.valueHash), bytes(branch.left), undefined), "branchHash"))).toBe(branch.hash);
  });

  it("the fixtures", () => {
    expect(vectors.fixtures.map((f) => f.name)).toEqual([
      "fixed-2",
      "fixed-2-prefix",
      "variable-3",
      "variable-3-prefix",
      "fixed-2-range",
      "variable-3-range",
      "variable-3-everything",
      "fixed-2-twins",
    ]);
    const ranges = vectors.fixtures.flatMap((f) => f.proof.rangeListings);
    expect([ranges.length, ranges.filter((r) => r.result === "notCovered").length], "range listings, and those not covered").toEqual([21, 7]);
  });

  describe.each(vectors.fixtures.map((f) => [f.name, f] as const))("%s", (_, f) => {
    const mode = modeOf(f.mode);
    const root = bytes(f.root);
    const proof = expectOk(trie.TrieProof.decode(T, valueOf(f.proof.cbor)), "decodes");

    it("entries hash as the reference does, and build the root", () => {
      const built = expectOk(trie.trieRoot(T, mode, f.entries.map((e) => [bytes(e.key), bytes(e.valueHash)] as const)), "builds");
      expect(hexOf(built)).toBe(f.root);
      const reversed = expectOk(trie.trieRoot(T, mode, [...f.entries].reverse().map((e) => [bytes(e.key), bytes(e.valueHash)] as const)), "builds");
      expect(hexOf(reversed), "independent of order").toBe(f.root);
    });

    it("the proof re-encodes to the same records", () => {
      const encoded = expectOk(proof.encode(), "encodes");
      expect(encoded).toEqual(valueOf(f.proof.cbor));
    });

    it("lookups", () => {
      const v = verifiedOf(mode, root, proof);
      for (const l of f.proof.lookups) expect(lookupHex(expectOk(v.lookup(bytes(l.key)), "lookup")), l.key).toEqual(l.result);
    });

    it("prefix listings", () => {
      const v = verifiedOf(mode, root, proof);
      for (const p of f.proof.prefixListings) expect(listingHex(expectOk(v.prefix(bytes(p.prefix)), "prefix")), p.prefix).toEqual(p.entries);
    });

    it("range listings", () => {
      const v = verifiedOf(mode, root, proof);
      for (const r of f.proof.rangeListings) {
        const expected = r.result === "notCovered" ? "notCovered" : r.result.entries;
        expect(listingHex(expectOk(v.range(bytes(r.from), r.until === undefined ? undefined : bytes(r.until)), "range")), `[${r.from}, ${r.until ?? ""})`).toEqual(expected);
      }
    });

    it("every range the proof was made for is covered", () => {
      const v = verifiedOf(mode, root, proof);
      for (const r of f.proof.ranges) expect(expectOk(v.range(bytes(r.from), r.until === undefined ? undefined : bytes(r.until)), "range").kind, `[${r.from}, ${r.until ?? ""})`).toBe("listed");
    });

    it("trie_range_verify: not covered is an error; a covered range with a wrong claim is false", () => {
      // the fixtures hash raw value bytes (Trie.putValue), which no JLVM claim can name, so only wrong claims are checked here
      for (const r of f.proof.rangeListings) {
        const until = r.until === undefined ? null : bytes(r.until);
        const verdict = trie.trieRangeVerify(T, mode, root, bytes(r.from), until, [[bytes(f.entries[0]?.key ?? ""), int(0n)]], valueOf(f.proof.cbor));
        if (r.result === "notCovered") expect(expectErr(verdict, "not covered")).toEqual({ kind: "NotCovered", query: "range" });
        else expect(expectOk(verdict, "verdict")).toBe(false);
      }
    });

    it("the proof does not verify against another root", () => {
      const other = Uint8Array.from(root, (b, i) => (i === 0 ? b ^ 1 : b));
      expect(expectOk(trie.verify(T, mode, other, proof), "verdict")).toBeNull();
      expect(expectErr(trie.check(T, mode, other, proof), "mismatch")).toEqual({ kind: "RootMismatch", expected: hexOf(other), computed: f.root });
      // conformance.md sections 5 and 8: a root of the wrong width is the root's Encoding, before the proof is hashed,
      // and named by its length, never hex-encoded whole
      const huge = expectErr(trie.check(T, mode, new Uint8Array(1 << 20), proof), "a 1 MiB root");
      expect(huge).toEqual(rootWidth(1 << 20));
    });
  });
});

// a trie of committed values, as the JLVM claims them
const variable = expectOk(trie.KeyMode.variable(8), "mode");
const fixed2 = expectOk(trie.KeyMode.fixed(2), "mode");
const text = (s: string): Value => expectOk(Value.text(s), "text");
const committed: readonly (readonly [Uint8Array, Value])[] = [
  [Uint8Array.of(0x61), text("a")],
  [Uint8Array.of(0x61, 0x62), bytesValue(Uint8Array.of(0x61, 0x61))],
  [Uint8Array.of(0x62), int(7n)],
  [Uint8Array.of(0x62, 0x00, 0x01), boolValue(true)],
];
const committedRoot = expectOk(trie.trieRoot(T, variable, committed.map(([k, v]) => [k, expectOk(T.valueHash(v), "encodes")] as const)), "root");

/**
 * A full proof of a small trie, built by hand from its records: a variable(8) trie of "a" -> 1, "ab" -> 2, with root
 * Branch(segment "a" (8 bits), value, right: Leaf("ab" bits after the branch bit)).
 */
function records(value: readonly models.trie.TrieRecord[]): Value {
  return expectOk(models.trie.TrieProof.encode(value), "records encode");
}

describe("JLVM trie operations", () => {
  // the whole trie as a proof: a prefix listing of everything needs it fully expanded
  const segment = (n: bigint, b: number[]): models.trie.TrieSegment => ({ n, b: Uint8Array.from(b) });
  const v1 = expectOk(T.valueHash(int(1n)), "encodes");
  const v2 = expectOk(T.valueHash(int(2n)), "encodes");
  // "a" = 0x61 = 0110 0001, "ab" = 0x61 0x62: after the branch at bit 8 with bit 0 (0x62 = 0110 0010), 7 bits remain: 110 0010
  const full = records([
    { s: segment(8n, [0x61]), v: v1, c: "left" },
    { s: segment(7n, [0xc4]), v: v2 },
  ]);
  const hashOf = (r: Result<Uint8Array, unknown>): Uint8Array => expectOk(r, "root");
  const root = hashOf(trie.trieRoot(T, variable, [[Uint8Array.of(0x61), v1], [Uint8Array.of(0x61, 0x62), v2]]));

  it("a hand-built proof decodes and verifies", () => {
    const p = expectOk(trie.TrieProof.decode(T, full), "decodes");
    const v = verifiedOf(variable, root, p);
    expect(lookupHex(expectOk(v.lookup(Uint8Array.of(0x61, 0x62)), "lookup"))).toEqual({ present: hexOf(v2) });
    expect(lookupHex(expectOk(v.lookup(Uint8Array.of(0x61, 0x63)), "lookup"))).toBe("absent");
    expect(listingHex(expectOk(v.prefix(new Uint8Array(0)), "prefix"))).toEqual([
      { key: "61", valueHash: hexOf(v1) },
      { key: "6162", valueHash: hexOf(v2) },
    ]);
    expect(listingHex(expectOk(v.range(Uint8Array.of(0x61, 0x00)), "range"))).toEqual([{ key: "6162", valueHash: hexOf(v2) }]);
    expect(listingHex(expectOk(v.range(new Uint8Array(0), Uint8Array.of(0x61, 0x62)), "range"))).toEqual([{ key: "61", valueHash: hexOf(v1) }]);
  });

  it("trie_verify: present, absent, wrong value, null value, wrong root", () => {
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), int(1n), full), "verdict")).toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), int(2n), full), "verdict")).toBe(false);
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), null, full), "verdict")).toBe(false);
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x62), null, full), "verdict")).toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x62), Value.null, full), "verdict")).toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x62), int(1n), full), "verdict")).toBe(false);
    expect(expectOk(trie.trieVerify(T, variable, T.empty, Uint8Array.of(0x61), int(1n), full), "verdict")).toBe(false);
  });

  it("bytes and the text whose CBOR they are commit apart", () => {
    const k = Uint8Array.of(0x6b);
    const r = hashOf(trie.trieRoot(T, variable, [[k, expectOk(T.valueHash(text("a")), "encodes")]]));
    const proof = records([{ s: segment(8n, [0x6b]), v: expectOk(T.valueHash(text("a")), "encodes") }]);
    expect(expectOk(trie.trieVerify(T, variable, r, k, text("a"), proof), "verdict")).toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, r, k, bytesValue(Uint8Array.of(0x61, 0x61)), proof), "verdict")).toBe(false);
  });

  it("not covered is an error, never false", () => {
    const stubbed = records([{ s: segment(8n, [0x61]), v: v1, c: "left" }, { h: expectOk(T.leafHash(expectOk(trie.Segment.of(7n, Uint8Array.of(0xc4)), "segment"), v2), "leafHash") }]);
    expect(expectErr(trie.trieVerify(T, variable, root, Uint8Array.of(0x61, 0x62), int(2n), stubbed), "not covered")).toEqual({ kind: "NotCovered", query: "key" });
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), int(1n), stubbed), "verdict")).toBe(true);
    expect(expectErr(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), [], stubbed), "not covered")).toEqual({ kind: "NotCovered", query: "prefix" });
    expect(expectErr(trie.trieRangeVerify(T, variable, root, Uint8Array.of(0x61, 0x00), null, [], stubbed), "not covered")).toEqual({ kind: "NotCovered", query: "range" });
    const v = verifiedOf(variable, root, expectOk(trie.TrieProof.decode(T, stubbed), "decodes"));
    expect(expectErr(v.listsPrefix(new Uint8Array(0), []), "not covered")).toEqual({ kind: "NotCovered", query: "prefix" });
    expect(expectErr(v.listsRange(Uint8Array.of(0x61, 0x00), undefined, []), "not covered")).toEqual({ kind: "NotCovered", query: "range" });
    // a range that avoids the stub is covered
    expect(expectOk(trie.trieRangeVerify(T, variable, root, new Uint8Array(0), Uint8Array.of(0x61), [], stubbed), "verdict")).toBe(true);
    // [0x00, 0x6100) reaches the stub: at the bit level, keys between 0x61 and 0x6100 lie below it
    expect(expectErr(trie.trieRangeVerify(T, variable, root, new Uint8Array(0), Uint8Array.of(0x61, 0x00), [[Uint8Array.of(0x61), int(1n)]], stubbed), "not covered")).toEqual({ kind: "NotCovered", query: "range" });
  });

  it("prefix and range verification compare the whole listing", () => {
    const all: readonly trie.ClaimedEntry[] = [
      [Uint8Array.of(0x61), int(1n)],
      [Uint8Array.of(0x61, 0x62), int(2n)],
    ];
    expect(expectOk(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x61), all, full), "verdict")).toBe(true);
    expect(expectOk(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x61), all.slice(1), full), "verdict")).toBe(false);
    expect(expectOk(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x61), [...all].reverse(), full), "verdict")).toBe(false);
    expect(expectOk(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x62), [], full), "verdict")).toBe(true);
    expect(expectOk(trie.trieRangeVerify(T, variable, root, new Uint8Array(0), null, all, full), "verdict")).toBe(true);
    expect(expectOk(trie.trieRangeVerify(T, variable, root, Uint8Array.of(0x61, 0x62), null, all.slice(1), full), "verdict")).toBe(true);
    expect(expectOk(trie.trieRangeVerify(T, variable, root, Uint8Array.of(0x61, 0x62), Uint8Array.of(0x61, 0x62), [], full), "verdict")).toBe(true);
    expect(expectErr(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x61), [[Uint8Array.of(0x61), Value.null]], full), "null entry")).toEqual(encoding({ kind: "NullEntryValue" }));
  });

  it("a key invalid for the mode is InvalidKey", () => {
    expect(expectErr(trie.trieVerify(T, fixed2, root, Uint8Array.of(0x61), null, full), "invalid key")).toEqual({ kind: "InvalidKey", reason: { kind: "FixedLength", bytes: 2, actual: 1n } });
    expect(expectErr(trie.trieVerify(T, variable, root, new Uint8Array(9), null, full), "invalid key")).toEqual({ kind: "InvalidKey", reason: { kind: "VariableLength", maxBytes: 8, actual: 9n } });
    const fixedWidth = { kind: "InvalidKey", reason: { kind: "FixedWidth", maximum: trie.MAX_FIXED_BYTES } };
    expect(expectErr(trie.KeyMode.fixed(0), "mode")).toEqual(fixedWidth);
    expect(expectErr(trie.KeyMode.fixed(1025), "mode")).toEqual(fixedWidth);
    expect(expectErr(trie.KeyMode.fixed(1.5), "mode")).toEqual(fixedWidth);
    expect(expectErr(trie.KeyMode.variable(65536), "mode")).toEqual({ kind: "InvalidKey", reason: { kind: "VariableWidth", maximum: trie.MAX_VARIABLE_BYTES } });
    expect(expectErr(trie.KeyMode.variable(-1), "mode")).toEqual({ kind: "InvalidKey", reason: { kind: "VariableWidth", maximum: trie.MAX_VARIABLE_BYTES } });
  });

  it("a structure the mode forbids is InvalidProof, an error", () => {
    // in fixed(2), a branch carrying a value, and a leaf ending at the wrong depth
    expect(expectErr(trie.trieVerify(T, fixed2, root, Uint8Array.of(0x61, 0x62), null, full), "branch value")).toEqual(invalidProof({ kind: "BranchValue", bit: 8n, mode: fixedMode(2) }));
    const shortLeaf = records([{ s: segment(8n, [0x61]), v: v1 }]);
    expect(expectErr(trie.trieVerify(T, fixed2, root, Uint8Array.of(0x61, 0x62), null, shortLeaf), "short leaf")).toEqual(invalidProof({ kind: "LeafEnd", bit: 8n, mode: fixedMode(2) }));
    // in variable(1), a branch at the key-length bound: no bit is left for its child
    expect(expectErr(trie.trieVerify(T, expectOk(trie.KeyMode.variable(1), "mode"), root, Uint8Array.of(0x61), null, full), "too deep")).toEqual(invalidProof({ kind: "BranchDepth", bit: 8n, mode: variableMode(1) }));
    // a leaf ending off a byte boundary in variable mode
    const oddLeaf = records([{ s: segment(7n, [0x60]), v: v1 }]);
    expect(expectErr(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), null, oddLeaf), "odd leaf")).toEqual(invalidProof({ kind: "LeafEnd", bit: 7n, mode: variableMode(8) }));
    // a leaf past the longest key, below a branch: its end counts the branch's segment and bit
    const deepLeaf = records([{ s: segment(8n, [0x61]), v: v1, c: "right" }, { s: segment(63n, [0, 0, 0, 0, 0, 0, 0, 0]), v: v2 }]);
    expect(expectErr(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), null, deepLeaf), "deep leaf")).toEqual(invalidProof({ kind: "LeafEnd", bit: 72n, mode: variableMode(8) }));
  });

  it("cheap checks first: a root of the wrong width is Encoding, before the key, the claims and the proof", () => {
    let heavy: Value = Value.null;
    for (let i = 0; i < 30; i++) heavy = expectOk(Value.array([heavy, heavy]), "array");
    const short = root.slice(1);
    expect(expectErr(trie.trieVerify(T, variable, short, Uint8Array.of(0x61), heavy, full), "a 31-byte root, a claim over the cap")).toEqual(rootWidth(31));
    expect(expectErr(trie.trieVerify(T, fixed2, short, Uint8Array.of(0x61), null, full), "a 31-byte root, a key the mode refuses")).toEqual(rootWidth(31));
    expect(expectErr(trie.trieVerify(T, variable, new Uint8Array(33), Uint8Array.of(0x61), null, Value.null), "a 33-byte root, a proof that does not decode")).toEqual(rootWidth(33));
    expect(expectErr(trie.trieVerify(T, fixed2, root, Uint8Array.of(0x61), heavy, full), "a key the mode refuses, a claim over the cap")).toEqual({
      kind: "InvalidKey",
      reason: { kind: "FixedLength", bytes: 2, actual: 1n },
    });
    expect(expectErr(trie.triePrefixVerify(T, variable, short, new Uint8Array(0), [[Uint8Array.of(0x61), heavy]], full), "prefix: a 31-byte root, claims over the cap")).toEqual(rootWidth(31));
    expect(expectErr(trie.trieRangeVerify(T, variable, short, new Uint8Array(0), null, [[Uint8Array.of(0x61), heavy]], full), "range: a 31-byte root, claims over the cap")).toEqual(rootWidth(31));
    // check and verify: a proof the mode forbids against a root of the wrong width is the root's refusal, never RootMismatch
    const p = expectOk(trie.TrieProof.decode(T, full), "decodes");
    expect(expectErr(trie.check(T, fixed2, short, p), "check: a 31-byte root, a proof the mode forbids")).toEqual(rootWidth(31));
    expect(expectErr(trie.verify(T, fixed2, short, p), "verify: a 31-byte root, a proof the mode forbids")).toEqual(rootWidth(31));
    expect(expectErr(trie.check(T, variable, new Uint8Array(33), p), "check: a 33-byte root")).toEqual(rootWidth(33));
  });

  it("malformed records are Encoding errors", () => {
    const decode = (rs: readonly models.trie.TrieRecord[]): trie.TrieError | TypeMismatch => expectErr(trie.TrieProof.decode(T, records(rs)), "malformed");
    expect(decode([{ s: segment(8n, [0x61]), v: v1, c: "both" }, { h: v1 }])).toEqual(encoding({ kind: "UnfinishedBranches" }));
    expect(decode([{ h: v1 }, { h: v1 }])).toEqual(encoding({ kind: "TrailingRecords" }));
    expect(decode([{ s: segment(8n, [0x61]), c: "left" }, { h: v1 }])).toEqual(encoding({ kind: "BranchChildren" }));
    expect(decode([{ s: segment(7n, [0x61]), v: v1 }])).toEqual(encoding({ kind: "SegmentPadding" }));
    expect(decode([{ s: segment(9n, [0x61]), v: v1 }])).toEqual(encoding({ kind: "SegmentLength", bits: 9n, bytes: 1n }));
    expect(decode([{ s: segment(8n, [0x61, 0x00]), v: v1 }])).toEqual(encoding({ kind: "SegmentLength", bits: 8n, bytes: 2n }));
    // the length before the padding: 9 bits in one byte whose padding is not zero
    expect(decode([{ s: segment(9n, [0xff]), v: v1 }])).toEqual(encoding({ kind: "SegmentLength", bits: 9n, bytes: 1n }));
    // a count outside the wire form's range (0 to 2^63 - 1) is no segment's: bigint division truncates toward zero, so
    // (-8 + 7) / 8 = 0 bytes, and a negative count is refused outright, by its type
    const countRange = (bits: number, negative = false) => ({ kind: "TypeMismatch", reason: { kind: "IntegerRange", negative, bits, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: (1n << 63n) - 1n } } });
    expect(expectErr(trie.Segment.of(-8n, new Uint8Array(0)), "negative segment")).toStrictEqual(countRange(4, true));
    expect(expectErr(trie.Segment.of(1n << 63n, new Uint8Array(0)), "a count past 2^63 - 1")).toStrictEqual(countRange(64));
    // a record's count outside the range is no record's: the records argument (1), at the record's index
    expect(expectErr(trie.TrieProof.fromRecords(T, [{ s: segment(-8n, []), v: v1 }]), "negative record")).toStrictEqual({ kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "trieRecord", position: 1, element: 0 } });
    // each record's digest by its pre-order index and field
    expect(decode([{ h: v1.slice(1) }])).toEqual(recordWidth(0, "stubHash", 31));
    expect(decode([{ s: segment(8n, [0x61]), v: v1, c: "left" }, { s: segment(7n, [0xc4]), v: v2.slice(1) }])).toEqual(recordWidth(1, "leafValue", 31));
    expect(decode([{ s: segment(8n, [0x61]), v: Uint8Array.of(...v1, 0), c: "left" }, { h: v1 }])).toEqual(recordWidth(0, "branchValue", 33));
    expect(expectErr(trie.TrieProof.decode(T, Value.null), "not an array")).toEqual(undecoded({ kind: "ExpectedType", expected: ["array"], actual: "null" }));
    expect(expectErr(trie.trieVerify(T, variable, root.slice(1), Uint8Array.of(0x61), null, full), "short root")).toEqual(rootWidth(31));
    // a caller's value hash by its entry's index
    expect(expectErr(trie.trieRoot(T, variable, [[Uint8Array.of(0x61), v1], [Uint8Array.of(0x62), v2.slice(1)]]), "a short value hash")).toEqual(encoding({ kind: "InvalidDigest", subject: { kind: "ValueHash", index: 1 }, error: width(31) }));
    expect(expectErr(trie.trieRoot(T, variable, [[Uint8Array.of(0x61), new Uint8Array(33)]]), "a long value hash")).toEqual(encoding({ kind: "InvalidDigest", subject: { kind: "ValueHash", index: 0 }, error: width(33) }));
  });

  it("the empty proof proves the empty trie", () => {
    const empty = records([]);
    expect(expectOk(trie.trieVerify(T, variable, T.empty, Uint8Array.of(0x61), null, empty), "verdict")).toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), null, empty), "verdict")).toBe(false);
    expect(expectOk(trie.trieRangeVerify(T, variable, T.empty, new Uint8Array(0), null, [], empty), "verdict")).toBe(true);
  });

  it("a 5000-level proof decodes, verifies and lists without recursion", { timeout: 60_000 }, () => {
    const mode = expectOk(trie.KeyMode.variable(65535), "mode");
    const n = 5000;
    // keys of 1..n+1 zero bytes: a branch per key ending, each with a value and one left child, then a leaf
    const recs: models.trie.TrieRecord[] = [{ s: segment(8n, [0]), v: v1, c: "left" }];
    for (let i = 1; i < n; i++) recs.push({ s: segment(7n, [0]), v: v1, c: "left" });
    recs.push({ s: segment(7n, [0]), v: v2 });
    const r = expectOk(trie.trieRoot(T, mode, Array.from({ length: n + 1 }, (_, i) => [new Uint8Array(i + 1), i === n ? v2 : v1] as const)), "root");
    const p = expectOk(trie.TrieProof.decode(T, records(recs)), "decodes");
    const v = verifiedOf(mode, r, p);
    expect(lookupHex(expectOk(v.lookup(new Uint8Array(n + 1)), "lookup"))).toEqual({ present: hexOf(v2) });
    const all = expectOk(v.prefix(new Uint8Array(0)), "prefix");
    expect(all.kind === "listed" ? all.entries.length : -1).toBe(n + 1);
    const tail = expectOk(v.range(new Uint8Array(n)), "range");
    expect(tail.kind === "listed" ? tail.entries.length : -1).toBe(2);
    expect(expectOk(p.encode(), "encodes")).toEqual(records(recs));
  });

  it("committed values build a root, and a deep chain verifies without recursion", { timeout: 60_000 }, () => {
    expect(committedRoot).toHaveLength(32);
    // 65535-byte keys sharing all but the last bit: a single branch with a 524279-bit segment
    const mode = expectOk(trie.KeyMode.variable(65535), "mode");
    const a = new Uint8Array(65535);
    const b = Uint8Array.from(a);
    b[65534] = 1;
    const r = expectOk(trie.trieRoot(T, mode, [[a, v1], [b, v2]]), "root");
    expect(r).toHaveLength(32);
    // a deep unary chain: keys 0x00^i for i = 0..2000, each a prefix of the next
    const chain = Array.from({ length: 2001 }, (_, i) => [new Uint8Array(i), v1] as const);
    const deep = expectOk(trie.trieRoot(T, mode, chain), "root");
    expect(deep).toHaveLength(32);
  });
});

describe("trie_v4.json malformed proofs", () => {
  it("has 18 rows", () => {
    expect(vectors.malformed.length, "the rows").toBe(18);
  });

  // each row's error is the reference's refusal, whole (proofs-errors.cddl): decoding refuses the mode-free rules
  // (Encoding), verification the mode's (InvalidProof)
  for (const c of vectors.malformed) {
    it(`${c.name}: refused exactly as the row`, () => {
      const p = trie.TrieProof.decode(T, valueOf(c.cbor));
      expect(p.ok, `${c.name}: decodes exactly when the mode refuses it`).toBe(c.error.kind !== "Encoding");
      const e = expectErr(p.ok ? trie.verify(T, modeOf(c.mode), bytes(c.root), p.value) : p, c.name);
      expect(e, c.name).toEqual(c.error);
    });
  }
});

describe("refusals name a number by its size", () => {
  it("a segment length of any size", () => {
    // a count of the wire form's range is named as it is: no segment of 2^62 bits fits in no bytes
    expect(expectErr(trie.Segment.of(1n << 62n, new Uint8Array()), "refused")).toEqual(encoding({ kind: "SegmentLength", bits: 1n << 62n, bytes: 0n }));
    expect(expectErr(trie.Segment.of((1n << 63n) - 1n, new Uint8Array()), "refused")).toEqual(encoding({ kind: "SegmentLength", bits: (1n << 63n) - 1n, bytes: 0n }));
    // a wider count is no segment's at all
    expect(expectErr(trie.Segment.of(1n << 1_000_000n, new Uint8Array()), "refused")).toStrictEqual({
      kind: "TypeMismatch",
      reason: { kind: "IntegerRange", negative: false, bits: 1_000_001, lower: { kind: "Exact", value: 0n }, upper: { kind: "Exact", value: (1n << 63n) - 1n } },
    });
  });
});

describe("producing proofs", () => {
  // Every proof is built from records or a value, each bounded by MAX_PROOF_WEIGHT, so the heaviest weighs the limit
  // and encodes; one byte more is refused when it is built (Encoding), before encode's TooLarge could apply. A one-leaf
  // proof weighs 46 and its segment's bytes.
  it("a proof over MAX_PROOF_WEIGHT is never emitted: refused when built", () => {
    const leaf = (n: number): Result<trie.TrieProof, unknown> =>
      trie.TrieProof.fromRecords(T, [{ s: { n: BigInt(n * 8), b: new Uint8Array(n) }, v: new Uint8Array(32) }]);
    const heaviest = Number(MAX_PROOF_WEIGHT) - 46;
    expect(expectOk(expectOk(leaf(heaviest), "the heaviest").encode(), "encodes").weight).toBe(MAX_PROOF_WEIGHT);
    expect(expectErr(leaf(heaviest + 1), "over")).toEqual(OVER);
    expect(expectOk(expectOk(leaf(1024), "under").encode(), "under").weight <= MAX_PROOF_WEIGHT).toBe(true);
  });

  // Records whose value would weigh over MAX_PROOF_WEIGHT are refused as decode refuses their value (parity.md GAP-22,
  // closed); at exactly the limit both go on to the same checks. Each shape pads one field: a stub's digest (kept as its
  // measured length past the digest size), a leaf's value, a branch's segment bytes beside its value and child, and a
  // valid proof's trailing stub.
  it("records over MAX_PROOF_WEIGHT are refused as their value is", () => {
    const limit = Number(MAX_PROOF_WEIGHT);
    const over = OVER;
    const segment = (pad: number): unknown => encoding({ kind: "SegmentLength", bits: 8n, bytes: BigInt(pad) });
    // each shape, and the exact refusal it gets at the limit, from its padded field
    const shapes: readonly [string, (pad: number) => models.trie.TrieProof, (pad: number) => unknown][] = [
      ["stub", (pad) => [{ h: new Uint8Array(pad) }], (pad) => recordWidth(0, "stubHash", pad)],
      ["leaf", (pad) => [{ s: { n: 0n, b: new Uint8Array() }, v: new Uint8Array(pad) }], (pad) => recordWidth(0, "leafValue", pad)],
      ["branch with a value", (pad) => [{ s: { n: 8n, b: new Uint8Array(pad) }, v: new Uint8Array(32), c: "left" }, { h: new Uint8Array(32) }], segment],
      ["branch with two children", (pad) => [{ s: { n: 8n, b: new Uint8Array(pad) }, c: "both" }, { h: new Uint8Array(32) }, { h: new Uint8Array(32) }], segment],
      ["trailing", (pad) => [{ h: new Uint8Array(32) }, { h: new Uint8Array(pad) }], () => encoding({ kind: "TrailingRecords" })],
    ];
    for (const [shape, records, atLimit] of shapes) {
      const base = Number(expectOk(models.trie.TrieProof.encode(records(0)), shape).weight);
      const at = records(limit - base);
      const past = records(limit - base + 1);
      const atValue = expectOk(models.trie.TrieProof.encode(at), shape);
      // the encoder's default budget is the proof weight: it refuses the records past it before building more, so a
      // value past it is built within a larger budget
      expect(models.trie.TrieProof.encode(past), `${shape} past the limit, encoded`).toEqual({ ok: false, error: { kind: "TooLarge", limit } });
      const pastValue = expectOk(codec.encodeWithin(models.trie.TrieProof, past, MAX_PROOF_WEIGHT + 1n), shape);
      expect([atValue.weight, pastValue.weight], shape).toEqual([MAX_PROOF_WEIGHT, MAX_PROOF_WEIGHT + 1n]);
      expect(expectErr(trie.TrieProof.fromRecords(T, at), shape), `${shape} at the limit`).toEqual(atLimit(limit - base));
      expect(expectErr(trie.TrieProof.decode(T, atValue), shape), `${shape} at the limit, as a value`).toEqual(atLimit(limit - base));
      expect(expectErr(trie.TrieProof.fromRecords(T, past), shape), `${shape} past the limit`).toEqual(over);
      expect(expectErr(trie.TrieProof.decode(T, pastValue), shape), `${shape} past the limit, as a value`).toEqual(over);
      // the internal rebuilder, which the versioned proofs' parts take, is bounded too
      expect(expectErr(TRIE.fromRecords(T, past), shape), `${shape} past the limit, internally`).toEqual(over);
      expect(expectErr(TRIE.fromRecords(T, at), shape), `${shape} at the limit, internally`).toEqual(atLimit(limit - base));
    }
  });

  it("segment bytes wider than MAX_PROOF_WEIGHT, whose count matches them, are refused by their length, uncopied", () => {
    const over = OVER;
    const huge = new Uint8Array(new SharedArrayBuffer(64 << 20));
    const before = process.memoryUsage().arrayBuffers;
    const refused = trie.TrieProof.fromRecords(T, [{ s: { n: BigInt(huge.length) * 8n, b: huge }, v: new Uint8Array(32) }]);
    expect(process.memoryUsage().arrayBuffers - before, "the 64 MiB segment was not copied").toBeLessThan(1 << 20);
    expect(expectErr(refused, "over"), "refused by its weight").toEqual(over);
  });
});
