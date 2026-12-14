import { describe, expect, it, vi } from "vitest";

import { cbor, describeSchemaReason, models, Preview, Value, type TypeMismatch } from "@kd5ujc/dilf4s-core";

import { trie, versioned } from "../src/index.js";
import { VERSIONED } from "../src/versioned-internal.js";
import { argMismatch, bytes, bytesValue, expectErr, expectOk, int, loadVectors, required, valueOf, hexOf, snapshotBudget } from "./vectors.js";

const vectors = loadVectors("versioned_trie_v3.json", models.versionedTrieVectors.VersionedTrieVectors);
const versionKey = expectOk(versioned.VersionKey.unsignedLong(Number(vectors.width)), "version key");
const vt = expectOk(versioned.VersionedTrie.of("SHA-256", versionKey), "profile");
const root = bytes(vectors.root);
const key = (s: string): versioned.StateKey => expectOk(versioned.StateKey.parse(s), `state key ${s}`);
const ns = (s: string): versioned.StateNamespace => expectOk(versioned.StateNamespace.parse(s), `namespace ${s}`);
const proofOf = (hex: string): versioned.VersionedTrieProof<bigint> => expectOk(vt.decodeProof(valueOf(hex)), "proof decodes");
const finalHead = expectOk(vt.decodeHead(valueOf(vectors.head.cbor)), "head decodes");

/** A version's key, as a refusal names it: its full lowercase hex at the profile's width. */
const vhex = (v: bigint): string => hexOf(expectOk(versionKey.encode(v), "a version key"));
/** The hash family's refusal of a SHA-256 digest of `actual` bytes. */
const width = (actual: number): models.hashErrors.HashError => ({ kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: BigInt(actual) });
const malformed = (reason: models.proofsErrors.VtMalformedReason): versioned.VersionedTrieError => ({ kind: "Malformed", reason });
const snapshot = (refusal: models.proofsErrors.VtSnapshotRefusal): versioned.VersionedTrieError => malformed({ kind: "Snapshot", refusal });
/** The largest version of an 8-byte `Long` key, 2^63 - 1. */
const LONG_MAX = (1n << 63n) - 1n;

const entriesHex = (es: readonly versioned.StateEntry[]): unknown => es.map(([k, h]) => [k.value, hexOf(h)]);

/** A state-key outcome as the vectors record it: "accepted", or the refusal whole. */
function keyOutcome(r: { readonly ok: true } | { readonly ok: false; readonly error: versioned.StateKeyError | TypeMismatch }): models.versionedTrieVectors.VtStateKeyOutcome {
  if (r.ok) return "accepted";
  const e = r.error;
  // a vector's key is text, so its parse is never a TypeMismatch: one fails the case, its reason shown
  if (e.kind === "TypeMismatch") return expect.unreachable(`a TypeMismatch: ${describeSchemaReason(e.reason)}`);
  return { error: e };
}

/** A section's rows and how many of them are refused. */
const tally = (rows: readonly { readonly outcome: unknown }[]): { readonly rows: number; readonly refused: number } => ({ rows: rows.length, refused: rows.filter((c) => c.outcome !== "accepted").length });

describe("versioned_trie_v3.json", () => {
  it("the empty state root", () => {
    expect(hexOf(vt.hashing.empty)).toBe(vectors.emptyStateRoot);
  });

  it("the head KAT: the head's wire form and its top-trie root", () => {
    const h = vectors.head;
    expect(finalHead.version).toBe(h.version);
    expect(hexOf(expectOk(versionKey.encode(h.version), "vkey"))).toBe(h.vkey);
    expect([hexOf(finalHead.stateRoot), hexOf(finalHead.historyRoot)]).toEqual([h.stateRoot, h.historyRoot]);
    expect(hexOf(expectOk(cbor.encode(expectOk(vt.encodeHead(finalHead), "encodes")), "encodes"))).toBe(h.cbor);
    // built from its bounded parts, the head is the generated encoder's value
    const generated = models.versionedTrie.VersionedTrieHead.encode({ v: expectOk(versionKey.encode(h.version), "vkey"), s: finalHead.stateRoot, h: finalHead.historyRoot });
    expect(expectOk(cbor.encode(expectOk(vt.encodeHead(finalHead), "encodes")), "encodes")).toStrictEqual(expectOk(cbor.encode(expectOk(generated, "the generated encoder")), "its encoding"));
    expect(hexOf(expectOk(vt.root(finalHead), "root"))).toBe(h.root);
    expect(h.root).toBe(vectors.root);
  });

  it("every commit's delta replays through a replica to its roots", () => {
    let replica = expectOk(versioned.Replica.empty(vt), "Replica.empty");
    for (const c of vectors.commits) {
      const delta = expectOk(vt.decodeDelta(valueOf(c.delta)), `delta ${c.version.toString()}`);
      expect(delta.upserts.map(([k, v]) => [k.value, hexOf(expectOk(cbor.encode(v), "encodes"))])).toEqual(c.upserts.map((u) => [u.key, u.value]));
      expect(delta.removes.map((k) => k.value)).toEqual(c.removes);
      replica = expectOk(replica.applyDelta(delta), `applies ${c.version.toString()}`);
      expect(replica.head?.version).toBe(c.version);
      expect(hexOf(replica.head?.stateRoot ?? new Uint8Array(0))).toBe(c.stateRoot);
      expect(hexOf(replica.head?.historyRoot ?? new Uint8Array(0))).toBe(c.historyRoot);
      expect(hexOf(expectOk(replica.root(), "root") ?? new Uint8Array(0))).toBe(c.root);
    }
    expect(hexOf(expectOk(replica.root(), "root") ?? new Uint8Array(0))).toBe(vectors.root);
  });

  it("the snapshot restores, chunk by chunk, to the root", () => {
    const chunks = vectors.snapshot.chunks.map(bytes);
    for (const c of chunks) {
      const decoded = expectOk(vt.decodeChunk(c), "chunk decodes");
      if (decoded.kind !== "head") expect(decoded.kind === "state" ? decoded.entries.length : decoded.versions.length).toBeLessThanOrEqual(Number(vectors.snapshot.chunkEntries));
    }
    const replica = expectOk(versioned.Replica.restore(vt, finalHead, chunks, snapshotBudget), "restores");
    expect(hexOf(expectOk(replica.root(), "root") ?? new Uint8Array(0))).toBe(vectors.root);
    expect(replica.history().map(([v]) => v)).toEqual(vectors.commits.map((c) => c.version));
    expect(expectOk(replica.get(key("oracle/a/b")), "get")).toEqual(expectOk(Value.text("a"), "text"));
  });

  it("has 34 state keys (26 refused), 8 state key byte strings (6 refused) and 8 namespaces (5 refused)", () => {
    expect(tally(vectors.stateKeys), "stateKeys").toEqual({ rows: 34, refused: 26 });
    expect(tally(vectors.stateKeyBytes), "stateKeyBytes").toEqual({ rows: 8, refused: 6 });
    expect(tally(vectors.namespaces), "namespaces").toEqual({ rows: 8, refused: 5 });
  });

  it.each(vectors.stateKeys.map((c) => [JSON.stringify(c.key).slice(0, 40), c] as const))("state key %s", (_, c) => {
    expect(keyOutcome(versioned.StateKey.parse(c.key)), "the grammar with its limits, the refusal whole").toEqual(c.outcome);
    // the schema's typed encoder (its size, then its pattern): accepted, or its whole refusal as the row holds it
    // (decoded through the generated codec of codec-errors.cddl), compared with this SDK's own
    const encoded = models.versionedTrie.StateKey.encode(c.key);
    expect(encoded.ok ? "accepted" : { error: encoded.error }, "the schema's encoder").toStrictEqual(c.schema);
    // its decoder refuses the same texts, with the encoder's reason at the root
    const text = Value.text(c.key);
    const reason = c.schema === "accepted" ? null : c.schema.error.kind === "TypeMismatch" ? c.schema.error.reason : undefined;
    if (text.ok) {
      const decoded = models.versionedTrie.StateKey.decode(text.value);
      expect(decoded.ok ? "accepted" : decoded.error, "the schema's decoder").toEqual(reason === null ? "accepted" : { path: [], reason });
    }
  });

  it.each(vectors.stateKeyBytes.map((c) => [c.bytes.slice(0, 40), c] as const))("state key bytes %s", (_, c) => {
    expect(keyOutcome(versioned.StateKey.fromBytes(bytes(c.bytes))), "the refusal whole").toEqual(c.outcome);
  });

  it.each(vectors.namespaces.map((c) => [JSON.stringify(c.namespace).slice(0, 40), c] as const))("namespace %s", (_, c) => {
    expect(keyOutcome(versioned.StateNamespace.parse(c.namespace)), "the refusal whole").toEqual(c.outcome);
  });

  it("coverage (conformance.md section 6): every StateKeyError kind has a row", () => {
    // a Record over the SDK's kinds: a kind added to StateKeyError does not compile until it is listed here
    const coverage: Record<versioned.StateKeyError["kind"], models.codecErrors.StateKeyErrorKind> = {
      Empty: "Empty",
      TooLong: "TooLong",
      NotUtf8: "NotUtf8",
      TooManySegments: "TooManySegments",
      InvalidSegment: "InvalidSegment",
      SegmentTooLong: "SegmentTooLong",
      NamespaceFull: "NamespaceFull",
    };
    // and every kind the schema names is one of the SDK's
    const toSdk = (k: models.codecErrors.StateKeyErrorKind): versioned.StateKeyError["kind"] => k;
    expect(toSdk("NamespaceFull")).toBe("NamespaceFull");
    const outcomes = [...vectors.stateKeys, ...vectors.stateKeyBytes, ...vectors.namespaces].map((c) => c.outcome);
    const pinned = new Set<string>(outcomes.flatMap((o) => (o === "accepted" ? [] : [o.error.kind])));
    expect(Object.values(coverage).filter((k) => !pinned.has(k))).toEqual([]);
  });

  describe.each(vectors.proofs.map((p) => [p.name, p] as const))("proof %s", (_, p) => {
    const proof = proofOf(p.cbor);
    const at = p.at;

    it("the head binds to the root", () => {
      expect(expectOk(vt.sameHead(proof.head, finalHead), "compares")).toBe(true);
    });

    switch (p.kind) {
      case "state":
      case "historical":
        it("answers its claims and listings", () => {
          const state = expectOk(p.kind === "state" ? vt.verifyState(root, proof) : vt.verifyHistoricalKey(root, proof, at ?? -1n), "verifies");
          for (const c of p.claims ?? []) {
            const claimed = c.value === undefined ? null : valueOf(c.value);
            expect(expectOk(state.holds(key(c.key), claimed), "holds"), c.key).toBe(true);
            const looked = expectOk(state.lookup(key(c.key)), "lookup");
            expect(looked === null ? null : hexOf(looked)).toBe(claimed === null ? null : hexOf(expectOk(vt.valueHash(claimed), "encodes")));
            if (claimed !== null) expect(expectOk(state.holds(key(c.key), int(424242n)), "holds"), "another value").toBe(false);
          }
          for (const l of p.listings ?? []) {
            expect(entriesHex(expectOk(state.namespace(ns(l.namespace)), "listing")), l.namespace).toEqual(l.entries.map((e) => [e.key, hexOf(expectOk(vt.valueHash(valueOf(e.value)), "encodes"))]));
          }
        });
        break;
      case "version":
        it("answers whether the version was committed", () => {
          const r = expectOk(vt.verifyVersion(root, proof, at ?? -1n), "verifies");
          expect(r === null ? undefined : hexOf(r)).toBe(p.answer?.stateRoot);
          expect(expectErr(vt.verifyVersion(root, proof, (at ?? 0n) + 1n), "another version")).toEqual(malformed({ kind: "VersionMismatch", actual: vhex(at ?? 0n), expected: vhex((at ?? 0n) + 1n) }));
        });
        break;
      case "asOf":
        it("answers the latest version at or before its time", () => {
          const r = expectOk(vt.verifyAsOf(root, proof, at ?? -1n), "verifies");
          expect(r === null ? {} : { version: r.version, stateRoot: hexOf(r.stateRoot) }).toEqual(p.answer);
        });
        break;
      case "head":
        it("proves the head invariant", () => {
          const h = expectOk(vt.verifyHead(root, proof), "verifies");
          expect(expectOk(vt.sameHead(h, finalHead), "compares")).toBe(true);
        });
        break;
      case "versions":
        it("lists exactly the committed versions in its range", () => {
          const claimed = (p.versions ?? []).map((v) => [v.version ?? -1n, bytes(v.stateRoot ?? "")] as const);
          expect(expectOk(vt.verifyVersions(root, proof, at ?? -1n, p.until ?? null, claimed), "verifies")).toBe(true);
          expect(expectOk(vt.verifyVersions(root, proof, at ?? -1n, p.until ?? null, claimed.slice(1)), "verdict"), "a version left out").toBe(false);
          const forged = claimed.map(([v, s], i) => [v, i === 0 ? vt.hashing.empty : s] as const);
          expect(expectOk(vt.verifyVersions(root, proof, at ?? -1n, p.until ?? null, forged), "verdict"), "another state root").toBe(false);
        });
        break;
    }

    it("against another root, the binding fails", () => {
      expect(expectErr(vt.verifyHead(vt.hashing.empty, proof), "mismatch")).toEqual({ kind: "RootMismatch", component: "root", expected: { kind: "Digest", hex: hexOf(vt.hashing.empty) }, computed: vectors.root });
    });
  });

  it("the proof kinds the reference emits are all covered", () => {
    expect(new Set(vectors.proofs.map((p) => p.kind))).toEqual(new Set(["state", "historical", "version", "asOf", "head", "versions"]));
  });
});

describe("versioned trie checks", () => {
  const byName = (name: string): versioned.VersionedTrieProof<bigint> => proofOf(vectors.proofs.find((p) => p.name === name)?.cbor ?? "");

  it("a proof checked as the wrong kind is refused, never answered", () => {
    expect(expectErr(vt.verifyState(root, byName("key-at-version-1")), "historical as current")).toEqual(malformed({ kind: "HistoricalProofForCurrent" }));
    expect(expectErr(vt.verifyHead(root, byName("current-keys")), "no history")).toEqual(malformed({ kind: "MissingProof", part: "history" }));
    expect(expectErr(vt.verifyVersion(root, byName("current-keys"), 1n), "no at")).toEqual(malformed({ kind: "MissingVersion" }));
    expect(expectErr(vt.verifyHistoricalKey(root, byName("version-3-never-committed"), 3n), "never committed")).toEqual({ kind: "UnknownVersion", version: vhex(3n) });
  });

  it("cheap checks first: a trusted root of the wrong width is Malformed, naming it, before the proof is read", () => {
    const short = root.slice(1);
    const rootWidth = (actual: number): versioned.VersionedTrieError => malformed({ kind: "InvalidDigest", subject: "root", error: width(actual) });
    expect(expectErr(vt.verifyHead(short, byName("current-keys")), "a 31-byte root, a proof with no history")).toEqual(rootWidth(31));
    expect(expectErr(vt.verifyState(short, byName("key-at-version-1")), "a 31-byte root, a historical proof")).toEqual(rootWidth(31));
    expect(expectErr(vt.verifyVersion(new Uint8Array(33), byName("current-keys"), 1n), "a 33-byte root, a proof with no at")).toEqual(rootWidth(33));
    expect(expectErr(vt.verifyHistoricalKey(short, byName("version-3-never-committed"), 3n), "a 31-byte root, a version never committed")).toEqual(rootWidth(31));
    expect(expectErr(vt.verifyVersions(short, byName("current-keys"), 0n, null, []), "versions: a 31-byte root")).toEqual(rootWidth(31));
    expect(expectErr(vt.verifyAsOf(short, byName("current-keys"), 1n), "as of: a 31-byte root")).toEqual(rootWidth(31));
  });

  it("a head that does not hash to the root, and a top trie of another head", () => {
    const p = byName("head");
    const forgedHead = { ...p.head, stateRoot: vt.hashing.empty };
    const otherRoot = expectOk(vt.root(forgedHead), "root");
    expect(expectErr(vt.verifyHead(root, { ...p, head: forgedHead }), "forged head")).toEqual({ kind: "RootMismatch", component: "root", expected: { kind: "Digest", hex: vectors.root }, computed: hexOf(otherRoot) });
    // the top trie of the head that binds to the root, checked against the forged head's root
    const e = expectErr(vt.verifyHead(otherRoot, { ...p, head: forgedHead }), "top of another head");
    expect(e).toEqual({ kind: "Trie", error: { kind: "RootMismatch", expected: hexOf(otherRoot), computed: vectors.root } });
  });

  it("a state query the proof does not reach is NotCovered", () => {
    const state = expectOk(vt.verifyState(root, byName("current-keys")), "verifies");
    expect(expectErr(state.range(key("a"), undefined), "not covered")).toEqual({ kind: "NotCovered", query: { kind: "StateRange", from: Preview.of("a") } });
  });

  it("as-of answers must not be after the time", () => {
    const p = byName("as-of-299");
    expect(expectErr(vt.verifyAsOf(root, p, 255n), "after")).toEqual(malformed({ kind: "AnswerAfterTarget", answer: vhex(p.at?.version ?? -1n), target: vhex(255n) }));
  });

  it("decoding: malformed shapes, digests and keys", () => {
    expect(expectErr(vt.decodeProof(Value.null), "not a map")).toEqual(malformed({ kind: "Value", cause: { kind: "Decode", reason: { kind: "ExpectedType", expected: ["map"], actual: "null" }, path: [], depth: 0 } }));
    expect(expectErr(vt.decodeHead(expectOk(models.versionedTrie.VersionedTrieHead.encode({ v: new Uint8Array(7), s: new Uint8Array(32), h: new Uint8Array(32) }), "head")), "short vkey")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 8, actual: 7n } });
    expect(expectErr(vt.decodeHead(expectOk(models.versionedTrie.VersionedTrieHead.encode({ v: new Uint8Array(8), s: new Uint8Array(31), h: new Uint8Array(32) }), "head")), "short root")).toEqual(malformed({ kind: "InvalidDigest", subject: "encoded", error: width(31) }));
    expect(expectErr(vt.decodeHead(expectOk(models.versionedTrie.VersionedTrieHead.encode({ v: Uint8Array.of(0x80, 0, 0, 0, 0, 0, 0, 0), s: new Uint8Array(32), h: new Uint8Array(32) }), "head")), "2^63")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedRange", bits: 64, maximum: LONG_MAX } });
    const delta = models.versionedTrie.VersionedTrieDelta.encode({ head: { v: new Uint8Array(8), s: new Uint8Array(32), h: new Uint8Array(32) }, upserts: [], removes: ["a".repeat(65)] });
    expect(expectErr(vt.decodeDelta(expectOk(delta, "delta")), "long segment")).toEqual({ kind: "Key", error: { kind: "SegmentTooLong", key: Preview.of("a".repeat(65)), segment: 0, limit: versioned.MAX_SEGMENT_LENGTH } });
    expect(expectErr(vt.decodeChunk(new Uint8Array(versioned.MAX_CHUNK_BYTES + 1)), "too large")).toEqual({ kind: "TooLarge", subject: { kind: "SnapshotChunk" }, limit: versioned.MAX_CHUNK_BYTES });
    expect(expectErr(vt.decodeChunk(Uint8Array.of(0xff)), "not CBOR")).toEqual(malformed({ kind: "Value", cause: { kind: "Canonical", cause: { kind: "Unsupported", item: { kind: "FloatOrSimple", info: 31 }, offset: 0n } } }));
  });

  it("state keys and namespaces", () => {
    expect(expectErr(versioned.StateKey.parse("a/"), "trailing slash")).toMatchObject({ kind: "InvalidSegment", segment: 1 });
    expect(expectErr(versioned.StateKey.fromBytes(Uint8Array.of(0xc3, 0xa9)), "not ASCII")).toMatchObject({ kind: "InvalidSegment", segment: 0 });
    expect(expectErr(versioned.StateKey.fromBytes(Uint8Array.of(0xed, 0xa0, 0x80)), "a surrogate")).toEqual({ kind: "NotUtf8" });
    // versioned-trie.md section 2: an unpaired surrogate counts 3 UTF-8 bytes (no vector holds one: Rust's text cannot)
    expect(expectErr(versioned.StateKey.parse("\ud800".repeat(86)), "258 bytes")).toEqual({ kind: "TooLong", limit: 256 });
    expect(expectErr(versioned.StateKey.parse("\ud800".repeat(85)), "255 bytes")).toMatchObject({ kind: "InvalidSegment", segment: 0 });
    expect(expectErr(versioned.StateKey.parse("a".repeat(254) + "\ud800"), "257 bytes in 255 units")).toEqual({ kind: "TooLong", limit: 256 });
    expect(expectErr(versioned.StateKey.parse("a".repeat(253) + "\u{1f600}"), "257 bytes")).toEqual({ kind: "TooLong", limit: 256 });
    expect(expectErr(versioned.StateKey.parse("a".repeat(252) + "\u{1f600}"), "256 bytes")).toMatchObject({ kind: "InvalidSegment", segment: 0 });
    expect(versioned.StateNamespace.parse(Array.from({ length: 16 }, () => "a").join("/")).ok).toBe(false);
    expect(versioned.StateNamespace.parse(Array.from({ length: 15 }, () => "a").join("/")).ok).toBe(true);
    expect(versioned.StateNamespace.parse("x".repeat(64) + "/" + "x".repeat(64) + "/" + "x".repeat(64) + "/" + "x".repeat(61)).ok).toBe(false);
    expect(expectOk(ns("fiber").contains(key("fiber/1")), "contains")).toBe(true);
    expect(expectOk(ns("fiber").contains(key("fiberx/1")), "contains")).toBe(false);
  });

  // conformance.md section 8: a 1 MiB key or trie key is refused by its length, as a preview or a size
  it("a huge state key is refused with a bounded error", () => {
    const huge = 1 << 20;
    const text = expectErr(versioned.StateKey.parse("a/".repeat(huge / 2)), "a long key");
    const fromBytes = expectErr(versioned.StateKey.fromBytes(new Uint8Array(huge).fill(0xff)), "long bytes");
    const namespace = expectErr(versioned.StateNamespace.parse("x".repeat(huge)), "a long namespace");
    for (const e of [text, fromBytes, namespace]) {
      const rendered = JSON.stringify(e);
      expect(rendered.length, "the refusal renders boundedly").toBeLessThanOrEqual(512);
    }
    expect(text).toEqual({ kind: "TooLong", limit: 256 });
    expect(namespace).toEqual({ kind: "TooLong", limit: 256 });
    // refused by its length alone: nothing reads the text (a preview would read every code point)
    const reads = vi.spyOn(String.prototype, "codePointAt");
    versioned.StateKey.parse("q".repeat(huge));
    expect(reads.mock.calls.length, "code points read").toBe(0);
    reads.mockRestore();
    expect(fromBytes).toEqual({ kind: "TooLong", limit: 256 });
    const segments = expectErr(versioned.StateKey.parse("a/".repeat(100) + "a"), "too many segments");
    expect(segments.kind === "TooManySegments" ? Array.from(segments.key.head).length : -1, "a preview of at most 32 code points").toBe(32);
    expect(key("a".repeat(64)).preview().head).toBe("a".repeat(32));
  });

  it("version keys", () => {
    expect(hexOf(expectOk(versioned.VersionKey.long.encode(300n), "encodes"))).toBe("000000000000012c");
    expect(expectErr(versioned.VersionKey.long.encode(2n ** 63n), "too big")).toEqual({ kind: "InvalidVersion", reason: { kind: "ValueRange", negative: false, bits: 64, maximum: LONG_MAX } });
    expect(expectErr(versioned.VersionKey.long.encode(-1n), "negative")).toEqual({ kind: "InvalidVersion", reason: { kind: "ValueRange", negative: true, bits: 1, maximum: LONG_MAX } });
    const w2 = expectOk(versioned.VersionKey.unsignedLong(2), "width 2");
    expect(hexOf(expectOk(w2.encode(65535n), "encodes"))).toBe("ffff");
    expect(expectErr(w2.encode(65536n), "too big")).toEqual({ kind: "InvalidVersion", reason: { kind: "ValueRange", negative: false, bits: 17, maximum: 65535n } });
    expect(expectErr(w2.decode(Uint8Array.of(1)), "one byte")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 2, actual: 1n } });
    expect(expectErr(versioned.VersionKey.long.decode(bytes("8000000000000000")), "top bit set")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedRange", bits: 64, maximum: LONG_MAX } });
    expect(expectOk(versioned.VersionKey.long.decode(bytes("7fffffffffffffff")), "decodes")).toBe(2n ** 63n - 1n);
    const longWidth = { kind: "InvalidVersion", reason: { kind: "Width", format: "unsignedLong", maximum: 8 } };
    expect(expectErr(versioned.VersionKey.unsignedLong(0), "width 0")).toEqual(longWidth);
    expect(expectErr(versioned.VersionKey.unsignedLong(9), "width 9")).toEqual(longWidth);
    expect(expectErr(versioned.VersionKey.unsignedLong(1.5), "width 1.5")).toEqual(longWidth);
  });
});

describe("snapshots and replicas", () => {
  const chunks = vectors.snapshot.chunks.map(bytes);

  /**
   * The reader's outcome on the committed chunks, read from bytes within `budget`, as a `snapshot.budgets` row records
   * it: "accepted", or the first refused chunk's index, its refusal in the wire family and the total it would reach. A
   * refusal other than the budget's is no row's outcome, so it is returned as it is and fails the comparison.
   */
  const budgeted = (budget: versioned.SnapshotBudget): models.versionedTrieVectors.VtBudgetOutcome | versioned.VersionedRefusal => {
    let reader = expectOk(versioned.SnapshotReader.start(vt, finalHead, budget), "SnapshotReader.start");
    for (const [i, c] of chunks.entries()) {
      const r = reader.feedBytes(c);
      if (!r.ok) {
        if (r.error.kind !== "TooLarge" || r.error.subject.kind !== "SnapshotTotal" || !("reached" in r.error)) return r.error;
        const { reached, ...error } = r.error;
        return { chunk: BigInt(i), error, reached };
      }
      reader = r.value;
    }
    const f = reader.finish();
    return f.ok ? "accepted" : f.error;
  };

  it("every snapshot budget row, by exact name, is the reader's outcome within its budget", () => {
    expect(vectors.snapshot.budgets.map((r) => r.name), "the rows").toEqual([
      "items and bytes at the snapshot's totals",
      "items one under the snapshot's total",
      "items one over the snapshot's total",
      "bytes one under the snapshot's total",
      "bytes one over the snapshot's total",
      "items and bytes each one under: the items first",
      "a zero budget: the first state chunk's items first",
      "bytes up to the first state chunk: the second is refused",
      "items up to the state: the first history chunk is refused",
      "items up to the first state chunk, and bytes one under: the second state chunk's items",
      "the largest budget, 2^53 - 1 of each",
    ]);
    for (const row of vectors.snapshot.budgets) {
      expect(budgeted({ items: Number(row.items), bytes: Number(row.bytes) }), row.name).toEqual(row.outcome);
    }
  });
  const feedAll = (cs: readonly Uint8Array[]): versioned.VersionedRefusal | undefined => {
    let reader = expectOk(versioned.SnapshotReader.start(vt, finalHead, snapshotBudget), "SnapshotReader.start");
    for (const c of cs) {
      const r = reader.feedBytes(c);
      if (!r.ok) return r.error;
      reader = r.value;
    }
    const f = reader.finish();
    return f.ok ? undefined : f.error;
  };
  it("the reader refuses reordered, truncated, foreign and doubled snapshots at the first bad chunk", () => {
    expect(feedAll(chunks)).toBeUndefined();
    const [head, ...rest] = chunks;
    if (head === undefined) throw new Error("a head chunk");
    const decoded = rest.map((c) => expectOk(vt.decodeChunk(c), "decodes"));
    expect(feedAll(rest)).toEqual(snapshot({ kind: "MissingInitialHead" }));
    expect(feedAll([head, head])).toEqual(snapshot({ kind: "RepeatedHead" }));
    expect(feedAll(chunks.slice(0, -1))).toEqual(snapshot({ kind: "IncompleteHistory" }));
    // reversed, the last history chunk comes first and ends at the head version: nothing may follow it
    expect(feedAll([head, ...[...rest].reverse()]), "reversed").toEqual(snapshot({ kind: "AfterHeadVersion" }));
    expect(feedAll([...chunks, chunks[chunks.length - 1] ?? head])).toEqual(snapshot({ kind: "AfterHeadVersion" }));
    const stateChunks = rest.filter((_, i) => decoded[i]?.kind === "state");
    const firstKey = (c: Uint8Array | undefined): versioned.StateKey | undefined => {
      const d = c === undefined ? undefined : expectOk(vt.decodeChunk(c), "decodes");
      return d?.kind === "state" ? d.entries[0]?.[0] : undefined;
    };
    const lastKey = (c: Uint8Array | undefined): versioned.StateKey | undefined => {
      const d = c === undefined ? undefined : expectOk(vt.decodeChunk(c), "decodes");
      return d?.kind === "state" ? d.entries[d.entries.length - 1]?.[0] : undefined;
    };
    if (stateChunks.length > 1) {
      const [previous, next] = [lastKey(stateChunks[1]), firstKey(stateChunks[0])];
      expect(feedAll([head, stateChunks[1] ?? head, stateChunks[0] ?? head]), "state chunks swapped").toEqual(
        snapshot({ kind: "KeysOutOfOrder", previous: Preview.of(hexOf(previous?.bytes() ?? new Uint8Array(0))), next: Preview.of(hexOf(next?.bytes() ?? new Uint8Array(0))) }),
      );
    }
    const other = { ...finalHead, stateRoot: vt.hashing.empty };
    const foreign = expectOk(versioned.SnapshotReader.start(vt, other, snapshotBudget), "SnapshotReader.start").feedBytes(head);
    expect(foreign.ok ? undefined : foreign.error).toEqual(snapshot({ kind: "UntrustedHead" }));
  });

  it("each feed appends one node to the list its reader held and shares it, so n chunks cost O(n)", () => {
    const n = 3000;
    const keyAt = (i: number): versioned.StateKey => key(`k${i.toString().padStart(5, "0")}`);
    const stateRootOf = (es: readonly (readonly [versioned.StateKey, Value])[]): Uint8Array =>
      expectOk(trie.trieRoot(vt.hashing, vt.stateMode, es.map(([k, v]) => [k.bytes(), expectOk(vt.valueHash(v), "value hash")] as const)), "state root");
    const fedEntries = Array.from({ length: n }, (_, i) => [keyAt(i), int(BigInt(i))] as const);
    // a head committing to exactly the entries fed, so that finish rebuilds both roots
    const version = 1n;
    const stateRoot = stateRootOf(fedEntries);
    const historyRoot = expectOk(
      trie.trieRoot(vt.hashing, vt.historyMode, [[expectOk(versionKey.encode(version), "version key"), expectOk(vt.bytesHash(stateRoot), "root hash")] as const]),
      "history root",
    );
    const head = { version, stateRoot, historyRoot };
    const started = expectOk(versioned.SnapshotReader.start(vt, head, snapshotBudget), "start");
    const readers = [started, expectOk(started.feed({ kind: "head", head }), "head")];
    for (const [i, entry] of fedEntries.entries()) {
      const last = readers[readers.length - 1] ?? started;
      readers.push(expectOk(last.feed({ kind: "state", entries: [entry] }), `state chunk ${i.toString()}`));
    }
    const fed = readers[readers.length - 1] ?? started;
    const done = expectOk(fed.feed({ kind: "history", versions: [[version, stateRoot]] }), "history");
    readers.push(done);
    const copied = readers.slice(1).flatMap((r, i) => (VERSIONED.readerShares(r, readers[i] ?? started) ? [] : [i]));
    expect(copied, "feeds whose reader does not share the list of the reader it was fed from").toEqual([]);
    const [, headRead, oneChunk] = readers;
    if (headRead === undefined || oneChunk === undefined) throw new Error("readers after the head and one chunk");
    expect(VERSIONED.readerShares(fed, headRead), "a reader many chunks on is not one append away").toBe(false);
    const replica = expectOk(done.finish(), "finish");
    expect(replica.entries().map(([k, v]) => [hexOf(k.bytes()), v]), "the entries in the order they were fed").toEqual(
      fedEntries.map(([k, v]) => [hexOf(k.bytes()), v]),
    );
    expect(replica.history()).toEqual([[version, stateRoot]]);
    // an earlier reader fed again keeps its own list: the branch holds its two entries alone, and the readers fed from
    // the earlier one are unchanged
    const branchEntries = [fedEntries[0] ?? [keyAt(0), int(0n)], [keyAt(n), int(-1n)] as const] as const;
    const branch = expectOk(expectOk(oneChunk.feed({ kind: "state", entries: [branchEntries[1]] }), "branch").feed({ kind: "history", versions: [[version, stateRoot]] }), "branch history");
    expect(expectErr(branch.finish(), "branch finish")).toEqual({ kind: "RootMismatch", component: "state", expected: { kind: "Digest", hex: hexOf(stateRoot) }, computed: hexOf(stateRootOf(branchEntries)) });
    expect(expectOk(done.finish(), "finish again").entries().length, "the reader fed n chunks is unchanged by the branch").toBe(n);
  });

  it("restoring checks the roots against the trusted head", () => {
    const snapshot = { head: finalHead, entries: [] as const, history: [[finalHead.version, finalHead.stateRoot] as const] };
    expect(expectErr(versioned.Replica.fromSnapshot(vt, finalHead, snapshot, snapshotBudget), "dropped entries")).toStrictEqual({
      kind: "RootMismatch",
      component: "state",
      expected: { kind: "Digest", hex: hexOf(finalHead.stateRoot) },
      computed: hexOf(vt.hashing.empty),
    });
  });

  it("a replica owns its roots: mutating what goes in or comes out leaves it intact", () => {
    const [d1, d2] = vectors.commits.map((c) => expectOk(vt.decodeDelta(valueOf(c.delta)), "delta"));
    if (d1 === undefined || d2 === undefined) throw new Error("two deltas");
    const one = expectOk(expectOk(versioned.Replica.empty(vt), "empty").applyDelta(d1), "first");
    const root = expectOk(one.root(), "root");
    // the caller's delta head, the head getter and the history listing are all the caller's to scribble on
    d1.head.stateRoot.fill(0);
    d1.head.historyRoot.fill(0);
    one.head?.stateRoot.fill(0);
    for (const [, stateRoot] of one.history()) stateRoot.fill(0);
    expect(expectOk(one.root(), "root after")).toEqual(root);
    expectOk(one.applyDelta(d2), "the next delta still applies");

    const restored = expectOk(versioned.Replica.restore(vt, finalHead, vectors.snapshot.chunks.map(bytes), snapshotBudget), "restores");
    for (const [, stateRoot] of restored.history()) stateRoot.fill(0);
    expect(restored.history().every(([, r]) => r.some((b) => b !== 0))).toBe(true);
  });

  it("a replica refuses deltas that do not chain, go backwards, or claim another state", () => {
    const deltas = vectors.commits.map((c) => expectOk(vt.decodeDelta(valueOf(c.delta)), "delta"));
    const [d1, d2] = deltas;
    if (d1 === undefined || d2 === undefined) throw new Error("two deltas");
    const empty = expectOk(versioned.Replica.empty(vt), "Replica.empty");
    const rootHex = (h: versioned.Head<bigint>): string => hexOf(expectOk(vt.root(h), "a head's root"));
    // the replica's root and the delta's claimed parent's, each absent for none: strictly, so an absent one is no key
    expect(expectErr(empty.applyDelta(d2), "gap"), "an empty replica, a delta with a parent").toStrictEqual({ kind: "RootMismatch", component: "parent", computed: rootHex(d2.parent ?? finalHead) });
    const one = expectOk(empty.applyDelta(d1), "first");
    expect(expectErr(one.applyDelta(d1), "replay"), "a replica with a head, a delta with no parent").toStrictEqual({ kind: "RootMismatch", component: "parent", expected: { kind: "Digest", hex: rootHex(d1.head) } });
    const otherParent = { ...d1.head, stateRoot: vt.hashing.empty };
    expect(expectErr(one.applyDelta({ ...d2, parent: otherParent }), "another parent"), "both roots").toStrictEqual({
      kind: "RootMismatch",
      component: "parent",
      expected: { kind: "Digest", hex: rootHex(d1.head) },
      computed: rootHex(otherParent),
    });
    expect(expectErr(one.applyDelta({ ...d2, head: { ...d2.head, version: 1n } }), "not increasing")).toEqual({ kind: "VersionNotIncreasing", head: vhex(1n), next: vhex(1n) });
    // the state the replica computes without the dropped write: its entries after d1, d2's removes, the other upserts
    const after = new Map(one.entries().map(([k, v]) => [k.value, v] as const));
    for (const k of d2.removes) after.delete(k.value);
    for (const [k, v] of d2.upserts.slice(1)) after.set(k.value, v);
    const droppedRoot = expectOk(trie.trieRoot(vt.hashing, vt.stateMode, [...after].map(([k, v]) => [key(k).bytes(), expectOk(vt.valueHash(v), "value hash")] as const)), "state root");
    expect(expectErr(one.applyDelta({ ...d2, upserts: d2.upserts.slice(1) }), "dropped write")).toStrictEqual({
      kind: "RootMismatch",
      component: "state",
      expected: { kind: "Digest", hex: hexOf(d2.head.stateRoot) },
      computed: hexOf(droppedRoot),
    });
    expect(expectErr(one.applyDelta({ ...d2, head: { ...d2.head, historyRoot: vt.hashing.empty } }), "forged history")).toStrictEqual({
      kind: "RootMismatch",
      component: "history",
      expected: { kind: "Digest", hex: hexOf(vt.hashing.empty) },
      computed: hexOf(d2.head.historyRoot),
    });
    // a claimed root of another width is named by its width, never hex-encoded
    expect(expectErr(one.applyDelta({ ...d2, head: { ...d2.head, historyRoot: new Uint8Array(33) } }), "a 33-byte history root"), "by its width").toStrictEqual({
      kind: "RootMismatch",
      component: "history",
      expected: { kind: "Width", bytes: 33 },
      computed: hexOf(d2.head.historyRoot),
    });
    const k = key("fiber/1");
    expect(expectErr(one.applyDelta({ ...d2, upserts: [[k, int(1n)]], removes: [k] }), "both")).toEqual(malformed({ kind: "WriteRemoveOverlap" }));
    expect(expectErr(one.applyDelta({ ...d2, upserts: [[k, int(1n)], [k, int(2n)]] }), "twice")).toEqual(malformed({ kind: "DuplicateWrite" }));
    expect(expectErr(one.applyDelta({ ...d2, upserts: [[k, Value.null]] }), "null")).toEqual(malformed({ kind: "NullUpsert", key: Preview.of("fiber/1") }));
    let deep: Value = int(0n);
    for (let i = 0; i < 254; i++) deep = expectOk(Value.array([deep]), "array");
    const subject = { kind: "StateValue", key: Preview.of("fiber/1") } as const;
    expect(expectErr(one.applyDelta({ ...d2, upserts: [[k, deep]] }), "too deep")).toEqual({ kind: "TooDeep", subject, depth: versioned.MAX_VALUE_DEPTH + 1, limit: versioned.MAX_VALUE_DEPTH });
    const big = bytesValue(new Uint8Array(versioned.MAX_VALUE_BYTES));
    expect(expectErr(one.applyDelta({ ...d2, upserts: [[k, big]] }), "too large")).toEqual({ kind: "TooLarge", subject, limit: versioned.MAX_VALUE_BYTES });
  });
});

describe("versioned_trie_v3.json version keys", () => {
  it("has 9 rows, 3 refused", () => {
    expect(tally(vectors.versionKeys), "versionKeys").toEqual({ rows: 9, refused: 3 });
  });

  // "outcome" is the key's decoding, its refusal whole; an accepted version encodes to the key, and a refused one, past
  // the cap, is refused by this SDK's encoding as ValueRange, by its sign and bit length (no row holds that refusal)
  for (const c of vectors.versionKeys) {
    it(`the default key is int_to_bytes [v, 8], and stops at 2^63 - 1 both ways: version ${c.version.toString()}`, () => {
      const k = versioned.VersionKey.long;
      expect(c.key, "the key").toBe(c.version.toString(16).padStart(16, "0"));
      const decoded = k.decode(bytes(c.key));
      expect(decoded.ok ? "accepted" : decoded.error, `decode ${c.key}, the refusal whole`).toEqual(c.outcome);
      if (decoded.ok) expect(decoded.value, `decode ${c.key}`).toBe(c.version);
      const encoded = k.encode(c.version);
      const refusal: versioned.VersionedTrieError = { kind: "InvalidVersion", reason: { kind: "ValueRange", negative: false, bits: c.version.toString(2).length, maximum: LONG_MAX } };
      expect(encoded.ok ? hexOf(encoded.value) : encoded.error, `encode ${c.version.toString()}`).toEqual(c.outcome === "accepted" ? c.key : refusal);
    });
  }
});

describe("refusals name a number by its size", () => {
  it("a version of any size", () => {
    expect(expectErr(versioned.VersionKey.long.encode(1n << 1_000_000n), "refused")).toEqual({ kind: "InvalidVersion", reason: { kind: "ValueRange", negative: false, bits: 1_000_001, maximum: LONG_MAX } });
    expect(expectErr(versioned.VersionKey.long.encode(-(1n << 1_000_000n)), "refused")).toEqual({ kind: "InvalidVersion", reason: { kind: "ValueRange", negative: true, bits: 1_000_001, maximum: LONG_MAX } });
  });
});

/**
 * A `versionErrors` case under `key`: the refusal its check gives, or "accepted". A historical check asks for the
 * version `at` gives from the case's "at" (the default key's decoding of it; under a bytes key, "at" itself, as it is).
 */
function versionError<V>(key: versioned.VersionKey<V>, c: models.versionedTrieVectors.VtVersionErrorCase, at: (hex: string) => V): versioned.VersionedRefusal | "accepted" {
  const p = expectOk(versioned.VersionedTrie.of("SHA-256", key), "profile");
  switch (c.check) {
    case "replica": {
      let replica = expectOk(versioned.Replica.empty(p), "Replica.empty");
      for (const d of required(c.deltas, "deltas")) {
        const delta = p.decodeDelta(valueOf(d));
        if (!delta.ok) return delta.error;
        const next = replica.applyDelta(delta.value);
        if (!next.ok) return next.error;
        replica = next.value;
      }
      return "accepted";
    }
    case "historical": {
      const proof = expectOk(p.decodeProof(valueOf(required(c.proof, "proof"))), "proof");
      const s = p.verifyHistoricalKey(bytes(required(c.root, "root")), proof, at(required(c.at, "at")));
      return s.ok ? "accepted" : s.error;
    }
  }
}

/** The vectors' version `first` at `width` bytes: `first`, then bytes 0x30 + i mod 79 (printable ASCII, cycling). */
const versionAt = (first: number, width: number): string => hexOf(Uint8Array.from({ length: width }, (_, i) => (i === 0 ? first : 0x30 + (i % 79))));

/** Every `versionErrors` row's exact refusal, by its name. */
const VERSION_ERRORS: Readonly<Record<string, versioned.VersionedTrieError>> = Object.fromEntries([
  ...[8, 32, 1024].flatMap((w): (readonly [string, versioned.VersionedTrieError])[] => [
    [`replica: version a after c, width ${w.toString()}`, { kind: "VersionNotIncreasing", head: versionAt(3, w), next: versionAt(1, w) }],
    [`historical: version b was never committed, width ${w.toString()}`, { kind: "UnknownVersion", version: versionAt(2, w) }],
  ]),
  // under the bytes key a version of another width reaches the verifier, which refuses it before binding the proof
  ...[32, 1024].map((w): readonly [string, versioned.VersionedTrieError] => [
    `historical precedence: a version one byte short, against another root: the version first, width ${w.toString()}`,
    { kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: w, actual: BigInt(w - 1) } },
  ]),
]);

describe("versioned_trie_v3.json versionErrors: a refusal names versions by their full keys", () => {
  const rows = vectors.versionErrors;

  it("covers the default width, a wide one and the widest", () => {
    expect([...new Set(rows.map((c) => c.width))]).toEqual([8n, 32n, 1024n]);
  });

  it("pins exactly the rows of the vectors", () => {
    expect(rows.map((c) => c.name).sort()).toEqual(Object.keys(VERSION_ERRORS).sort());
  });

  for (const c of rows) {
    it(c.name, () => {
      const w = Number(c.width);
      const long = versioned.VersionKey.long;
      const e =
        w === 8
          ? versionError(long, c, (hex) => expectOk(long.decode(bytes(hex)), "at"))
          : versionError(expectOk(versioned.VersionKey.bytes(w), "bytes key"), c, bytes);
      expect(e, "the exact refusal").toEqual(VERSION_ERRORS[c.name]);
      expect(e, "the vector's outcome, whole").toEqual(c.outcome);
      const o = c.outcome;
      const keys: readonly string[] = o.kind === "UnknownVersion" ? [o.version] : o.kind === "VersionNotIncreasing" ? [o.head, o.next] : [];
      expect(keys.every((k) => k.length === 2 * w && /^([0-9a-f]{2})*$/.test(k)), "every version named by its full key").toBe(true);
    });
  }

  it("under the bytes key, every version a query names is checked before the proof is bound: InvalidVersion, never RootMismatch", () => {
    for (const w of [32, 1024]) {
      const p = expectOk(versioned.VersionedTrie.of("SHA-256", expectOk(versioned.VersionKey.bytes(w), "bytes key")), "profile");
      const row = rows.find((c) => c.check === "historical" && c.width === BigInt(w) && c.outcome.kind === "UnknownVersion");
      if (row === undefined) throw new Error(`a historical row at width ${w.toString()}`);
      const proof = expectOk(p.decodeProof(valueOf(required(row.proof, "proof"))), "proof");
      const other = p.hashing.empty;
      const at = bytes(required(row.at, "at"));
      const [short, long] = [new Uint8Array(w - 1), new Uint8Array(w + 1)];
      const width = (actual: number): versioned.VersionedTrieError => ({ kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: w, actual: BigInt(actual) } });
      expect(expectErr(p.verifyVersion(other, proof, short), "verifyVersion"), `${w.toString()}: verifyVersion`).toEqual(width(w - 1));
      expect(expectErr(p.verifyHistoricalKey(other, proof, long), "verifyHistoricalKey"), `${w.toString()}: verifyHistoricalKey`).toEqual(width(w + 1));
      expect(expectErr(p.verifyAsOf(other, proof, short), "verifyAsOf"), `${w.toString()}: verifyAsOf`).toEqual(width(w - 1));
      expect(expectErr(p.verifyVersions(other, proof, short, null, []), "from"), `${w.toString()}: verifyVersions' from`).toEqual(width(w - 1));
      expect(expectErr(p.verifyVersions(other, proof, at, long, []), "until"), `${w.toString()}: verifyVersions' until`).toEqual(width(w + 1));
      expect(expectErr(p.verifyVersions(other, proof, at, null, [[short, other]]), "a claim"), `${w.toString()}: a claimed version`).toEqual(width(w - 1));
      // a version of the key's width goes on to the binding, which fails against the other root
      const mismatch = { kind: "RootMismatch", component: "root", expected: { kind: "Digest", hex: hexOf(other) }, computed: row.root };
      expect(expectErr(p.verifyVersions(other, proof, at, null, []), "the binding"), `${w.toString()}: verifyVersions binds`).toEqual(mismatch);
      expect(expectErr(p.verifyAsOf(other, proof, at), "the binding"), `${w.toString()}: verifyAsOf binds`).toEqual(mismatch);
      // a claimed state root is a digest argument: of another width it is malformed, refused before the proof is bound,
      // never a listing that does not match
      const rootWidth = (actual: number): versioned.VersionedTrieError => ({
        kind: "Malformed",
        reason: { kind: "InvalidDigest", subject: "stateRoot", error: { kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: BigInt(actual) } },
      });
      expect(expectErr(p.verifyVersions(other, proof, at, null, [[at, new Uint8Array(31)]]), "a 31-byte claimed root"), `${w.toString()}: a short claimed root`).toEqual(rootWidth(31));
      expect(expectErr(p.verifyVersions(other, proof, at, null, [[at, new Uint8Array(33)]]), "a 33-byte claimed root"), `${w.toString()}: a long claimed root`).toEqual(rootWidth(33));
    }
  });

  it("a caller's version key wider than the history trie keys is a TypeMismatch; up to 1024 bytes it is accepted", () => {
    const own = (width: number): versioned.VersionKey<Uint8Array> => ({ width, encode: (v) => ({ ok: true, value: v }), decode: (b) => ({ ok: true, value: b }) });
    expect(versioned.VersionedTrie.of("SHA-256", own(1024)).ok).toBe(true);
    expect(expectErr(versioned.VersionedTrie.of("SHA-256", own(1025)), "width 1025")).toStrictEqual(argMismatch("versionKey", 1));
    expect(expectErr(versioned.VersionKey.bytes(1025), "bytes key 1025")).toEqual({ kind: "InvalidVersion", reason: { kind: "Width", format: "bytes", maximum: 1024 } });
    expect(expectErr(versioned.VersionKey.bytes(0), "bytes key 0")).toEqual({ kind: "InvalidVersion", reason: { kind: "Width", format: "bytes", maximum: 1024 } });
    expect(expectErr(expectOk(versioned.VersionKey.bytes(4), "bytes key").encode(new Uint8Array(5)), "5 bytes")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 4, actual: 5n } });
  });
});

describe("a snapshot's out-of-order versions are named by their full keys", () => {
  for (const w of [32, 1024]) {
    it(`at ${w.toString()} bytes, keys differing only in their last byte`, () => {
      const key = expectOk(versioned.VersionKey.bytes(w), "bytes key");
      const p = expectOk(versioned.VersionedTrie.of("SHA-256", key), "profile");
      const [a, b] = [new Uint8Array(w), new Uint8Array(w)];
      a[w - 1] = 1;
      b[w - 1] = 2;
      const root = p.hashing.empty;
      const head = { version: b, stateRoot: root, historyRoot: root };
      const reader = expectOk(expectOk(versioned.SnapshotReader.start(p, head, snapshotBudget), "start").feed({ kind: "head", head }), "head");
      const e = expectErr(reader.feed({ kind: "history", versions: [[b, root], [a, root]] }), "out of order");
      expect(e).toEqual(snapshot({ kind: "VersionsOutOfOrder", previous: hexOf(b), next: hexOf(a) }));
    });
  }
});

describe("an over-long state key", { timeout: 120_000 }, () => {
  // a million characters: "a", then 500,000 times "/a"; the schema's size is read before its pattern reads the key
  const many = "a" + "/a".repeat(500_000);
  const badEnd = many.slice(0, -1) + "A";
  const text = (s: string): Value => expectOk(Value.text(s), "text");
  const map = (entries: [string, Value][]): Value => expectOk(Value.map(entries), "map");
  const array = (items: Value[]): Value => expectOk(Value.array(items), "array");
  const key = (name: string) => ({ kind: "Key", key: Preview.of(name) }) as const;
  const index0 = { kind: "Index", index: 0 } as const;
  const bySize = (path: readonly (ReturnType<typeof key> | typeof index0)[], k: string) => ({
    kind: "Malformed",
    reason: { kind: "Value", cause: { kind: "Decode", reason: { kind: "TextLength", actual: k.length, lower: 1, upper: 256 }, path, depth: path.length } },
  });
  const head = map([
    ["v", bytesValue(new Uint8Array(8))],
    ["s", bytesValue(new Uint8Array(32))],
    ["h", bytesValue(new Uint8Array(32))],
  ]);
  const upsert = map([
    ["k", text(badEnd)],
    ["v", int(1n)],
  ]);

  it("in a delta or snapshot chunk is malformed by its size, at that key", () => {
    const upserting = map([
      ["head", head],
      ["upserts", array([upsert])],
      ["removes", array([])],
    ]);
    const removing = map([
      ["head", head],
      ["upserts", array([])],
      ["removes", array([text(many)])],
    ]);
    expect(expectErr(vt.decodeDelta(upserting), "a delta upserting it")).toEqual(bySize([key("upserts"), index0, key("k")], badEnd));
    expect(expectErr(vt.decodeDelta(removing), "a delta removing it")).toEqual(bySize([key("removes"), index0], many));
    const chunk = expectOk(cbor.encode(map([["state", array([upsert])]])), "the chunk's bytes");
    expect(expectErr(vt.decodeChunk(chunk), "a snapshot state chunk holding it")).toEqual(bySize([key("state"), index0, key("k")], badEnd));
  });

  it("is refused by its length by the parser, before it is read", () => {
    expect(expectErr(versioned.StateKey.parse(many), "the parser")).toEqual({ kind: "TooLong", limit: 256 });
  });
});
