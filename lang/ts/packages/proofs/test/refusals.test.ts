/**
 * `shared/vectors/refusals_v3.json` (docs/specs/conformance.md): every case run as section 6 of the spec defines its
 * check, and its outcome compared with the vector's: "accepted", or the refusal whole and typed, every field of it
 * normative (the reference's, `RefusalVectors.scala`, projected to the wire families).
 */
import { describe, expect, it } from "vitest";

import { codec, digestFromBytes, fromHex, MAX_WEIGHT, models, Value, type TypeMismatch } from "@kd5ujc/dilf4s-core";

import { MAX_PROOF_WEIGHT, merkle, poseidon, trie, versioned } from "../src/index.js";
import { bytes, expectOk, loadVectors, required, valueOf } from "./vectors.js";

type Case = models.refusalVectors.RefusalCase;
type Check = models.refusalVectors.RefusalCheck;
type Outcome = models.refusalVectors.RefusalOutcome;

const vectors = loadVectors("refusals_v3.json", models.refusalVectors.RefusalVectors);
const vt = expectOk(versioned.VersionedTrie.of("SHA-256", expectOk(versioned.VersionKey.unsignedLong(8), "version key")), "profile");

/** `template` with every text `"$"` replaced by `v`; templates are a few levels deep. */
function fill(template: Value, v: Value): Value {
  if (template.kind === "text") return template.value === "$" ? v : template;
  if (template.kind === "array") return expectOk(Value.array(template.items.map((x) => fill(x, v))), "array");
  if (template.kind === "map") return expectOk(Value.map(template.entries().map(([k, x]) => [k, fill(x, v)] as const)), "map");
  return template;
}

/** A `built-value`: every occurrence is the one value, shared, so building never costs the weight. */
function built(b: models.refusalVectors.BuiltValue): Value {
  return (b.steps ?? []).reduce<Value>((v, step) => {
    if ("copies" in step) return expectOk(Value.array(Array.from({ length: Number(step.copies) }, () => v)), "copies");
    const t = valueOf(step.template);
    return Array.from({ length: Number(step.times) }).reduce<Value>((x) => fill(t, x), v);
  }, valueOf(b.leaf));
}

/** A check's refusal, whole and typed, by the family its check belongs to. */
type Refused =
  | { readonly kind: "refused"; readonly family: "versionedTrie"; readonly error: versioned.VersionedTrieError }
  | { readonly kind: "refused"; readonly family: "merkle"; readonly error: merkle.MerkleError }
  | { readonly kind: "refused"; readonly family: "trie"; readonly error: trie.TrieError }
  | { readonly kind: "refused"; readonly family: "poseidonMerkle"; readonly error: poseidon.PoseidonMerkleError };

/**
 * A case's result: accepted (with a Boolean check's verdict, `undefined` for any other check), its first refusal, or an
 * argument refused as of the wrong type (a `TypeMismatch`, kept whole), which is no family's and which no row holds.
 */
type Ran = { readonly kind: "accepted"; readonly holds: boolean | undefined } | Refused | { readonly kind: "unexpected"; readonly error: TypeMismatch };

const ACCEPTED: Ran = Object.freeze({ kind: "accepted", holds: undefined });
const unexpected = (error: TypeMismatch): Ran => ({ kind: "unexpected", error });

type Checked<E> = { readonly ok: true } | { readonly ok: false; readonly error: E };
const vtRan = (r: Checked<versioned.VersionedRefusal>): Ran => (r.ok ? ACCEPTED : r.error.kind === "TypeMismatch" ? unexpected(r.error) : { kind: "refused", family: "versionedTrie", error: r.error });
const merkleRan = (r: Checked<merkle.MerkleError | TypeMismatch>): Ran => (r.ok ? ACCEPTED : r.error.kind === "TypeMismatch" ? unexpected(r.error) : { kind: "refused", family: "merkle", error: r.error });
const trieRan = (r: Checked<trie.TrieError | TypeMismatch>): Ran => (r.ok ? ACCEPTED : r.error.kind === "TypeMismatch" ? unexpected(r.error) : { kind: "refused", family: "trie", error: r.error });
const poseidonRan = (r: Checked<poseidon.PoseidonMerkleError | TypeMismatch>): Ran =>
  r.ok ? ACCEPTED : r.error.kind === "TypeMismatch" ? unexpected(r.error) : { kind: "refused", family: "poseidonMerkle", error: r.error };

/** A Boolean check's result: its verdict when accepted, else as {@link merkleRan} or {@link trieRan} give it. */
type Answered<E> = { readonly ok: true; readonly value: boolean } | { readonly ok: false; readonly error: E };
const merkleHolds = (r: Answered<merkle.MerkleError | TypeMismatch>): Ran => (r.ok ? { kind: "accepted", holds: r.value } : merkleRan(r));
const trieHolds = (r: Answered<trie.TrieError | TypeMismatch>): Ran => (r.ok ? { kind: "accepted", holds: r.value } : trieRan(r));

/**
 * A refusal as the vectors record it: its family as the one key, holding the SDK's error whole. A native extension of a
 * family's case (a field the wire family does not have) stays in it, so it equals no row and fails the case.
 */
function refusalOutcome(r: Refused): Outcome {
  switch (r.family) {
    case "versionedTrie":
      return { versionedTrie: r.error };
    case "merkle":
      return { merkle: r.error };
    case "trie":
      return { trie: r.error };
    case "poseidonMerkle":
      return { poseidonMerkle: r.error };
  }
}

/**
 * A case's result as the corpus records it: "accepted", or the refusal whole. A `TypeMismatch` stays whole, which
 * equals no outcome, so the case fails and shows it.
 */
function outcomeOf(r: Ran): Outcome | TypeMismatch {
  switch (r.kind) {
    case "accepted":
      return "accepted";
    case "refused":
      return refusalOutcome(r);
    case "unexpected":
      return r.error;
  }
}

const modeOf = (m: models.refusalVectors.RefusalMode | undefined): trie.KeyMode => {
  const x = required(m, "mode");
  return expectOk("fixed" in x ? trie.KeyMode.fixed(Number(x.fixed)) : trie.KeyMode.variable(Number(x.variable)), "mode");
};

/** The hash family's refusal of a caller's digest, as `digestFromBytes` gives it. */
type DigestRefusal = Extract<ReturnType<typeof digestFromBytes>, { readonly ok: false }>["error"];

/**
 * A caller's digest as the SDK takes it, parsed before the proof is decoded (cheap checks first, conformance.md section
 * 5): `undefined` when it is a SHA-256 digest, else its family's malformed refusal naming it, `refused`.
 */
function unparsed(digest: Uint8Array, refused: (e: DigestRefusal) => Ran): Ran | undefined {
  const d = digestFromBytes("SHA-256", digest);
  return d.ok ? undefined : refused(d.error);
}

type MerkleSubject = models.proofsErrors.MerkleDigestSubject;
const merkleDigest =
  (subject: MerkleSubject) =>
  (e: DigestRefusal): Ran =>
    e.kind === "TypeMismatch" ? unexpected(e) : { kind: "refused", family: "merkle", error: { kind: "Encoding", reason: { kind: "InvalidDigest", subject, error: e } } };
const trieRoot = (e: DigestRefusal): Ran =>
  e.kind === "TypeMismatch" ? unexpected(e) : { kind: "refused", family: "trie", error: { kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "Root" }, error: e } } };
const vtRoot = (e: DigestRefusal): Ran =>
  e.kind === "TypeMismatch" ? unexpected(e) : { kind: "refused", family: "versionedTrie", error: { kind: "Malformed", reason: { kind: "InvalidDigest", subject: "root", error: e } } };

/** The case's result, by its check (conformance.md section 6): its first refusal, or accepted. */
function run(c: Case, rootOverride?: Uint8Array): Ran {
  const input = (): Value => built(required(c.input, "input"));
  const stateKey = (): versioned.StateKey => expectOk(versioned.StateKey.parse(required(c.stateKey, "stateKey")), "state key");
  const root = (): Uint8Array => rootOverride ?? bytes(required(c.root, "root"));
  switch (c.check) {
    case "vt-value":
      return vtRan(vt.checkValue(stateKey(), input()));
    case "vt-chunk":
      return vtRan(vt.decodeChunk(c.chunk === undefined ? new Uint8Array(Number(required(c.zeros, "zeros"))) : bytes(c.chunk)));
    case "vt-delta":
      return vtRan(vt.decodeDelta(input()));
    case "vt-proof":
      return vtRan(vt.decodeProof(input()));
    case "vt-state": {
      const r = unparsed(root(), vtRoot);
      if (r !== undefined) return r;
      const p = vt.decodeProof(input());
      if (!p.ok) return vtRan(p);
      const s = vt.verifyState(root(), p.value);
      return vtRan(s.ok ? s.value.lookup(stateKey()) : s);
    }
    case "vt-historical": {
      const r = unparsed(root(), vtRoot);
      if (r !== undefined) return r;
      const p = vt.decodeProof(input());
      if (!p.ok) return vtRan(p);
      const s = vt.verifyHistoricalKey(root(), p.value, required(c.at, "at"));
      return vtRan(s.ok ? s.value.lookup(stateKey()) : s);
    }
    case "vt-replica": {
      let replica = expectOk(versioned.Replica.empty(vt), "Replica.empty");
      for (const d of required(c.inputs, "inputs")) {
        const delta = vt.decodeDelta(built(d));
        if (!delta.ok) return vtRan(delta);
        const next = replica.applyDelta(delta.value);
        if (!next.ok) return vtRan(next);
        replica = next.value;
      }
      return ACCEPTED;
    }
    case "merkle-inclusion": {
      const hashing = expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "TaggedMerkleHashing.of");
      const r = unparsed(root(), merkleDigest({ kind: "Root" })) ?? unparsed(bytes(required(c.leafHash, "leafHash")), merkleDigest({ kind: "LeafHash" }));
      if (r !== undefined) return r;
      const p = merkle.InclusionProof.decode(hashing, input());
      return merkleRan(p.ok ? merkle.checkInclusion(hashing, root(), bytes(required(c.leafHash, "leafHash")), p.value) : p);
    }
    case "merkle-consistency": {
      const hashing = expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "TaggedMerkleHashing.of");
      const r = unparsed(bytes(required(c.oldRoot, "oldRoot")), merkleDigest({ kind: "OldRoot" })) ?? unparsed(root(), merkleDigest({ kind: "NewRoot" }));
      if (r !== undefined) return r;
      const p = merkle.ConsistencyProof.decode(hashing, input());
      return merkleRan(p.ok ? merkle.checkConsistency(hashing, bytes(required(c.oldRoot, "oldRoot")), root(), p.value) : p);
    }
    case "trie-lookup": {
      const mode = modeOf(c.mode);
      const hashing = expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of");
      const r = unparsed(root(), trieRoot);
      if (r !== undefined) return r;
      const p = trie.TrieProof.decode(hashing, input());
      if (!p.ok) return trieRan(p);
      const verified = trie.check(hashing, mode, root(), p.value);
      if (!verified.ok) return trieRan(verified);
      const found = verified.value.lookup(bytes(required(c.key, "key")));
      if (!found.ok) return trieRan(found);
      // the lookup's own NotCovered answer is the check's refusal (trie_verify's for a key)
      return found.value.kind === "notCovered" ? { kind: "refused", family: "trie", error: { kind: "NotCovered", query: "key" } } : ACCEPTED;
    }
    case "vt-commit": {
      // the reference store's refusals before it writes, reproduced (this SDK has no store): what each value's depth and
      // weight alone refuse, then the weight of the delta it would serve at version 1 (no parent; the head's version
      // key and roots at their widths), `TooLarge` of the delta, then each value's measured length
      const upserts: models.versionedTrie.VersionedTrieUpsert[] = required(c.batch, "batch").map((u) => ({ k: u.stateKey, v: built(u.value) }));
      for (const u of upserts.filter((x) => x.v.depth > versioned.MAX_VALUE_DEPTH || x.v.weight > BigInt(versioned.MAX_VALUE_BYTES))) {
        const deep = vt.checkValue(expectOk(versioned.StateKey.parse(u.k), "state key"), u.v);
        if (!deep.ok) return vtRan(deep);
      }
      const head = { v: expectOk(fromHex("0000000000000001"), "vkey"), s: new Uint8Array(32), h: new Uint8Array(32) };
      // built within the largest budget, so its weight is compared here, past the default one
      const delta = expectOk(codec.encodeWithin(models.versionedTrie.VersionedTrieDelta, { head, upserts, removes: [] }, MAX_WEIGHT), "delta");
      if (delta.weight > MAX_PROOF_WEIGHT) return { kind: "refused", family: "versionedTrie", error: { kind: "TooLarge", subject: { kind: "Delta" }, limit: Number(MAX_PROOF_WEIGHT) } };
      for (const u of upserts) {
        const checked = vt.checkValue(expectOk(versioned.StateKey.parse(u.k), "state key"), u.v);
        if (!checked.ok) return vtRan(checked);
      }
      return ACCEPTED;
    }
    case "merkle-verify": {
      const hashing = expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "TaggedMerkleHashing.of");
      const head = { root: root(), size: required(c.size, "size") };
      return merkleHolds(merkle.merkleVerify(hashing, head, built(required(c.claim, "claim")), input()));
    }
    case "merkle-consistency-verify": {
      // each head whole, in argument order (its root's width, then its size's range), before the proof is decoded
      const hashing = expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "TaggedMerkleHashing.of");
      const oldHead = { root: bytes(required(c.oldRoot, "oldRoot")), size: required(c.oldSize, "oldSize") };
      const newHead = { root: root(), size: required(c.size, "size") };
      return merkleHolds(merkle.merkleConsistencyVerify(hashing, oldHead, newHead, input()));
    }
    case "trie-verify": {
      const claim = c.claim === undefined ? null : built(c.claim);
      return trieHolds(trie.trieVerify(expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of"), modeOf(c.mode), root(), bytes(required(c.key, "key")), claim, input()));
    }
    case "trie-prefix-verify": {
      const entries: readonly trie.ClaimedEntry[] = required(c.entries, "entries").map((e) => [bytes(e.key), built(e.value)] as const);
      return trieHolds(trie.triePrefixVerify(expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of"), modeOf(c.mode), root(), bytes(required(c.prefix, "prefix")), entries, input()));
    }
    case "trie-range-verify": {
      const entries: readonly trie.ClaimedEntry[] = required(c.entries, "entries").map((e) => [bytes(e.key), built(e.value)] as const);
      // no "until" is unbounded above
      const until = c.until === undefined ? null : bytes(c.until);
      return trieHolds(trie.trieRangeVerify(expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of"), modeOf(c.mode), root(), bytes(required(c.from, "from")), until, entries, input()));
    }
    case "poseidon-proof":
      return poseidonRan(poseidon.PoseidonMerkleProof.decode(input()));
  }
}

// ------------------------------------------------------------------ each refusal, whole

type Family = Refused["family"];

/** Each check's family (conformance.md section 6): the family every refusal of the check is of. */
const FAMILY: Readonly<Record<Check, Family>> = {
  "vt-value": "versionedTrie",
  "vt-chunk": "versionedTrie",
  "vt-delta": "versionedTrie",
  "vt-proof": "versionedTrie",
  "vt-state": "versionedTrie",
  "vt-historical": "versionedTrie",
  "vt-replica": "versionedTrie",
  "vt-commit": "versionedTrie",
  "merkle-inclusion": "merkle",
  "merkle-consistency": "merkle",
  "merkle-verify": "merkle",
  "merkle-consistency-verify": "merkle",
  "trie-lookup": "trie",
  "trie-verify": "trie",
  "trie-prefix-verify": "trie",
  "trie-range-verify": "trie",
  "poseidon-proof": "poseidonMerkle",
};

type Refusal = Exclude<Outcome, "accepted">;

/** A row's outcome by what it is: accepted, or a refusal of its one family. */
const outcomeKind = (o: Outcome): Family | "accepted" =>
  o === "accepted" ? "accepted" : "versionedTrie" in o ? "versionedTrie" : "merkle" in o ? "merkle" : "trie" in o ? "trie" : "poseidonMerkle";

/** The hash family's refusal of a SHA-256 digest of `actual` bytes. */
const width = (actual: number): models.hashErrors.HashError => ({ kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: BigInt(actual) });

/**
 * A check's refusal of its trusted root at `actual` bytes, the first thing it reads (cheap checks first, conformance.md
 * section 5); none for a check that takes no root.
 */
function rootRefusal(check: Check, actual: number): Refusal | undefined {
  const error = width(actual);
  switch (check) {
    case "vt-state":
    case "vt-historical":
      return { versionedTrie: { kind: "Malformed", reason: { kind: "InvalidDigest", subject: "root", error } } };
    case "merkle-inclusion":
    case "merkle-verify":
      return { merkle: { kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "Root" }, error } } };
    case "merkle-consistency":
    case "merkle-consistency-verify":
      return { merkle: { kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "NewRoot" }, error } } };
    case "trie-lookup":
    case "trie-verify":
    case "trie-prefix-verify":
    case "trie-range-verify":
      return { trie: { kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "Root" }, error } } };
    case "vt-value":
    case "vt-chunk":
    case "vt-delta":
    case "vt-proof":
    case "vt-replica":
    case "vt-commit":
    case "poseidon-proof":
      return undefined;
  }
}

describe("refusals_v3.json", { timeout: 120_000 }, () => {
  it("has 123 cases over every check: 25 accepted, and 37, 28, 29 and 4 refusals of each family", () => {
    expect(vectors.cases.length, "the corpus's cases").toBe(123);
    expect(new Set(vectors.cases.map((c) => c.check)), "the checks").toEqual(new Set(Object.keys(FAMILY)));
    const counts = new Map<Family | "accepted", number>();
    for (const c of vectors.cases) counts.set(outcomeKind(c.outcome), (counts.get(outcomeKind(c.outcome)) ?? 0) + 1);
    expect(Object.fromEntries(counts), "the outcomes").toEqual({ accepted: 25, versionedTrie: 37, merkle: 28, trie: 29, poseidonMerkle: 4 });
    expect(vectors.cases.filter((c) => c.holds !== undefined).length, "the accepted rows of the Boolean checks").toBe(15);
  });

  for (const c of vectors.cases) {
    it(c.name, () => {
      const start = performance.now();
      const ran = run(c);
      expect(outcomeOf(ran), "the row's outcome, whole").toEqual(c.outcome);
      expect(ran.kind === "accepted" ? ran.holds : undefined, "the verdict").toBe(c.holds);
      expect(performance.now() - start, "bounded work").toBeLessThan(20_000);
    });
  }

  // the boundary refuses nothing past a bound: a root longer than the digest is refused where a shorter wrong-sized one
  // is (first, before the proof is decoded), so each precedence a short root pins holds for a long one too, even one
  // too long to copy
  it("each precedence pinned with a 31-byte root holds with a 33-byte root and with a 64 MiB shared one, uncopied", () => {
    const pinned = vectors.cases.filter((c) => c.root !== undefined && bytes(c.root).length === 31);
    expect(new Set(pinned.map((c) => c.check)), "the checks pinning it").toEqual(
      new Set(["merkle-inclusion", "trie-lookup", "trie-verify", "trie-prefix-verify", "trie-range-verify", "merkle-verify", "merkle-consistency-verify", "vt-state"]),
    );
    expect(pinned.length, "the cases pinning it").toBe(11);
    const huge = new Uint8Array(new SharedArrayBuffer(64 << 20));
    for (const c of pinned) {
      expect(c.outcome, `${c.name}: the row refuses its root`).toEqual(rootRefusal(c.check, 31));
      const long = Uint8Array.from([...bytes(required(c.root, "root")), 0, 0]);
      expect(outcomeOf(run(c, long)), `${c.name}, 33 bytes`).toEqual(rootRefusal(c.check, 33));
      const before = process.memoryUsage().arrayBuffers;
      expect(outcomeOf(run(c, huge)), `${c.name}, 64 MiB`).toEqual(rootRefusal(c.check, huge.length));
      expect(process.memoryUsage().arrayBuffers - before, `${c.name}: the 64 MiB root was not copied`).toBeLessThan(1 << 20);
    }
  });
});

/**
 * The gate of conformance.md section 6, total over each family's generated kinds: a `Record` keyed by the kind union,
 * so a kind added to the schema does not compile until it is listed, as pinned by a row or exempt (a kind no input
 * reaches through an SDK's verifier). The rows are refusals_v3.json's (each of its check's family), with the refusal a
 * versioned trie's `Trie` or `Key` wraps; the `malformed` rows of merkle_v3.json and trie_v3.json; and
 * versioned_trie_v3.json's version errors and state key outcomes. Every kind is read from a row's whole error.
 */
describe("every kind of the proof families has a row, or is exempt", () => {
  type Pin = "row" | "exempt";
  const vtKinds: Readonly<Record<versioned.VersionedTrieError["kind"], Pin>> = {
    Key: "row",
    InvalidVersion: "row",
    Empty: "exempt",
    VersionNotIncreasing: "row",
    VersionConflict: "exempt",
    CommitRewrite: "exempt",
    NotRetained: "exempt",
    UnknownVersion: "row",
    RootMismatch: "row",
    NotCovered: "row",
    Malformed: "row",
    TooLarge: "row",
    TooDeep: "row",
    Store: "exempt",
    Trie: "row",
  };
  const merkleKinds: Readonly<Record<merkle.MerkleError["kind"], Pin>> = {
    IndexOutOfRange: "row",
    InvalidSizes: "row",
    InvalidProof: "row",
    RootMismatch: "row",
    Encoding: "row",
    TooLarge: "row",
  };
  const trieKinds: Readonly<Record<trie.TrieError["kind"], Pin>> = {
    InvalidKey: "row",
    MissingNode: "exempt",
    InvalidNode: "exempt",
    InvalidProof: "row",
    RootMismatch: "row",
    Encoding: "row",
    NotCovered: "row",
    TooLarge: "row",
  };
  const poseidonKinds: Readonly<Record<poseidon.PoseidonMerkleError["kind"], Pin>> = {
    Position: "row",
    Depth: "exempt",
    OccupiedPosition: "exempt",
    // only verifying reaches it, which no refusals_v3.json row does: jlvm_v3.json's pmt_verify rows pin it
    DepthMismatch: "exempt",
    Encoding: "row",
  };
  const stateKeyKinds: Readonly<Record<versioned.StateKeyError["kind"], Pin>> = {
    Empty: "row",
    TooLong: "row",
    NotUtf8: "row",
    TooManySegments: "row",
    InvalidSegment: "row",
    SegmentTooLong: "row",
    NamespaceFull: "row",
  };
  const vtv = loadVectors("versioned_trie_v3.json", models.versionedTrieVectors.VersionedTrieVectors);
  const merkleRows = loadVectors("merkle_v3.json", models.merkleVectors.MerkleVectors).malformed.map((r) => r.error.kind);
  const trieRows = loadVectors("trie_v3.json", models.trieVectors.TrieVectors).malformed.map((r) => r.error.kind);
  const versionRows = vtv.versionErrors.map((r) => r.outcome.kind);
  const stateKeyRows = [...vtv.stateKeys, ...vtv.stateKeyBytes, ...vtv.namespaces].flatMap((r) => (r.outcome === "accepted" ? [] : [r.outcome.error.kind]));

  it("every row is of its check's family", () => {
    for (const c of vectors.cases) if (c.outcome !== "accepted") expect(outcomeKind(c.outcome), c.name).toBe(FAMILY[c.check]);
  });

  const refused = vectors.cases.flatMap((c) => (c.outcome === "accepted" ? [] : [c.outcome]));
  const vtErrors = refused.flatMap((o) => ("versionedTrie" in o ? [o.versionedTrie] : []));
  const vtRows = new Set<string>([...vtErrors.map((e) => e.kind), ...versionRows]);
  const merklePinned = new Set<string>([...refused.flatMap((o) => ("merkle" in o ? [o.merkle.kind] : [])), ...merkleRows]);
  const triePinned = new Set<string>([...refused.flatMap((o) => ("trie" in o ? [o.trie.kind] : [])), ...vtErrors.flatMap((e) => (e.kind === "Trie" ? [e.error.kind] : [])), ...trieRows]);
  const poseidonPinned = new Set<string>(refused.flatMap((o) => ("poseidonMerkle" in o ? [o.poseidonMerkle.kind] : [])));
  const stateKeyPinned = new Set<string>([...vtErrors.flatMap((e) => (e.kind === "Key" ? [e.error.kind] : [])), ...stateKeyRows]);
  const families: readonly (readonly [string, Readonly<Record<string, Pin>>, Set<string>])[] = [
    ["versioned trie", vtKinds, vtRows],
    ["merkle", merkleKinds, merklePinned],
    ["trie", trieKinds, triePinned],
    ["poseidon", poseidonKinds, poseidonPinned],
    ["state key", stateKeyKinds, stateKeyPinned],
  ];
  for (const [name, kinds, rows] of families) {
    it(`${name}: a row exactly for each kind not exempt`, () => {
      expect(Object.entries(kinds).filter(([k, pin]) => (pin === "row") !== rows.has(k))).toEqual([]);
      expect([...rows].filter((k) => !(k in kinds))).toEqual([]);
    });
  }
});
