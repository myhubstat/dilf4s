import { once } from "node:events";
import { runInNewContext } from "node:vm";
import { Worker } from "node:worker_threads";

import { describe, expect, it } from "vitest";

import { models, Value, type HostType, type SchemaReason } from "@kd5ujc/dilf4s-core";

import { onePassView, ownCopy } from "@kd5ujc/dilf4s-core/internal";

import { MAX_PROOF_WEIGHT, merkle, poseidon, trie, versioned, zk } from "../src/index.js";
import { bytesEqual } from "../src/bytes.js";
import { isSized, measured, type Measured, type Oversized } from "../src/check.js";
import { bytes, expectErr, expectOk, int, loadVectors, valueOf, snapshotBudget } from "./vectors.js";

/** What a JavaScript caller, or a cast, can pass past the types. */
const bad = (x: unknown): never => x as never;
const mismatch = (reason: SchemaReason): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason } });
/** The refusal of the call's argument `position` (from 0, a receiver not counted), or of its `element`, that is not `expected`. */
const arg = (expected: HostType, position: number, element?: number): unknown =>
  mismatch(element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element });
/** The refusal of a method's receiver that is not `expected` (one built by calling a constructor from outside). */
const receiver = (expected: HostType): unknown => mismatch({ kind: "ReceiverType", expected });
const notBytes = (position: number, element?: number): unknown => arg("bytes", position, element);
const notAValue = (position: number): unknown => arg("value", position);
/** A caller's version key whose function gave what is not a result of its type. */
const notAResult = mismatch({ kind: "ValueType", expected: "callerResult" });
/** A test label for anything a caller may pass: an object is not read, so a Proxy's traps do not run for it. */
/** The hash family's refusal of a SHA-256 digest of `actual` bytes. */
const width = (actual: number): models.hashErrors.HashError => ({ kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: BigInt(actual) });
const merkleWidth = (subject: models.proofsErrors.MerkleDigestSubject, actual: number): merkle.MerkleError => ({ kind: "Encoding", reason: { kind: "InvalidDigest", subject, error: width(actual) } });
const vtWidth = (subject: models.proofsErrors.VtDigestSubject, actual: number): versioned.VersionedTrieError => ({ kind: "Malformed", reason: { kind: "InvalidDigest", subject, error: width(actual) } });
const variableLength = (actual: number): trie.TrieError => ({ kind: "InvalidKey", reason: { kind: "VariableLength", maxBytes: 8, actual: BigInt(actual) } });
/** The largest version of an 8-byte `Long` key, 2^63 - 1. */
const LONG_MAX = (1n << 63n) - 1n;

const label = (x: unknown): string => (typeof x === "object" && x !== null ? "an object" : `${typeof x} ${String(x)}`);

/** A Uint8Array subclass whose `length` says `claimed` whatever it holds. */
function liar(bytes: readonly number[], claimed: number): Uint8Array {
  class Liar extends Uint8Array {
    override get length(): number {
      return claimed;
    }
  }
  return new Liar(bytes);
}

/** A Proxy of `target` whose every trap is recorded. */
function trapped<T extends object>(target: T): { readonly proxy: T; readonly traps: string[] } {
  const traps: string[] = [];
  const handler: ProxyHandler<T> = {};
  for (const name of ["get", "has", "ownKeys", "getOwnPropertyDescriptor", "getPrototypeOf", "apply", "construct", "set", "defineProperty"] as const) {
    Reflect.set(handler, name, (...args: unknown[]) => {
      traps.push(name);
      return Reflect.apply(Reflect.get(Reflect, name) as (...a: unknown[]) => unknown, undefined, args);
    });
  }
  return { proxy: new Proxy(target, handler), traps };
}

/** A view of a SharedArrayBuffer holding `bytes`. */
function shared(bytes: readonly number[]): Uint8Array {
  const view = new Uint8Array(new SharedArrayBuffer(bytes.length));
  view.set(bytes);
  return view;
}

const empty = new Uint8Array(0);
const foreign = (bytes: readonly number[]): Uint8Array => runInNewContext(`Uint8Array.of(${bytes.join(",")})`) as Uint8Array;

/** Values that are no bytes at all, each fresh: null, undefined, a number, objects posing as bytes. */
const notBytesCases = (): unknown[] => [null, undefined, 5, "ab", { length: 2, 0: 0x61, 1: 0x62 }, { [Symbol.toStringTag]: "Uint8Array", length: 2 }, [0x61, 0x62], new Uint16Array(2)];
/** Values that are no canonical value: null, undefined, a number, objects posing as one (a null value included). */
const notValueCases = (): unknown[] => [undefined, 5, "a", { kind: "null" }, { kind: "int", value: 1n }, Object.create(Object.getPrototypeOf(int(1n)) as object)];

// ------------------------------------------------------------------ a small trie: "a" -> 1, "ab" -> 2, variable(8)

const T = expectOk(trie.TrieHashing.of("SHA-256"), "hashing");
const variable = expectOk(trie.KeyMode.variable(8), "mode");
const v1 = expectOk(T.valueHash(int(1n)), "v1");
const v2 = expectOk(T.valueHash(int(2n)), "v2");
const full: Value = expectOk(
  models.trie.TrieProof.encode([
    { s: { n: 8n, b: Uint8Array.of(0x61) }, v: v1, c: "left" },
    { s: { n: 7n, b: Uint8Array.of(0xc4) }, v: v2 },
  ]),
  "records",
);
const root = expectOk(trie.trieRoot(T, variable, [[Uint8Array.of(0x61), v1], [Uint8Array.of(0x61, 0x62), v2]]), "root");
const proof = expectOk(trie.TrieProof.decode(T, full), "proof");
const verified = (): trie.VerifiedTrieProof => {
  const v = expectOk(trie.verify(T, variable, root, proof), "verifies");
  if (v === null) throw new Error("root mismatch");
  return v;
};

describe("an array whose prototype is a revoked Proxy", () => {
  it("is refused even when empty, as an argument that is not an array, never taken as empty", () => {
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    const empty: unknown[] = [];
    Object.setPrototypeOf(empty, revoked.proxy);
    const notAnArray = { ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "array", position: 0 } } };
    expect(zk.pairing(empty as never), "a pairing's pairs").toStrictEqual(notAnArray);
    expect(poseidon.hash(empty as never), "Poseidon's inputs").toStrictEqual(notAnArray);
    expect(zk.pairing([]), "an ordinary empty array, taken").toStrictEqual({ ok: true, value: true });
  });
});

describe("a trie key is read by its internal length, for the check and the walk alike", () => {
  it("a key lying about its length never proves a present key absent", () => {
    // "ab" claiming one byte: read as "a" (the old misreading), it would walk to "a" or prove "ab" absent
    const ab = liar([0x61, 0x62], 1);
    expect(expectOk(trie.trieVerify(T, variable, root, ab, null, full), "verdict"), "absence of the present key ab").toBe(false);
    expect(expectOk(trie.trieVerify(T, variable, root, ab, int(2n), full), "verdict"), "ab holds 2").toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, root, ab, int(1n), full), "verdict"), "ab is not a's value").toBe(false);
    // "a" claiming three bytes is "a"
    const a = liar([0x61], 3);
    expect(expectOk(trie.trieVerify(T, variable, root, a, null, full), "verdict"), "absence of the present key a").toBe(false);
    expect(expectOk(trie.trieVerify(T, variable, root, a, int(1n), full), "verdict")).toBe(true);
    expect(expectOk(verified().lookup(ab), "lookup")).toEqual({ kind: "present", valueHash: v2 });
    // a key over the mode's bound, claiming to fit, is refused by its own length
    const nine = liar([1, 2, 3, 4, 5, 6, 7, 8, 9], 1);
    expect(expectErr(variable.checkKey(nine), "too long")).toEqual(variableLength(9));
    expect(expectErr(verified().lookup(nine), "too long")).toEqual(variableLength(9));
    expect(expectErr(trie.trieVerify(T, variable, root, nine, null, full), "too long")).toEqual(variableLength(9));
  });

  it("listing bounds, a prefix and claimed entries are read by their internal length", () => {
    const v = verified();
    expect(expectOk(v.prefix(liar([0x61, 0x62], 0)), "prefix")).toEqual({ kind: "listed", entries: [{ key: Uint8Array.of(0x61, 0x62), valueHash: v2 }] });
    expect(expectOk(v.range(liar([0x61, 0x62], 0)), "range")).toEqual({ kind: "listed", entries: [{ key: Uint8Array.of(0x61, 0x62), valueHash: v2 }] });
    const claim = [{ key: liar([0x61, 0x62], 1), valueHash: liar([...v2], 0) }];
    expect(expectOk(v.listsPrefix(Uint8Array.of(0x61, 0x62), claim), "verdict")).toBe(true);
    expect(expectOk(trie.triePrefixVerify(T, variable, root, liar([0x61, 0x62], 0), [[liar([0x61, 0x62], 1), int(2n)]], full), "verdict")).toBe(true);
  });

  it("a trie root built from lying keys is the root of what they hold", () => {
    expect(expectOk(trie.trieRoot(T, variable, [[liar([0x61], 5), v1], [liar([0x61, 0x62], 1), v2]]), "root")).toEqual(root);
  });

  it("an iterator that hands out one buffer again with new contents is read as it was at each step", () => {
    function* reused(): Generator<readonly [Uint8Array, Uint8Array]> {
      const key = new Uint8Array(2);
      const digest = new Uint8Array(32);
      for (const [k, d] of [
        [Uint8Array.of(0x61), v1],
        [Uint8Array.of(0x61, 0x62), v2],
      ] as const) {
        digest.set(d);
        yield [k.length === 1 ? key.subarray(0, 1).fill(0x61) : key.fill(0x61).fill(0x62, 1), digest];
      }
    }
    expect(expectOk(trie.trieRoot(T, variable, reused()), "root")).toEqual(root);
  });

  it("a Proxy reporting a length no array has is refused, never looped over", { timeout: 5_000 }, () => {
    for (const length of [Number.POSITIVE_INFINITY, 2 ** 53, 1.5, -1]) {
      const fake = new Proxy([], { get: (t, name) => (name === "length" ? length : name === "0" ? [Uint8Array.of(0x61), int(1n)] : (Reflect.get(t, name) as unknown)) });
      expect(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), fake, full), String(length)).toStrictEqual(arg("array", 4));
    }
  });
});

describe("the trie refuses an argument of the wrong type as TypeMismatch", () => {
  it("bytes that are not bytes, at every byte argument", () => {
    const v = verified();
    for (const x of notBytesCases()) {
      expect(variable.checkKey(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(v.lookup(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(v.prefix(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(v.range(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(v.range(Uint8Array.of(0), bad(x)), label(x)).toStrictEqual(x === undefined ? { ok: true, value: { kind: "listed", entries: [{ key: Uint8Array.of(0x61), valueHash: v1 }, { key: Uint8Array.of(0x61, 0x62), valueHash: v2 }] } } : notBytes(1));
      expect(v.listsPrefix(bad(x), []), label(x)).toStrictEqual(notBytes(0));
      expect(trie.trieVerify(T, variable, bad(x), Uint8Array.of(0x61), null, full), label(x)).toStrictEqual(notBytes(2));
      expect(trie.trieVerify(T, variable, root, bad(x), null, full), label(x)).toStrictEqual(notBytes(3));
      expect(trie.triePrefixVerify(T, variable, root, bad(x), [], full), label(x)).toStrictEqual(notBytes(3));
      expect(trie.trieRangeVerify(T, variable, root, bad(x), null, [], full), label(x)).toStrictEqual(notBytes(3));
      expect(trie.check(T, variable, bad(x), proof), label(x)).toStrictEqual(notBytes(2));
      expect(trie.verify(T, variable, bad(x), proof), label(x)).toStrictEqual(notBytes(2));
      expect(T.bytesHash(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(trie.Segment.of(8n, bad(x)), label(x)).toStrictEqual(notBytes(1));
    }
    // a null root never verifies: it was the empty root's stand-in nowhere, and is refused before anything is read
    expect(trie.trieVerify(T, variable, bad(null), Uint8Array.of(0x62), null, full)).toStrictEqual(notBytes(2));
  });

  it("a claimed value that is not a canonical value is never a claim of absence", () => {
    const v = verified();
    expect(expectOk(v.lookup(Uint8Array.of(0x61)), "present").kind).toBe("present");
    for (const x of notValueCases()) {
      // a plain { kind: "null" } posing as the null value would have claimed the present key "a" absent
      expect(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), bad(x), full), label(x)).toStrictEqual(notAValue(4));
      expect(trie.trieVerify(T, variable, root, Uint8Array.of(0x62), bad(x), full), label(x)).toStrictEqual(notAValue(4));
      expect(T.valueHash(bad(x)), label(x)).toStrictEqual(notAValue(0));
      expect(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), Value.null, bad(x)), label(x)).toStrictEqual(notAValue(5));
      expect(trie.TrieProof.decode(T, bad(x)), label(x)).toStrictEqual(notAValue(1));
    }
    expect(trie.trieVerify(T, variable, root, Uint8Array.of(0x61), bad(null), full), "null is the claim of absence").toEqual({ ok: true, value: false });
  });

  it("profiles, modes, proofs and segments not made here are refused, and none of a Proxy's traps runs", () => {
    const { proxy: hashingProxy, traps: t1 } = trapped(T);
    const { proxy: modeProxy, traps: t2 } = trapped(variable);
    const { proxy: proofProxy, traps: t3 } = trapped(proof);
    const { proxy: keyProxy, traps: t4 } = trapped(Uint8Array.of(0x61));
    expect(trie.trieVerify(hashingProxy, variable, root, Uint8Array.of(0x61), null, full)).toStrictEqual(arg("trieHashing", 0));
    expect(trie.trieVerify(T, modeProxy, root, Uint8Array.of(0x61), null, full)).toStrictEqual(arg("keyMode", 1));
    expect(trie.check(T, variable, root, proofProxy)).toStrictEqual(arg("trieProof", 3));
    expect(trie.trieVerify(T, variable, root, keyProxy, null, full)).toStrictEqual(notBytes(3));
    expect([...t1, ...t2, ...t3, ...t4]).toEqual([]);
    const fakes: unknown[] = [null, 5, { algorithm: "SHA-256", size: 32 }, Object.create(trie.TrieHashing.prototype)];
    for (const f of fakes) {
      expect(trie.TrieProof.decode(bad(f), full), label(f)).toStrictEqual(arg("trieHashing", 0));
      expect(trie.trieRoot(bad(f), variable, []), label(f)).toStrictEqual(arg("trieHashing", 0));
      expect(trie.TrieProof.fromRecords(bad(f), []), label(f)).toStrictEqual(arg("trieHashing", 0));
    }
    expect(trie.check(T, bad({ kind: "variable", bytes: 8 }), root, proof)).toStrictEqual(arg("keyMode", 1));
    expect(trie.check(T, variable, root, bad({ isEmpty: true }))).toStrictEqual(arg("trieProof", 3));
    expect(T.leafHash(bad({ length: 8, bytes: Uint8Array.of(0x61) }), v1)).toStrictEqual(arg("segment", 0));
    for (const a of [null, 5, "SHA-1", "sha-256"]) expect(trie.TrieHashing.of(bad(a)), label(a)).toStrictEqual(arg("hashAlgorithm", 0));
    for (const n of ["8", 8n, null]) {
      expect(trie.KeyMode.fixed(bad(n)), label(n)).toStrictEqual(arg("number", 0));
      expect(trie.KeyMode.variable(bad(n)), label(n)).toStrictEqual(arg("number", 0));
    }
    expect(trie.Segment.of(bad(8), Uint8Array.of(0x61))).toStrictEqual(arg("integer", 0));
  });

  it("claimed entries and records are read by index, each once, and refused by their place", () => {
    expect(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), bad(null), full)).toStrictEqual(arg("array", 4));
    expect(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), bad([[Uint8Array.of(0x61), int(1n)], [Uint8Array.of(0x61, 0x62), { kind: "int" }]]), full)).toStrictEqual(
      arg("keyValue", 4, 1),
    );
    expect(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), bad([[null, int(1n)]]), full)).toStrictEqual(arg("keyValue", 4, 0));
    expect(verified().listsPrefix(new Uint8Array(0), bad([{ key: Uint8Array.of(0x61) }]))).toStrictEqual(arg("trieEntry", 1, 0));
    expect(trie.TrieProof.fromRecords(T, bad([{ h: "00" }]))).toStrictEqual(arg("trieRecord", 1, 0));
    expect(trie.TrieProof.fromRecords(T, bad([{ s: { n: 8, b: Uint8Array.of(0x61) }, v: v1 }]))).toStrictEqual(arg("trieRecord", 1, 0));
    expect(trie.trieRoot(T, variable, bad([[Uint8Array.of(0x61), "v1"]]))).toStrictEqual(arg("keyValueHash", 2, 0));
    expect(trie.trieRoot(T, variable, bad(5))).toStrictEqual(arg("iterable", 2));
    // a Proxy of the entries array is an array: each index is read once
    const entries = [[Uint8Array.of(0x61), int(1n)] as const, [Uint8Array.of(0x61, 0x62), int(2n)] as const];
    const reads: string[] = [];
    const counted = new Proxy(entries, {
      get: (t, name) => {
        reads.push(String(name));
        return Reflect.get(t, name) as unknown;
      },
    });
    expect(expectOk(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), counted, full), "verdict")).toBe(true);
    expect(reads).toEqual(["length", "0", "1"]);
  });

  it("another realm's bytes and a SharedArrayBuffer's are bytes", () => {
    const sab = shared([0x61, 0x62]);
    expect(expectOk(trie.trieVerify(T, variable, foreign([...root]), foreign([0x61, 0x62]), int(2n), full), "foreign")).toBe(true);
    expect(expectOk(trie.trieVerify(T, variable, root, sab, int(2n), full), "shared")).toBe(true);
    expect(expectOk(verified().lookup(sab), "shared")).toEqual({ kind: "present", valueHash: v2 });
    expect(expectOk(trie.trieRoot(T, variable, [[foreign([0x61]), foreign([...v1])], [sab, shared([...v2])]]), "root")).toEqual(root);
  });
});

// ------------------------------------------------------------------ Merkle

const tagged = expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "tagged");
const rfc = expectOk(merkle.Rfc6962MerkleHashing.of("SHA-256"), "rfc");
const leaves = [int(0n), int(1n), int(2n)];
const leafHashes = leaves.map((l) => expectOk(tagged.leaf(l), "leaf"));
const mroot = expectOk(merkle.merkleRoot(tagged, leafHashes), "root");
const l01 = expectOk(tagged.node(leafHashes[0] ?? new Uint8Array(0), leafHashes[1] ?? new Uint8Array(0)), "node");
const inclusion2 = expectOk(merkle.InclusionProof.of(2n, 3n, [l01]), "proof");
const inclusionValue = expectOk(inclusion2.encode(), "encodes");

describe("the Merkle verifiers refuse an argument of the wrong type as TypeMismatch", () => {
  it("roots, leaf hashes and paths that are not bytes; a null root never verifies", () => {
    for (const x of notBytesCases()) {
      expect(merkle.checkInclusion(tagged, bad(x), leafHashes[2] ?? new Uint8Array(0), inclusion2), label(x)).toStrictEqual(notBytes(1));
      expect(merkle.verifyInclusion(tagged, bad(x), leafHashes[2] ?? new Uint8Array(0), inclusion2), label(x)).toStrictEqual(notBytes(1));
      expect(merkle.verifyInclusion(tagged, mroot, bad(x), inclusion2), label(x)).toStrictEqual(notBytes(2));
      expect(merkle.merkleVerify(tagged, { root: bad(x), size: 3n }, int(2n), inclusionValue), label(x)).toStrictEqual(arg("merkleHead", 1));
      expect(merkle.merkleRoot(tagged, [bad(x)]), label(x)).toStrictEqual(notBytes(1, 0));
      expect(merkle.InclusionProof.of(0n, 1n, [bad(x)]), label(x)).toStrictEqual(notBytes(2, 0));
      expect(merkle.ConsistencyProof.of(0n, 1n, [bad(x)]), label(x)).toStrictEqual(notBytes(2, 0));
      expect(rfc.leaf(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(rfc.leafWeight(bad(x)), label(x)).toStrictEqual(notBytes(0));
      expect(tagged.node(bad(x), l01), label(x)).toStrictEqual(notBytes(0));
      expect(merkle.merkleVerify(rfc, { root: mroot, size: 3n }, bad(x), inclusionValue), label(x)).toStrictEqual(notBytes(2));
    }
    expect(expectOk(merkle.verifyInclusion(tagged, mroot, leafHashes[2] ?? new Uint8Array(0), inclusion2), "verdict")).toBe(true);
    expect(merkle.merkleRoot(tagged, bad(null))).toStrictEqual(arg("array", 1));
    expect(merkle.InclusionProof.of(bad(2), 3n, [l01])).toStrictEqual(arg("integer", 0));
    expect(merkle.ConsistencyProof.of(1n, bad("3"), [])).toStrictEqual(arg("integer", 1));
    expect(merkle.InclusionProof.of(1n << 63n, 3n, [l01])).toStrictEqual(arg("int64", 0));
    expect(merkle.ConsistencyProof.of(1n, -(1n << 63n) - 1n, [])).toStrictEqual(arg("int64", 1));
  });

  it("a leaf that is not a canonical value is refused before its weight is read", () => {
    for (const x of [null, ...notValueCases()]) {
      expect(tagged.leaf(bad(x)), label(x)).toStrictEqual(notAValue(0));
      expect(tagged.leafWeight(bad(x)), label(x)).toStrictEqual(notAValue(0));
      expect(merkle.merkleVerify(tagged, { root: mroot, size: 3n }, bad(x), inclusionValue), label(x)).toStrictEqual(notAValue(2));
      expect(merkle.merkleVerify(tagged, { root: mroot, size: 3n }, int(2n), bad(x)), label(x)).toStrictEqual(notAValue(3));
      expect(merkle.InclusionProof.decode(tagged, bad(x)), label(x)).toStrictEqual(notAValue(1));
    }
    expect(expectOk(merkle.merkleVerify(tagged, { root: mroot, size: 3n }, int(2n), inclusionValue), "verdict")).toBe(true);
  });

  it("profiles and proofs not made here are refused, with no Proxy trap and no caller code run", () => {
    let called = 0;
    const custom = {
      profile: "tagged",
      algorithm: "SHA-256",
      size: 32,
      empty: mroot,
      leaf: () => ((called += 1), { ok: true, value: mroot }),
      leafWeight: () => ((called += 1), { ok: true, value: 1n }),
      node: () => ((called += 1), { ok: true, value: mroot }),
    };
    const notAProfile = arg("merkleHashing", 0);
    expect(merkle.verifyInclusion(bad(custom), mroot, mroot, inclusion2)).toStrictEqual(notAProfile);
    expect(merkle.merkleVerify(bad(custom), { root: mroot, size: 3n }, int(2n), inclusionValue)).toStrictEqual(notAProfile);
    expect(merkle.merkleRoot(bad(custom), [])).toStrictEqual(notAProfile);
    expect(called, "no method of the caller's object ran").toBe(0);
    const { proxy, traps } = trapped(tagged);
    expect(merkle.merkleRoot(proxy, [])).toStrictEqual(notAProfile);
    expect(traps).toEqual([]);
    const fakeProof = { index: 2n, size: 3n, path: [l01] };
    expect(merkle.verifyInclusion(tagged, mroot, leafHashes[2] ?? new Uint8Array(0), bad(fakeProof))).toStrictEqual(arg("inclusionProof", 3));
    expect(merkle.verifyConsistency(tagged, mroot, mroot, bad(fakeProof))).toStrictEqual(arg("consistencyProof", 3));
    for (const a of [null, 1, "MD5"]) {
      expect(merkle.TaggedMerkleHashing.of(bad(a)), label(a)).toStrictEqual(arg("hashAlgorithm", 0));
      expect(merkle.Rfc6962MerkleHashing.of(bad(a)), label(a)).toStrictEqual(arg("hashAlgorithm", 0));
    }
  });

  it("a head's fields are read once each, and a head that is not an object is refused", () => {
    const reads: string[] = [];
    const head = {
      get root(): Uint8Array {
        reads.push("root");
        return mroot;
      },
      get size(): bigint {
        reads.push("size");
        return 3n;
      },
    };
    expect(expectOk(merkle.merkleVerify(tagged, head, int(2n), inclusionValue), "verdict")).toBe(true);
    expect(reads).toEqual(["root", "size"]);
    expect(merkle.merkleVerify(tagged, bad(null), int(2n), inclusionValue)).toStrictEqual(arg("merkleHead", 1));
    expect(merkle.merkleVerify(tagged, { root: mroot, size: bad(3) }, int(2n), inclusionValue)).toStrictEqual(arg("merkleHead", 1));
    expect(merkle.merkleConsistencyVerify(tagged, bad(undefined), { root: mroot, size: 3n }, inclusionValue)).toStrictEqual(arg("merkleHead", 1));
  });

  it("a lying root or path is read by its internal length; a shared or foreign one is bytes, and a path is copied", () => {
    expect(expectOk(merkle.verifyInclusion(tagged, liar([...mroot], 3), liar([...(leafHashes[2] ?? [])], 99), inclusion2), "verdict")).toBe(true);
    const short = liar([...mroot].slice(0, 31), 32);
    expect(expectErr(merkle.checkInclusion(tagged, short, leafHashes[2] ?? new Uint8Array(0), inclusion2), "short")).toEqual(merkleWidth({ kind: "Root" }, 31));
    const sab = shared([...l01]);
    const p = expectOk(merkle.InclusionProof.of(2n, 3n, [sab]), "proof");
    sab.fill(0);
    expect(expectOk(merkle.verifyInclusion(tagged, foreign([...mroot]), foreign([...(leafHashes[2] ?? [])]), p), "verdict"), "the path as it was").toBe(true);
    expect(expectOk(merkle.merkleVerify(rfc, { root: expectOk(merkle.merkleRoot(rfc, [expectOk(rfc.leaf(shared([1])), "leaf")]), "root"), size: 1n }, shared([1]), expectOk(expectOk(merkle.InclusionProof.of(0n, 1n, []), "p").encode(), "e")), "rfc")).toBe(true);
  });
});

// ------------------------------------------------------------------ versioned

const vectors = loadVectors("versioned_trie_v3.json", models.versionedTrieVectors.VersionedTrieVectors);
const vt = expectOk(versioned.VersionedTrie.of("SHA-256", versioned.VersionKey.long), "profile");
const key = (s: string): versioned.StateKey => expectOk(versioned.StateKey.parse(s), "key");
const finalHead = expectOk(vt.decodeHead(valueOf(vectors.head.cbor)), "head");

describe("the versioned trie refuses an argument of the wrong type as TypeMismatch", () => {
  it("state keys and namespaces from what is not text or bytes, unread", () => {
    const hostile = {
      toString: (): string => {
        throw new Error("read");
      },
    };
    for (const x of [null, undefined, 5, hostile, ["fiber"]]) {
      expect(versioned.StateKey.parse(bad(x)), label(x)).toStrictEqual(arg("text", 0));
      expect(versioned.StateNamespace.parse(bad(x)), label(x)).toStrictEqual(arg("text", 0));
    }
    for (const x of notBytesCases()) expect(versioned.StateKey.fromBytes(bad(x)), label(x)).toStrictEqual(notBytes(0));
    // bytes are read by their own length: "fiber/1" claiming 2 bytes is "fiber/1"
    const bytes = liar([...new TextEncoder().encode("fiber/1")], 2);
    expect(expectOk(versioned.StateKey.fromBytes(bytes), "key").value).toBe("fiber/1");
    expect(expectOk(versioned.StateKey.fromBytes(foreign([0x61])), "foreign").value).toBe("a");
    const ns = expectOk(versioned.StateNamespace.parse("fiber"), "ns");
    expect(ns.contains(bad({ value: "fiber/1" }))).toStrictEqual(arg("stateKey", 0));
    expect(expectOk(ns.contains(key("fiber/1")), "contains")).toBe(true);
  });

  it("checkValue, valueHash and bytesHash refuse what is not of their type, before reading it", () => {
    for (const x of [null, ...notValueCases()]) {
      expect(vt.checkValue(key("fiber/1"), bad(x)), label(x)).toStrictEqual(notAValue(1));
      expect(vt.valueHash(bad(x)), label(x)).toStrictEqual(notAValue(0));
    }
    expect(vt.checkValue(bad({ value: "fiber/1", preview: () => null }), int(1n))).toStrictEqual(arg("stateKey", 0));
    expect(vt.bytesHash(bad("ab"))).toStrictEqual(notBytes(0));
    expect(vt.checkValue(key("fiber/1"), int(1n)).ok).toBe(true);
  });

  it("version keys: a version that is not a bigint, bytes that are not bytes, a width that is not a number", () => {
    const long = versioned.VersionKey.long;
    for (const v of [1, "1", null, undefined]) expect(long.encode(bad(v)), label(v)).toStrictEqual(arg("integer", 0));
    expect(long.decode(bad(null))).toStrictEqual(notBytes(0));
    expect(versioned.VersionKey.unsignedLong(bad("8"))).toStrictEqual(arg("number", 0));
    expect(expectOk(long.decode(liar([0, 0, 0, 0, 0, 0, 0, 1], 3)), "decode")).toBe(1n);
  });

  it("a caller's version key is checked, and what it returns is checked before it is used", () => {
    for (const k of [null, 5, {}, { width: "8", encode: () => null, decode: () => null }, { width: 8, encode: 1, decode: () => null }]) {
      expect(versioned.VersionedTrie.of("SHA-256", bad(k)), label(k)).toStrictEqual(arg("versionKey", 1));
    }
    const junk = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => bad(null), decode: () => bad(5) }), "profile");
    const head = { version: 1n, stateRoot: new Uint8Array(32), historyRoot: new Uint8Array(32) };
    expect(junk.root(head)).toStrictEqual(notAResult);
    const short = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => ({ ok: true, value: new Uint8Array(3) }), decode: () => ({ ok: true, value: 1n }) }), "profile");
    expect(short.root(head), "an encoding of another width").toStrictEqual(notAResult);
    // a caller's error is never taken for one of the module's: the key's own refusal (CallerKey), the error kept as given
    const encodeError = { kind: "Trie", error: null };
    const decodeError = { kind: "InvalidVersion", reason: "no" };
    const refusing = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => bad({ ok: false, error: encodeError }), decode: () => bad({ ok: false, error: decodeError }) }),
      "profile",
    );
    const encoded = refusing.root(head);
    expect(encoded).toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "CallerKey" }, cause: encodeError } });
    expect(encoded.ok ? undefined : (encoded.error as versioned.CallerKeyRefused).cause, "the encode error, as given").toBe(encodeError);
    const decoded = refusing.decodeHead(valueOf(vectors.head.cbor));
    expect(decoded).toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "CallerKey" }, cause: decodeError } });
    expect(decoded.ok ? undefined : (decoded.error as versioned.CallerKeyRefused).cause, "the decode error, as given").toBe(decodeError);
    let reasonReads = 0;
    let kindReads = 0;
    // a getter that throws, were it run: the refusal comes back all the same, as no property of the error is read
    const unreadError = {
      get kind(): never {
        kindReads++;
        throw new Error("the key's error was read");
      },
      get reason() {
        reasonReads++;
        return "no";
      },
    };
    const unread = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", {
        width: 8,
        encode: () => bad({ ok: false, error: unreadError }),
        decode: (b) => versioned.VersionKey.long.decode(b),
      }),
      "profile",
    );
    const unreadResult = unread.root(head);
    if (unreadResult.ok) throw new Error("the caller's key refused");
    const kept = unreadResult.error as versioned.CallerKeyRefused;
    // compared field by field: a deep comparison of the cause would run its getter
    expect(Object.keys(kept), "kind, reason and the cause").toEqual(["kind", "reason", "cause"]);
    expect([kept.kind, kept.reason], "CallerKey on the wire").toEqual(["InvalidVersion", { kind: "CallerKey" }]);
    expect(kept.cause, "the key's error, as given").toBe(unreadError);
    expect(reasonReads, "the key's own reason is never read").toBe(0);
    expect(kindReads, "nor its kind").toBe(0);
    // a key delegating to one of the package's own keys has that key's typed refusal handed on: the exact frozen object
    const inner = expectOk(versioned.VersionKey.bytes(8), "bytes key");
    let given: unknown;
    const delegating = expectOk(
      versioned.VersionedTrie.of<Uint8Array>("SHA-256", {
        width: 8,
        encode: (v) => {
          const r = inner.encode(v);
          given = r.ok ? undefined : r.error;
          return r;
        },
        decode: (b) => inner.decode(b),
      }),
      "profile",
    );
    const fiveBytes = delegating.versionKey.encode(new Uint8Array(5));
    expect(fiveBytes, "the bytes key's refusal").toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 8, actual: 5n } } });
    expect(fiveBytes.ok ? undefined : fiveBytes.error, "that exact object").toBe(given);
    expect(Object.isFrozen(given) && Object.isFrozen((given as { readonly reason: object }).reason), "frozen, reason and all").toBe(true);
    const bytesHead = { version: new Uint8Array(9), stateRoot: new Uint8Array(32), historyRoot: new Uint8Array(32) };
    expect(delegating.root(bytesHead), "through a verifier").toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 8, actual: 9n } } });
    const longDelegating = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: (v) => versioned.VersionKey.long.encode(v), decode: (b) => versioned.VersionKey.long.decode(b) }),
      "profile",
    );
    expect(longDelegating.root({ ...head, version: -1n }), "the Long key's range").toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "ValueRange", negative: true, bits: 1, maximum: LONG_MAX } } });
    // an object of the same shape the caller built is never handed on: the key's own refusal, unread
    const foreign = { kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 8, actual: 5n } };
    const mimicking = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => bad({ ok: false, error: foreign }), decode: (b) => versioned.VersionKey.long.decode(b) }), "profile");
    const mimicked = mimicking.root(head);
    expect(mimicked).toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "CallerKey" }, cause: foreign } });
    expect(mimicked.ok ? undefined : mimicked.error, "never the caller's object").not.toBe(foreign);
    // the key's own error is kept as the cause, that exact object
    expect(mimicked.ok ? undefined : (mimicked.error as versioned.CallerKeyRefused).cause, "the cause, as given").toBe(foreign);
    // the version a caller's key hands to one of the package's own keys, refused by its type: that key's own refusal of
    // its argument 0 is the refusal of the caller's argument that held the version, where the caller passed it
    expect(longDelegating.root({ ...head, version: bad("1") }), "the head that held the version (argument 0)").toStrictEqual(arg("versionedHead", 0));
    expect(longDelegating.verifyVersion(bytes(vectors.root), { head: finalHead, top: proof }, bad("1")), "a version argument (argument 2)").toStrictEqual(arg("integer", 2));
    expect(longDelegating.verifyVersions(bytes(vectors.root), { head: finalHead, top: proof }, 0n, bad("1"), []), "until (argument 3)").toStrictEqual(arg("integer", 3));
    expect(longDelegating.verifyVersions(bytes(vectors.root), { head: finalHead, top: proof }, 0n, null, [[1n, new Uint8Array(32)], [bad("2"), new Uint8Array(32)]]), "a claim's version (argument 4, its index)").toStrictEqual(arg("versionRoot", 4, 1));
    // an Error of the caller's own key, a typed reason and a cause on it, is the CallerKey refusal's cause: that exact
    // object, unread, its stack and cause kept
    const thrown = Object.assign(new Error("the key refused", { cause: "underneath" }), { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "integer", position: 0 } });
    const erring = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => bad({ ok: false, error: thrown }), decode: (b) => versioned.VersionKey.long.decode(b) }), "profile");
    const fromError = erring.verifyVersion(bytes(vectors.root), { head: finalHead, top: proof }, 1n);
    expect(fromError, "CallerKey, never renamed: its reason is the caller's").toEqual({ ok: false, error: { kind: "InvalidVersion", reason: { kind: "CallerKey" }, cause: thrown } });
    expect(fromError.ok ? undefined : (fromError.error as versioned.CallerKeyRefused).cause, "the Error itself").toBe(thrown);
    expect([thrown.message, thrown.cause, typeof thrown.stack], "its message, cause and stack").toStrictEqual(["the key refused", "underneath", "string"]);
    // a well-behaved custom key gives what VersionKey.long gives
    const custom = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: (v) => versioned.VersionKey.long.encode(v), decode: (b) => versioned.VersionKey.long.decode(b) }),
      "profile",
    );
    expect(expectOk(custom.root(finalHead), "root")).toEqual(expectOk(vt.root(finalHead), "root"));
    for (const a of [null, "MD5"]) expect(versioned.VersionedTrie.of(bad(a), versioned.VersionKey.long), label(a)).toStrictEqual(arg("hashAlgorithm", 0));
  });

  it("heads, proofs and roots that are not of their types, read once each", () => {
    for (const x of notBytesCases()) {
      expect(vt.root({ ...finalHead, stateRoot: bad(x) }), label(x)).toStrictEqual(arg("versionedHead", 0));
      expect(vt.verifyHead(bad(x), { head: finalHead, top: proof }), label(x)).toStrictEqual(notBytes(0));
    }
    expect(vt.root(bad(null))).toStrictEqual(arg("versionedHead", 0));
    // a version its key refuses: a head's is the head's refusal, a version argument's names the argument's place
    expect(vt.root({ ...finalHead, version: bad("1") })).toStrictEqual(arg("versionedHead", 0));
    expect(vt.encodeHead({ ...finalHead, version: bad(1) })).toStrictEqual(arg("versionedHead", 0));
    expect(vt.sameHead(finalHead, { ...finalHead, version: bad(1) })).toStrictEqual(arg("versionedHead", 1));
    expect(vt.verifyVersion(bytes(vectors.root), { head: finalHead, top: proof }, bad("1"))).toStrictEqual(arg("integer", 2));
    expect(vt.verifyVersions(bytes(vectors.root), { head: finalHead, top: proof }, 0n, bad("1"), [])).toStrictEqual(arg("integer", 3));
    expect(vt.verifyVersions(bytes(vectors.root), { head: finalHead, top: proof }, 0n, null, bad([[1n, new Uint8Array(32)], ["2", new Uint8Array(32)]]))).toStrictEqual(arg("versionRoot", 4, 1));
    expect(vt.verifyHead(new Uint8Array(32), bad(null))).toStrictEqual(arg("versionedTrieProof", 1));
    expect(vt.verifyHead(new Uint8Array(32), bad({ head: finalHead, top: {} }))).toStrictEqual(arg("versionedTrieProof", 1));
    for (const x of [null, ...notValueCases()]) {
      expect(vt.decodeProof(bad(x)), label(x)).toStrictEqual(notAValue(0));
      expect(vt.decodeDelta(bad(x)), label(x)).toStrictEqual(notAValue(0));
      expect(vt.decodeHead(bad(x)), label(x)).toStrictEqual(notAValue(0));
    }
    for (const x of notBytesCases()) expect(vt.decodeChunk(bad(x)), label(x)).toStrictEqual(notBytes(0));
    const reads: string[] = [];
    const head = {
      get version(): bigint {
        reads.push("version");
        return finalHead.version;
      },
      get stateRoot(): Uint8Array {
        reads.push("stateRoot");
        return finalHead.stateRoot;
      },
      get historyRoot(): Uint8Array {
        reads.push("historyRoot");
        return finalHead.historyRoot;
      },
    };
    expect(expectOk(vt.root(head), "root")).toEqual(expectOk(vt.root(finalHead), "root"));
    expect(reads).toEqual(["version", "stateRoot", "historyRoot"]);
  });

  it("the trusted root is the one given: a proof's getter cannot swap it for another commit's", () => {
    const stateProof = expectOk(vt.decodeProof(valueOf(vectors.proofs.find((p) => p.name === "current-keys")?.cbor ?? "")), "a state proof");
    const right = bytes(vectors.root);
    expect(vt.verifyState(right, stateProof).ok, "it verifies against its root").toBe(true);
    const trusted = new Uint8Array(right.length);
    const swapping = {
      get head(): unknown {
        trusted.set(right);
        return stateProof.head;
      },
      top: stateProof.top,
      ...(stateProof.state === undefined ? {} : { state: stateProof.state }),
    };
    expect(expectErr(vt.verifyState(trusted, bad(swapping)), "the root given, all zeros").kind).toBe("RootMismatch");
  });

  it("verifyVersions: a claim's getter cannot swap the trusted root either", () => {
    const p = vectors.proofs.find((x) => x.kind === "versions");
    if (p === undefined) throw new Error("a versions fixture");
    const vproof = expectOk(vt.decodeProof(valueOf(p.cbor)), "proof");
    const right = bytes(vectors.root);
    const claims = (p.versions ?? []).map((v) => [v.version ?? -1n, bytes(v.stateRoot ?? "")] as const);
    expect(expectOk(vt.verifyVersions(right, vproof, p.at ?? -1n, p.until ?? null, claims), "verifies")).toBe(true);
    const trusted = new Uint8Array(right.length);
    const swapping: unknown[] = [...claims];
    Object.defineProperty(swapping, 0, {
      get: () => {
        trusted.set(right);
        return claims[0];
      },
    });
    expect(expectErr(vt.verifyVersions(trusted, vproof, p.at ?? -1n, p.until ?? null, bad(swapping)), "the root given, all zeros").kind).toBe("RootMismatch");
  });

  it("a profile built by calling its constructor from outside verifies nothing", () => {
    const forged = Reflect.construct(versioned.VersionedTrie as unknown as new (...a: unknown[]) => object, [Symbol("dilf4s-proofs"), vt.hashing, vt.versionKey, [variable, variable, variable]]) as versioned.VersionedTrie<bigint>;
    const stateProof = expectOk(vt.decodeProof(valueOf(vectors.proofs.find((x) => x.name === "current-keys")?.cbor ?? "")), "a state proof");
    expect(forged.verifyState(bytes(vectors.root), stateProof)).toStrictEqual(receiver("versionedTrie"));
    expect(forged.verifyHistoricalKey(bytes(vectors.root), stateProof, 1n)).toStrictEqual(receiver("versionedTrie"));
    expect(forged.root(finalHead)).toStrictEqual(receiver("versionedTrie"));
    expect(forged.decodeDelta(int(1n))).toStrictEqual(receiver("versionedTrie"));
  });

  it("a verified state, a reader or a replica built by calling a constructor from outside answers nothing", () => {
    const forge = (c: unknown, args: readonly unknown[]): unknown => Reflect.construct(c as new (...a: unknown[]) => object, [Symbol("dilf4s-proofs"), ...args]);
    const fakeVerified = Reflect.construct(trie.VerifiedTrieProof as unknown as new (...a: unknown[]) => object, [Symbol("dilf4s-proofs"), variable, undefined]);
    const state = forge(versioned.VerifiedState, [fakeVerified, T]) as versioned.VerifiedState;
    // it held a proof no root was checked against, and its holds(key, null) claimed absence: true
    expect(state.holds(key("fiber/1"), null)).toStrictEqual(receiver("verifiedState"));
    expect(state.lookup(key("fiber/1"))).toStrictEqual(receiver("verifiedState"));
    const reader = forge(versioned.SnapshotReader, [vt, finalHead, snapshotBudget, { stage: "done" }]) as versioned.SnapshotReader<bigint>;
    expect(reader.finish()).toStrictEqual(receiver("snapshotReader"));
    const replica = forge(versioned.Replica, [vt, finalHead, {}, {}]) as versioned.Replica<bigint>;
    expect(replica.root()).toStrictEqual(receiver("replica"));
    expect(replica.get(key("fiber/1"))).toStrictEqual(receiver("replica"));
  });

  it("verified state: a key that is not a StateKey, and a value posing as null, are refused, never answered", () => {
    const deltas = vectors.commits.map((c) => expectOk(vt.decodeDelta(valueOf(c.delta)), "delta"));
    const replica = deltas.reduce((r, d) => expectOk(r.applyDelta(d), "applies"), expectOk(versioned.Replica.empty(vt), "empty"));
    expect(expectOk(replica.root(), "root")).not.toBeNull();
    for (const x of [null, "oracle/a/b", { value: "oracle/a/b" }]) expect(replica.get(bad(x)), label(x)).toStrictEqual(arg("stateKey", 0));
    expect(expectOk(replica.get(key("oracle/a/b")), "get")).toEqual(expectOk(Value.text("a"), "text"));
    for (const x of [null, 5, { head: finalHead }, { head: finalHead, upserts: [[key("a"), { kind: "null" }]], removes: [] }, { head: finalHead, upserts: [], removes: ["a"] }]) {
      expect(replica.applyDelta(bad(x)), label(x)).toStrictEqual(arg("delta", 0));
    }
  });

  it("snapshots: a reader's profile and head, chunks of the wrong type, and a restore's chunks that are not bytes", () => {
    expect(versioned.SnapshotReader.start(bad({}), finalHead, snapshotBudget)).toStrictEqual(arg("versionedTrie", 0));
    expect(versioned.SnapshotReader.start(vt, bad(null), snapshotBudget)).toStrictEqual(arg("versionedHead", 1));
    const reader = expectOk(versioned.SnapshotReader.start(vt, finalHead, snapshotBudget), "reader");
    for (const c of [null, 5, { kind: "unknown" }, { kind: "state", entries: [["a", int(1n)]] }, { kind: "history", versions: [[1n, "root"]] }]) {
      expect(reader.feed(bad(c)), label(c)).toStrictEqual(arg("snapshotChunk", 0));
    }
    for (const x of notBytesCases()) expect(reader.feedBytes(bad(x)), label(x)).toStrictEqual(notBytes(0));
    expect(versioned.Replica.restore(vt, finalHead, bad([null]), snapshotBudget), "a null chunk").toStrictEqual(notBytes(2, 0));
    expect(versioned.Replica.restore(vt, finalHead, bad(5), snapshotBudget), "no iterable").toStrictEqual(arg("iterable", 2));
    expect(versioned.Replica.fromSnapshot(vt, finalHead, bad({ head: finalHead, entries: null, history: [] }), snapshotBudget)).toStrictEqual(arg("snapshot", 2));
    expect(versioned.Replica.empty(bad(null))).toStrictEqual(arg("versionedTrie", 0));
  });
});

// ------------------------------------------------------------------ Poseidon

describe("Poseidon refuses an argument of the wrong type as TypeMismatch", () => {
  const fr = (n: bigint): poseidon.Fr => expectOk(poseidon.Fr.of(n), "fr");

  it("field elements are made here, never duck-typed, and an equality with what is not one is false", () => {
    const fake = { value: 1n, equals: () => true };
    for (const x of [null, 1, "1", fake, Object.create(poseidon.Fr.prototype)]) {
      expect(poseidon.compress(bad(x), fr(1n)), label(x)).toStrictEqual(arg("fr", 0));
      expect(poseidon.hash([fr(1n), bad(x)]), label(x)).toStrictEqual(arg("fr", 0, 1));
      expect(fr(1n).equals(bad(x)), label(x)).toBe(false);
    }
    for (const n of [1, "1", null, { valueOf: () => 1n }]) {
      expect(poseidon.Fr.of(bad(n)), label(n)).toStrictEqual(arg("integer", 0));
      expect(poseidon.Fr.reduce(bad(n)), label(n)).toStrictEqual(arg("integer", 0));
    }
    expect(poseidon.hash(bad(null))).toStrictEqual(arg("array", 0));
    expect(expectErr(poseidon.hash([fr(1n), fr(1n), fr(1n), fr(1n), fr(1n)]), "five").kind).toBe("InputCount");
  });

  it("a root that is not an Fr never verifies, and a proof that is not one is refused", () => {
    const p = expectOk(poseidon.PoseidonMerkleProof.of(0n, [fr(7n)]), "proof");
    const root = expectOk(poseidon.computeRoot(fr(3n), p), "root");
    expect(expectOk(poseidon.verifyInclusion(fr(3n), p, root, 1), "verdict")).toBe(true);
    const fakeRoot = { value: root.value, equals: () => true };
    expect(poseidon.verifyInclusion(fr(3n), p, bad(fakeRoot), 1)).toStrictEqual(arg("fr", 2));
    expect(poseidon.verifyAbsence(p, bad(null), 1)).toStrictEqual(arg("fr", 1));
    expect(poseidon.verifyInclusion(fr(3n), bad({ position: 0n, siblings: [fr(7n)] }), root, 1)).toStrictEqual(arg("poseidonMerkleProof", 1));
    expect(poseidon.computeRoot(bad(3n), p)).toStrictEqual(arg("fr", 0));
    expect(poseidon.PoseidonMerkleProof.of(bad(0), [fr(7n)])).toStrictEqual(arg("integer", 0));
    expect(poseidon.PoseidonMerkleProof.of(0n, bad([7n]))).toStrictEqual(arg("fr", 1, 0));
    for (const x of [null, ...notValueCases()]) expect(poseidon.PoseidonMerkleProof.decode(bad(x)), label(x)).toStrictEqual(notAValue(0));
  });

  it("depths that are not numbers and leaves that are not [bigint, Fr] pairs", () => {
    for (const d of ["8", 8n, null]) {
      expect(poseidon.zeroHashes(bad(d)), label(d)).toStrictEqual(arg("number", 0));
      expect(poseidon.treeRoot(bad(d), []), label(d)).toStrictEqual(arg("number", 0));
      expect(poseidon.verifyInclusion(fr(3n), expectOk(poseidon.PoseidonMerkleProof.of(0n, [fr(7n)]), "proof"), fr(3n), bad(d)), label(d)).toStrictEqual(arg("number", 3));
    }
    expect(poseidon.treeRoot(8, bad([[1, fr(1n)]]))).toStrictEqual(arg("positionedLeaf", 1, 0));
    expect(poseidon.treeRoot(8, bad([[1n, 1n]]))).toStrictEqual(arg("positionedLeaf", 1, 0));
    expect(poseidon.treeRoot(8, bad(null)).ok).toBe(false);
    expect(expectOk(poseidon.treeRoot(8, new Map([[1n, fr(1n)]])), "a Map").equals(expectOk(poseidon.treeRoot(8, [[1n, fr(1n)]]), "an array"))).toBe(true);
  });
});

describe("what a constructor builds when JavaScript calls it from outside is refused by every check", () => {
  /** A constructor call without the package's token: TypeScript's `private` does not stop JavaScript. */
  const forge = (c: unknown, args: readonly unknown[]): unknown => Reflect.construct(c as new (...a: unknown[]) => object, [Symbol("dilf4s-proofs"), ...args]);

  it("trie: a mode, segment, hashing or proof", () => {
    const mode = forge(trie.KeyMode, ["variable", 8]);
    const hashing = forge(trie.TrieHashing, ["SHA-256"]);
    const forgedProof = forge(trie.TrieProof, [undefined]);
    const segment = forge(trie.Segment, [{ bytes: Uint8Array.of(0x61), length: 8 }]);
    expect(trie.check(T, bad(mode), root, proof)).toStrictEqual(arg("keyMode", 1));
    expect(trie.check(bad(hashing), variable, root, proof)).toStrictEqual(arg("trieHashing", 0));
    // the forged proof of the empty trie would have verified against the empty root
    expect(trie.check(T, variable, T.empty, bad(forgedProof))).toStrictEqual(arg("trieProof", 3));
    expect(T.leafHash(bad(segment), v1)).toStrictEqual(arg("segment", 0));
    // a forged constructor reads nothing it is given: a junk algorithm is never hashed with
    expect(() => forge(trie.TrieHashing, [{}])).not.toThrow();
  });

  it("a verified trie proof answers nothing it was not made to, and a forged profile mints no proof", () => {
    const fake = Reflect.construct(trie.VerifiedTrieProof as unknown as new (...a: unknown[]) => object, [Symbol("dilf4s-proofs"), variable, { kind: "leaf" }]) as trie.VerifiedTrieProof;
    expect(fake.lookup(Uint8Array.of(0x61))).toStrictEqual(receiver("verifiedTrieProof"));
    expect(fake.prefix(empty)).toStrictEqual(receiver("verifiedTrieProof"));
    expect(fake.range(empty)).toStrictEqual(receiver("verifiedTrieProof"));
    expect(fake.listsPrefix(empty, [])).toStrictEqual(receiver("verifiedTrieProof"));
    expect(fake.listsRange(empty, undefined, [])).toStrictEqual(receiver("verifiedTrieProof"));
    const profile = forge(versioned.VersionedTrie, [{ size: 1 }, versioned.VersionKey.long, [variable, variable, variable]]) as versioned.VersionedTrie<bigint>;
    expect(profile.decodeProof(int(1n))).toStrictEqual(receiver("versionedTrie"));
  });

  it("an entry's getter cannot change the trusted root, nor a key read before it", () => {
    // another trie, "b" -> 1, and its proof: a getter swapping the root to this one must not make the claim verify
    const otherRoot = expectOk(trie.trieRoot(T, variable, [[Uint8Array.of(0x62), v1]]), "other root");
    const otherProof: Value = expectOk(models.trie.TrieProof.encode([{ s: { n: 8n, b: Uint8Array.of(0x62) }, v: v1 }]), "other proof");
    const trusted = Uint8Array.from(root);
    const swapping = [
      [
        Uint8Array.of(0x62),
        {
          get kind(): never {
            throw new Error("never read: it is not a value");
          },
        },
      ],
    ];
    Object.defineProperty(swapping, 0, {
      get: () => {
        trusted.set(otherRoot);
        return [Uint8Array.of(0x62), int(1n)];
      },
    });
    expect(trie.triePrefixVerify(T, variable, trusted, new Uint8Array(0), bad(swapping), otherProof)).toEqual({ ok: true, value: false });
    // a pair whose value's getter rewrites its key: the key was copied before the value was read
    const rewriting = (): unknown[] => {
      const key = Uint8Array.of(0x61);
      const pair: unknown[] = [key];
      Object.defineProperty(pair, 1, {
        get: () => {
          key[0] = 0x62;
          return int(1n);
        },
      });
      return pair;
    };
    expect(expectOk(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x61), bad([rewriting(), [Uint8Array.of(0x61, 0x62), int(2n)]]), full), "verdict"), "a holds 1, read as a").toBe(true);
  });

  it("a shared answer cannot be changed by a caller", () => {
    const absent = expectOk(verified().lookup(Uint8Array.of(0x63)), "absent");
    expect(Object.isFrozen(absent)).toBe(true);
    expect(Object.isFrozen(variable.checkKey(Uint8Array.of(1)))).toBe(true);
  });

  it("a record's getter that detaches a field read before it changes nothing read: each field is copied as read", () => {
    const b = Uint8Array.of(0x61);
    const record = {
      s: { n: 8n, b },
      get v(): Uint8Array {
        // detach the segment's bytes, already read
        structuredClone(b.buffer, { transfer: [b.buffer] });
        return v1;
      },
    };
    const p = expectOk(trie.TrieProof.fromRecords(T, bad([record])), "a one-leaf proof");
    const leafOnly = expectOk(trie.trieRoot(T, expectOk(trie.KeyMode.fixed(1), "fixed(1)"), [[Uint8Array.of(0x61), v1]]), "root");
    expect(expectOk(trie.verify(T, expectOk(trie.KeyMode.fixed(1), "fixed(1)"), leafOnly, p), "verifies")).not.toBeNull();
  });

  it("an iterable Proxy of an array reporting a length no array has is refused", { timeout: 5_000 }, () => {
    for (const length of [Number.POSITIVE_INFINITY, -1, "2", 1.5, Symbol("length")]) {
      const entries = new Proxy([[Uint8Array.of(0x61), v1]], { get: (t, name) => (name === "length" ? length : (Reflect.get(t, name) as unknown)) });
      expect(expectErr(trie.trieRoot(T, variable, bad(entries)), String(length)).kind).toBe("TypeMismatch");
      const leaves = new Proxy([[1n, expectOk(poseidon.Fr.of(1n), "fr")]], { get: (t, name) => (name === "length" ? length : (Reflect.get(t, name) as unknown)) });
      expect(expectErr(poseidon.treeRoot(4, bad(leaves)), String(length)).kind).toBe("TypeMismatch");
    }
  });

  it("merkle, versioned and poseidon", () => {
    const tagged2 = forge(merkle.TaggedMerkleHashing, ["SHA-256"]);
    expect(merkle.merkleRoot(bad(tagged2), [])).toStrictEqual(arg("merkleHashing", 0));
    const p = forge(merkle.InclusionProof, [2n, 3n, [l01]]);
    expect(merkle.verifyInclusion(tagged, mroot, leafHashes[2] ?? new Uint8Array(0), bad(p))).toStrictEqual(arg("inclusionProof", 3));
    const k = forge(versioned.StateKey, ["fiber/1"]);
    expect(vt.checkValue(bad(k), int(1n))).toStrictEqual(arg("stateKey", 0));
    const profile = forge(versioned.VersionedTrie, [T, versioned.VersionKey.long, [variable, variable, variable]]);
    expect(versioned.Replica.empty(bad(profile))).toStrictEqual(arg("versionedTrie", 0));
    const fr = forge(poseidon.Fr, [5n]);
    expect(poseidon.compress(bad(fr), bad(fr))).toStrictEqual(arg("fr", 0));
    expect(expectOk(poseidon.Fr.of(0n), "zero").equals(bad(forge(poseidon.Fr, [0n])))).toBe(false);
    expect(() => forge(poseidon.PoseidonMerkleProof, [0n, 5])).not.toThrow();
  });
});

describe("a revoked Proxy is refused as a TypeMismatch at every array and object argument, never thrown on", () => {
  const revoked = (): never => {
    const { proxy, revoke } = Proxy.revocable([], {});
    revoke();
    return bad(proxy);
  };

  it("merkle, trie, poseidon and versioned", () => {
    expect(merkle.InclusionProof.of(0n, 1n, revoked())).toStrictEqual(arg("array", 2));
    expect(merkle.merkleRoot(tagged, revoked())).toStrictEqual(arg("array", 1));
    expect(merkle.merkleVerify(tagged, revoked(), int(2n), inclusionValue)).toStrictEqual(arg("merkleHead", 1));
    expect(trie.trieRoot(T, variable, revoked())).toStrictEqual(arg("iterable", 2));
    expect(trie.trieRoot(T, variable, bad([revoked()]))).toStrictEqual(arg("keyValueHash", 2, 0));
    expect(trie.triePrefixVerify(T, variable, root, new Uint8Array(0), revoked(), full)).toStrictEqual(arg("array", 4));
    expect(trie.TrieProof.fromRecords(T, bad([revoked()]))).toStrictEqual(arg("trieRecord", 1, 0));
    expect(poseidon.hash(revoked())).toStrictEqual(arg("array", 0));
    expect(poseidon.treeRoot(4, revoked()).ok).toBe(false);
    expect(vt.verifyState(bytes(vectors.root), revoked())).toStrictEqual(arg("versionedTrieProof", 1));
    expect(vt.root(revoked())).toStrictEqual(arg("versionedHead", 0));
    expect(versioned.VersionedTrie.of("SHA-256", revoked())).toStrictEqual(arg("versionKey", 1));
  });

  it("a revoked Proxy of a function: a version key's methods, an iterable's iterator, next and return", () => {
    const revokedFn = (): (() => never) => {
      const { proxy, revoke } = Proxy.revocable(() => bad(undefined), {});
      revoke();
      return proxy;
    };
    const key = versioned.VersionKey.long;
    expect(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: revokedFn(), decode: (b) => key.decode(b) })).toStrictEqual(arg("versionKey", 1));
    // revoked after the profile was made: refused at the call
    const { proxy: encode, revoke } = Proxy.revocable((v: bigint) => key.encode(v), {});
    const later = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode, decode: (b) => key.decode(b) }), "profile");
    revoke();
    expect(later.root(finalHead)).toStrictEqual(mismatch({ kind: "Misuse", misuse: "revokedFunction" }));
    expect(trie.trieRoot(T, variable, bad({ [Symbol.iterator]: revokedFn() }))).toStrictEqual(arg("iterable", 2));
    expect(trie.trieRoot(T, variable, bad({ [Symbol.iterator]: () => ({ next: revokedFn() }) }))).toStrictEqual(arg("iterable", 2));
    // next itself a Proxy, revoked by caller code (an entry's getter) mid-iteration; return revoked too
    let revokeNext = (): void => undefined;
    const entry = (): unknown[] => {
      const e: unknown[] = [Uint8Array.of(0x61)];
      Object.defineProperty(e, 1, {
        get: () => {
          revokeNext();
          return v1;
        },
      });
      return e;
    };
    const { proxy: next, revoke: revokeIt } = Proxy.revocable(() => ({ done: false, value: entry() }), {});
    revokeNext = revokeIt;
    const iterable = { [Symbol.iterator]: () => ({ next, return: revokedFn() }) };
    expect(expectErr(trie.trieRoot(T, variable, bad(iterable)), "a revoked next").kind).toBe("TypeMismatch");
  });
});

/** A Proxy of `target` that revokes itself as its first read returns: every later read of it would throw. */
function revokingAfterFirstRead<T extends object>(target: T): T {
  const { proxy, revoke } = Proxy.revocable(target, {
    get: (t, name) => {
      const v: unknown = Reflect.get(t, name);
      revoke();
      return v;
    },
  });
  return proxy;
}

describe("a query is fixed before its claim is read: a claim's getter cannot rewrite the prefix or bounds", () => {
  // the claim [ab -> 2] is the listing under "ab" and of ["ab", ...), never under "cb" or of ["cb", ...)
  // the getter rewrites the query to `to`: "ab" for a prefix or lower bound, 0xff for an upper bound
  const rewritingPairs = (query: Uint8Array, to: readonly number[] = [0x61, 0x62]): unknown[] => {
    const entries: unknown[] = [];
    Object.defineProperty(entries, 0, {
      get: () => {
        query.set(to);
        return [Uint8Array.of(0x61, 0x62), int(2n)];
      },
    });
    entries.length = 1;
    return entries;
  };
  const rewritingClaim = (query: Uint8Array, to: readonly number[] = [0x61, 0x62]): unknown[] => [
    {
      get key(): Uint8Array {
        query.set(to);
        return Uint8Array.of(0x61, 0x62);
      },
      valueHash: v2,
    },
  ];
  const cb = (): Uint8Array => Uint8Array.of(0x63, 0x62);

  it("triePrefixVerify and trieRangeVerify", () => {
    expect(trie.triePrefixVerify(T, variable, root, Uint8Array.of(0x61, 0x62), bad([[Uint8Array.of(0x61, 0x62), int(2n)]]), full), "the claim, unrewritten").toEqual({ ok: true, value: true });
    expect(trie.triePrefixVerify(T, variable, root, cb(), bad(rewritingPairs(cb())), full)).toEqual({ ok: true, value: false });
    const prefix = cb();
    expect(trie.triePrefixVerify(T, variable, root, prefix, bad(rewritingPairs(prefix)), full), "the prefix rewritten by the claim's getter").toEqual({ ok: true, value: false });
    const from = cb();
    expect(trie.trieRangeVerify(T, variable, root, from, null, bad(rewritingPairs(from)), full), "the lower bound rewritten").toEqual({ ok: true, value: false });
    // ["ab", "a") is empty ("a" sorts first); ["ab", 0xff) holds ab
    const until = Uint8Array.of(0x61);
    expect(trie.trieRangeVerify(T, variable, root, Uint8Array.of(0x61, 0x62), until, bad(rewritingPairs(until, [0xff])), full), "the upper bound rewritten").toEqual({ ok: true, value: false });
  });

  it("VerifiedTrieProof.listsPrefix and listsRange", () => {
    const v = verified();
    expect(v.listsPrefix(Uint8Array.of(0x61, 0x62), [{ key: Uint8Array.of(0x61, 0x62), valueHash: v2 }]), "the claim, unrewritten").toEqual({ ok: true, value: true });
    const prefix = cb();
    expect(v.listsPrefix(prefix, bad(rewritingClaim(prefix))), "the prefix rewritten by the claim's getter").toEqual({ ok: true, value: false });
    const from = cb();
    expect(v.listsRange(from, undefined, bad(rewritingClaim(from))), "the lower bound rewritten").toEqual({ ok: true, value: false });
    const until = Uint8Array.of(0x61);
    expect(v.listsRange(Uint8Array.of(0x61, 0x62), until, bad(rewritingClaim(until, [0xff]))), "the upper bound rewritten").toEqual({ ok: true, value: false });
  });
});

describe("an object or array a getter revokes while it is read is refused as a TypeMismatch, never thrown on", () => {
  const leaf = Uint8Array.of(0x61);
  const notIterable = arg("iterable", 2);

  it("merkle paths and heads, trie entries, records, claims and iterator results", () => {
    expect(merkle.InclusionProof.of(0n, 2n, revokingAfterFirstRead([leaf]))).toStrictEqual(arg("array", 2));
    expect(merkle.merkleVerify(tagged, revokingAfterFirstRead({ root: mroot, size: 3n }), int(2n), inclusionValue)).toStrictEqual(arg("merkleHead", 1));
    expect(trie.trieRoot(T, variable, revokingAfterFirstRead([[leaf, v1]]))).toStrictEqual(notIterable);
    expect(trie.trieRoot(T, variable, bad([revokingAfterFirstRead([leaf, v1])]))).toStrictEqual(arg("keyValueHash", 2, 0));
    const result = bad({ [Symbol.iterator]: () => ({ next: () => revokingAfterFirstRead({ done: false, value: [leaf, v1] }) }) });
    expect(trie.trieRoot(T, variable, result)).toStrictEqual(arg("iteratorResult", 2));
    expect(trie.TrieProof.fromRecords(T, bad([revokingAfterFirstRead({ s: { n: 8n, b: leaf }, v: v1 })]))).toStrictEqual(arg("trieRecord", 1, 0));
    expect(trie.triePrefixVerify(T, variable, root, empty, bad(revokingAfterFirstRead([[leaf, int(1n)]])), full)).toStrictEqual(arg("array", 4));
    expect(trie.triePrefixVerify(T, variable, root, empty, bad([revokingAfterFirstRead([leaf, int(1n)])]), full)).toStrictEqual(arg("keyValue", 4, 0));
    expect(verified().listsPrefix(empty, bad([revokingAfterFirstRead({ key: leaf, valueHash: v1 })]))).toStrictEqual(arg("trieEntry", 1, 0));
  });

  it("Poseidon inputs and leaves", () => {
    const one = expectOk(poseidon.Fr.of(1n), "fr");
    expect(poseidon.hash(revokingAfterFirstRead([one, one]))).toStrictEqual(arg("fr", 0, 0));
    expect(poseidon.treeRoot(4, bad([revokingAfterFirstRead([1n, one])]))).toStrictEqual(arg("positionedLeaf", 1, 0));
  });

  it("versioned heads, proofs, deltas and a version key's results", () => {
    expect(vt.root(revokingAfterFirstRead({ ...finalHead }))).toStrictEqual(arg("versionedHead", 0));
    expect(vt.verifyState(bytes(vectors.root), revokingAfterFirstRead({ head: finalHead, top: proof }))).toStrictEqual(arg("versionedTrieProof", 1));
    const key = versioned.VersionKey.long;
    const revokingResult = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: (v) => revokingAfterFirstRead({ ...key.encode(v) }), decode: (b) => key.decode(b) }),
      "profile",
    );
    expect(revokingResult.root(finalHead)).toStrictEqual(notAResult);
    // a key's own error, even a revocable one, is never read: it is the CallerKey refusal's cause, as given
    const revocable = revokingAfterFirstRead({ kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "integer", position: 0 } });
    const revokingError = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => ({ ok: false, error: bad(revocable) }), decode: (b) => key.decode(b) }),
      "profile",
    );
    const refused = revokingError.root(finalHead);
    if (refused.ok) throw new Error("the key refused");
    const kept = refused.error as versioned.CallerKeyRefused;
    expect([kept.kind, kept.reason], "CallerKey on the wire").toEqual(["InvalidVersion", { kind: "CallerKey" }]);
    expect(kept.cause, "the key's error, unread").toBe(revocable);
    // another API's TypeMismatch a caller's key hands on is the key's own error, whatever was called before: the
    // package's own keys refuse with objects of their own, never the argument checks' shared ones
    const sharedMismatch = merkle.InclusionProof.of(bad("1"), 2n, []);
    if (sharedMismatch.ok) throw new Error("not a bigint");
    const handingOn = expectOk(
      versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => bad(sharedMismatch), decode: (b) => key.decode(b) }),
      "profile",
    );
    const before = handingOn.root(finalHead);
    expect(versioned.VersionKey.long.encode(bad("x")), "the Long key's own mismatch").toStrictEqual(arg("integer", 0));
    const after = handingOn.root(finalHead);
    for (const [r, when] of [[before, "before"], [after, "after"]] as const) {
      if (r.ok) throw new Error("the key refused");
      const e = r.error as versioned.CallerKeyRefused;
      expect([e.kind, e.reason], `CallerKey ${when} the package's key refused a version`).toEqual(["InvalidVersion", { kind: "CallerKey" }]);
      expect(e.cause, `the other API's error, as given, ${when}`).toBe(sharedMismatch.error);
    }
  });
});

describe("a versioned query is encoded before the claims or the proof are read: no getter can redirect it", () => {
  // an object-valued version key, as a caller may define: a version is { n }, encoded as VersionKey.long encodes n
  interface Ver {
    n: bigint;
  }
  const long = versioned.VersionKey.long;
  const objectKey: versioned.VersionKey<Ver> = {
    width: 8,
    encode: (v) => long.encode(v.n),
    decode: (b) => {
      const r = long.decode(b);
      return r.ok ? { ok: true, value: { n: r.value } } : r;
    },
  };
  const ot = expectOk(versioned.VersionedTrie.of<Ver>("SHA-256", objectKey), "an object-keyed profile");
  const root = bytes(vectors.root);
  const proofNamed = (name: string): versioned.VersionedTrieProof<Ver> => expectOk(ot.decodeProof(valueOf(vectors.proofs.find((p) => p.name === name)?.cbor ?? "")), name);
  /** `proof`, its head read through a getter that runs `then` first. */
  const redirecting = (proof: versioned.VersionedTrieProof<Ver>, then: () => void): versioned.VersionedTrieProof<Ver> =>
    bad({
      get head() {
        then();
        return proof.head;
      },
      top: proof.top,
      ...(proof.at === undefined ? {} : { at: proof.at }),
      ...(proof.history === undefined ? {} : { history: proof.history }),
      ...(proof.state === undefined ? {} : { state: proof.state }),
    });

  it("verifyVersions: a claim's getter cannot move the range's bounds", () => {
    const p = vectors.proofs.find((x) => x.name === "versions-2-until-300");
    if (p === undefined) throw new Error("the versions fixture");
    const proof = proofNamed("versions-2-until-300");
    const claims = (p.versions ?? []).map((v) => [{ n: v.version ?? -1n }, bytes(v.stateRoot ?? "")] as const);
    expect(expectOk(ot.verifyVersions(root, proof, { n: 2n }, { n: 300n }, claims), "the claim of [2, 300)")).toBe(true);
    // [3, 300) holds 255 and 256 only: a getter that moves `from` back to 2 must not make the [2, 255, 256] claim verify
    const from = { n: 3n };
    const moving: unknown[] = [...claims];
    Object.defineProperty(moving, 0, {
      get: () => {
        from.n = 2n;
        return claims[0];
      },
    });
    expect(ot.verifyVersions(root, proof, from, { n: 300n }, bad(moving)), "the query as given, [3, 300)").toEqual({ ok: true, value: false });
  });

  it("the head's version is encoded once: a version that revokes itself after its first read gives a verdict, never a throw", () => {
    for (const name of ["current-keys", "head"]) {
      const proof = proofNamed(name);
      const once = (): versioned.VersionedTrieProof<Ver> =>
        bad({ ...proof, head: { ...proof.head, version: revokingAfterFirstRead({ ...proof.head.version }) } });
      expect(ot.verifyHead(root, once()).ok, `${name}: verifyHead`).toBe(name === "head");
      if (name === "current-keys") expect(ot.verifyState(root, once()).ok, `${name}: verifyState`).toBe(true);
    }
  });

  it("a snapshot's versions are encoded once, as they are fed: a version that revokes itself after its first read restores", () => {
    const trustedHead = expectOk(ot.decodeHead(valueOf(vectors.head.cbor)), "the head");
    let reader = expectOk(versioned.SnapshotReader.start(ot, trustedHead, snapshotBudget), "reader");
    for (const c of vectors.snapshot.chunks.map(bytes)) reader = expectOk(reader.feedBytes(c), "fed");
    const replica = expectOk(reader.finish(), "the verified replica");
    const once = { head: trustedHead, entries: replica.entries(), history: replica.history().map(([v, s]) => [revokingAfterFirstRead({ ...v }), s] as const) };
    const restored = expectOk(versioned.Replica.fromSnapshot(ot, trustedHead, once, snapshotBudget), "restores, every version read once");
    expect(restored.history().length, "every version kept").toBe(once.history.length);
  });

  it("verifyVersions: a later claim's getter cannot rewrite an earlier claim's version", () => {
    const p = vectors.proofs.find((x) => x.name === "versions-2-until-300");
    if (p === undefined) throw new Error("the versions fixture");
    const proof = proofNamed("versions-2-until-300");
    const roots = (p.versions ?? []).map((v) => bytes(v.stateRoot ?? ""));
    // [2, 300) holds 2, 255 and 256: a claim whose first version is 3 is false
    const first = { n: 3n };
    const claim = (): unknown[] => [[first, roots[0]], [{ n: 255n }, roots[1]], [{ n: 256n }, roots[2]]];
    expect(ot.verifyVersions(root, proof, { n: 2n }, { n: 300n }, bad(claim())), "the claim as read").toEqual({ ok: true, value: false });
    const rewriting = claim();
    const second: unknown[] = [{ n: 255n }];
    Object.defineProperty(second, 1, {
      get: () => {
        first.n = 2n;
        return roots[1];
      },
    });
    rewriting[1] = second;
    expect(ot.verifyVersions(root, proof, { n: 2n }, { n: 300n }, bad(rewriting)), "version 3 was read, and encoded, first").toEqual({ ok: true, value: false });
  });

  it("verifyVersion, verifyHistoricalKey and verifyAsOf: a proof's getter cannot change the version asked about", () => {
    const v255 = proofNamed("version-255");
    expect(ot.verifyVersion(root, v255, { n: 255n }).ok, "version 255, asked as 255").toBe(true);
    const u = { n: 3n };
    const mismatchOf = (actual: string, expected: string): unknown => ({ kind: "Malformed", reason: { kind: "VersionMismatch", actual, expected } });
    expect(expectErr(ot.verifyVersion(root, redirecting(v255, () => (u.n = 255n)), u), "asked as 3")).toEqual(mismatchOf("00000000000000ff", "0000000000000003"));
    const k1 = proofNamed("key-at-version-1");
    expect(ot.verifyHistoricalKey(root, k1, { n: 1n }).ok, "the state at 1").toBe(true);
    const h = { n: 3n };
    expect(expectErr(ot.verifyHistoricalKey(root, redirecting(k1, () => (h.n = 1n)), h), "asked as 3")).toEqual(mismatchOf("0000000000000001", "0000000000000003"));
    const asOf = proofNamed("as-of-299");
    expect(ot.verifyAsOf(root, asOf, { n: 299n }).ok, "as of 299").toBe(true);
    const t = { n: 0n };
    const answer = expectOk(versioned.VersionKey.long.encode(asOf.at?.version.n ?? -1n), "the answer's key");
    expect(expectErr(ot.verifyAsOf(root, redirecting(asOf, () => (t.n = 299n)), t), "asked as of 0")).toEqual({
      kind: "Malformed",
      reason: { kind: "AnswerAfterTarget", answer: Array.from(answer, (b) => b.toString(16).padStart(2, "0")).join(""), target: "0000000000000000" },
    });
  });
});

describe("a hashing profile, mode or namespace built by calling its constructor from outside computes nothing", () => {
  const forge = (c: unknown, args: readonly unknown[]): unknown => Reflect.construct(c as new (...a: unknown[]) => object, [Symbol("dilf4s-proofs"), ...args]);

  it("Merkle and trie hashing: every method refuses, and the reported algorithm is never the caller's", () => {
    const rfc = forge(merkle.Rfc6962MerkleHashing, ["bogus"]) as merkle.Rfc6962MerkleHashing;
    const notAProfile = receiver("merkleHashing");
    expect(rfc.leaf(empty), "rfc leaf").toStrictEqual(notAProfile);
    expect(rfc.leafWeight(empty), "rfc leafWeight").toStrictEqual(notAProfile);
    expect(rfc.node(empty, empty), "rfc node").toStrictEqual(notAProfile);
    expect([rfc.algorithm, rfc.size], "rfc reports its own default").toEqual(["SHA-256", 32]);
    const tagged512 = forge(merkle.TaggedMerkleHashing, ["SHA-512"]) as merkle.TaggedMerkleHashing;
    expect(tagged512.leaf(int(1n)), "tagged leaf").toStrictEqual(notAProfile);
    expect(tagged512.leafWeight(int(1n)), "tagged leafWeight").toStrictEqual(notAProfile);
    expect(tagged512.node(empty, empty), "tagged node").toStrictEqual(notAProfile);
    expect([tagged512.algorithm, tagged512.size], "never SHA-512 with 32-byte hashes").toEqual(["SHA-256", 32]);
    const t512 = forge(trie.TrieHashing, ["SHA-512"]) as trie.TrieHashing;
    const notAHashing = receiver("trieHashing");
    const segment = expectOk(trie.Segment.of(0n, empty), "segment");
    expect(t512.valueHash(int(1n)), "valueHash").toStrictEqual(notAHashing);
    expect(t512.bytesHash(empty), "bytesHash").toStrictEqual(notAHashing);
    expect(t512.leafHash(segment, v1), "leafHash").toStrictEqual(notAHashing);
    expect(t512.branchHash(segment, v1, undefined, undefined), "branchHash").toStrictEqual(notAHashing);
    expect([t512.algorithm, t512.size], "never SHA-512 with 32-byte hashes").toEqual(["SHA-256", 32]);
  });

  it("modes, keys, namespaces, proofs, profiles and replicas keep none of the caller's arguments", () => {
    const mode = forge(trie.KeyMode, ["variable", Symbol("bytes")]) as trie.KeyMode;
    expect(mode.checkKey(empty), "checkKey").toStrictEqual(receiver("keyMode"));
    expect([mode.kind, mode.bytes, mode.toString()], "a mode's defaults").toEqual(["fixed", 0, "fixed(0)"]);
    const ns = forge(versioned.StateNamespace, [Symbol("ns")]) as versioned.StateNamespace;
    expect(ns.contains(key("fiber/1")), "contains").toStrictEqual(receiver("stateNamespace"));
    expect([ns.value, ns.toString()], "a namespace's defaults").toEqual(["", ""]);
    const sk = forge(versioned.StateKey, [Symbol("key")]) as versioned.StateKey;
    expect(sk.value, "a key's default").toBe("");
    const inclusion = forge(merkle.InclusionProof, [Symbol("index"), Symbol("size"), [v1]]) as merkle.InclusionProof;
    expect([inclusion.index, inclusion.size, inclusion.path], "an inclusion proof's defaults").toEqual([0n, 0n, []]);
    const consistency = forge(merkle.ConsistencyProof, [Symbol("old"), Symbol("new"), [v1]]) as merkle.ConsistencyProof;
    expect([consistency.oldSize, consistency.newSize], "a consistency proof's defaults").toEqual([0n, 0n]);
    const pm = forge(poseidon.PoseidonMerkleProof, [Symbol("position"), []]) as poseidon.PoseidonMerkleProof;
    expect(pm.position, "a Poseidon proof's default").toBe(0n);
    // the modes are never read: a forged profile with none is built without a throw
    const profile = forge(versioned.VersionedTrie, [Symbol("hashing"), Symbol("key"), null]) as versioned.VersionedTrie<bigint>;
    expect([profile.hashing.algorithm, profile.versionKey], "a profile's defaults").toEqual(["SHA-256", versioned.VersionKey.long]);
    const replica = forge(versioned.Replica, [vt, revokingAfterFirstRead({}), revokingAfterFirstRead({}), revokingAfterFirstRead({})]) as versioned.Replica<bigint>;
    expect([replica.head, replica.size, replica.entries(), replica.history()], "a replica answers as an empty one").toEqual([null, 0, [], []]);
  });
});

describe("an iterator's next is called directly, never through bind", () => {
  it("a next Proxy that revokes itself as its length or name is read is still called once, and refused only when revoked", () => {
    for (const property of ["length", "name"]) {
      const { proxy: next, revoke } = Proxy.revocable(() => ({ done: true, value: undefined }), {
        get: (t, name) => {
          const v: unknown = Reflect.get(t, name);
          if (name === property) revoke();
          return v;
        },
        getOwnPropertyDescriptor: (t, name) => {
          const d = Reflect.getOwnPropertyDescriptor(t, name);
          if (name === property) revoke();
          return d;
        },
      });
      // nothing reads its length or name, so it is never revoked, and the empty iterable gives the empty trie's root
      expect(trie.trieRoot(T, variable, bad({ [Symbol.iterator]: () => ({ next }) })), property).toEqual({ ok: true, value: T.empty });
    }
  });
});

describe("a snapshot chunk's size bound is checked before any of its items is read", () => {
  it("state and history chunks past MAX_CHUNK_ENTRIES, or empty, read no item", { timeout: 5_000 }, () => {
    const reader = expectOk(versioned.SnapshotReader.start(vt, finalHead, snapshotBudget), "reader");
    for (const length of [versioned.MAX_CHUNK_ENTRIES + 1, 2 ** 32 - 1, 0]) {
      let reads = 0;
      const items = new Proxy([], {
        get: (t, name) => {
          if (name === "length") return length;
          if (typeof name === "string" && /^[0-9]+$/.test(name)) reads += 1;
          return Reflect.get(t, name) as unknown;
        },
      });
      for (const chunk of [{ kind: "state", entries: items }, { kind: "history", versions: items }]) {
        expect(expectErr(reader.feed(bad(chunk)), `${chunk.kind} ${length.toString()}`)).toEqual({
          kind: "Malformed",
          reason: { kind: "Snapshot", refusal: { kind: "ChunkSize", part: chunk.kind, actual: length, maximum: versioned.MAX_CHUNK_ENTRIES } },
        });
      }
      expect(reads, `no item read at length ${length.toString()}`).toBe(0);
    }
  });
});

describe("a digest of the wrong size is refused without being copied", () => {
  // measured as the bytes held in ArrayBuffers: a 64 MiB copy shows as 64 MiB more, a view as nothing (a collection
  // between the reads can only lower the count, so a copy is never missed by an increase that is not there)
  const held = (): number => process.memoryUsage().arrayBuffers;
  const big = new Uint8Array(64 << 20);

  it("merkleRoot's leaf hashes, and a trie record's stub and value digests and segment bytes", () => {
    const before = held();
    expect(expectErr(merkle.merkleRoot(tagged, [big, big, big]), "a 64 MiB leaf hash").kind, "merkleRoot").toBe("Encoding");
    expect(expectErr(trie.TrieProof.fromRecords(T, bad([{ h: big }])), "a 64 MiB stub").kind, "a stub").toBe("Encoding");
    expect(expectErr(trie.TrieProof.fromRecords(T, bad([{ s: { n: 8n, b: Uint8Array.of(0x61) }, v: big }])), "a 64 MiB value").kind, "a leaf's value").toBe("Encoding");
    expect(held() - before, "no copy of the 64 MiB buffer was made").toBeLessThan(1 << 20);
  });
});

describe("a lookup reads one snapshot of its key: memory another thread writes cannot prove a present key absent", () => {
  // fixed(1) holding 0x00 and 0xff: a root branch (no segment, both children), then each leaf's remaining seven bits
  const fixed1 = expectOk(trie.KeyMode.fixed(1), "fixed(1)");
  const both = expectOk(trie.trieRoot(T, fixed1, [[Uint8Array.of(0x00), v1], [Uint8Array.of(0xff), v2]]), "root");
  const records: Value = expectOk(
    models.trie.TrieProof.encode([
      { s: { n: 0n, b: new Uint8Array(0) }, c: "both" },
      { s: { n: 7n, b: Uint8Array.of(0x00) }, v: v1 },
      { s: { n: 7n, b: Uint8Array.of(0xfe) }, v: v2 },
    ]),
    "records",
  );

  it("trieVerify and VerifiedTrieProof.lookup, while a worker alternates a shared key byte between the two keys", { timeout: 30_000 }, async () => {
    const v = expectOk(trie.verify(T, fixed1, both, expectOk(trie.TrieProof.decode(T, records), "proof")), "verifies");
    if (v === null) throw new Error("the proof's root is the trie's");
    expect(expectOk(v.lookup(Uint8Array.of(0xff)), "0xff").kind, "both keys are present").toBe("present");
    // shared memory as it is, and given ArrayBuffer's prototype: the engine's brand check still tells it is shared
    for (const spoofed of [false, true]) {
      const shared = new SharedArrayBuffer(1);
      if (spoofed) Object.setPrototypeOf(shared, ArrayBuffer.prototype);
      const worker = new Worker("const a = new Uint8Array(require('node:worker_threads').workerData); for (;;) { a[0] = 0x00; a[0] = 0xff; }", { eval: true, workerData: shared });
      await once(worker, "online");
      const key = new Uint8Array(shared);
      let absent = 0;
      let absentLookups = 0;
      for (let i = 0; i < 2000; i++) {
        if (expectOk(trie.trieVerify(T, fixed1, both, key, null, records), "a verdict")) absent += 1;
        if (expectOk(v.lookup(key), "a lookup").kind !== "present") absentLookups += 1;
      }
      await worker.terminate();
      expect(absent, `trieVerify never proves either present key absent (prototype spoofed: ${String(spoofed)})`).toBe(0);
      expect(absentLookups, `lookup never answers absent for either present key (prototype spoofed: ${String(spoofed)})`).toBe(0);
    }
  });
});

describe("trieRoot checks each entry as it reads it: the first invalid one stops the reading, uncopied", () => {
  it("a key invalid for the mode, or a digest of the wrong size, closes the iterator at once", () => {
    const fixed1 = expectOk(trie.KeyMode.fixed(1), "fixed(1)");
    for (const [name, first, refusal] of [
      ["a two-byte key", [Uint8Array.of(1, 2), v1], { kind: "InvalidKey", reason: { kind: "FixedLength", bytes: 1, actual: 2n } }],
      ["a short digest", [Uint8Array.of(1), Uint8Array.of(1)], { kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "ValueHash", index: 0 }, error: width(1) } }],
    ] as const) {
      let reads = 0;
      let closed = 0;
      const entries = {
        [Symbol.iterator]: () => ({
          next: () => ((reads += 1), { done: false, value: reads === 1 ? first : [Uint8Array.of(reads & 0xff), v1] }),
          return: () => ((closed += 1), { done: true }),
        }),
      };
      expect(expectErr(trie.trieRoot(T, fixed1, bad(entries)), name), name).toEqual(refusal);
      expect([reads, closed], `${name}: one entry read, the iterator closed`).toEqual([1, 1]);
    }
    const big = new Uint8Array(64 << 20);
    const before = process.memoryUsage().arrayBuffers;
    expect(expectErr(trie.trieRoot(T, fixed1, [[big, v1]]), "a 64 MiB key")).toEqual({ kind: "InvalidKey", reason: { kind: "FixedLength", bytes: 1, actual: BigInt(64 << 20) } });
    expect(expectErr(trie.trieRoot(T, fixed1, [[Uint8Array.of(1), big]]), "a 64 MiB digest")).toEqual({ kind: "Encoding", reason: { kind: "InvalidDigest", subject: { kind: "ValueHash", index: 0 }, error: width(64 << 20) } });
    expect(process.memoryUsage().arrayBuffers - before, "neither was copied").toBeLessThan(1 << 20);
  });
});

describe("a bounded copy copies the one view whose length it checked", () => {
  it("a view tracking a growable SharedArrayBuffer that a worker grows is never copied past the bound", { timeout: 30_000 }, async () => {
    const worker = new Worker(
      "const { parentPort } = require('node:worker_threads'); parentPort.on('message', (sab) => { for (let n = 2; n <= sab.maxByteLength; n *= 2) sab.grow(n); parentPort.postMessage('grown'); });",
      { eval: true },
    );
    await once(worker, "online");
    let tooLong = 0;
    for (let round = 0; round < 50; round++) {
      // a growable SharedArrayBuffer (ES2024, in Node 20+), which this package's TypeScript lib does not yet type
      const Growable = SharedArrayBuffer as unknown as new (length: number, options: { maxByteLength: number }) => SharedArrayBuffer;
      const sab = new Growable(1, { maxByteLength: 1 << 16 });
      const tracking = new Uint8Array(sab);
      const grown = once(worker, "message");
      worker.postMessage(sab);
      for (let i = 0; i < 2000; i++) {
        // past the bound only its length comes back; within it, one owned copy of what was measured
        for (const got of [onePassView(tracking, 1), ownCopy(tracking, 1)]) {
          if (got instanceof Uint8Array && (got.buffer === sab || got.length > 1)) tooLong += 1;
        }
      }
      await grown;
    }
    await worker.terminate();
    expect(tooLong, "no copy past the bound").toBe(0);
  });
});

describe("versioned byte fields are measured before they are copied", () => {
  const held = (): number => process.memoryUsage().arrayBuffers;
  const big = new Uint8Array(16 << 20);

  it("an at.stateRoot, a version key's encoding and a snapshot's history root of the wrong size are refused, uncopied", () => {
    const p = vectors.proofs.find((x) => x.name === "version-255");
    if (p === undefined) throw new Error("the version fixture");
    const proof = expectOk(vt.decodeProof(valueOf(p.cbor)), "proof");
    const before = held();
    const withBig = bad({ ...proof, at: { version: 255n, stateRoot: big } });
    expect(vt.verifyVersion(bytes(vectors.root), withBig, 255n).ok, "a 16 MiB at.stateRoot").toBe(false);
    const huge = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: () => ({ ok: true, value: big }), decode: (b) => versioned.VersionKey.long.decode(b) }), "profile");
    expect(huge.root(finalHead).ok, "a 16 MiB encoding").toBe(false);
    const reader = expectOk(versioned.SnapshotReader.start(vt, finalHead, snapshotBudget), "reader");
    const state = expectOk(reader.feedBytes(bytes(vectors.snapshot.chunks[0] ?? "")), "the head chunk");
    // a root longer than the profile's digest: refused by its width, uncopied
    expect(expectErr(state.feed(bad({ kind: "history", versions: [[1n, big]] })), "a 16 MiB history root")).toEqual(vtWidth("stateRoot", 16 << 20));
    expect(held() - before, "none of them was copied").toBeLessThan(1 << 20);
  });
});

describe("an argument with a known bound is refused past it uncopied, even in shared memory", () => {
  it("Merkle roots and leaf hashes, a state key, a version key's bytes and a snapshot chunk", () => {
    const big = new Uint8Array(new SharedArrayBuffer(16 << 20));
    const chunk = new Uint8Array(new SharedArrayBuffer(versioned.MAX_CHUNK_BYTES + 1));
    const before = process.memoryUsage().arrayBuffers;
    expect(expectErr(merkle.checkInclusion(tagged, big, leafHashes[2] ?? empty, inclusion2), "a 16 MiB root")).toEqual(merkleWidth({ kind: "Root" }, 16 << 20));
    expect(expectErr(merkle.checkInclusion(tagged, mroot, big, inclusion2), "a 16 MiB leaf hash")).toEqual(merkleWidth({ kind: "LeafHash" }, 16 << 20));
    expect(expectErr(merkle.checkConsistency(tagged, big, mroot, expectOk(merkle.ConsistencyProof.of(3n, 3n, []), "proof")), "a 16 MiB old root")).toEqual(merkleWidth({ kind: "OldRoot" }, 16 << 20));
    expect(expectErr(versioned.StateKey.fromBytes(big), "a 16 MiB key").kind).toBe("TooLong");
    expect(expectErr(versioned.VersionKey.long.decode(big), "a 16 MiB version key")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 8, actual: BigInt(16 << 20) } });
    expect(expectErr(vt.decodeChunk(chunk), "an oversized chunk")).toEqual({ kind: "TooLarge", subject: { kind: "SnapshotChunk" }, limit: versioned.MAX_CHUNK_BYTES });
    expect(process.memoryUsage().arrayBuffers - before, "nothing was copied").toBeLessThan(1 << 20);
  });
});

describe("the profile's exposed version key decodes caller bytes through the boundary", () => {
  it("a subclass's iterator is not believed, and what is not bytes is refused, never thrown on", () => {
    class Lying extends Uint8Array {
      override *[Symbol.iterator](): ArrayIterator<number> {
        yield 99;
        return undefined;
      }
    }
    const key = versioned.VersionKey.long;
    const wrapped = expectOk(versioned.VersionedTrie.of<bigint>("SHA-256", { width: 8, encode: (v) => key.encode(v), decode: (b) => key.decode(b) }), "profile").versionKey;
    const one = new Lying(8);
    one[7] = 1;
    expect(wrapped.decode(one), "its own bytes, 1").toEqual({ ok: true, value: 1n });
    expect(wrapped.decode(bad(null)), "null").toStrictEqual(notBytes(0));
    expect(expectErr(wrapped.decode(new Uint8Array(9)), "nine bytes")).toEqual({ kind: "InvalidVersion", reason: { kind: "EncodedWidth", expected: 8, actual: 9n } });
  });
});

describe("a fixed-width proof field is refused past its width uncopied, even in shared memory", () => {
  it("a trie check's root, an RFC 6962 leaf past the weight bound, a segment past its count's width", () => {
    const big = new Uint8Array(new SharedArrayBuffer(64 << 20));
    const rfc6962 = expectOk(merkle.Rfc6962MerkleHashing.of("SHA-256"), "rfc");
    const before = process.memoryUsage().arrayBuffers;
    expect(expectErr(trie.check(T, variable, big, proof), "a 64 MiB root")).toEqual({
      kind: "Encoding",
      reason: { kind: "InvalidDigest", subject: { kind: "Root" }, error: { kind: "InvalidLength", algorithm: "SHA-256", expected: 32, actual: BigInt(64 << 20) } },
    });
    expect(expectErr(merkle.merkleVerify(rfc6962, { root: mroot, size: 3n }, big, inclusionValue), "a 64 MiB leaf")).toEqual({ kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) });
    // the records' weight counts the bytes' measured length: over MAX_PROOF_WEIGHT, refused as their value is
    expect(expectErr(trie.TrieProof.fromRecords(T, bad([{ s: { n: 0n, b: big }, v: v1 }])), "64 MiB for a zero-bit segment")).toEqual({
      kind: "Encoding",
      reason: { kind: "Value", cause: { kind: "Decode", reason: { kind: "OverWeight", limit: MAX_PROOF_WEIGHT }, path: [], depth: 0 } },
    });
    expect(process.memoryUsage().arrayBuffers - before, "nothing was copied").toBeLessThan(1 << 20);
  });
});

describe("a segment's bytes and a claimed entry's key are measured at their bound before anything is copied", () => {
  it("Segment.of past its count's width, and a claimed key past the mode's bound, refused with no copy", () => {
    const big = new Uint8Array(new SharedArrayBuffer(64 << 20));
    let valueReads = 0;
    const pair: unknown[] = [big];
    Object.defineProperty(pair, 1, {
      get: () => {
        valueReads += 1;
        return int(1n);
      },
    });
    const before = process.memoryUsage().arrayBuffers;
    expect(expectErr(trie.Segment.of(8n, big), "64 MiB for an 8-bit segment")).toEqual({ kind: "Encoding", reason: { kind: "SegmentLength", bits: 8n, bytes: BigInt(64 << 20) } });
    expect(expectErr(trie.triePrefixVerify(T, variable, root, empty, bad([pair]), full), "a 64 MiB claimed key")).toEqual(variableLength(64 << 20));
    expect(expectErr(trie.trieRangeVerify(T, variable, root, empty, null, bad([pair]), full), "a 64 MiB claimed key")).toEqual(variableLength(64 << 20));
    expect(process.memoryUsage().arrayBuffers - before, "nothing was copied").toBeLessThan(1 << 20);
    // the entry's value is still read, once per call: every entry's types are checked before a key is (refusals_v3.json)
    expect(valueReads, "each value read once").toBe(2);
  });

  it("a query or claim longer than any key of the mode compares as it would, from its first bytes", () => {
    const v = verified();
    const longPrefix = new Uint8Array(new SharedArrayBuffer(64 << 20));
    const before = process.memoryUsage().arrayBuffers;
    expect(v.prefix(longPrefix), "no key is that long: an empty listing").toMatchObject({ ok: true, value: { kind: "listed", entries: [] } });
    expect(expectOk(v.listsPrefix(longPrefix, []), "the empty claim"), "the empty claim is the listing").toBe(true);
    expect(expectOk(v.listsPrefix(empty, bad([{ key: longPrefix, valueHash: v1 }])), "a claim of a key no mode holds"), "never the listing").toBe(false);
    expect(process.memoryUsage().arrayBuffers - before, "only the deciding bytes were copied").toBeLessThan(1 << 20);
  });
});

describe("an oversized argument is refused at the stage its size always was, after what the specs check first", () => {
  it("an RFC 6962 leaf past the weight bound with a 31-byte root: the head is checked first", () => {
    const rfc6962 = expectOk(merkle.Rfc6962MerkleHashing.of("SHA-256"), "rfc");
    const leaf = new Uint8Array(new SharedArrayBuffer(Number(MAX_PROOF_WEIGHT) + 1));
    const before = process.memoryUsage().arrayBuffers;
    expect(expectErr(merkle.merkleVerify(rfc6962, { root: mroot.subarray(0, 31), size: 3n }, leaf, inclusionValue), "a bad head"), "the head first").toEqual(merkleWidth({ kind: "Root" }, 31));
    expect(expectErr(merkle.merkleVerify(rfc6962, { root: mroot, size: 3n }, leaf, inclusionValue), "a good head"), "then the leaf's weight").toEqual({ kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) });
    expect(process.memoryUsage().arrayBuffers - before, "the leaf was not copied").toBeLessThan(1 << 20);
  });

  it("a versioned head's root past the profile's size never binds, roots, encodes or compares: Malformed, after its version", () => {
    const wide = { ...finalHead, stateRoot: new Uint8Array(64) };
    expect(expectErr(vt.root(wide), "root")).toEqual(vtWidth("stateRoot", 64));
    expect(expectErr(vt.encodeHead(wide), "encodeHead")).toEqual(vtWidth("stateRoot", 64));
    expect(expectErr(vt.sameHead(wide, wide), "sameHead")).toEqual(vtWidth("stateRoot", 64));
    const p = vectors.proofs.find((x) => x.name === "head");
    if (p === undefined) throw new Error("the head fixture");
    const proofOf = expectOk(vt.decodeProof(valueOf(p.cbor)), "proof");
    expect(expectErr(vt.verifyHead(bytes(vectors.root), bad({ ...proofOf, head: { ...proofOf.head, stateRoot: new Uint8Array(33) } })), "verifyHead")).toEqual(vtWidth("stateRoot", 33));
    // the version is checked first, as the wire form orders them
    expect(expectErr(vt.root(bad({ ...wide, version: -1n })), "a bad version too")).toEqual({ kind: "InvalidVersion", reason: { kind: "ValueRange", negative: true, bits: 1, maximum: LONG_MAX } });
    const huge = new Uint8Array(new SharedArrayBuffer(64 << 20));
    const before = process.memoryUsage().arrayBuffers;
    expect(expectErr(vt.root({ ...finalHead, historyRoot: huge }), "a 64 MiB root")).toEqual(vtWidth("historyRoot", 64 << 20));
    expect(process.memoryUsage().arrayBuffers - before, "not copied").toBeLessThan(1 << 20);
  });
});

describe("an oversized digest is a type of its own: never hashed, compared or returned as bytes", () => {
  it("the compiler keeps an Oversized from bytes, and only a size check narrows a Measured to them", () => {
    const long: Measured = measured(100);
    const oversized = long as Oversized;
    // compile-time checks, never run: the compiler refuses each
    const refused = [
      // @ts-expect-error an Oversized is no bytes: it cannot be compared as one
      () => bytesEqual(oversized, new Uint8Array(32)),
      // @ts-expect-error nor hashed
      () => vt.bytesHash(oversized),
      // @ts-expect-error nor can a Measured value be used as bytes before a size check narrows it
      () => bytesEqual(long, new Uint8Array(32)),
    ];
    expect(refused.length).toBe(3);
    expect(isSized(long, 32), "an Oversized is never of a digest's size").toBe(false);
    const digest: Measured = measured(new Uint8Array(32));
    if (isSized(digest, 32)) expect(bytesEqual(digest, new Uint8Array(32)), "narrowed to bytes by the size check").toBe(true);
  });

  // a history committing to bytesHash(33 zero bytes): what a stand-in of size + 1 zero bytes would have hashed to
  const T32 = vt.hashing;
  const fixed1 = expectOk(trie.KeyMode.fixed(1), "fixed(1)");
  const fixed8 = expectOk(trie.KeyMode.fixed(8), "fixed(8)");
  const vkey5 = expectOk(versioned.VersionKey.long.encode(5n), "vkey 5");
  const standInHash = expectOk(vt.bytesHash(new Uint8Array(33)), "the stand-in's hash");
  const historyRoot = expectOk(trie.trieRoot(T32, fixed8, [[vkey5, standInHash]]), "history root");
  const history = expectOk(trie.TrieProof.fromRecords(T32, [{ s: { n: 64n, b: vkey5 }, v: standInHash }]), "history proof");
  const stateRoot = new Uint8Array(32);
  const slot = (b: Uint8Array): Uint8Array => expectOk(vt.bytesHash(b), "slot hash");
  const topRoot = expectOk(
    trie.trieRoot(T32, fixed1, [
      [Uint8Array.of(versioned.VERSION_SLOT), slot(vkey5)],
      [Uint8Array.of(versioned.STATE_SLOT), slot(stateRoot)],
      [Uint8Array.of(versioned.HISTORY_SLOT), slot(historyRoot)],
    ]),
    "top root",
  );
  const top = expectOk(
    trie.TrieProof.fromRecords(T32, [
      { s: { n: 6n, b: Uint8Array.of(0) }, c: "both" },
      { s: { n: 0n, b: new Uint8Array(0) }, c: "both" },
      { s: { n: 0n, b: new Uint8Array(0) }, v: slot(vkey5) },
      { s: { n: 0n, b: new Uint8Array(0) }, v: slot(stateRoot) },
      { s: { n: 1n, b: Uint8Array.of(0) }, v: slot(historyRoot) },
    ]),
    "top proof",
  );
  const head = { version: 5n, stateRoot, historyRoot };
  const long = new Uint8Array(100).fill(7);

  it("the crafted commitment is well formed: its proofs verify against its root", () => {
    expect(expectOk(trie.verify(T32, fixed1, topRoot, top), "top"), "the top trie binds").not.toBeNull();
    expect(expectOk(trie.verify(T32, fixed8, historyRoot, history), "history"), "the history trie binds").not.toBeNull();
    expect(expectOk(vt.root(head), "the head's root"), "the head commits to the top root").toEqual(topRoot);
  });

  it("verifyVersions, verifyVersion and verifyAsOf never take a 100-byte root for the committed one", () => {
    const proof = bad({ head, top, history });
    expect(expectErr(vt.verifyVersions(topRoot, proof, 0n, null, bad([[5n, long]])), "verifyVersions: refused, never true")).toEqual(vtWidth("stateRoot", 100));
    const at = bad({ head, top, history, at: { version: 5n, stateRoot: long } });
    expect(expectErr(vt.verifyVersion(topRoot, at, 5n), "verifyVersion: never a root")).toEqual(vtWidth("stateRoot", 100));
    expect(expectErr(vt.verifyAsOf(topRoot, at, 5n), "verifyAsOf: never an answer")).toEqual({ kind: "Malformed", reason: { kind: "WrongAsOfHistory", target: "0000000000000005" } });
    expect(expectErr(vt.verifyHistoricalKey(topRoot, at, 5n), "verifyHistoricalKey: never a state")).toEqual(vtWidth("stateRoot", 100));
  });
});
