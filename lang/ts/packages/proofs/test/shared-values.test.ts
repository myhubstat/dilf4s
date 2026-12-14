import { describe, expect, it } from "vitest";

import { cbor, MAX_WEIGHT, models, Value } from "@kd5ujc/dilf4s-core";

import { MAX_PROOF_WEIGHT, merkle, trie, versioned } from "../src/index.js";
import { bytes, expectErr, expectOk, int, loadVectors, valueOf, snapshotBudget } from "./vectors.js";

const vectors = loadVectors("versioned_trie_v3.json", models.versionedTrieVectors.VersionedTrieVectors);
const versionKey = expectOk(versioned.VersionKey.unsignedLong(Number(vectors.width)), "version key");
const vt = expectOk(versioned.VersionedTrie.of("SHA-256", versionKey), "profile");
const key = (s: string): versioned.StateKey => expectOk(versioned.StateKey.parse(s), `state key ${s}`);

/** `[x, x]` nested `k` deep around `leaf`: `k` arrays, `2^k` leaves. */
const doubled = (leaf: Value, k: number): Value => Array.from({ length: k }).reduce<Value>((v) => expectOk(Value.array([v, v]), "array"), leaf);

const elapsed = (f: () => void): number => {
  const start = performance.now();
  f();
  return performance.now() - start;
};

/** Expanding any of these values would never finish (2^60 leaves), so a generous limit still tells it apart, under load too. */
const HANG = 20_000;

describe("versioned values built with shared parts", { timeout: 60_000 }, () => {
  const k = key("fiber/1");
  const dag = doubled(expectOk(Value.text("a"), "text"), 60);

  it("checkValue measures without encoding: refused by weight, or at the first byte past 1 MiB", () => {
    const ms = elapsed(() => {
      const subject = { kind: "StateValue", key: k.preview() } as const;
      expect(expectErr(vt.checkValue(k, dag), "2^60 leaves")).toEqual({ kind: "TooLarge", subject, limit: versioned.MAX_VALUE_BYTES });
      // within the weight bound but over in bytes (each 2^64 - 1 weighs 2 and takes 9 bytes)
      const ints = doubled(int(2n ** 64n - 1n), 17);
      const e = expectErr(vt.checkValue(k, ints), "over in bytes");
      expect(e, "the limit, nothing measured").toEqual({ kind: "TooLarge", subject, limit: versioned.MAX_VALUE_BYTES });
      expect(vt.checkValue(k, doubled(int(2n ** 64n - 1n), 16)).ok, "1.2 MiB of logical size, 655 KiB of CBOR").toBe(true);
      // the weight saturates within the depth limit: refused by weight, with the limit
      const saturated = doubled(expectOk(Value.text("a"), "text"), versioned.MAX_VALUE_DEPTH);
      expect(saturated.weight).toBe(MAX_WEIGHT);
      expect(expectErr(vt.checkValue(k, saturated), "saturated")).toEqual({ kind: "TooLarge", subject, limit: versioned.MAX_VALUE_BYTES });
      // depth is checked first
      expect(expectErr(vt.checkValue(k, doubled(Value.null, versioned.MAX_VALUE_DEPTH + 1)), "too deep")).toEqual({ kind: "TooDeep", subject, depth: versioned.MAX_VALUE_DEPTH + 1, limit: versioned.MAX_VALUE_DEPTH });
    });
    expect(ms).toBeLessThan(HANG);
  });

  it("holds looks the key up first, then refuses a claim no commit could store without hashing it", () => {
    const proof = vectors.proofs.find((p) => p.kind === "state" && (p.claims ?? []).some((c) => c.value !== undefined));
    const claim = proof?.claims?.find((c) => c.value !== undefined);
    expect(claim, "a state proof with a present key").toBeDefined();
    if (proof === undefined || claim?.value === undefined) return;
    const state = expectOk(vt.verifyState(bytes(vectors.root), expectOk(vt.decodeProof(valueOf(proof.cbor)), "proof")), "verifies");
    const present = key(claim.key);
    const ms = elapsed(() => {
      expect(expectOk(state.holds(present, valueOf(claim.value ?? "")), "the stored value"), "true for the stored value").toBe(true);
      expect(expectOk(state.holds(present, dag), "a doubling claim"), "false, unhashed").toBe(false);
      expect(expectOk(state.holds(present, null), "absence"), "false: present").toBe(false);
    });
    expect(ms).toBeLessThan(HANG);
  });

  it("deltas and snapshot chunks refuse such a value before hashing it", () => {
    const empty = vt.hashing.empty;
    const ms = elapsed(() => {
      const delta = { head: { version: 1n, stateRoot: empty, historyRoot: empty }, upserts: [[k, dag] as const], removes: [] };
      const tooLarge = { kind: "TooLarge", subject: { kind: "StateValue", key: k.preview() }, limit: versioned.MAX_VALUE_BYTES };
      expect(expectErr(expectOk(versioned.Replica.empty(vt), "empty").applyDelta(delta), "delta")).toEqual(tooLarge);
      const head = { version: 1n, stateRoot: empty, historyRoot: empty };
      const reader = expectOk(expectOk(versioned.SnapshotReader.start(vt, head, snapshotBudget), "start").feed({ kind: "head", head }), "head");
      expect(expectErr(reader.feed({ kind: "state", entries: [[k, dag]] }), "chunk")).toEqual(tooLarge);
    });
    expect(ms).toBeLessThan(HANG);
  });
});

describe("claims built with shared parts", { timeout: 60_000 }, () => {
  const heavy = doubled(Value.null, 40);

  it("a Merkle leaf or trie value too large to commit is TooLarge at the ceiling, never a thrown allocation failure; a claim over the cap is TooLarge first", () => {
    const ms = elapsed(() => {
      const ceiling = { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES };
      const capped = { kind: "TooLarge", limit: Number(MAX_PROOF_WEIGHT) };
      expect(expectErr(expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "hashing").leaf(heavy), "leaf")).toEqual(ceiling);
      const T = expectOk(trie.TrieHashing.of("SHA-256"), "TrieHashing.of");
      expect(expectErr(T.valueHash(heavy), "value hash")).toEqual(ceiling);
      // a byte string as long as the ceiling commits one byte past it: refused from its length, its (untouched) pages never read
      const long = new Uint8Array(cbor.MAX_ENCODED_BYTES);
      expect(expectErr(T.bytesHash(long), "bytes hash")).toEqual(ceiling);
      expect(expectErr(vt.bytesHash(long), "a profile's bytes hash")).toEqual({ kind: "Trie", error: ceiling });
      const mode = expectOk(trie.KeyMode.fixed(1), "mode");
      const root = expectOk(trie.trieRoot(T, mode, [[Uint8Array.of(1), expectOk(T.bytesHash(Uint8Array.of(1)), "bytes hash")]]), "root");
      const entries: readonly trie.ClaimedEntry[] = [[Uint8Array.of(1), heavy]];
      expect(expectErr(trie.triePrefixVerify(T, mode, root, new Uint8Array(0), entries, Value.null), "entries")).toEqual(capped);
      expect(expectErr(trie.trieVerify(T, mode, root, Uint8Array.of(1), heavy, Value.null), "claim")).toEqual(capped);
      const head = { root: expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "TaggedMerkleHashing.of").empty, size: 0n };
      expect(expectErr(merkle.merkleVerify(expectOk(merkle.TaggedMerkleHashing.of("SHA-256"), "TaggedMerkleHashing.of"), head, heavy, Value.null), "leaf claim")).toEqual(capped);
    });
    expect(ms).toBeLessThan(HANG);
  });
});
