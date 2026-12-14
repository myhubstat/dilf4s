import { describe, expect, test } from "vitest";
import { keccak_256 } from "@noble/hashes/sha3.js";

import { describeSchemaReason, models, type Result } from "@kd5ujc/dilf4s-core";

import {
  bip32Secp256k1,
  bip340,
  blsPop,
  type ChildIndex,
  ecrecover,
  type NoRecoveredKey,
  ed25519,
  ed25519Bip32,
  icarus,
  Message32,
  p256Ecdsa,
  parsePath,
  ristretto255Schnorr,
  secp256k1Ecdsa,
  mnemonicToSeed,
  slip10Ed25519,
  taggedSchnorr,
  toEntropy,
  toMnemonic,
  WordList,
  type KeyError,
  type KeyRefusal,
  type CryptoRefusal,
  type PathRefusal,
  type CryptoError,
} from "../src/index.js";
import { expectOk, h, loadVectors, hexOf } from "./vectors.js";

const vectors = loadVectors("signing_v3.json", models.signingVectors.SigningVectors);
const randomness = h(vectors.randomness);

/** A scheme seen through bytes: derive from a seed, sign a message, verify encodings. */
interface Adapter {
  fromSeed(seed: Uint8Array): { readonly sk: Uint8Array; readonly vk: Uint8Array; sign(message: Uint8Array): Uint8Array };
  verifyBytes(vk: Uint8Array, message: Uint8Array, sig: Uint8Array): Result<boolean, CryptoRefusal>;
  verifyingKey(vk: Uint8Array): Result<unknown, CryptoRefusal>;
}

const m32 = (m: Uint8Array): Message32 => expectOk(Message32.of(m), "32-byte message");

type Part = models.signingVectors.VerificationPart;

/** The part an encoding refusal's subject names; none for a subject verification never reads. */
const subjectPart = (s: Extract<CryptoError, { kind: "InvalidEncoding" }>["subject"]): Part | undefined => {
  switch (s.kind) {
    case "VerifyingKey":
      return "verifyingKey";
    case "Bip340Message":
      return "message";
    case "Signature":
      return "signature";
    case "SigningKey":
    case "Bip340AuxiliaryRandomness":
    case "NonceRandomness":
    case "RistrettoSeed":
    case "BlsAggregate":
    case "HashToCurveDst":
    case "EcrecoverDigest":
    case "EcrecoverSignature":
      return undefined;
  }
};

/** The part a verification refusal names, by its typed subject (an `InvalidKey` is always the key's). */
const partOf = (e: CryptoError): Part | undefined => {
  switch (e.kind) {
    case "InvalidKey":
      return "verifyingKey";
    case "InvalidEncoding":
      return subjectPart(e.subject);
    case "BackendFailure":
      return undefined;
  }
};

const adapters: Record<string, Adapter> = {
  Ed25519: {
    fromSeed: (seed) => {
      const kp = expectOk(ed25519.fromSeed(seed), "seed");
      return { sk: kp.signing.bytes, vk: kp.verifying.bytes, sign: (m) => expectOk(ed25519.sign(kp.signing, m), "sign").bytes };
    },
    verifyBytes: ed25519.verifyBytes,
    verifyingKey: ed25519.verifyingKey,
  },
  "Ed25519-strict": { fromSeed: () => expect.unreachable(), verifyBytes: ed25519.verifyStrictBytes, verifyingKey: ed25519.verifyingKey },
  "Ed25519-libsodium": { fromSeed: () => expect.unreachable(), verifyBytes: ed25519.verifyLibsodiumBytes, verifyingKey: ed25519.verifyingKey },
  "P-256-ECDSA": {
    fromSeed: (seed) => {
      const kp = expectOk(p256Ecdsa.fromSeed(seed), "seed");
      return { sk: kp.signing.bytes, vk: kp.verifying.bytes, sign: (m) => expectOk(p256Ecdsa.sign(kp.signing, m), "sign").bytes };
    },
    verifyBytes: p256Ecdsa.verifyBytes,
    verifyingKey: p256Ecdsa.verifyingKey,
  },
  "secp256k1-ECDSA": {
    fromSeed: (seed) => {
      const kp = expectOk(secp256k1Ecdsa.fromSeed(seed), "seed");
      return { sk: kp.signing.bytes, vk: kp.verifying.bytes, sign: (m) => expectOk(secp256k1Ecdsa.sign(kp.signing, m), "sign").bytes };
    },
    verifyBytes: secp256k1Ecdsa.verifyBytes,
    verifyingKey: secp256k1Ecdsa.verifyingKey,
  },
  "BIP-340": {
    fromSeed: (seed) => {
      const kp = expectOk(bip340.fromSeed(seed), "seed");
      return { sk: kp.signing.bytes, vk: kp.verifying.bytes, sign: (m) => expectOk(bip340.sign(kp.signing, m32(m), randomness), "sign").bytes };
    },
    verifyBytes: bip340.verifyBytes,
    verifyingKey: bip340.verifyingKey,
  },
  "secp256k1-tagged-Schnorr": {
    fromSeed: (seed) => {
      const kp = expectOk(taggedSchnorr.fromSeed(seed), "seed");
      return { sk: kp.signing.bytes, vk: kp.verifying.bytes, sign: (m) => expectOk(taggedSchnorr.sign(kp.signing, m, randomness), "sign").bytes };
    },
    verifyBytes: taggedSchnorr.verifyBytes,
    verifyingKey: taggedSchnorr.verifyingKey,
  },
  "ristretto255-Schnorr": {
    fromSeed: (seed) => {
      const kp = expectOk(ristretto255Schnorr.fromSeed(seed), "seed");
      return {
        sk: kp.signing.bytes,
        vk: kp.verifying.bytes,
        sign: (m) => expectOk(ristretto255Schnorr.sign(kp.signing, m, randomness), "sign").bytes,
      };
    },
    verifyBytes: ristretto255Schnorr.verifyBytes,
    verifyingKey: ristretto255Schnorr.verifyingKey,
  },
  "BLS12-381-PoP": {
    fromSeed: (seed) => {
      const kp = expectOk(blsPop.fromSeed(seed), "seed");
      return { sk: kp.signing.bytes, vk: kp.verifying.bytes, sign: (m) => expectOk(blsPop.sign(kp.signing, m), "sign").bytes };
    },
    verifyBytes: blsPop.verifyBytes,
    verifyingKey: blsPop.verifyingKey,
  },
};

const adapter = (scheme: string): Adapter => {
  const a = adapters[scheme];
  if (a === undefined) throw new Error(`no adapter for ${scheme}`);
  return a;
};

describe("signing_v3.json", { timeout: 60_000 }, () => {
  test("covers every scheme of signing.md section 1", () => {
    expect(vectors.signing.map((s) => s.scheme)).toEqual([
      "Ed25519",
      "P-256-ECDSA",
      "secp256k1-ECDSA",
      "BIP-340",
      "secp256k1-tagged-Schnorr",
      "ristretto255-Schnorr",
      "BLS12-381-PoP",
    ]);
  });

  for (const scheme of vectors.signing) {
    test(`${scheme.scheme}: keys from seeds, byte-for-byte signatures, and every signature verifies`, { timeout: 60_000 }, () => {
      const a = adapter(scheme.scheme);
      expect(scheme.keys.length).toBe(3);
      for (const key of scheme.keys) {
        const derived = a.fromSeed(h(key.seed));
        expect(hexOf(derived.sk)).toBe(key.signingKey);
        expect(hexOf(derived.vk)).toBe(key.verifyingKey);
        expect(key.signatures.length).toBe(3);
        for (const s of key.signatures) {
          expect(hexOf(derived.sign(h(s.message))), `${scheme.scheme} re-sign`).toBe(s.signature);
          expect(a.verifyBytes(h(key.verifyingKey), h(s.message), h(s.signature))).toEqual({ ok: true, value: true });
        }
      }
    });
  }

  test("verification verdicts: valid, invalid, or the part refused and its whole error", { timeout: 60_000 }, () => {
    expect(vectors.verification.length).toBe(708);
    // outcomes no row can record fail the test directly: a TypeMismatch (a row's inputs are bytes), a malformed key
    // that verifies, or a refusal that names no part
    const failures: string[] = [];
    const outcomes: { readonly name: string; readonly result: models.signingVectors.VerificationResult }[] = [];
    const ed25519Rows: { readonly name: string; readonly result: unknown }[] = [];
    const bip32Rows: { readonly name: string; readonly result: unknown }[] = [];
    for (const c of vectors.verification) {
      const name = `${c.scheme}/${c.name}`;
      const a = adapter(c.scheme);
      const [k, m, s] = [h(c.verifyingKey), h(c.message), h(c.signature)];
      const r = a.verifyBytes(k, m, s);
      // Ed25519-BIP32's keys and signatures are Ed25519's, verified under ZIP-215: each row gives it the same answer
      if (c.scheme === "Ed25519") {
        ed25519Rows.push({ name, result: r });
        bip32Rows.push({ name, result: ed25519Bip32.verifyBytes(k, m, s) });
      }
      if (r.ok) {
        if (a.verifyingKey(k).ok) outcomes.push({ name, result: r.value ? "valid" : "invalid" });
        else failures.push(`${name}: a malformed key verified as ${String(r.value)}`);
      } else if (r.error.kind === "TypeMismatch") {
        failures.push(`${name}: ${describeSchemaReason(r.error.reason)}`);
      } else {
        // a refusal names its part by its subject: with several faults, the first in conformance.md section 5's order
        const part = partOf(r.error);
        if (part === undefined) failures.push(`${name}: a refusal that names no part`);
        else outcomes.push({ name, result: { part, error: r.error } });
      }
    }
    expect(failures).toEqual([]);
    expect(outcomes).toEqual(vectors.verification.map((c) => ({ name: `${c.scheme}/${c.name}`, result: c.result })));
    expect(bip32Rows.length, "Ed25519 (ZIP-215) rows").toBe(211);
    expect(bip32Rows).toStrictEqual(ed25519Rows);
  });

  /** What a `keyRefusals` row's call gives. */
  const keyCall = (c: models.signingVectors.KeyRefusal): Result<unknown, KeyRefusal> => {
    const path = (): Result<readonly ChildIndex[], KeyRefusal> => parsePath(c.path ?? "");
    const publicPath = <K>(start: K, step: (k: K, i: ChildIndex) => Result<K, KeyRefusal>): Result<unknown, KeyRefusal> => {
      const p = path();
      if (!p.ok) return p;
      let at: Result<K, KeyRefusal> = { ok: true, value: start };
      for (const i of p.value) at = at.ok ? step(at.value, i) : at;
      return at;
    };
    switch (c.check) {
      case "bip39-entropy":
        return toMnemonic(h(c.entropy ?? ""));
      case "bip39-phrase":
        return toEntropy(c.phrase ?? "");
      case "bip39-seed": {
        const parsed = toEntropy(c.phrase ?? "");
        return parsed.ok ? mnemonicToSeed(parsed.value.mnemonic, c.passphrase ?? "") : parsed;
      }
      case "word-list":
        return WordList.of(c.words ?? []);
      case "slip10": {
        const p = path();
        return p.ok ? slip10Ed25519.derive(h(c.seed ?? ""), p.value) : p;
      }
      case "bip32": {
        const p = path();
        return p.ok ? bip32Secp256k1.derive(h(c.seed ?? ""), p.value) : p;
      }
      case "bip32-public": {
        const vk = expectOk(secp256k1Ecdsa.verifyingKey(h(c.verifyingKey ?? "")), "vk");
        return publicPath({ key: vk, chainCode: h(c.chainCode ?? "") }, (k, i) => {
          const r = bip32Secp256k1.publicChild(k.key, k.chainCode, i);
          return r.ok ? { ok: true, value: { key: r.value.key, chainCode: r.value.chainCode } } : r;
        });
      }
      case "icarus-public": {
        const vk = expectOk(ed25519Bip32.verifyingKey(h(c.verifyingKey ?? "")), "vk");
        return publicPath({ key: vk, chainCode: h(c.chainCode ?? "") }, (k, i) => {
          const r = icarus.publicChild(k.key, k.chainCode, i);
          return r.ok ? { ok: true, value: { key: r.value.key, chainCode: r.value.chainCode } } : r;
        });
      }
    }
  };

  test("key-derivation refusals: each row's call is refused with its whole KeyError", () => {
    expect(vectors.keyRefusals.length).toBe(23);
    const outcomes = vectors.keyRefusals.map((c) => {
      const r = keyCall(c);
      return { name: `${c.check}/${c.name}`, error: r.ok ? "accepted" : r.error };
    });
    expect(outcomes).toEqual(vectors.keyRefusals.map((c) => ({ name: `${c.check}/${c.name}`, error: c.error })));
  });

  test("coverage (conformance.md section 6): every CryptoError and KeyError kind has a row by kind", () => {
    // both types are generated from the schema with their kinds (models.cryptoErrors), and these Records over them do
    // not compile until a kind added there is listed here
    const signing: Record<CryptoError["kind"], "rows" | "exempt"> = {
      InvalidEncoding: "rows",
      InvalidKey: "rows",
      // a JVM provider's own failure: no SDK has one
      BackendFailure: "exempt",
    };
    const keys: Record<KeyError["kind"], "keyRefusals" | "paths"> = {
      InvalidEntropy: "keyRefusals",
      InvalidMnemonic: "keyRefusals",
      InvalidWordList: "keyRefusals",
      InvalidPassphrase: "keyRefusals",
      InvalidDerivation: "keyRefusals",
      InvalidPath: "paths",
    };
    const decoded = new Set<string>(vectors.keyDecoding.flatMap((c) => (typeof c.result === "string" ? [] : [c.result.error.kind])));
    const verified = new Set<string>(vectors.verification.flatMap((c) => (typeof c.result === "string" ? [] : [c.result.error.kind])));
    expect(Object.entries(signing).filter(([k, v]) => (v === "rows") !== (decoded.has(k) && verified.has(k)) || (v === "exempt" && (decoded.has(k) || verified.has(k))))).toEqual([]);
    const refused = new Set<string>(vectors.keyRefusals.map((c) => c.error.kind));
    expect(Object.entries(keys).filter(([k, v]) => (v === "paths" ? !vectors.paths.some((p) => "error" in p.result && p.result.error.kind === "InvalidPath") : !refused.has(k)))).toEqual([]);
  });

  // a signing-key decoder per scheme, and the verifying-key decoder of each (Ed25519-BIP32 keys verify as Ed25519)
  const signingKeyOf: Record<string, (b: Uint8Array) => Result<unknown, CryptoRefusal>> = {
    Ed25519: ed25519.signingKey,
    "Ed25519-BIP32": ed25519Bip32.signingKey,
    "P-256-ECDSA": p256Ecdsa.signingKey,
    "secp256k1-ECDSA": secp256k1Ecdsa.signingKey,
    "BIP-340": bip340.signingKey,
    "secp256k1-tagged-Schnorr": taggedSchnorr.signingKey,
    "ristretto255-Schnorr": ristretto255Schnorr.signingKey,
    "BLS12-381-PoP": blsPop.signingKey,
  };

  test("key decoding: a wrong length is InvalidEncoding, a well-sized non-key InvalidKey, each whole", () => {
    expect(vectors.keyDecoding.length).toBe(105);
    const mismatches: string[] = [];
    const outcomes: { readonly name: string; readonly result: unknown }[] = [];
    for (const c of vectors.keyDecoding) {
      const a = adapters[c.scheme];
      const decode = c.part === "signingKey" ? signingKeyOf[c.scheme] : a && ((b: Uint8Array) => a.verifyingKey(b));
      if (decode === undefined) {
        mismatches.push(`no ${c.part} decoder for ${c.scheme}`);
        continue;
      }
      const r = decode(h(c.bytes));
      outcomes.push({ name: `${c.scheme} ${c.part} ${c.name}`, result: r.ok ? "accepted" : { error: r.error } });
    }
    expect(mismatches).toEqual([]);
    expect(outcomes).toEqual(vectors.keyDecoding.map((c) => ({ name: `${c.scheme} ${c.part} ${c.name}`, result: c.result })));
  });

  test("paths are strict, and a refused one is the row's whole InvalidPath", () => {
    expect(vectors.paths.length).toBe(54);
    const seen = new Set<PathRefusal>();
    for (const c of vectors.paths) {
      const r = parsePath(c.path);
      const actual = r.ok ? { indices: r.value.map((i) => BigInt(i.serialized)) } : { error: r.error };
      expect(actual, JSON.stringify(c.path.slice(0, 40))).toEqual(c.result);
      if ("error" in c.result && c.result.error.kind === "InvalidPath") seen.add(c.result.error.refusal);
    }
    // coverage (conformance.md section 6): a Record over the SDK's refusals, so a refusal added to PathRefusal does not
    // compile until it is listed here, and then needs a row
    const refusals: Record<PathRefusal, true> = {
      missingMaster: true,
      malformed: true,
      leadingZero: true,
      tooManyDigits: true,
      outOfRange: true,
      tooDeep: true,
    };
    const pinned = new Set<string>(seen);
    expect(Object.keys(refusals).filter((r) => !pinned.has(r))).toEqual([]);
  });

  test("BLS proofs of possession reproduce and verify", { timeout: 30_000 }, () => {
    expect(vectors.blsPop.length).toBe(3);
    for (const v of vectors.blsPop) {
      const sk = expectOk(blsPop.signingKey(h(v.signingKey)), "sk");
      expect(hexOf(expectOk(blsPop.publicKey(sk), "publicKey").bytes)).toBe(v.verifyingKey);
      const proof = expectOk(blsPop.popProve(sk), "popProve");
      expect(hexOf(proof.bytes)).toBe(v.proof);
      const vk = expectOk(blsPop.verifyingKey(h(v.verifyingKey)), "vk");
      expect(expectOk(blsPop.popVerify(vk, expectOk(blsPop.signature(h(v.proof)), "proof")), "popVerify")).toBe(true);
      expect(expectOk(blsPop.verify(vk, h(v.verifyingKey), proof), "verify"), "a PoP is not a message signature").toBe(false);
    }
  });

  test("ecrecover: each recovery gives the row's address, noKey or its whole refusal", () => {
    const noKey = (none: NoRecoveredKey): "noKey" => {
      expect(none.kind).toBe("NoRecoveredKey");
      return "noKey";
    };
    const { recoveries } = vectors.ecrecover;
    expect(recoveries.length).toBe(38);
    const outcomes = recoveries.map((c) => {
      const r = ecrecover(h(c.digest), h(c.signature));
      const result: models.signingVectors.EcrecoverRecovered | CryptoRefusal = r.ok
        ? r.value instanceof Uint8Array
          ? { address: hexOf(r.value) }
          : noKey(r.value)
        : r.error.kind === "TypeMismatch"
          ? r.error
          : { error: r.error };
      return { name: c.name, result };
    });
    expect(outcomes).toEqual(recoveries.map((c) => ({ name: c.name, result: c.result })));
  });

  test("ecrecover's public keys: this SDK has no address of a key, so each row is checked against the rules here", () => {
    const { publicKeys } = vectors.ecrecover;
    // secp256k1's field prime; y^2 = x^3 + 7
    const p = 2n ** 256n - 2n ** 32n - 977n;
    const pow = (b: bigint, e: bigint): bigint => {
      let [r, x, k] = [1n, b % p, e];
      for (; k > 0n; k >>= 1n, x = (x * x) % p) if (k & 1n) r = (r * x) % p;
      return r;
    };
    const num = (b: Uint8Array): bigint => BigInt(`0x${hexOf(b)}`);
    const be32 = (n: bigint): Uint8Array => h(n.toString(16).padStart(64, "0"));
    const refused = (fault: models.cryptoErrors.EcrecoverKeyFault): models.signingVectors.EcrecoverKeyResult => ({
      error: { kind: "InvalidKey", reason: { kind: "Recovery", error: { kind: "InvalidPublicKey", fault } } },
    });
    // SEC 1's compressed (02, 03) or uncompressed (04) form of a point of the curve, else its fault in that order; an
    // address is the last 20 bytes of Keccak-256 over x and y
    const expected = (key: Uint8Array): models.signingVectors.EcrecoverKeyResult => {
      const tag = key[0] ?? 0;
      if (key.length !== 33 && key.length !== 65) return refused({ kind: "Length", actual: BigInt(key.length) });
      if (key.length === 33 ? tag !== 2 && tag !== 3 : tag !== 4) return refused({ kind: "Prefix", actual: tag, length: key.length });
      // coordinates within the field first, then the curve: a compressed key's y is the root of its parity
      const x = num(key.subarray(1, 33));
      const given = key.length === 65 ? num(key.subarray(33)) : undefined;
      if (x >= p || (given !== undefined && given >= p)) return refused({ kind: "NotOnCurve" });
      const rhs = (pow(x, 3n) + 7n) % p;
      const root = (): bigint => {
        const r = pow(rhs, (p + 1n) / 4n);
        return (r & 1n) === BigInt(tag - 2) ? r : (p - r) % p;
      };
      const y = given ?? root();
      if ((y * y) % p !== rhs) return refused({ kind: "NotOnCurve" });
      return { address: hexOf(keccak_256(Uint8Array.from([...be32(x), ...be32(y)])).subarray(12)) };
    };
    expect(publicKeys.length).toBe(34);
    expect(publicKeys.map((c) => ({ name: c.name, result: expected(h(c.publicKey)) }))).toEqual(
      publicKeys.map((c) => ({ name: c.name, result: c.result })),
    );
  });

  test("coverage (conformance.md section 6): every EcrecoverError and EcrecoverKeyFault kind has an ecrecover row", () => {
    // both types are generated from the schema with their kinds (models.cryptoErrors), and these Records over them do
    // not compile until a kind added there is listed here
    const recovery: Record<models.cryptoErrors.EcrecoverError["kind"], "rows"> = {
      DigestLength: "rows",
      SignatureLength: "rows",
      InvalidRecoveryId: "rows",
      InvalidPublicKey: "rows",
    };
    const faults: Record<models.cryptoErrors.EcrecoverKeyFault["kind"], "rows"> = {
      Length: "rows",
      Prefix: "rows",
      NotOnCurve: "rows",
    };
    const { recoveries, publicKeys } = vectors.ecrecover;
    const pinned = [...recoveries.map((c) => c.result), ...publicKeys.map((c) => c.result)].flatMap((r) => {
      if (r === "noKey" || !("error" in r) || r.error.kind === "BackendFailure") return [];
      return r.error.reason.kind === "Recovery" ? [r.error.reason.error] : [];
    });
    expect(Object.keys(recovery).filter((k) => !pinned.some((e) => e.kind === k))).toEqual([]);
    expect(Object.keys(faults).filter((k) => !pinned.some((e) => e.kind === "InvalidPublicKey" && e.fault.kind === k))).toEqual([]);
  });

  test("EIP-2333: the EIP's test cases, and a seed shorter than 32 bytes or an index outside [0, 2^32) refused whole", () => {
    const { cases, masterRefusals, childRefusals } = vectors.eip2333;
    // a row's index as the number TypeScript takes: exactly, never rounded
    const index = (i: bigint): number => {
      const n = Number(i);
      expect(Number.isSafeInteger(n) && BigInt(n) === i, `index ${String(i)} is a number exactly`).toBe(true);
      return n;
    };
    expect(cases.length).toBe(4);
    for (const [i, c] of cases.entries()) {
      const master = expectOk(blsPop.deriveMasterSk(h(c.seed)), `test case ${String(i)}: master`);
      expect(hexOf(master.bytes), `test case ${String(i)}: master key`).toBe(c.masterKey);
      const child = expectOk(blsPop.deriveChildSk(master, index(c.childIndex)), `test case ${String(i)}: child`);
      expect(hexOf(child.bytes), `test case ${String(i)}: child key`).toBe(c.childKey);
    }
    expect(masterRefusals.length).toBe(2);
    expect(masterRefusals.map((c) => ({ name: c.name, result: blsPop.deriveMasterSk(h(c.seed)) }))).toEqual(
      masterRefusals.map((c) => ({ name: c.name, result: { ok: false, error: c.error } })),
    );
    expect(childRefusals.length).toBe(3);
    const outcomes = childRefusals.map((c) => {
      const parent = expectOk(blsPop.signingKey(h(c.parentKey)), "parent");
      return { name: c.name, result: blsPop.deriveChildSk(parent, index(c.childIndex)) };
    });
    expect(outcomes).toEqual(childRefusals.map((c) => ({ name: c.name, result: { ok: false, error: c.error } })));
  });
});
