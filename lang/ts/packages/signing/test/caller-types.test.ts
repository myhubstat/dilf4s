import { once } from "node:events";
import { runInNewContext } from "node:vm";
import { Worker } from "node:worker_threads";

import { BytesValue, MapValue, TextValue, type HostType, type Value } from "@kd5ujc/dilf4s-core";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { describe, expect, it } from "vitest";

import {
  bip32Secp256k1,
  bip340,
  blsPop,
  CardanoSumKes,
  ChildIndex,
  ecvrfDraft03,
  ecvrfEll2,
  ecvrfTai,
  ed25519,
  ed25519Bip32,
  ExtendedKey,
  generateMnemonic,
  icarus,
  KesProduct,
  KesProductKey,
  KesSum,
  KesSumKey,
  CardanoSumKesKey,
  Message32,
  Mnemonic,
  mnemonicToSeed,
  p256Ecdsa,
  parsePath,
  ristretto255Schnorr,
  secp256k1Ecdsa,
  Secret,
  sigma,
  Signature,
  SigningKey,
  slip10Ed25519,
  taggedSchnorr,
  toEntropy,
  toMnemonic,
  VerifyingKey,
  VrfOutput,
  VrfProof,
  WordList,
  type SchemeName,
  type Vrf,
  type VrfSuiteName,
} from "../src/index.js";
import { messageOf } from "../src/internal/check.js";
import { expectErr, expectOk } from "./vectors.js";

/** What a JavaScript caller, or a cast, can pass past the types. */
const bad = (x: unknown): never => x as never;
/** The refusal of the argument at `position` (with `element`, of that element of it) that is not `expected`. */
const mismatch = (expected: HostType, position: number, element?: number): unknown => ({
  ok: false,
  error: { kind: "TypeMismatch", reason: element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element } },
});
/** The refusal of a method's receiver that is not `expected`: an object posing as one this package made. */
const receiver = (expected: HostType): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ReceiverType", expected } } });
const notBytes = (position: number): unknown => mismatch("bytes", position);
const label = (x: unknown): string => (typeof x === "object" && x !== null ? "an object" : `${typeof x} ${String(x)}`);

/** A Uint8Array subclass whose `length` says `claimed` whatever it holds. */
function liar(bytes: Iterable<number>, claimed: number): Uint8Array {
  class Liar extends Uint8Array {
    override get length(): number {
      return claimed;
    }
  }
  return new Liar([...bytes]);
}

/** A Proxy of `target`, recording every trap that runs. */
function trapped<T extends object>(target: T): { readonly proxy: T; readonly traps: string[] } {
  const traps: string[] = [];
  const handler: ProxyHandler<T> = {};
  for (const name of ["get", "has", "ownKeys", "getOwnPropertyDescriptor", "getPrototypeOf", "set", "defineProperty"] as const) {
    Reflect.set(handler, name, (...args: unknown[]) => {
      traps.push(name);
      return Reflect.apply(Reflect.get(Reflect, name) as (...a: unknown[]) => unknown, undefined, args);
    });
  }
  return { proxy: new Proxy(target, handler), traps };
}

const shared = (bytes: readonly number[]): Uint8Array => {
  const v = new Uint8Array(new SharedArrayBuffer(bytes.length));
  v.set(bytes);
  return v;
};
const foreign = (bytes: Iterable<number>): Uint8Array => runInNewContext(`Uint8Array.of(${[...bytes].join(",")})`) as Uint8Array;

/** Messages that are no bytes: null, undefined, a number, text, objects posing as bytes. */
const notBytesCases = (): unknown[] => [null, undefined, 0, "", {}, { length: 0 }, { [Symbol.toStringTag]: "Uint8Array", length: 0 }, [], new Uint16Array(0)];

const seed = new Uint8Array(32).fill(7);
const empty = new Uint8Array(0);
const aux = new Uint8Array(32);

/** One scheme's sign and verify, as the test drives each: signing the empty message, then verifying a given one. */
interface Driven {
  readonly name: string;
  readonly signEmpty: () => unknown;
  readonly verify: (message: unknown, signature: unknown) => unknown;
  readonly verifyBytes: (message: unknown, signature: unknown) => unknown;
  readonly signWith: (message: unknown) => unknown;
}

function driven(): Driven[] {
  const ed = expectOk(ed25519.fromSeed(seed), "ed");
  const ed32Root = expectOk(icarus.fromEntropy(new Uint8Array(16)), "icarus");
  const ed32vk = expectOk(ed25519Bip32.publicKey(ed32Root.key), "vk");
  const p = expectOk(p256Ecdsa.fromSeed(seed), "p256");
  const k1 = expectOk(secp256k1Ecdsa.fromSeed(seed), "k1");
  const t = expectOk(taggedSchnorr.fromSeed(seed), "tagged");
  const r = expectOk(ristretto255Schnorr.fromSeed(seed), "ristretto");
  const b = expectOk(blsPop.fromSeed(seed), "bls");
  type Sig = Signature<SchemeName>;
  const bytesOf = (s: unknown): Uint8Array => (s as Sig).bytes;
  return [
    { name: "Ed25519", signEmpty: () => expectOk(ed25519.sign(ed.signing, empty), "sign"), verify: (m, s) => ed25519.verify(ed.verifying, bad(m), bad(s)), verifyBytes: (m, s) => ed25519.verifyBytes(ed.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => ed25519.sign(ed.signing, bad(m)) },
    { name: "Ed25519 libsodium", signEmpty: () => expectOk(ed25519.sign(ed.signing, empty), "sign"), verify: (m, s) => ed25519.verifyLibsodium(ed.verifying, bad(m), bad(s)), verifyBytes: (m, s) => ed25519.verifyLibsodiumBytes(ed.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => ed25519.sign(ed.signing, bad(m)) },
    { name: "Ed25519-BIP32", signEmpty: () => expectOk(ed25519Bip32.sign(ed32Root.key, empty), "sign"), verify: (m, s) => ed25519Bip32.verify(ed32vk, bad(m), bad(s)), verifyBytes: (m, s) => ed25519Bip32.verifyBytes(ed32vk.bytes, bad(m), bytesOf(s)), signWith: (m) => ed25519Bip32.sign(ed32Root.key, bad(m)) },
    { name: "P-256", signEmpty: () => expectOk(p256Ecdsa.sign(p.signing, empty), "sign"), verify: (m, s) => p256Ecdsa.verify(p.verifying, bad(m), bad(s)), verifyBytes: (m, s) => p256Ecdsa.verifyBytes(p.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => p256Ecdsa.sign(p.signing, bad(m)) },
    { name: "secp256k1", signEmpty: () => expectOk(secp256k1Ecdsa.sign(k1.signing, empty), "sign"), verify: (m, s) => secp256k1Ecdsa.verify(k1.verifying, bad(m), bad(s)), verifyBytes: (m, s) => secp256k1Ecdsa.verifyBytes(k1.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => secp256k1Ecdsa.sign(k1.signing, bad(m)) },
    { name: "tagged Schnorr", signEmpty: () => expectOk(taggedSchnorr.sign(t.signing, empty, aux), "sign"), verify: (m, s) => taggedSchnorr.verify(t.verifying, bad(m), bad(s)), verifyBytes: (m, s) => taggedSchnorr.verifyBytes(t.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => taggedSchnorr.sign(t.signing, bad(m), aux) },
    { name: "ristretto255", signEmpty: () => expectOk(ristretto255Schnorr.sign(r.signing, empty, aux), "sign"), verify: (m, s) => ristretto255Schnorr.verify(r.verifying, bad(m), bad(s)), verifyBytes: (m, s) => ristretto255Schnorr.verifyBytes(r.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => ristretto255Schnorr.sign(r.signing, bad(m), aux) },
    { name: "BLS", signEmpty: () => expectOk(blsPop.sign(b.signing, empty), "sign"), verify: (m, s) => blsPop.verify(b.verifying, bad(m), bad(s)), verifyBytes: (m, s) => blsPop.verifyBytes(b.verifying.bytes, bad(m), bytesOf(s)), signWith: (m) => blsPop.sign(b.signing, bad(m)) },
  ];
}

describe("an array whose prototype is a revoked Proxy", () => {
  it("is refused even when empty, as an argument that is not an array, never taken as empty", () => {
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    const empty: unknown[] = [];
    Object.setPrototypeOf(empty, revoked.proxy);
    const notAnArray = { ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "array", position: 0 } } };
    expect(blsPop.aggregate(empty as never), "BLS aggregate").toStrictEqual(notAnArray);
    expect(blsPop.aggregate([]).ok, "an ordinary empty array is no TypeMismatch").toBe(false);
    expect(blsPop.aggregate([]), "an ordinary empty array, refused for its own reason").not.toStrictEqual(notAnArray);
  });

  it("is refused as a tuple of BLS's aggregate verifications: an array at the tuple's place, never a key", () => {
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    const b = expectOk(blsPop.fromSeed(new Uint8Array(32).fill(4)), "a key pair");
    const sig = expectOk(blsPop.sign(b.signing, Uint8Array.of(1)), "sign");
    const tuple: unknown[] = [];
    Object.setPrototypeOf(tuple, revoked.proxy);
    const notAnArrayAt = (element: number) => ({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "array", position: 0, element } } });
    const pair = [b.verifying, Uint8Array.of(1)] as const;
    expect(blsPop.aggregateVerify([pair, tuple as never], sig), "aggregateVerify: the second pair").toStrictEqual(notAnArrayAt(1));
    expect(blsPop.aggregateVerify([pair, 5 as never], sig), "aggregateVerify: a pair that is no array").toStrictEqual(notAnArrayAt(1));
    expect(blsPop.batchVerify([[b.verifying, Uint8Array.of(1), sig], tuple as never]), "batchVerify: the second triple").toStrictEqual(notAnArrayAt(1));
    expect(blsPop.batchVerify([[b.verifying, Uint8Array.of(1), sig], 5 as never]), "batchVerify: a triple that is no array").toStrictEqual(notAnArrayAt(1));
    expect(blsPop.aggregateVerify([pair], sig), "ordinary pairs, verified").toStrictEqual({ ok: true, value: true });
  });
});

describe("a message that is not bytes is a TypeMismatch, never read as empty and never verified", { timeout: 60_000 }, () => {
  it("verifying a signature of the empty message against what is not bytes is refused, in every scheme", () => {
    for (const d of driven()) {
      const sig = d.signEmpty();
      expect(d.verify(empty, sig), `${d.name}: the empty message verifies`).toEqual({ ok: true, value: true });
      for (const m of notBytesCases()) {
        // the reverted attempt read a non-bytes message as empty: this was { ok: true, value: true }
        expect(d.verify(m, sig), `${d.name}: ${label(m)}`).toStrictEqual(notBytes(1));
        expect(d.verifyBytes(m, sig), `${d.name} bytes: ${label(m)}`).toStrictEqual(notBytes(1));
        expect(d.signWith(m), `${d.name} sign: ${label(m)}`).toStrictEqual(notBytes(1));
      }
    }
  });

  it("BIP-340 takes only a Message32 made by Message32.of: an object with its bytes is not one", () => {
    const kp = expectOk(bip340.fromSeed(seed), "bip340");
    const m = expectOk(Message32.of(new Uint8Array(32)), "m32");
    const sig = expectOk(bip340.sign(kp.signing, m, aux), "sign");
    expect(bip340.verify(kp.verifying, m, sig)).toEqual({ ok: true, value: true });
    const fakes: unknown[] = [null, new Uint8Array(32), { bytes: new Uint8Array(32) }, Object.create(Message32.prototype), Reflect.construct(Message32, [Symbol("token"), new Uint8Array(32)])];
    for (const f of fakes) {
      expect(bip340.verify(kp.verifying, bad(f), sig), label(f)).toStrictEqual(mismatch("message32", 1));
      expect(bip340.sign(kp.signing, bad(f), aux), label(f)).toStrictEqual(mismatch("message32", 1));
      expect(bip340.signRandom(kp.signing, bad(f)), label(f)).toStrictEqual(mismatch("message32", 1));
    }
    // raw verification reads the message as raw bytes, as every scheme's does: a Message32 is not bytes
    for (const f of [null, { bytes: new Uint8Array(32) }, m, Object.create(Message32.prototype)]) {
      expect(bip340.verifyBytes(kp.verifying.bytes, bad(f), sig.bytes), label(f)).toStrictEqual(notBytes(1));
    }
    for (const x of notBytesCases()) expect(Message32.of(bad(x)), label(x)).toStrictEqual(notBytes(0));
    // the auxiliary randomness is argument 2; the key, argument 0
    expect(bip340.sign(kp.signing, m, bad(null))).toStrictEqual(notBytes(2));
    expect(bip340.sign(bad(kp.verifying), m, aux)).toStrictEqual(mismatch("signingKey", 0));
    const t = expectOk(taggedSchnorr.fromSeed(seed), "tagged");
    expect(taggedSchnorr.sign(t.signing, empty, bad("aux"))).toStrictEqual(notBytes(2));
    const r = expectOk(ristretto255Schnorr.fromSeed(seed), "ristretto");
    expect(ristretto255Schnorr.sign(r.signing, empty, bad(null)), "ristretto255's nonce randomness").toStrictEqual(notBytes(2));
    expect(ristretto255Schnorr.sign(bad(null), empty, aux)).toStrictEqual(mismatch("signingKey", 0));
    expect(ristretto255Schnorr.fromSeed(bad(null))).toStrictEqual(notBytes(0));
    expect(expectErr(Message32.of(liar(new Uint8Array(31), 32)), "31 bytes claiming 32").kind).toBe("InvalidEncoding");
  });

  it("VRF: an alpha that is not bytes is refused, never an output; a key or proof not of the suite is refused", () => {
    const check = <S extends VrfSuiteName>(vrf: Vrf<S>): void => {
      const kp = expectOk(vrf.fromSeed(seed), "vrf");
      const proved = expectOk(vrf.prove(kp.signing, empty), "prove");
      expect(vrf.verify(kp.verifying, empty, proved.proof).ok, vrf.name).toBe(true);
      for (const a of notBytesCases()) {
        expect(vrf.verify(kp.verifying, bad(a), proved.proof), `${vrf.name}: ${label(a)}`).toStrictEqual(notBytes(1));
        expect(vrf.verifyBytes(kp.verifying.bytes, bad(a), proved.proof.bytes), `${vrf.name}: ${label(a)}`).toStrictEqual(notBytes(1));
        expect(vrf.prove(kp.signing, bad(a)), `${vrf.name}: ${label(a)}`).toStrictEqual(notBytes(1));
      }
      // verifyBytes refuses its arguments in the order it reads them: the proof (2), the key (0), then alpha (1)
      expect(vrf.verifyBytes(bad(null), bad(null), bad(null)), `${vrf.name}: nothing is bytes`).toStrictEqual(notBytes(2));
      expect(vrf.verifyBytes(bad(null), bad(null), proved.proof.bytes), `${vrf.name}: neither key nor alpha`).toStrictEqual(notBytes(0));
      for (const decode of [vrf.signingKey, vrf.verifyingKey, vrf.proof, vrf.fromSeed]) expect(decode(bad(null)), `${vrf.name}: a decoder's bytes`).toStrictEqual(notBytes(0));
      // an oversized key or proof is refused by its length (never copied whole first); a well-sized one still verifies
      const malformed = (subject: "proof" | "publicKey", expected: number, actual: number) => ({ ok: false, error: { kind: "Malformed", subject, expected, actual: BigInt(actual) } });
      expect(vrf.verifyBytes(kp.verifying.bytes, empty, new Uint8Array(8 << 20)), "an 8 MiB proof").toEqual(malformed("proof", 80, 8 << 20));
      expect(vrf.verifyBytes(new Uint8Array(1 << 20), empty, proved.proof.bytes), "a 1 MiB key").toEqual(malformed("publicKey", 32, 1 << 20));
      expect(vrf.verifyBytes(kp.verifying.bytes, empty, proved.proof.bytes).ok, "the well-sized pair").toBe(true);
      // both lengths wrong: the proof's is refused first, whether it is short, or past its bound, and the key's past its bound
      const hugeKey = new Uint8Array(new SharedArrayBuffer(1 << 20));
      for (const [name, proof] of [["a 79-byte proof", new Uint8Array(79)], ["an 81-byte proof", new Uint8Array(81)], ["an 8 MiB proof", new Uint8Array(8 << 20)]] as const) {
        expect(vrf.verifyBytes(hugeKey, empty, proof), `${vrf.name}: ${name} with a 1 MiB key`).toEqual(malformed("proof", 80, proof.length));
        expect(vrf.verifyBytes(new Uint8Array(31), empty, proof), `${vrf.name}: ${name} with a 31-byte key`).toEqual(malformed("proof", 80, proof.length));
      }
      expect(vrf.verifyBytes(hugeKey, empty, proved.proof.bytes), `${vrf.name}: a good proof with a 1 MiB key`).toEqual(malformed("publicKey", 32, 1 << 20));
      expect(vrf.verify(kp.verifying, empty, bad({ suite: vrf.name, bytes: proved.proof.bytes }))).toStrictEqual(mismatch("vrfProof", 2));
      expect(vrf.verify(bad({ scheme: vrf.name, bytes: kp.verifying.bytes }), empty, proved.proof), "fake key").toStrictEqual(mismatch("verifyingKey", 0));
      expect(vrf.publicKey(bad({ bytes: seed }))).toStrictEqual(mismatch("signingKey", 0));
      expect(vrf.prove(bad({ bytes: seed }), empty)).toStrictEqual(mismatch("signingKey", 0));
    };
    check(ecvrfTai);
    check(ecvrfEll2);
    check(ecvrfDraft03);
    const tai = expectOk(ecvrfTai.fromSeed(seed), "tai");
    const ell2Proof = expectOk(ecvrfEll2.prove(expectOk(ecvrfEll2.fromSeed(seed), "ell2").signing, empty), "ell2").proof;
    expect(ecvrfTai.verify(tai.verifying, empty, bad(ell2Proof))).toStrictEqual(mismatch("vrfProof", 2));
  });

  it("KES: a message that is not bytes is refused at signing and verifying, and keys are this package's", () => {
    const sum = expectOk(KesSum.of("SHA-256", 2), "sum");
    const product = expectOk(KesProduct.of("SHA-256", 1, 1), "product");
    const cardano = expectOk(CardanoSumKes.of(1), "cardano");
    const sk = expectOk(sum.generate(seed), "sk");
    const pk = expectOk(product.generate(seed), "pk");
    const ck = expectOk(cardano.generate(seed), "ck");
    const cases = [
      [sum, sk, expectOk(sk.sign(empty), "sig")],
      [product, pk, expectOk(pk.sign(empty), "sig")],
      [cardano, ck, expectOk(ck.sign(empty), "sig")],
    ] as const;
    for (const [scheme, key, sig] of cases) {
      expect(scheme.verify(key.verifyingKey, 0, empty, sig)).toEqual({ ok: true, value: true });
      for (const m of notBytesCases()) {
        expect(scheme.verify(key.verifyingKey, 0, bad(m), sig), label(m)).toStrictEqual(notBytes(2));
        expect(key.sign(bad(m)), label(m)).toStrictEqual(notBytes(0));
        // the scheme's form takes the key first: its message is argument 1
        expect((scheme as { sign(k: unknown, m: unknown): unknown }).sign(key, bad(m)), label(m)).toStrictEqual(notBytes(1));
      }
      // a period is a safe integer: what is no number, or a number with no safe integer value, is no whole number
      for (const period of [bad("0"), 1.5, 2 ** 53, Number.NaN]) expect(scheme.verify(key.verifyingKey, period, empty, sig), String(period)).toStrictEqual(mismatch("wholeNumber", 1));
      expect(scheme.verify(bad(null), 0, empty, sig)).toStrictEqual(notBytes(0));
      expect(scheme.verify(key.verifyingKey, 0, empty, bad(null))).toStrictEqual(notBytes(3));
      // every argument's type, in argument order, before any width (conformance.md section 5)
      expect(scheme.verify(key.verifyingKey.subarray(1), 0, empty, bad(null)), "a short key, a signature not bytes").toStrictEqual(notBytes(3));
      expect(scheme.verify(key.verifyingKey.subarray(1), 1.5, empty, sig), "a short key, a fractional period").toStrictEqual(mismatch("wholeNumber", 1));
      expect(scheme.verify(bad(null), bad("0"), bad(null), bad(null)), "nothing of its type").toStrictEqual(notBytes(0));
      expect(scheme.verify(key.verifyingKey, bad("0"), bad(null), bad(null)), "the period before the message").toStrictEqual(mismatch("wholeNumber", 1));
      expect(scheme.verify(key.verifyingKey, 0, bad(null), sig.subarray(1)), "a message not bytes, a short signature").toStrictEqual(notBytes(2));
      expect(scheme.generate(bad(null))).toStrictEqual(notBytes(0));
      expect(scheme.load(bad(null), 0)).toStrictEqual(notBytes(0));
      expect(scheme.load(new Uint8Array(1), bad("0")), "a short key, a period no whole number").toStrictEqual(mismatch("wholeNumber", 1));
      expect(key.evolveTo(bad("1"))).toStrictEqual(mismatch("wholeNumber", 0));
      expect((scheme as { evolveTo(k: unknown, t: unknown): unknown }).evolveTo(key, bad("1"))).toStrictEqual(mismatch("wholeNumber", 1));
    }
    expect(sum.load(new Uint8Array(sum.keyLength), bad("0"))).toStrictEqual(mismatch("wholeNumber", 1));
    expect(sum.sign(bad({ period: 0, bytes: sk.bytes }), empty)).toStrictEqual(mismatch("kesKey", 0));
    expect(sum.verifyingKey(bad(pk))).toStrictEqual(mismatch("kesKey", 0));
    expect(cardano.sign(bad(sk), empty)).toStrictEqual(mismatch("kesKey", 0));
    expect(product.evolve(bad(ck))).toStrictEqual(mismatch("kesKey", 0));
    for (const h of [null, "MD5", 256]) expect(KesSum.of(bad(h), 2), label(h)).toStrictEqual(mismatch("hashAlgorithm", 0));
    expect(KesSum.of("SHA-256", bad("2"))).toStrictEqual(mismatch("wholeNumber", 1));
    expect(KesProduct.of("SHA-256", bad("1"), bad("1"))).toStrictEqual(mismatch("wholeNumber", 1));
    expect(KesProduct.of("SHA-256", 1, bad("1"))).toStrictEqual(mismatch("wholeNumber", 2));
    expect(CardanoSumKes.of(bad(null))).toStrictEqual(mismatch("wholeNumber", 0));
    // a number that is no safe integer is refused as one that is no number: before any range is checked
    expect(KesSum.of("SHA-256", 1.5)).toStrictEqual(mismatch("wholeNumber", 1));
    expect(KesProduct.of("SHA-256", 1, 2 ** 53)).toStrictEqual(mismatch("wholeNumber", 2));
    expect(CardanoSumKes.of(-0.5)).toStrictEqual(mismatch("wholeNumber", 0));
    expect(sum.load(new Uint8Array(sum.keyLength), Number.POSITIVE_INFINITY)).toStrictEqual(mismatch("wholeNumber", 1));
  });

  it("BLS aggregates refuse keys, messages and signatures that are not of their types, never a verdict", () => {
    const b = expectOk(blsPop.fromSeed(seed), "bls");
    const sig = expectOk(blsPop.sign(b.signing, empty), "sig");
    expect(blsPop.fastAggregateVerify([b.verifying], empty, sig)).toEqual({ ok: true, value: true });
    expect(blsPop.aggregateVerify([[b.verifying, empty]], sig)).toEqual({ ok: true, value: true });
    expect(blsPop.batchVerify([[b.verifying, empty, sig]])).toEqual({ ok: true, value: true });
    for (const m of notBytesCases()) {
      expect(blsPop.fastAggregateVerify([b.verifying], bad(m), sig), label(m)).toStrictEqual(notBytes(1));
      // a tuple's item: the host type of its first item not of its type, at the tuple's place in the array
      expect(blsPop.aggregateVerify([[b.verifying, bad(m)]], sig), label(m)).toStrictEqual(mismatch("bytes", 0, 0));
      expect(blsPop.batchVerify([[b.verifying, empty, sig], [b.verifying, bad(m), sig]]), label(m)).toStrictEqual(mismatch("bytes", 0, 1));
    }
    expect(blsPop.fastAggregateVerify([b.verifying, bad({ bytes: b.verifying.bytes })], empty, sig), "fake key").toStrictEqual(mismatch("verifyingKey", 0, 1));
    expect(blsPop.fastAggregateVerify([b.verifying], empty, bad(null)), "no signature").toStrictEqual(mismatch("signature", 2));
    expect(blsPop.aggregateVerify([[bad(null), empty]], sig), "a pair's key").toStrictEqual(mismatch("verifyingKey", 0, 0));
    expect(blsPop.aggregateVerify([bad(null)], sig), "a pair that is no array").toStrictEqual(mismatch("array", 0, 0));
    expect(blsPop.aggregateVerify([[b.verifying, empty]], bad(null)), "no signature").toStrictEqual(mismatch("signature", 1));
    expect(blsPop.batchVerify([[b.verifying, empty, bad(null)]]), "a triple's signature").toStrictEqual(mismatch("signature", 0, 0));
    expect(blsPop.aggregate([sig, bad(null)]), "null signature").toStrictEqual(mismatch("signature", 0, 1));
    expect(blsPop.aggregate(bad(null)), "no array").toStrictEqual(mismatch("array", 0));
    expect(blsPop.popVerify(b.verifying, bad({ bytes: sig.bytes }))).toStrictEqual(mismatch("signature", 1));
    expect(blsPop.popVerify(bad(null), sig)).toStrictEqual(mismatch("verifyingKey", 0));
    // a BLS-only operation's key is a BLS12-381-PoP signing key; the generic scheme's, a signing key
    expect(blsPop.popProve(bad({ bytes: b.signing.bytes }))).toStrictEqual(mismatch("blsSigningKey", 0));
    expect(blsPop.deriveChildSk(bad(null), 1)).toStrictEqual(mismatch("blsSigningKey", 0));
    expect(blsPop.sign(bad(null), empty)).toStrictEqual(mismatch("signingKey", 0));
    expect(blsPop.hashToG2(bad(null), Uint8Array.of(1))).toStrictEqual(notBytes(0));
    expect(blsPop.hashToG2(empty, bad("dst"))).toStrictEqual(notBytes(1));
    expect(blsPop.deriveChildSk(b.signing, bad("1"))).toStrictEqual(mismatch("number", 1));
    expect(blsPop.deriveMasterSk(bad(null))).toStrictEqual(notBytes(0));
  });
});

describe("keys, signatures and secrets are this package's, of the scheme at hand", () => {
  const ed = expectOk(ed25519.fromSeed(seed), "ed");
  const sig = expectOk(ed25519.sign(ed.signing, empty), "sig");

  it("an object with a key's bytes, one built on its prototype, or one built by calling its constructor, is not a key", () => {
    const fakes: unknown[] = [
      { scheme: "Ed25519", bytes: ed.signing.bytes },
      Object.create(SigningKey.prototype),
      Reflect.construct(SigningKey, [Symbol("token"), "Ed25519", ed.signing.bytes]),
      Reflect.construct(SigningKey, [undefined, "Ed25519", ed.signing.bytes]),
    ];
    for (const f of fakes) {
      expect(ed25519.publicKey(bad(f)), "publicKey").toStrictEqual(mismatch("signingKey", 0));
      expect(ed25519.sign(bad(f), empty), "sign").toStrictEqual(mismatch("signingKey", 0));
      expect(ed.signing.equals(bad(f)), "equals").toBe(false);
    }
    const vkFakes: unknown[] = [{ scheme: "Ed25519", bytes: ed.verifying.bytes }, Reflect.construct(VerifyingKey, [Symbol("token"), "Ed25519", ed.verifying.bytes])];
    for (const f of vkFakes) {
      expect(ed25519.verify(bad(f), empty, sig)).toStrictEqual(mismatch("verifyingKey", 0));
      expect(ed.verifying.equals(bad(f))).toBe(false);
    }
    const sigFake = Reflect.construct(Signature, [Symbol("token"), "Ed25519", sig.bytes]) as unknown;
    expect(ed25519.verify(ed.verifying, empty, bad(sigFake))).toStrictEqual(mismatch("signature", 2));
    // verifyBytes checks each argument's host type in order: the key (argument 0), then the signature (argument 2)
    expect(ed25519.verifyBytes(bad(null), empty, sig.bytes)).toStrictEqual(notBytes(0));
    expect(ed25519.verifyBytes(ed.verifying.bytes, empty, bad(null))).toStrictEqual(notBytes(2));
    expect(ed25519.signingKey(bad(null))).toStrictEqual(notBytes(0));
    expect(sig.equals(bad(sigFake))).toBe(false);
    // a constructor called from outside never reads what it is given
    expect(() => Reflect.construct(SigningKey, [Symbol("token"), "Ed25519", null]) as unknown).not.toThrow();
  });

  it("a Proxy of a key is not a key, and none of its traps runs", () => {
    const { proxy, traps } = trapped(ed.signing);
    expect(ed25519.sign(proxy, empty)).toStrictEqual(mismatch("signingKey", 0));
    const { proxy: message, traps: mtraps } = trapped(Uint8Array.of(1));
    expect(ed25519.verify(ed.verifying, message, sig)).toStrictEqual(notBytes(1));
    expect([...traps, ...mtraps]).toEqual([]);
  });

  it("a key or signature of another scheme is refused, never verified under rules it was not decoded by", () => {
    const k1 = expectOk(bip340.fromSeed(seed), "bip340");
    const tagged = expectOk(taggedSchnorr.signingKey(k1.signing.bytes), "same scalar");
    const taggedVk = expectOk(taggedSchnorr.publicKey(tagged), "vk");
    const m32 = expectOk(Message32.of(new Uint8Array(32)), "m32");
    const bipSig = expectOk(bip340.sign(k1.signing, m32, aux), "sig");
    expect(taggedSchnorr.verify(taggedVk, new Uint8Array(32), bad(bipSig))).toStrictEqual(mismatch("signature", 2));
    expect(taggedSchnorr.verify(bad(k1.verifying), new Uint8Array(32), bad(bipSig))).toStrictEqual(mismatch("verifyingKey", 0));
    expect(ed25519Bip32.verify(bad(ed.verifying), empty, bad(sig))).toStrictEqual(mismatch("verifyingKey", 0));
  });

  it("secrets: what is not bytes is refused, a Secret built from outside is not one, and equality with a non-secret is false", () => {
    for (const x of notBytesCases()) expect(Secret.of(bad(x)), label(x)).toStrictEqual(notBytes(0));
    const s = expectOk(Secret.of(Uint8Array.of(1, 2)), "secret");
    const fake = Reflect.construct(Secret, [Uint8Array.of(1, 2)]) as unknown;
    expect(s.equals(bad(fake))).toBe(false);
    expect(s.equals(bad({ bytes: Uint8Array.of(1, 2), length: 2 }))).toBe(false);
    expect(slip10Ed25519.master(bad(fake))).toStrictEqual(mismatch("secret", 0));
    // a secret holds what its bytes hold, not what their length says
    expect(expectOk(Secret.of(liar([1, 2, 3], 1)), "lying").length).toBe(3);
  });
});

describe("bytes are read by their internal length; another realm's and shared bytes are bytes", () => {
  const ed = expectOk(ed25519.fromSeed(seed), "ed");

  it("a lying message is signed and verified as what it holds", () => {
    const plain = Uint8Array.of(1, 2, 3);
    const lying = liar([1, 2, 3], 0);
    const sig = expectOk(ed25519.sign(ed.signing, lying), "sign");
    expect(sig.equals(expectOk(ed25519.sign(ed.signing, plain), "plain"))).toBe(true);
    expect(ed25519.verify(ed.verifying, plain, sig)).toEqual({ ok: true, value: true });
    expect(ed25519.verify(ed.verifying, liar([1, 2, 3], 2), sig)).toEqual({ ok: true, value: true });
    expect(ed25519.verify(ed.verifying, liar([1, 2], 3), sig)).toEqual({ ok: true, value: false });
  });

  it("a key or signature lying about its length is measured by its internal length", () => {
    expect(expectErr(ed25519.signingKey(liar(new Uint8Array(31), 32)), "31 bytes").kind).toBe("InvalidEncoding");
    expect(expectOk(ed25519.signingKey(liar(seed, 0)), "32 bytes").equals(ed.signing)).toBe(true);
    const sig = expectOk(ed25519.sign(ed.signing, empty), "sig");
    expect(ed25519.verifyBytes(liar(ed.verifying.bytes, 1), empty, liar(sig.bytes, 1))).toEqual({ ok: true, value: true });
  });

  it("another realm's bytes and shared bytes are bytes", () => {
    const sig = expectOk(ed25519.sign(ed.signing, foreign([1, 2])), "foreign");
    expect(ed25519.verify(ed.verifying, shared([1, 2]), sig)).toEqual({ ok: true, value: true });
    expect(ed25519.verifyBytes(foreign(ed.verifying.bytes), foreign([1, 2]), foreign(sig.bytes))).toEqual({ ok: true, value: true });
    expect(expectOk(ed25519.sign(ed.signing, shared([1, 2])), "shared").equals(sig)).toBe(true);
  });

  it("a message is read from one snapshot: copied once, whatever memory holds it", () => {
    const s = shared([1, 2, 3]);
    const own = messageOf(s);
    expect(own?.buffer instanceof SharedArrayBuffer, "copied out of the shared buffer").toBe(false);
    s.fill(9);
    expect(Array.from(own ?? []), "the bytes as they were when read").toEqual([1, 2, 3]);
    // a SharedArrayBuffer given ArrayBuffer's prototype is still shared memory by the engine's brand check: copied
    const disguised = shared([1, 2, 3]);
    Object.setPrototypeOf(disguised.buffer, ArrayBuffer.prototype);
    const copied = messageOf(disguised);
    disguised.fill(9);
    expect(Array.from(copied ?? []), "a disguised shared buffer is copied too").toEqual([1, 2, 3]);
    // this realm's own fixed ArrayBuffer, whose bytes the host's asynchronous I/O can write from another thread: copied
    const local = Uint8Array.of(1, 2, 3);
    const snapshot = messageOf(local);
    expect(snapshot?.buffer === local.buffer, "local memory is copied too").toBe(false);
    local.fill(9);
    expect(Array.from(snapshot ?? []), "the local bytes as they were when read").toEqual([1, 2, 3]);
    const other = foreign([1, 2, 3]);
    expect(messageOf(other)?.buffer instanceof ArrayBuffer, "another realm's memory is copied into this realm's").toBe(true);
  });
});

describe("a scheme's encodings are frozen, and each measures bytes as verifyBytes does before reading them", () => {
  const verifiers = { bip340, blsPop, ed25519, ed25519Bip32, p256Ecdsa, ristretto255Schnorr, secp256k1Ecdsa, taggedSchnorr } as const;
  const notBytes = { ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position: 0 } } };

  it("the encodings, each encoding, its subject and its measure are frozen", () => {
    for (const [name, v] of Object.entries(verifiers)) {
      const { verifyingKey, signature } = v.encodings;
      expect(Object.isFrozen(v.encodings), `${name}'s encodings`).toBe(true);
      for (const e of [verifyingKey, signature]) {
        expect([Object.isFrozen(e), Object.isFrozen(e.subject), Object.isFrozen(e.measure)], `${name}'s ${e.subject.kind}`).toEqual([true, true, true]);
      }
    }
  });

  it("bytes of the width pass; another width is the refusal verifyBytes gives; what is not bytes is a TypeMismatch", () => {
    for (const [name, v] of Object.entries(verifiers)) {
      const { verifyingKey: k, signature: s } = v.encodings;
      const key = new Uint8Array(k.width);
      const sig = new Uint8Array(s.width);
      expect([k.measure(key), s.measure(sig)], `${name} of its widths`).toEqual([{ ok: true, value: undefined }, { ok: true, value: undefined }]);
      expect(k.measure(new Uint8Array(k.width + 1)), `${name}'s long key`).toEqual(v.verifyBytes(new Uint8Array(k.width + 1), empty, sig));
      // a message of 32 bytes, the width BIP-340's raw message is measured to between the key's and the signature's
      const message = new Uint8Array(32);
      expect(s.measure(new Uint8Array(s.width - 1)), `${name}'s short signature`).toEqual(v.verifyBytes(key, message, new Uint8Array(s.width - 1)));
      expect(expectErr(k.measure(new Uint8Array(k.width - 1)), `${name}'s short key`)).toEqual({
        kind: "InvalidEncoding",
        subject: k.subject,
        reason: { kind: "Width", expected: BigInt(k.width), actual: BigInt(k.width - 1) },
      });
      for (const x of [null, undefined, "bytes", Array.from(key), { length: k.width }]) {
        expect(k.measure(x), `${name} of ${typeof x}`).toEqual(notBytes);
      }
    }
  });

  it("bytes lying about their length are measured by their internal length, none of them read", () => {
    const { verifyingKey: k } = blsPop.encodings;
    expect(expectErr(k.measure(liar(new Uint8Array(47), 48)), "47 bytes claiming 48")).toEqual({
      kind: "InvalidEncoding",
      subject: k.subject,
      reason: { kind: "Width", expected: 48n, actual: 47n },
    });
    expect(k.measure(liar(new Uint8Array(48), 0)), "48 bytes claiming none").toEqual({ ok: true, value: undefined });
  });
});

describe("BIP-39 and derivation refuse arguments of the wrong type", () => {
  it("entropy is read by its internal length: two bytes claiming sixteen are refused, never a two-word mnemonic", () => {
    const lying = liar([1, 2], 16);
    expect(expectErr(toMnemonic(lying), "two bytes")).toStrictEqual({ kind: "InvalidEntropy", actual: 2n });
    expect(expectOk(toMnemonic(liar(new Uint8Array(16), 2)), "sixteen bytes").words.length).toBe(12);
    for (const x of [null, 5, "entropy", { length: 16 }]) expect(toMnemonic(bad(x)), label(x)).toStrictEqual(mismatch("secret", 0));
    expect(toMnemonic(new Uint8Array(16), bad({ words: [] }))).toStrictEqual(mismatch("wordList", 1));
    expect(toEntropy("abandon", bad(null))).toStrictEqual(mismatch("wordList", 1));
    expect(generateMnemonic(16, bad(null))).toStrictEqual(mismatch("wordList", 1));
  });

  it("a phrase that is not text is refused unread; a mnemonic built from outside is not one", () => {
    let converted = false;
    const hostile = {
      toString: (): string => {
        converted = true;
        return "abandon ".repeat(11) + "about";
      },
    };
    expect(toEntropy(bad(hostile))).toStrictEqual(mismatch("text", 0));
    expect(converted, "toString never ran").toBe(false);
    expect(mnemonicToSeed(bad(null))).toStrictEqual(mismatch("mnemonic", 0));
    const m = expectOk(toMnemonic(new Uint8Array(16)), "m");
    expect(mnemonicToSeed(m, bad(5))).toStrictEqual(mismatch("text", 1));
    const forged = Reflect.construct(Mnemonic, [Symbol("token"), ["abandon"], WordList.english]) as unknown;
    expect(mnemonicToSeed(bad(forged))).toStrictEqual(mismatch("mnemonic", 0));
    expect(mnemonicToSeed(bad({ words: m.words }))).toStrictEqual(mismatch("mnemonic", 0));
    expect(generateMnemonic(bad("16"))).toStrictEqual(mismatch("number", 0));
    // the source of randomness (argument 2), and the randomness it gives, are both its host type `randomness`
    expect(generateMnemonic(16, WordList.english, bad(5))).toStrictEqual(mismatch("randomness", 2));
    expect(generateMnemonic(16, WordList.english, () => bad(null))).toStrictEqual(mismatch("randomness", 2));
    expect(expectErr(generateMnemonic(16, WordList.english, () => new Uint8Array(8)), "short randomness")).toStrictEqual({ kind: "InvalidEntropy", actual: 8n });
  });

  it("paths, indices, extended keys and chain codes of the wrong type", () => {
    expect(parsePath(bad(5))).toStrictEqual(mismatch("text", 0));
    expect(ChildIndex.soft(bad("1"))).toStrictEqual(mismatch("number", 0));
    expect(ChildIndex.hardened(bad(1n))).toStrictEqual(mismatch("number", 0));
    const master = expectOk(slip10Ed25519.master(seed), "master");
    const forgedIndex = Reflect.construct(ChildIndex, [Symbol("token"), 0, true]) as unknown;
    expect(slip10Ed25519.child(master, bad(forgedIndex))).toStrictEqual(mismatch("childIndex", 1));
    expect(slip10Ed25519.child(master, bad({ value: 0, hardened: true, serialized: 0x80000000 }))).toStrictEqual(mismatch("childIndex", 1));
    expect(slip10Ed25519.derive(seed, bad([expectOk(ChildIndex.hardened(0), "0'"), forgedIndex]))).toStrictEqual(mismatch("childIndex", 1, 1));
    expect(slip10Ed25519.derive(seed, bad(null))).toStrictEqual(mismatch("array", 1));
    expect(slip10Ed25519.derive(bad(null), [])).toStrictEqual(mismatch("secret", 0));
    expect(slip10Ed25519.child(bad({ key: master.key, chainCode: master.chainCode }), expectOk(ChildIndex.hardened(0), "0'"))).toStrictEqual(mismatch("extendedKey", 0));
    expect(bip32Secp256k1.child(bad(master), expectOk(ChildIndex.soft(0), "0"))).toStrictEqual(mismatch("extendedKey", 0));
    expect(ExtendedKey.of(bad({ bytes: seed }), new Uint8Array(32))).toStrictEqual(mismatch("signingKey", 0));
    expect(ExtendedKey.of(master.key, bad(null))).toStrictEqual(mismatch("bytes", 1));
    const k1 = expectOk(bip32Secp256k1.master(seed), "k1");
    const vk = expectOk(secp256k1Ecdsa.publicKey(k1.key), "vk");
    expect(bip32Secp256k1.publicChild(vk, bad("cc"), expectOk(ChildIndex.soft(0), "0"))).toStrictEqual(mismatch("bytes", 1));
    expect(bip32Secp256k1.publicChild(bad({ bytes: vk.bytes }), k1.chainCode, expectOk(ChildIndex.soft(0), "0"))).toStrictEqual(mismatch("verifyingKey", 0));
    expect(bip32Secp256k1.publicChild(vk, k1.chainCode, bad(0))).toStrictEqual(mismatch("childIndex", 2));
    expect(icarus.fromEntropy(new Uint8Array(16), bad(5))).toStrictEqual(mismatch("text", 1));
    expect(icarus.root(bad(null))).toStrictEqual(mismatch("secret", 0));
    expect(icarus.derive(bad(master), [])).toStrictEqual(mismatch("extendedKey", 0));
    // a chain code is read by its internal length and copied
    const cc = liar(new Uint8Array(32).fill(4), 3);
    expect(expectOk(ExtendedKey.of(master.key, cc), "32 bytes").chainCode).toEqual(new Uint8Array(32).fill(4));
  });
});

describe("a KES key built by calling its constructor from outside never signs, and never evolves into a key of this package's", () => {
  it("sum, product and Cardano keys", () => {
    const sum = expectOk(KesSum.of("SHA-256", 2), "sum");
    const product = expectOk(KesProduct.of("SHA-256", 1, 1), "product");
    const cardano = expectOk(CardanoSumKes.of(1), "cardano");
    let ran = 0;
    // operations of the caller's own, which a forged key would run if any method trusted it
    const ops = { sign: () => ((ran += 1), new Uint8Array(96)), evolve: () => ((ran += 1), { ok: true, value: {} }), root: () => new Uint8Array(32), encode: () => new Uint8Array(0) };
    const forged = [
      ["KesSumKey", Reflect.construct(KesSumKey, [Symbol("token"), sum, ops, { leaf: true }, 0]) as unknown, sum],
      ["KesProductKey", Reflect.construct(KesProductKey, [Symbol("token"), product, ops, { superTree: {}, subTree: {}, nextSeed: new Uint8Array(32), superSig: new Uint8Array(0) }, 0]) as unknown, product],
      ["CardanoSumKesKey", Reflect.construct(CardanoSumKesKey, [Symbol("token"), cardano, new Uint8Array(128), 0]) as unknown, cardano],
    ] as const;
    for (const [name, key, scheme] of forged) {
      const k = key as { sign(m: Uint8Array): unknown; evolve(): unknown; evolveTo(t: number): unknown };
      expect(k.evolve(), `${name}.evolve`).toStrictEqual(receiver("kesKey"));
      expect(k.sign(empty), `${name}.sign`).toStrictEqual(receiver("kesKey"));
      expect(k.evolveTo(1), `${name}.evolveTo`).toStrictEqual(receiver("kesKey"));
      // a target at the key's own period evolved nothing, and handed the forged key back as a success
      expect(k.evolveTo(0), `${name}.evolveTo its own period`).toStrictEqual(receiver("kesKey"));
      expect((scheme as { sign(k: unknown, m: Uint8Array): unknown }).sign(key, empty), `${name} scheme sign`).toStrictEqual(mismatch("kesKey", 0));
    }
    expect(ran, "no operation of the caller's ran").toBe(0);
  });
});

describe("a KES scheme built by calling its constructor from outside mints no key and computes with nothing of the caller's", () => {
  it("sum, product and Cardano schemes", () => {
    const sum = Reflect.construct(KesSum, [Symbol("token"), "SHA-256", 0]) as KesSum;
    const product = Reflect.construct(KesProduct, [Symbol("token"), "SHA-256", 0, 0]) as KesProduct;
    const cardano = Reflect.construct(CardanoSumKes, [Symbol("token"), -1]) as CardanoSumKes;
    expect(sum.generate(seed)).toStrictEqual(receiver("kesSum"));
    expect(sum.load(new Uint8Array(sum.keyLength), 0)).toStrictEqual(receiver("kesSum"));
    expect(sum.verify(new Uint8Array(32), 0, empty, new Uint8Array(sum.signatureLength))).toStrictEqual(receiver("kesSum"));
    expect(product.generate(seed)).toStrictEqual(receiver("kesProduct"));
    // a depth of -1 used to recurse without end: the caller's depth is never computed with
    expect(cardano.generate(seed)).toStrictEqual(receiver("cardanoSumKes"));
    // nor does it sign or evolve a genuine key on the caller's behalf
    const genuine = expectOk(expectOk(KesSum.of("SHA-256", 0), "sum").generate(seed), "key");
    expect(sum.sign(genuine, empty)).toStrictEqual(receiver("kesSum"));
    expect(sum.evolve(genuine)).toStrictEqual(receiver("kesSum"));
    expect(sum.evolveTo(genuine, 0)).toStrictEqual(receiver("kesSum"));
    expect(sum.verifyingKey(genuine)).toStrictEqual(receiver("kesSum"));
    expect(() => Reflect.construct(KesSum, [Symbol("token"), {}, -1]) as unknown).not.toThrow();
  });
});

describe("a shared refusal cannot be changed into a verdict", () => {
  it("mutating a returned refusal leaves the next call's refusal as it was", () => {
    const ed = expectOk(ed25519.fromSeed(seed), "ed");
    const sig = expectOk(ed25519.sign(ed.signing, empty), "sig");
    const first = ed25519.verify(bad(null), empty, sig);
    expect(() => Object.assign(first, { ok: true, value: true })).toThrow(TypeError);
    expect(ed25519.verify(bad(null), empty, sig)).toStrictEqual(mismatch("verifyingKey", 0));
    const noMessage = ed25519.verifyBytes(ed.verifying.bytes, bad(null), sig.bytes);
    expect(Object.isFrozen(noMessage)).toBe(true);
    expect(Object.isFrozen(ed25519.verify(ed.verifying, empty, sig))).toBe(true);
  });
});

describe("a revoked Proxy is refused as a TypeMismatch at every array argument, never thrown on", () => {
  const revoked = (): never => {
    const { proxy, revoke } = Proxy.revocable([], {});
    revoke();
    return bad(proxy);
  };

  it("BLS aggregates, derivation paths, word lists and the sigma prover's secrets", () => {
    const b = expectOk(blsPop.fromSeed(seed), "bls");
    const sig = expectOk(blsPop.sign(b.signing, empty), "sig");
    expect(blsPop.aggregate(revoked())).toStrictEqual(mismatch("array", 0));
    expect(blsPop.fastAggregateVerify(revoked(), empty, sig)).toStrictEqual(mismatch("array", 0));
    expect(blsPop.aggregateVerify(revoked(), sig)).toStrictEqual(mismatch("array", 0));
    expect(blsPop.batchVerify(bad([revoked()]))).toStrictEqual(mismatch("array", 0, 0));
    expect(slip10Ed25519.derive(seed, revoked())).toStrictEqual(mismatch("array", 1));
    expect(WordList.of(revoked())).toStrictEqual(mismatch("array", 0));
    const { proxy: random, revoke } = Proxy.revocable((n: number) => new Uint8Array(n), {});
    revoke();
    expect(generateMnemonic(16, WordList.english, random)).toStrictEqual(mismatch("randomness", 2));
    const [proposition, form] = sigmaDlog();
    expect(sigma.proveWithSeed(proposition, revoked(), empty, seed)).toStrictEqual(mismatch("array", 1));
    expect(sigma.proveValueWithSeed(form, revoked(), empty, seed)).toStrictEqual(mismatch("array", 1));
    expect(sigma.prove(proposition, revoked(), empty, (n) => new Uint8Array(n))).toStrictEqual(mismatch("array", 1));
    expect(sigma.proveValue(form, revoked(), empty, (n) => new Uint8Array(n))).toStrictEqual(mismatch("array", 1));
    expect(sigma.proveWithSeed(proposition, bad([revoked()]), empty, seed)).toStrictEqual(mismatch("bytes", 1, 0));
    expect(sigma.prove(proposition, [], empty, random)).toStrictEqual(mismatch("randomness", 3));
    expect(sigma.proveValue(form, [], empty, random)).toStrictEqual(mismatch("randomness", 3));
  });
});

/** `dlog(G)`, decoded, and its canonical form. */
function sigmaDlog(): readonly [sigma.Proposition, Value] {
  const form = expectOk(
    MapValue.of([
      ["type", expectOk(TextValue.of("dlog"), "text")],
      ["pk", expectOk(BytesValue.of(secp256k1.Point.BASE.toBytes(true)), "bytes")],
    ]),
    "a map",
  );
  return [expectOk(sigma.Proposition.fromValue(form), "dlog(G)"), form];
}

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

describe("an array or tuple a getter revokes while it is read is refused, never thrown on", () => {
  it("BLS aggregates and tuples, derivation paths, word lists and the sigma prover's secrets", () => {
    const b = expectOk(blsPop.fromSeed(seed), "bls");
    const sig = expectOk(blsPop.sign(b.signing, empty), "sig");
    expect(blsPop.aggregate(revokingAfterFirstRead([sig, sig]))).toStrictEqual(mismatch("array", 0));
    expect(blsPop.fastAggregateVerify(revokingAfterFirstRead([b.verifying]), empty, sig)).toStrictEqual(mismatch("array", 0));
    // a tuple revoked by its key's read: the message, read next, is refused by its type at the tuple's place
    expect(blsPop.aggregateVerify(bad([revokingAfterFirstRead([b.verifying, empty])]), sig)).toStrictEqual(mismatch("bytes", 0, 0));
    expect(blsPop.batchVerify(bad([revokingAfterFirstRead([b.verifying, empty, sig])]))).toStrictEqual(mismatch("bytes", 0, 0));
    const index = expectOk(ChildIndex.hardened(0), "index");
    expect(slip10Ed25519.derive(seed, revokingAfterFirstRead([index]))).toStrictEqual(mismatch("array", 1));
    expect(WordList.of(revokingAfterFirstRead([...Array<string>(2048).keys()].map((i) => `w${i.toString()}`)))).toStrictEqual(mismatch("text", 0, 0));
    const [proposition, form] = sigmaDlog();
    expect(sigma.proveWithSeed(proposition, revokingAfterFirstRead([Uint8Array.of(1)]), empty, seed)).toStrictEqual(mismatch("array", 1));
    expect(sigma.proveValueWithSeed(form, revokingAfterFirstRead([Uint8Array.of(1)]), empty, seed)).toStrictEqual(mismatch("array", 1));
    expect(sigma.prove(proposition, revokingAfterFirstRead([Uint8Array.of(1)]), empty, (n) => new Uint8Array(n))).toStrictEqual(mismatch("array", 1));
    expect(sigma.proveValue(form, revokingAfterFirstRead([Uint8Array.of(1)]), empty, (n) => new Uint8Array(n))).toStrictEqual(mismatch("array", 1));
  });
});

describe("a key, index or output built by calling its constructor from outside keeps none of the caller's arguments", () => {
  const forge = (c: unknown, args: readonly unknown[]): never => Reflect.construct(c as new (...a: unknown[]) => object, [Symbol("token"), ...args]) as never;

  it("keys, signatures, indices, word lists, VRF proofs and outputs: their printing never runs caller code", () => {
    const scheme = Symbol("scheme");
    for (const c of [SigningKey, VerifyingKey, Signature]) {
      const k: { scheme: unknown; toString(): string } = forge(c, [scheme, new Uint8Array(32)]);
      expect(k.scheme, c.name).toBe("");
      expect(() => k.toString(), `${c.name}.toString`).not.toThrow();
    }
    const index: ChildIndex = forge(ChildIndex, [{ valueOf: () => 1 }, true]);
    expect([index.value, index.hardened, index.serialized], "an index's defaults").toEqual([0, false, 0]);
    const list: WordList = forge(WordList, [["a"], Symbol("separator")]);
    expect(list.separator, "a word list's default").toBe(" ");
    const proof: VrfProof<"ECVRF-EDWARDS25519-SHA512-TAI"> = forge(VrfProof, [Symbol("suite"), new Uint8Array(80)]);
    expect([proof.suite, proof.bytes], "a VRF proof's defaults").toEqual(["", new Uint8Array(0)]);
    // an output reads nothing it is given either: bytes that are not bytes are never copied
    const output: VrfOutput<"ECVRF-EDWARDS25519-SHA512-TAI"> = forge(VrfOutput, [Symbol("suite"), null]);
    expect([output.suite, output.bytes], "a VRF output's defaults").toEqual(["", new Uint8Array(0)]);
  });

  it("KES keys built from outside have no verifying key, and print without reading the caller's scheme", () => {
    const hostile = {
      get hash(): never {
        throw new Error("never read");
      },
      get depth(): never {
        throw new Error("never read");
      },
    };
    const ops = { root: (): never => { throw new Error("never run"); }, encode: () => new Uint8Array(0) };
    const keys: { verifyingKey: Uint8Array; period: number; toString(): string }[] = [
      forge(KesSumKey, [hostile, ops, {}, 5]),
      forge(KesProductKey, [hostile, ops, { superTree: {}, subTree: {}, nextSeed: new Uint8Array(32), superSig: new Uint8Array(0) }, 5]),
      forge(CardanoSumKesKey, [hostile, new Uint8Array(128), 5]),
    ];
    for (const k of keys) {
      expect([k.verifyingKey, k.period], "no verifying key, period 0").toEqual([new Uint8Array(0), 0]);
      expect(k.toString()).toMatch(/not a key of this package/);
    }
  });
});

describe("a BLS query is owned before caller code runs: a key's getter cannot change the message verified", () => {
  it("fastAggregateVerify copies the message before it reads the keys", { timeout: 60_000 }, () => {
    const b = expectOk(blsPop.fromSeed(seed), "bls");
    const sig = expectOk(blsPop.sign(b.signing, Uint8Array.of(1)), "a signature over [1]");
    expect(blsPop.fastAggregateVerify([b.verifying], Uint8Array.of(2), sig), "[2] was not signed").toEqual({ ok: true, value: false });
    const message = Uint8Array.of(2);
    const keys: unknown[] = [];
    Object.defineProperty(keys, 0, {
      get: () => {
        message[0] = 1;
        return b.verifying;
      },
    });
    keys.length = 1;
    expect(blsPop.fastAggregateVerify(bad(keys), message, sig), "the message as given, [2]").toEqual({ ok: true, value: false });
  });
});

describe("a key decoded from a shared buffer a worker grows is measured and copied from one view", () => {
  it("Ed25519 verifying keys from a growable SharedArrayBuffer (and one given ArrayBuffer's prototype): 32 owned bytes or a refusal", { timeout: 60_000 }, async () => {
    const Growable = SharedArrayBuffer as unknown as new (length: number, options: { maxByteLength: number }) => SharedArrayBuffer;
    const vk = expectOk(ed25519.fromSeed(seed), "ed").verifying.bytes;
    const worker = new Worker(
      "const { parentPort } = require('node:worker_threads'); parentPort.on('message', (sab) => { for (let n = 33; n <= sab.maxByteLength; n *= 2) sab.grow(n); parentPort.postMessage('grown'); });",
      { eval: true },
    );
    await once(worker, "online");
    let wrong = 0;
    for (let round = 0; round < 40; round++) {
      const sab = new Growable(32, { maxByteLength: 1 << 16 });
      if (round % 2 === 1) Object.setPrototypeOf(sab, ArrayBuffer.prototype);
      new Uint8Array(sab).set(vk);
      const grown = once(worker, "message");
      worker.postMessage(sab);
      for (let i = 0; i < 300; i++) {
        const r = ed25519.verifyingKey(new Uint8Array(sab));
        if (r.ok && (r.value.bytes.length !== 32 || r.value.bytes.buffer === sab)) wrong += 1;
      }
      await grown;
    }
    await worker.terminate();
    expect(wrong, "every key decoded holds 32 bytes of its own").toBe(0);
  });
});

describe("a message in memory another thread writes is signed from one snapshot", () => {
  // an invariant check: noble also copies a message before hashing it, so this alone would pass for a signer that did not
  it("Ed25519 signs a shared message (or one given ArrayBuffer's prototype) a worker alternates: each signature verifies one of the two", { timeout: 60_000 }, async () => {
    const kp = expectOk(ed25519.fromSeed(seed), "ed");
    // one byte, so the snapshot the signer takes is one of the two messages; a signer reading it twice without a
    // snapshot (the nonce, then the challenge) would sign over both, and its signature would verify neither
    const zero = Uint8Array.of(0);
    const one = Uint8Array.of(1);
    for (const spoofed of [false, true]) {
      const shared = new SharedArrayBuffer(1);
      if (spoofed) Object.setPrototypeOf(shared, ArrayBuffer.prototype);
      const worker = new Worker("const a = new Uint8Array(require('node:worker_threads').workerData); for (;;) { a[0] = 0; a[0] = 1; }", { eval: true, workerData: shared });
      await once(worker, "online");
      let neither = 0;
      for (let i = 0; i < 300; i++) {
        const sig = expectOk(ed25519.sign(kp.signing, new Uint8Array(shared)), "signs");
        const verifies = (m: Uint8Array): boolean => expectOk(ed25519.verify(kp.verifying, m, sig), "a verdict");
        if (!verifies(zero) && !verifies(one)) neither += 1;
      }
      await worker.terminate();
      expect(neither, `every signature is over one message (prototype spoofed: ${String(spoofed)})`).toBe(0);
    }
  });
});

describe("secret input with a known bound is refused past it uncopied, even in shared memory", () => {
  it("mnemonic entropy, BIP32 and SLIP-10 seeds, and an Icarus root secret", { timeout: 60_000 }, () => {
    const big = new Uint8Array(new SharedArrayBuffer(16 << 20));
    const before = process.memoryUsage().arrayBuffers;
    const size = 16 << 20;
    expect(expectErr(toMnemonic(big), "16 MiB of entropy")).toStrictEqual({ kind: "InvalidEntropy", actual: BigInt(size) });
    expect(expectErr(bip32Secp256k1.master(big), "a 16 MiB seed")).toStrictEqual({ kind: "InvalidDerivation", reason: { kind: "SeedLength", actual: BigInt(size) } });
    expect(expectErr(slip10Ed25519.master(big), "a 16 MiB seed")).toStrictEqual({ kind: "InvalidDerivation", reason: { kind: "SeedLength", actual: BigInt(size) } });
    expect(expectErr(icarus.root(big), "a 16 MiB root")).toStrictEqual({ kind: "InvalidDerivation", reason: { kind: "RootLength", actual: BigInt(size) } });
    expect(process.memoryUsage().arrayBuffers - before, "nothing was copied").toBeLessThan(1 << 20);
  });
});

describe("entropy past its bound is refused at the stage its size always was", () => {
  it("toMnemonic checks the word list's type before the entropy's size", { timeout: 60_000 }, () => {
    const big = new Uint8Array(new SharedArrayBuffer(16 << 20));
    expect(toMnemonic(big, bad({})), "the word list first").toStrictEqual(mismatch("wordList", 1));
    expect(expectErr(toMnemonic(big), "then the entropy")).toStrictEqual({ kind: "InvalidEntropy", actual: BigInt(16 << 20) });
  });
});
