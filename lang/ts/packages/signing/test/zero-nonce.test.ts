/**
 * A zero nonce: its signature (the identity as `R`, the challenge times the secret scalar as `S`) gives the secret
 * scalar away, so Ed25519's and ristretto255's signers and KES's leaves refuse it, typed, before anything is
 * multiplied; a VRF proof's `s` would be `c x`, with `c` in the proof, so the VRF provers refuse it too. SHA-512 is
 * made to give zero for exactly a nonce's input, which no input is known to reach. And a message is signed as it was
 * when signing began, whatever the host's generator (which blinds the multiplications) does to it meanwhile.
 */
import { describe, expect, onTestFinished, test, vi } from "vitest";

/** The input SHA-512 gives zero for, when set, or `gives` (64 bytes) when that is set too. */
const state = vi.hoisted((): { zeroFor: ((x: Uint8Array) => boolean) | undefined; gives: Uint8Array | undefined } => ({ zeroFor: undefined, gives: undefined }));

vi.mock(import("@noble/hashes/sha2.js"), async (original) => {
  const m = await original();
  const sha512 = Object.assign((x: Uint8Array): Uint8Array => (state.zeroFor?.(x) === true ? (state.gives?.slice() ?? new Uint8Array(64)) : m.sha512(x)), m.sha512);
  return { ...m, sha512 };
});

import { ed25519 as noble } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import type { Result } from "@kd5ujc/dilf4s-core";

import {
  CardanoSumKes,
  ecvrfDraft03,
  ecvrfEll2,
  ecvrfTai,
  ed25519,
  ed25519Bip32,
  KesProduct,
  KesSum,
  ristretto255Schnorr,
  taggedSchnorr,
  type Vrf,
  type VrfSuiteName,
} from "../src/index.js";

/** The value `r` holds, which must be one. */
function okOf<T>(r: Result<T, unknown>, what: string): T {
  if (!r.ok) throw new Error(`${what}: refused`, { cause: r.error });
  return r.value;
}

const seed = new Uint8Array(32).fill(9);
const message = new TextEncoder().encode("a nonce of zero");
const ZERO_NONCE = { ok: false, error: { kind: "InvalidKey", reason: { kind: "ZeroNonce" } } };

/** Whether `x` begins with `head` and ends with `tail`, `between` bytes apart. */
const framed = (x: Uint8Array, head: Uint8Array, between: number, tail: Uint8Array): boolean =>
  x.length === head.length + between + tail.length && x.subarray(0, head.length).every((b, i) => b === head[i]) && x.subarray(head.length + between).every((b, i) => b === tail[i]);

/** Ed25519's nonce input: 32 bytes of prefix, then the message. */
const ed25519Nonce = (x: Uint8Array): boolean => framed(x, new Uint8Array(0), 32, message);

/** ristretto255's: `Hn`'s label, the randomness and the secret key (32 bytes each), then the message. */
const HN = new TextEncoder().encode("FROST-RISTRETTO255-SHA512-v1hedged-nonce-v1");
const ristrettoNonce = (x: Uint8Array): boolean => framed(x, HN, 64, message);

/** `f` with SHA-512 giving zero (or `gives`) for the nonce input `isNonce` recognises, and SHA-512 as it is after. */
function withZeroNonce<T>(isNonce: (x: Uint8Array) => boolean, f: () => T, gives?: Uint8Array): T {
  state.zeroFor = isNonce;
  state.gives = gives;
  onTestFinished(() => {
    state.zeroFor = undefined;
    state.gives = undefined;
  });
  return f();
}

/**
 * What `sign` makes of `changing`, the host's generator rewriting its first byte each time it is asked (never to the
 * byte it began with), and how many times it was asked.
 */
function signedWhileChanging<T>(changing: Uint8Array, sign: (message: Uint8Array) => T): { readonly signed: T; readonly asked: number } {
  const host = globalThis.crypto;
  let asked = 0;
  vi.stubGlobal("crypto", {
    getRandomValues: (into: Uint8Array): Uint8Array => {
      asked += 1;
      changing[0] = 0x80 + asked;
      return host.getRandomValues(into);
    },
  });
  onTestFinished(() => {
    vi.unstubAllGlobals();
  });
  const signed = sign(changing);
  return { signed, asked };
}

describe("a zero nonce", () => {
  test("Ed25519 signs noble's signature for any other nonce, and refuses this one, typed, never a throw", () => {
    const pair = okOf(ed25519.fromSeed(seed), "a key pair");
    expect(okOf(ed25519.sign(pair.signing, message), "signed").bytes, "noble's own signature, byte for byte").toEqual(noble.sign(message, seed));
    expect(
      withZeroNonce(ed25519Nonce, () => ed25519.sign(pair.signing, message)),
      "refused: its signature would give the key away",
    ).toStrictEqual(ZERO_NONCE);
  });

  test("Ed25519-BIP32 refuses it the same way", () => {
    const bytes = new Uint8Array(64).fill(0x10);
    const key = okOf(ed25519Bip32.signingKey(bytes), "an Ed25519-BIP32 key");
    expect(withZeroNonce(ed25519Nonce, () => ed25519Bip32.sign(key, message))).toStrictEqual(ZERO_NONCE);
  });

  test("a KES leaf refuses it, in each composition", () => {
    const sum = okOf(okOf(KesSum.of("SHA-256", 1), "a sum scheme").generate(seed), "a sum key");
    const product = okOf(okOf(KesProduct.of("SHA-256", 1, 1), "a product scheme").generate(seed), "a product key");
    const cardano = okOf(okOf(CardanoSumKes.of(1), "a Cardano scheme").generate(seed), "a Cardano key");
    expect(withZeroNonce(ed25519Nonce, () => sum.sign(message)), "sum").toStrictEqual(ZERO_NONCE);
    expect(withZeroNonce(ed25519Nonce, () => product.sign(message)), "product").toStrictEqual(ZERO_NONCE);
    expect(withZeroNonce(ed25519Nonce, () => cardano.sign(message)), "Cardano").toStrictEqual(ZERO_NONCE);
  });

  test("ristretto255 refuses it, with the caller's randomness and with the host's", () => {
    const pair = okOf(ristretto255Schnorr.fromSeed(seed), "a key pair");
    const randomness = new Uint8Array(32).fill(7);
    expect(ristretto255Schnorr.sign(pair.signing, message, randomness).ok, "signed, for any other nonce").toBe(true);
    expect(withZeroNonce(ristrettoNonce, () => ristretto255Schnorr.sign(pair.signing, message, randomness)), "the caller's").toStrictEqual(ZERO_NONCE);
    expect(withZeroNonce(ristrettoNonce, () => ristretto255Schnorr.signRandom(pair.signing, message)), "the host's").toStrictEqual(ZERO_NONCE);
  });
});

describe("the message signed", () => {
  test("by Ed25519 is the message as it was when signing began, though the host's generator changes it meanwhile", () => {
    const pair = okOf(ed25519.fromSeed(seed), "a key pair");
    const changing = new TextEncoder().encode("signed as it was");
    const expected = noble.sign(changing.slice(), seed);
    const { signed, asked } = signedWhileChanging(changing, (m) => ed25519.sign(pair.signing, m));
    expect(asked, "the generator was asked while signing").toBeGreaterThan(0);
    expect(okOf(signed, "signed").bytes, "the signature of the message as it began").toEqual(expected);
  });

  test("by ristretto255 is too", () => {
    const pair = okOf(ristretto255Schnorr.fromSeed(seed), "a key pair");
    const randomness = new Uint8Array(32).fill(7);
    const changing = new TextEncoder().encode("signed as it was");
    const expected = okOf(ristretto255Schnorr.sign(pair.signing, changing.slice(), randomness), "signed").bytes;
    const { signed, asked } = signedWhileChanging(changing, (m) => ristretto255Schnorr.sign(pair.signing, m, randomness));
    expect(asked, "the generator was asked while signing").toBeGreaterThan(0);
    expect(okOf(signed, "signed").bytes, "the signature of the message as it began").toEqual(expected);
  });

  test("by ristretto255's signRandom is too, though the generator is first asked for its randomness", () => {
    const pair = okOf(ristretto255Schnorr.fromSeed(seed), "a key pair");
    const original = new TextEncoder().encode("signed as it was");
    const { signed, asked } = signedWhileChanging(original.slice(), (m) => ristretto255Schnorr.signRandom(pair.signing, m));
    expect(asked, "the generator was asked while signing").toBeGreaterThan(0);
    expect(ristretto255Schnorr.verify(pair.verifying, original, okOf(signed, "signed")), "it verifies over the message as it began").toStrictEqual({ ok: true, value: true });
  });

  test("by tagged Schnorr's signRandom is too", () => {
    const pair = okOf(taggedSchnorr.fromSeed(seed), "a key pair");
    const original = new TextEncoder().encode("signed as it was");
    const { signed, asked } = signedWhileChanging(original.slice(), (m) => taggedSchnorr.signRandom(pair.signing, m));
    expect(asked, "the generator was asked while signing").toBeGreaterThan(0);
    expect(taggedSchnorr.verify(pair.verifying, original, okOf(signed, "signed")), "it verifies over the message as it began").toStrictEqual({ ok: true, value: true });
  });
});

describe("a VRF prover's zero nonce", () => {
  const VRF_ZERO_NONCE = { ok: false, error: { kind: "ZeroNonce" } };
  /** L, little-endian in 64 bytes: not zero, but zero once reduced mod L, as the prover reduces its nonce. */
  const order = Uint8Array.from([0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, ...new Array<number>(15).fill(0), 0x10, ...new Array<number>(32).fill(0)]);
  const one = Uint8Array.from([1, ...new Array<number>(63).fill(0)]);
  const other = new TextEncoder().encode("another alpha");

  /**
   * `suite`'s prover refuses a nonce reducing to zero (zero, or L) given for exactly the nonce's input, its seed's nonce
   * prefix then H's encoding (recorded from an honest proof); a nonce of one proves and verifies; another alpha, whose
   * nonce is another input, proves as without the seam.
   */
  function refusesOnlyZero<S extends VrfSuiteName>(suite: Vrf<S>): void {
    const pair = okOf(suite.fromSeed(seed), "a key pair");
    // the honest proofs, before SHA-512 is replaced
    const honest = okOf(suite.prove(pair.signing, message), "proved");
    const expected = okOf(suite.prove(pair.signing, other), "proved");
    const prefix = sha512(seed).subarray(32);
    const inputs: Uint8Array[] = [];
    const recorded = withZeroNonce(
      (x) => {
        if (framed(x, prefix, 32, new Uint8Array(0))) inputs.push(x.slice());
        return false;
      },
      () => okOf(suite.prove(pair.signing, message), "proved"),
    );
    expect(inputs.length, "one nonce, hashed once").toBe(1);
    expect([recorded.proof.bytes, recorded.output.bytes], "recording it changes nothing").toEqual([honest.proof.bytes, honest.output.bytes]);
    const nonce = inputs[0] ?? new Uint8Array(0);
    const isNonce = (x: Uint8Array): boolean => x.length === nonce.length && x.every((b, i) => b === nonce[i]);
    expect(withZeroNonce(isNonce, () => suite.prove(pair.signing, message)), "zero: its proof would give the key away").toStrictEqual(VRF_ZERO_NONCE);
    expect(withZeroNonce(isNonce, () => suite.prove(pair.signing, message), order), "L, zero once reduced").toStrictEqual(VRF_ZERO_NONCE);
    const byOne = okOf(withZeroNonce(isNonce, () => suite.prove(pair.signing, message), one), "a nonce of one proves");
    expect(okOf(suite.verify(pair.verifying, message, byOne.proof), "it verifies").bytes, "to the output proved").toEqual(byOne.output.bytes);
    expect(byOne.output.bytes, "the output does not depend on the nonce").toEqual(honest.output.bytes);
    const another = okOf(withZeroNonce(isNonce, () => suite.prove(pair.signing, other)), "another alpha's nonce is another input");
    expect([another.proof.bytes, another.output.bytes], "proved as without the seam").toEqual([expected.proof.bytes, expected.output.bytes]);
  }

  test("TAI refuses a nonce reducing to zero as ZeroNonce, typed, and proves any other", () => {
    refusesOnlyZero(ecvrfTai);
  });

  test("ELL2 refuses it the same way", () => {
    refusesOnlyZero(ecvrfEll2);
  });

  test("draft-03 refuses it the same way", () => {
    refusesOnlyZero(ecvrfDraft03);
  });
});
