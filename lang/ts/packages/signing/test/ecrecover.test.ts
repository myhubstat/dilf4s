// Ethereum's signer recovery (jlvm.md section 6): the signer's address for signatures noble makes, a known Ethereum
// account, each refusal and each signature that recovers no key, in the order the Rust SDK's `ecrecover.rs` checks them,
// and arguments read through core's byte boundary.
import { runInNewContext } from "node:vm";

import { describe, expect, test } from "vitest";

import { thrownCause } from "@kd5ujc/dilf4s-core";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

import { ECRECOVER_ADDRESS_BYTES, ecrecover } from "../src/index.js";
import { bigToBE, beToBig, concat } from "../src/internal/bytes.js";
import { h, hexOf } from "./vectors.js";

const N = secp256k1.Point.Fn.ORDER;
const P = secp256k1.Point.Fp.ORDER;

/** The address of a secret key, from its uncompressed public key. */
const addressOf = (sk: Uint8Array): string => hexOf(keccak_256(secp256k1.getPublicKey(sk, false).subarray(1)).subarray(12));

/** A low-s signature `r || s || v` (v in {27, 28}) over a 32-byte digest, by noble. */
function sign(sk: Uint8Array, digest: Uint8Array): Uint8Array {
  const sig = secp256k1.sign(digest, sk, { prehash: false, format: "recovered", lowS: true });
  // noble's recovered format is `recovery || r || s`
  return concat(sig.subarray(1, 65), Uint8Array.of(27 + (sig[0] ?? 0)));
}

const kind = (r: { ok: boolean; error?: { kind: string } }): string => (r.ok ? "ok" : (r.error?.kind ?? "?"));

describe("ecrecover", () => {
  const sk = h("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
  const digest = keccak_256(new TextEncoder().encode("dilf4s ecrecover"));

  test("recovers the signer's address, for v in {27, 28} and {0, 1}", () => {
    // this key's account, as Ethereum's documentation gives it
    expect(addressOf(sk)).toBe("2c7536e3605d9c16a7a3d7b1898e529396a65c23");
    for (let i = 0; i < 16; i++) {
      const d = keccak_256(Uint8Array.of(i));
      const sig = sign(sk, d);
      const got = ecrecover(d, sig);
      expect(got.ok && got.value instanceof Uint8Array ? hexOf(got.value) : kind(got), `digest ${i.toString()}`).toBe(addressOf(sk));
      const zeroBased = Uint8Array.from(sig);
      zeroBased[64] = (sig[64] ?? 27) - 27;
      const again = ecrecover(d, zeroBased);
      expect(again.ok && again.value instanceof Uint8Array ? hexOf(again.value) : kind(again), `digest ${i.toString()}, v - 27`).toBe(addressOf(sk));
    }
    const r = ecrecover(digest, sign(sk, digest));
    expect(r.ok && r.value instanceof Uint8Array && r.value.length).toBe(ECRECOVER_ADDRESS_BYTES);
  });

  test("the other parity recovers another key, never an error", () => {
    const sig = sign(sk, digest);
    sig[64] = sig[64] === 27 ? 28 : 27;
    const r = ecrecover(digest, sig);
    expect(r.ok, "well formed").toBe(true);
    expect(r.ok && r.value instanceof Uint8Array ? hexOf(r.value) : "none").not.toBe(addressOf(sk));
  });

  test("malformed: the digest's size, then the signature's, then v", () => {
    const sig = sign(sk, digest);
    const refused = (subject: "EcrecoverDigest" | "EcrecoverSignature", error: unknown): unknown => ({
      kind: "InvalidEncoding",
      subject: { kind: subject },
      reason: { kind: "Recovery", error },
    });
    const short = ecrecover(digest.subarray(1), sig.subarray(1));
    expect(short.ok ? "ok" : short.error).toStrictEqual(refused("EcrecoverDigest", { kind: "DigestLength", actual: 31n }));
    const longSig = ecrecover(digest, concat(sig, Uint8Array.of(0)));
    expect(longSig.ok ? "ok" : longSig.error).toStrictEqual(refused("EcrecoverSignature", { kind: "SignatureLength", actual: 66n }));
    for (const v of [2, 26, 29, 30, 255]) {
      const bad = Uint8Array.from(sig);
      bad[64] = v;
      const r = ecrecover(digest, bad);
      expect(r.ok ? "ok" : r.error, `v = ${v.toString()}`).toStrictEqual(refused("EcrecoverSignature", { kind: "InvalidRecoveryId", actual: v }));
    }
  });

  test("a well-formed signature that recovers no key is NoRecoveredKey, keeping what noble threw only for an r no point has", () => {
    const sig = sign(sk, digest);
    const [r, s] = [beToBig(sig.subarray(0, 32)), beToBig(sig.subarray(32, 64))];
    const v = Uint8Array.of(sig[64] ?? 27);
    const cases: readonly (readonly [string, bigint, bigint])[] = [
      ["r zero", 0n, s],
      ["s zero", r, 0n],
      ["r the order", N, s],
      ["s the order", r, N],
      ["r past the order, below p", N + 1n, s],
      ["r all ones", 2n ** 256n - 1n, s],
      ["high s (EIP-2's twin)", r, N - s],
      ["s just above half the order", r, N / 2n + 1n],
    ];
    for (const [name, rr, ss] of cases) {
      const got = ecrecover(digest, concat(bigToBE(rr, 32), bigToBE(ss, 32), v));
      expect(got, name).toStrictEqual({ ok: true, value: { kind: "NoRecoveredKey" } });
      expect(got.ok ? thrownCause(got.value) : "refused", `${name}: no throw led to it`).toBeUndefined();
    }
    // half the order itself is low
    const half = ecrecover(digest, concat(bigToBE(r, 32), bigToBE(N / 2n, 32), v));
    expect(half.ok && half.value instanceof Uint8Array, "s = n / 2 is low").toBe(true);
    // an r below n whose x^3 + 7 is not a square is no x-coordinate
    let x = 1n;
    const isSquare = (a: bigint): boolean => secp256k1.Point.Fp.pow(a, (P - 1n) / 2n) === 1n;
    while (isSquare((x * x * x + 7n) % P)) x++;
    const notX = ecrecover(digest, concat(bigToBE(x, 32), bigToBE(s, 32), v));
    expect(notX, `r = ${x.toString()} is no x-coordinate`).toStrictEqual({ ok: true, value: { kind: "NoRecoveredKey" } });
    const kept = notX.ok ? thrownCause(notX.value) : undefined;
    expect(kept?.call, "the decoder's tag").toBe("secp256k1PointFromBytes");
    expect(kept?.thrown, "what it threw").toBeInstanceOf(Error);
    expect(notX.ok && Object.isFrozen(notX.value), "the answer is frozen").toBe(true);
  });

  test("arguments that are not bytes are a TypeMismatch of the argument, the digest's first", () => {
    const sig = sign(sk, digest);
    const notBytes = (position: number): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position } } });
    expect(ecrecover("00" as never, sig)).toStrictEqual(notBytes(0));
    expect(ecrecover(digest, [1, 2] as never)).toStrictEqual(notBytes(1));
    expect(ecrecover("00" as never, [1, 2] as never), "both: the digest's").toStrictEqual(notBytes(0));
    // every argument's type before any width (conformance.md section 5), as in every SDK
    expect(ecrecover(digest.subarray(1), [1, 2] as never), "a 31-byte digest, a signature not bytes").toStrictEqual(notBytes(1));
    expect(ecrecover(new Uint8Array(1 << 20), null as never), "a 1 MiB digest, no signature").toStrictEqual(notBytes(1));
    const { proxy, revoke } = Proxy.revocable(new Uint8Array(32), {});
    revoke();
    expect(ecrecover(proxy, sig), "a revoked Proxy").toStrictEqual(notBytes(0));
    expect(ecrecover(new Proxy(digest, {}), sig), "a Proxy of bytes").toStrictEqual(notBytes(0));
  });

  test("bytes are measured by their internal length; another realm's and shared bytes are bytes", () => {
    const sig = sign(sk, digest);
    class Liar extends Uint8Array {
      override get length(): number {
        return 32;
      }
    }
    const lying = ecrecover(new Liar(digest.subarray(1)), sig);
    expect(lying.ok ? "ok" : lying.error, "31 bytes claiming 32").toStrictEqual({
      kind: "InvalidEncoding",
      subject: { kind: "EcrecoverDigest" },
      reason: { kind: "Recovery", error: { kind: "DigestLength", actual: 31n } },
    });
    const recovered = ecrecover(new Liar(digest), new Liar(sig));
    expect(recovered.ok && recovered.value instanceof Uint8Array ? hexOf(recovered.value) : kind(recovered), "a lying length is ignored").toBe(addressOf(sk));
    const foreign = runInNewContext(`Uint8Array.of(${[...sig].join(",")})`) as Uint8Array;
    const shared = new Uint8Array(new SharedArrayBuffer(32));
    shared.set(digest);
    const r = ecrecover(shared, foreign);
    expect(r.ok && r.value instanceof Uint8Array ? hexOf(r.value) : kind(r), "shared and foreign bytes").toBe(addressOf(sk));
  });
});
