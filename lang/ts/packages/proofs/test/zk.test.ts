// The BN254 group operations against zk_v3.json (zk.md section 1, EIP-196/197), as the Rust SDK's zk tests run them:
// every add, mul and pairing row gives the row's point, verdict or whole refusal. Then the cases the rows leave implicit:
// each coordinate's canonical check, the identities, scalars past r, and what is not bytes.
import { runInNewContext } from "node:vm";

import { models } from "@kd5ujc/dilf4s-core";
import { bn254 } from "@noble/curves/bn254.js";
import { describe, expect, it } from "vitest";

import { zk } from "../src/index.js";
import { bytes, hexOf, loadVectors, refusedArg } from "./vectors.js";

const vectors = loadVectors("zk_v3.json", models.zkVectors.ZkVectors);

type Got = { ok: true; value: Uint8Array | boolean } | { ok: false; error: { kind: string } };

/** A call's outcome as a vector row holds it: the point, the verdict, or the whole refusal. */
const outcome = (r: Got): models.zkVectors.ZkPointResult | models.zkVectors.ZkBoolResult | { readonly error: unknown } =>
  r.ok ? (typeof r.value === "boolean" ? { value: r.value } : { point: hexOf(r.value) }) : { error: r.error };
/** A refusal's kind, for what is not of its type (a `TypeMismatch`, whose reason is core's). */
const malformed = (reason: models.cryptoErrors.ZkMalformedReason) => ({ error: { kind: "Malformed", reason } });
const nonCanonical = (coordinate: models.cryptoErrors.ZkCoordinate) => malformed({ kind: "NonCanonical", coordinate });
const width = (encoding: models.cryptoErrors.ZkEncoding, expected: number, actual: number) => malformed({ kind: "Width", encoding, expected, actual: BigInt(actual) });

const P = bn254.fields.Fp.ORDER;
const R = bn254.fields.Fr.ORDER;
const be32 = (n: bigint): string => n.toString(16).padStart(64, "0");
const G1 = bytes(be32(1n) + be32(2n));
const ZERO64 = new Uint8Array(64);
const ZERO128 = new Uint8Array(128);

describe("zk_v3.json", { timeout: 120_000 }, () => {
  it("every add row", () => {
    expect(vectors.add.length).toBe(21);
    for (const c of vectors.add) expect(outcome(zk.add(bytes(c.a), bytes(c.b))), c.name).toEqual(c.result);
  });

  it("every mul row", () => {
    expect(vectors.mul.length).toBe(24);
    for (const c of vectors.mul) expect(outcome(zk.mul(bytes(c.point), bytes(c.scalar))), c.name).toEqual(c.result);
  });

  it("every pairing row", () => {
    expect(vectors.pairing.length).toBe(22);
    for (const c of vectors.pairing) {
      const pairs = c.pairs.map((p) => [bytes(p.g1), bytes(p.g2)] as const);
      expect(outcome(zk.pairing(pairs)), c.name).toEqual(c.result);
    }
  });
});

describe("BN254 encodings", { timeout: 120_000 }, () => {
  it("a coordinate at p is malformed, in either word of G1 and any of G2's four", () => {
    expect(outcome(zk.add(bytes(be32(P) + be32(2n)), G1)), "G1 x").toEqual(nonCanonical("g1X"));
    expect(outcome(zk.add(bytes(be32(1n) + be32(P)), G1)), "G1 y").toEqual(nonCanonical("g1Y"));
    const words = ["g2XImag", "g2XReal", "g2YImag", "g2YReal"] as const;
    words.forEach((coordinate, i) => {
      const g2 = new Uint8Array(128);
      g2.set(bytes(be32(P)), i * 32);
      expect(outcome(zk.pairing([[G1, g2]])), `G2 word ${i.toString()}`).toEqual(nonCanonical(coordinate));
    });
  });

  it("the identity: (0, 0) adds as zero, multiplies to zero, and drops out of a pairing", () => {
    expect(outcome(zk.add(ZERO64, G1))).toEqual({ point: hexOf(G1) });
    expect(outcome(zk.add(ZERO64, ZERO64))).toEqual({ point: hexOf(ZERO64) });
    expect(outcome(zk.mul(ZERO64, bytes(be32(5n))))).toEqual({ point: hexOf(ZERO64) });
    expect(outcome(zk.mul(G1, bytes(be32(0n))))).toEqual({ point: hexOf(ZERO64) });
    expect(outcome(zk.pairing([[ZERO64, ZERO128]]))).toEqual({ value: true });
    expect(outcome(zk.pairing([]))).toEqual({ value: true });
  });

  it("a scalar is any 256-bit value, taken mod r", () => {
    const two = zk.mul(G1, bytes(be32(2n)));
    expect(outcome(zk.mul(G1, bytes(be32(R + 2n))))).toEqual(outcome(two));
    expect(outcome(zk.mul(G1, bytes(be32(R))))).toEqual({ point: hexOf(ZERO64) });
    expect(outcome(zk.add(G1, G1))).toEqual(outcome(two));
    const max = zk.mul(G1, bytes("f".repeat(64)));
    expect(outcome(max)).toEqual(outcome(zk.mul(G1, bytes(be32((2n ** 256n - 1n) % R)))));
  });

  it("a point off the curve is InvalidPoint; widths other than the encoding's are Malformed", () => {
    expect(outcome(zk.add(bytes(be32(1n) + be32(3n)), G1))).toEqual({ error: { kind: "InvalidPoint", reason: { kind: "NotOnCurve", group: "g1" } } });
    expect(outcome(zk.add(G1.subarray(1), G1))).toEqual(width("g1Point", 64, 63));
    expect(outcome(zk.mul(G1, new Uint8Array(33)))).toEqual(width("scalar", 32, 33));
    expect(outcome(zk.pairing([[G1, new Uint8Array(129)]]))).toEqual(width("g2Point", 128, 129));
  });

  it("e(P, Q) e(-P, Q) = 1, and e(P, Q) alone is not", () => {
    const q = bn254.G2.Point.BASE.toAffine();
    const g2 = bytes(be32(q.x.c1) + be32(q.x.c0) + be32(q.y.c1) + be32(q.y.c0));
    const minus = bytes(be32(1n) + be32(P - 2n));
    expect(outcome(zk.pairing([[G1, g2], [minus, g2]]))).toEqual({ value: true });
    expect(outcome(zk.pairing([[G1, g2]]))).toEqual({ value: false });
  });

  it("bytes are measured by their internal length; another realm's and shared bytes are bytes", () => {
    class Liar extends Uint8Array {
      override get length(): number {
        return 64;
      }
    }
    expect(outcome(zk.add(new Liar(G1.subarray(1)), G1)), "63 bytes claiming 64").toEqual(width("g1Point", 64, 63));
    expect(outcome(zk.add(new Liar(G1), G1))).toEqual(outcome(zk.mul(G1, bytes(be32(2n)))));
    const foreign = runInNewContext(`Uint8Array.of(${[...G1].join(",")})`) as Uint8Array;
    const shared = new Uint8Array(new SharedArrayBuffer(64));
    shared.set(G1);
    expect(outcome(zk.add(foreign, shared))).toEqual(outcome(zk.mul(G1, bytes(be32(2n)))));
    expect(outcome(zk.pairing([[foreign, ZERO128]]))).toEqual({ value: true });
  });

  it("an array or pair that is revoked, or revokes itself while it is read, is a TypeMismatch, never thrown on", () => {
    const revoked = (): never => {
      const { proxy, revoke } = Proxy.revocable([], {});
      revoke();
      return proxy as never;
    };
    const revoking = <T extends object>(target: T): T => {
      const { proxy, revoke } = Proxy.revocable(target, {
        get: (t, name) => {
          const v: unknown = Reflect.get(t, name);
          revoke();
          return v;
        },
      });
      return proxy;
    };
    expect(zk.pairing(revoked()), "a revoked list").toStrictEqual(refusedArg("array", 0));
    expect(zk.pairing([revoked()]), "a revoked pair").toStrictEqual(refusedArg("pointPair", 0, 0));
    expect(zk.pairing(revoking([[G1, ZERO128], [G1, ZERO128]])), "a list revoked by its first read").toStrictEqual(refusedArg("array", 0));
    expect(zk.pairing([revoking([G1, ZERO128])]), "a pair revoked by its first read").toStrictEqual(refusedArg("pointPair", 0, 0));
    const { proxy, revoke } = Proxy.revocable(new Uint8Array(64), {});
    revoke();
    expect(zk.add(proxy, G1), "a revoked Proxy of bytes").toStrictEqual(refusedArg("bytes", 0));
  });

  it("what is not bytes, or not an array of pairs, is a TypeMismatch", () => {
    expect(zk.add("00" as never, G1)).toStrictEqual(refusedArg("bytes", 0));
    expect(zk.add(G1, "00" as never)).toStrictEqual(refusedArg("bytes", 1));
    // every argument's type before any width (zk.md section 1): a short first point does not hide the second's type
    expect(zk.add(new Uint8Array(3), "00" as never)).toStrictEqual(refusedArg("bytes", 1));
    expect(zk.mul("00" as never, G1)).toStrictEqual(refusedArg("bytes", 0));
    expect(zk.mul(G1, 5 as never)).toStrictEqual(refusedArg("bytes", 1));
    expect(zk.mul(new Uint8Array(3), 5 as never)).toStrictEqual(refusedArg("bytes", 1));
    expect(zk.pairing({} as never)).toStrictEqual(refusedArg("array", 0));
    expect(zk.pairing([[G1, ZERO128], [G1, "00"]] as never)).toStrictEqual(refusedArg("pointPair", 0, 1));
    expect(zk.pairing([G1] as never)).toStrictEqual(refusedArg("pointPair", 0, 0));
  });
});
