import { describe, expect, it } from "vitest";

import { describeFailure, err, json, models, Preview, type CanonicalError, type DecodeFailure, type Result, type TooLarge, type Value } from "../src/index.js";
import type { Codec } from "../src/codec.js";
import { expectOk, readVectors, vectorFiles } from "./vectors.js";

/** Why a vector file did not round-trip: its decoding's failure, or its re-encoding's refusal, each typed. */
type RoundTripError = { readonly kind: "Decode"; readonly failure: DecodeFailure } | { readonly kind: "Encode"; readonly cause: CanonicalError | TooLarge };

/** Decodes `value` with `codec` and encodes it back. */
function roundTrip<T>(codec: Codec<T>): (value: Value) => Result<Value, RoundTripError> {
  return (value) => {
    const decoded = codec.decode(value);
    if (!decoded.ok) return err({ kind: "Decode", failure: decoded.error });
    const again = codec.encode(decoded.value);
    return again.ok ? again : err({ kind: "Encode", cause: again.error });
  };
}

/** Every vector file and the generated type of its schema (shared/schemas/<name>-vectors.cddl). */
const schemas: Readonly<Record<string, (value: Value) => Result<Value, RoundTripError>>> = {
  "bloom_v1.json": roundTrip(models.bloomVectors.BloomVectors),
  "canonical_encoding_v3.json": roundTrip(models.canonicalVectors.CanonicalVectors),
  "diagnostics_v1.json": roundTrip(models.diagnosticVectors.DiagnosticVectors),
  "jlvm_v3.json": roundTrip(models.jlvmVectors.JlvmVectors),
  "kes_v2.json": roundTrip(models.kesVectors.KesVectors),
  "merkle_v3.json": roundTrip(models.merkleVectors.MerkleVectors),
  "poseidon_v1.json": roundTrip(models.poseidonVectors.PoseidonVectors),
  "sigma_dilf4s_v2.json": roundTrip(models.sigmaDilf4sVectors.SigmaDilf4sVectors),
  "sigma_refusals_v3.json": roundTrip(models.sigmaRefusalVectors.SigmaRefusalVectors),
  "sigma_v1.json": roundTrip(models.sigmaVectors.SigmaVectors),
  "signing_v3.json": roundTrip(models.signingVectors.SigningVectors),
  "refusals_v3.json": roundTrip(models.refusalVectors.RefusalVectors),
  "trie_v3.json": roundTrip(models.trieVectors.TrieVectors),
  "versioned_trie_v3.json": roundTrip(models.versionedTrieVectors.VersionedTrieVectors),
  "vrf_v2.json": roundTrip(models.vrfVectors.VrfVectors),
  "zk_jlvm_v3.json": roundTrip(models.zkJlvmVectors.ZkJlvmVectors),
  "zk_v2.json": roundTrip(models.zkVectors.ZkVectors),
};

describe("the generated models hold every vector file", { timeout: 60_000 }, () => {
  it("every vector file in shared/vectors has a schema", () => {
    expect(vectorFiles()).toEqual(Object.keys(schemas).sort());
  });

  it.each(Object.entries(schemas))("%s decodes into its type and re-encodes to the same value", (file, check) => {
    const value = expectOk(json.parse(readVectors(file)), "canonical JSON");
    const again = expectOk(check(value), file);
    expect(expectOk(json.renderWithin(again, json.MAX_RENDER_BYTES), "renders")).toBe(expectOk(json.renderWithin(value, json.MAX_RENDER_BYTES), "renders"));
  });

  it("a schema violation names the failing path", () => {
    const bad = readVectors("merkle_v3.json").replace(/"leaves"\s*:\s*\[\s*"/, '"leaves": ["zz');
    const decoded = models.merkleVectors.MerkleVectors.decode(expectOk(json.parse(bad), "canonical JSON"));
    // the path typed, a key then an index, and its presentation
    expect(decoded.ok ? "decoded" : decoded.error.path).toStrictEqual([{ kind: "Key", key: Preview.of("leaves") }, { kind: "Index", index: 0 }]);
    expect(decoded.ok ? "decoded" : describeFailure(decoded.error)).toMatch(/^leaves\.\[0\]: /);
  });

  it("unions are told apart by keys when encoding, as when decoding", () => {
    const { TrieLookupResult } = models.trieVectors;
    const present = expectOk(TrieLookupResult.encode({ present: "00ff" }), "record alternative");
    expect(expectOk(json.renderWithin(present, json.MAX_RENDER_BYTES), "renders")).toBe('{"present":"00ff"}');
    expect(expectOk(json.renderWithin(expectOk(TrieLookupResult.encode("absent"), "text alternative"), json.MAX_RENDER_BYTES), "renders")).toBe('"absent"');
    const back = TrieLookupResult.decode(present);
    expect(back.ok && back.value).toEqual({ present: "00ff" });
  });

  it("an encoder refuses what its decoder would reject", () => {
    expect(models.merkle.TreeIndex.encode(-1n).ok).toBe(false);
    expect(models.merkle.TreeIndex.encode(2n ** 63n).ok).toBe(false);
    expect(models.crypto.Ed25519Signature.encode(new Uint8Array(63)).ok).toBe(false);
    expect(models.canonicalVectors.Hex.encode("0A").ok).toBe(false);
  });

  it("CDDL integers follow RFC 8610: uint is major type 0", () => {
    const { TrieBits } = models.trieVectors;
    expect(TrieBits.encode({ bits: 2n ** 64n - 1n, bytes: "" }).ok, "2^64 - 1 is a uint").toBe(true);
    expect(TrieBits.encode({ bits: 2n ** 64n, bytes: "" }).ok, "2^64 is not").toBe(false);
    const wide = expectOk(json.parse('{"bits":18446744073709551616,"bytes":""}'), "canonical JSON");
    expect(TrieBits.decode(wide).ok, "nor does it decode").toBe(false);
  });

  it("a union alternative is chosen by the fields the record encoder reads, getters included", () => {
    class Var {
      // eslint-disable-next-line @typescript-eslint/class-literal-property-style -- the point is an inherited getter
      get var(): string {
        return "x";
      }
    }
    const { JlvmExpr } = models.jlvm;
    expect(expectOk(json.renderWithin(expectOk(JlvmExpr.encode(new Var()), "encodes"), json.MAX_RENDER_BYTES), "renders")).toBe('{"var":"x"}');
  });

  it("encoding a model nested past the depth limit is a typed error, not a stack overflow", () => {
    let expr: models.jlvm.JlvmExpr = {};
    for (let i = 0; i < 20000; i++) expr = { path: expr };
    const r = models.jlvm.JlvmExpr.encode(expr);
    expect(r.ok ? "encoded" : r.error.kind).toBe("DepthExceeded");
  });

  it("a recursive model round-trips through CBOR", () => {
    const program = '{"jlvm":1,"expr":{"op":"+","args":[{"lit":1},{"var":"x","default":{"path":{"lit":"y"}}},{"map":{"k":{}}}]}}';
    const value = expectOk(json.parse(program), "canonical JSON");
    const decoded = models.jlvm.JlvmProgram.decode(value);
    if (!decoded.ok) throw new Error(describeFailure(decoded.error), { cause: decoded.error });
    expect(expectOk(json.renderWithin(expectOk(models.jlvm.JlvmProgram.encode(decoded.value), "encodes"), json.MAX_RENDER_BYTES), "renders")).toBe(
      expectOk(json.renderWithin(value, json.MAX_RENDER_BYTES), "renders"),
    );
  });
});
