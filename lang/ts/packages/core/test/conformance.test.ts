
import { describe, expect, it, test } from "vitest";

import {
  ArrayValue,
  cbor,
  type CanonicalError,
  codec,
  contentHash,
  digest,
  digestFromHex,
  DomainTag,
  expandMessageXmd,
  type ExpansionRefusal,
  fromHex,
  type HashAlgorithm,
  type HashError,
  type HashErrorKind,
  json,
  MapValue,
  models,
  parseHashAlgorithm,
  type Result,
  TaggedHash,
  taggedHash,
  type TooLarge,
  type TypeMismatch,
  Value,
  valueCommitment,
  valueCommitmentWithin,
} from "../src/index.js";
import { expectOk, loadVectors, hexOf } from "./vectors.js";

const vectors = loadVectors("canonical_encoding_v3.json", models.canonicalVectors.CanonicalVectors);
const stateKeys = loadVectors("versioned_trie_v3.json", models.versionedTrieVectors.VersionedTrieVectors);

const merkle = loadVectors("merkle_v3.json", models.merkleVectors.MerkleVectors);
const tag = expectOk(DomainTag.of(vectors.contentHashTag), "the content hash tag is a domain tag");
const contentAlgorithm = known(vectors.contentHashAlgorithm);
const bytes = (hex: string): Uint8Array => expectOk(fromHex(hex), "hex");

describe("canonical_encoding_v3.json", () => {
  const accepted = vectors.json.flatMap((c) => ("cbor" in c ? [c] : []));
  const rejected = vectors.json.flatMap((c) => ("error" in c ? [c] : []));

  test("the refusal corpus has exactly the rows each table below runs: none dropped, none added unseen", () => {
    expect(rejected, "JSON refusals").toHaveLength(67);
    expect(accepted, "JSON accepted").toHaveLength(71);
    expect(vectors.cborRejections, "CBOR refusals").toHaveLength(80);
    expect(vectors.renderRejections, "render refusals").toHaveLength(3);
    expect(vectors.limits, "limit rows").toHaveLength(28);
    expect(vectors.typedMaps, "typed map rows").toHaveLength(14);
    expect(vectors.typedMaps.filter((c) => "entries" in c), "typed map rows of integers").toHaveLength(11);
    expect(vectors.typedMaps.filter((c) => "maps" in c), "typed map rows of maps of nulls").toHaveLength(3);
    expect(vectors.typedMaps.filter((c) => c.outcome === "accepted"), "typed map rows accepted").toHaveLength(2);
  });

  it.each(accepted.map((c) => [c.json.slice(0, 60), c] as const))("JSON %s encodes, hashes and renders as the reference does", (_, c) => {
    const value = expectOk(json.parse(c.json), "parses");
    expect(hexOf(expectOk(cbor.encode(value), "encodes")), "canonical CBOR").toBe(c.cbor);
    expect(hexOf(expectOk(contentHash(contentAlgorithm, tag, value), "encodes")), "content hash").toBe(c.contentHash);
    expect(expectOk(json.renderWithin(value, json.MAX_RENDER_BYTES), "renders"), "display JSON").toBe(c.render);
    const decoded = expectOk(cbor.decode(bytes(c.cbor)), "the CBOR decodes");
    expect(hexOf(expectOk(cbor.encode(decoded), "encodes")), "decode then encode is the identity").toBe(c.cbor);
  });

  it.each(rejected.map((c) => [c.json.slice(0, 60), c] as const))("JSON %s is rejected with the reference's whole error", (_, c) => {
    const r = json.parse(c.json);
    // the whole error, every field: the row's decoder gives an absent optional field as an `undefined` property, which
    // toEqual reads as absent (toStrictEqual would not)
    expect(r.ok ? "accepted" : r.error).toEqual(c.error);
  });

  it("the byte-order mark rows reach the parser with their mark (no decoder stripped it)", () => {
    // TextDecoder drops a leading U+FEFF by default: the rows hold it inside a string, and this checks it arrived
    const marked = rejected.filter((c) => c.json.charCodeAt(0) === 0xfeff);
    expect(marked.map((c) => c.json)).toEqual(["﻿1", "﻿{}"]);
    expect(marked.map((c) => c.error)).toStrictEqual([
      { kind: "JsonSyntax", offset: 0, reason: "expectedValue" },
      { kind: "JsonSyntax", offset: 0, reason: "expectedValue" },
    ]);
  });

  it.each(vectors.model.map((c) => [c.value, c] as const))("model value %s decodes, re-encodes and hashes", (_, c) => {
    const value = expectOk(cbor.decode(bytes(c.cbor)), "decodes");
    expect(hexOf(expectOk(cbor.encode(value), "encodes"))).toBe(c.cbor);
    expect(hexOf(expectOk(contentHash(contentAlgorithm, tag, value), "encodes"))).toBe(c.contentHash);
  });

  test("the byte-limit corpus contains exactly 28 rows: 11 CBOR, 12 JSON and 5 content hash", () => {
    expect(vectors.limits).toHaveLength(28);
    const by = (e: models.canonicalVectors.CanonicalLimitEncoding): number => vectors.limits.filter((c) => c.encoding === e).length;
    expect([by("cbor"), by("json"), by("contentHash")]).toStrictEqual([11, 12, 5]);
  });

  const contentHashing = expectOk(TaggedHash.of(contentAlgorithm, tag), "the content hash's tagged hash");

  it.each(vectors.limits.map((c) => [`${c.name} within ${c.maxBytes.toString()}`, c] as const))("%s: the reference's outcome", (_, c) => {
    const v = builtFrom(c.value, c.steps);
    const max = Number(c.maxBytes);
    // a limit past the ceiling is the ceiling: the form without a limit gives the same outcome
    const past = c.maxBytes >= BigInt(cbor.MAX_ENCODED_BYTES);
    // the whole refusal, as the row holds it: cbor.encodeWithin's or contentWithin's EncodeError, or
    // json.renderWithin's RenderError
    switch (c.encoding) {
      case "cbor": {
        const e = cbor.encodeWithin(v, max);
        expect(e.ok ? "accepted" : { encodeError: e.error }).toEqual(c.outcome);
        expect(e.ok ? hexOf(e.value) : undefined).toBe(c.output);
        const measured = cbor.encodedLengthWithin(v, max);
        expect(measured).toStrictEqual(e.ok ? { ok: true, value: e.value.length } : e);
        if (past) expect(cbor.encode(v), "without a limit").toStrictEqual(e);
        break;
      }
      case "contentHash": {
        const h = contentHashing.contentWithin(v, max);
        expect(h.ok ? "accepted" : { encodeError: h.error }).toEqual(c.outcome);
        expect(h.ok ? hexOf(h.value) : undefined).toBe(c.output);
        if (past) expect(contentHash(contentAlgorithm, tag, v), "without a limit").toStrictEqual(h);
        break;
      }
      case "json": {
        const r = json.renderWithin(v, max);
        expect(r.ok ? "accepted" : { renderError: r.error }).toEqual(c.outcome);
        expect(r.ok ? r.value : undefined).toBe(c.output);
        break;
      }
    }
  });

  // a typed encoder's text-keyed map (canonical-encoding.md section 2), of integers in 0..0 or of maps of nulls: a Map
  // holds its entries in the order it is given them, so each row runs in its own order and reversed (each inner map
  // too), and both give the row's outcome, the refusal of a map's count as it is read or the first refusal in the
  // canonical order of the encoded keys, whole, or its encoding exactly
  const zeros = codec.textMap(codec.intRange(0n, 0n));
  const nullMaps = codec.textMap(codec.textMap(codec.any));
  const encodedRow = (c: models.canonicalVectors.CanonicalTypedMapRow, reversed: boolean): Result<Value, CanonicalError | TooLarge> => {
    const ordered = <T>(xs: readonly T[]): readonly T[] => (reversed ? [...xs].reverse() : xs);
    if ("entries" in c) return codec.encodeWithin(zeros, new Map(ordered(c.entries.map((e) => [e.key, e.value] as const))), c.budget);
    const maps = ordered(c.maps).map((m) => [m.key, new Map(ordered(m.nulls).map((t) => [t.text.repeat(Number(t.times)), Value.null] as const))] as const);
    return codec.encodeWithin(nullMaps, new Map(maps), c.budget);
  };
  it.each(vectors.typedMaps.map((c) => [c.name, c] as const))("%s: the reference's outcome, in either order given", (_, c) => {
    for (const reversed of [false, true]) {
      const e = encodedRow(c, reversed);
      const outcome = e.ok ? "accepted" : e.error.kind === "TooLarge" ? { encodeError: e.error } : { error: e.error };
      expect(outcome, reversed ? "reversed" : "as given").toEqual(c.outcome);
      expect(e.ok ? hexOf(expectOk(cbor.encode(e.value), "encodes")) : undefined).toBe(c.output);
    }
  });

  it.each(vectors.renderRejections.map((c) => [c.cbor.slice(0, 40), c] as const))("CBOR %s does not render to JSON, with the reference's whole error", (_, c) => {
    const v = expectOk(cbor.decode(bytes(c.cbor)), "decodes");
    const r = json.renderWithin(v, json.MAX_RENDER_BYTES);
    expect(r.ok ? "rendered" : r.error).toEqual(c.error);
  });

  it.each(vectors.cborRejections.map((c) => [c.cbor.slice(0, 40), c] as const))("CBOR %s is rejected with the reference's whole error", (_, c) => {
    const r = cbor.decode(bytes(c.cbor));
    expect(r.ok ? "accepted" : r.error).toEqual(c.error);
  });

  test("coverage (conformance.md section 6): every CanonicalError kind has a row", () => {
    // a Record over the SDK's kinds: a kind added to CanonicalError does not compile until it is listed here
    const coverage: Record<CanonicalError["kind"], models.codecErrors.CanonicalErrorKind> = {
      UnpairedSurrogate: "UnpairedSurrogate",
      DuplicateKey: "DuplicateKey",
      RationalTooWide: "RationalTooWide",
      IntegerTooWide: "IntegerTooWide",
      JsonSyntax: "JsonSyntax",
      InvalidNumber: "InvalidNumber",
      NotJsonRepresentable: "NotJsonRepresentable",
      TypeMismatch: "TypeMismatch",
      UnexpectedEnd: "UnexpectedEnd",
      TrailingBytes: "TrailingBytes",
      DepthExceeded: "DepthExceeded",
      NonCanonical: "NonCanonical",
      Unsupported: "Unsupported",
      InvalidUtf8: "InvalidUtf8",
    };
    // and every kind the schema names is one of the SDK's
    const toSdk = (k: models.codecErrors.CanonicalErrorKind): CanonicalError["kind"] => k;
    expect(toSdk("TypeMismatch")).toBe("TypeMismatch");
    const typed = stateKeys.stateKeys.flatMap((c) => (c.schema === "accepted" ? [] : [c.schema.error.kind]));
    const rendered = vectors.renderRejections.flatMap((c) => (c.error.kind === "Canonical" ? [c.error.cause.kind] : []));
    const pinned = new Set<string>([...rejected.map((c) => c.error.kind), ...rendered, ...vectors.cborRejections.map((c) => c.error.kind), ...typed]);
    expect(Object.values(coverage).filter((k) => !pinned.has(k))).toEqual([]);
  });

  it.each(vectors.taggedHash.map((c) => [c.algorithm, c.message, c] as const))("tagged %s of %s", (_, __, c) => {
    const t = expectOk(DomainTag.of(c.tag), "tag");
    expect(hexOf(taggedHash(known(c.algorithm), t, bytes(c.message)))).toBe(c.digest);
  });

  it.each(vectors.digests.map((c) => [c.algorithm, c.message.length / 2, c] as const))("%s of %i bytes", (_, __, c) => {
    expect(hexOf(digest(known(c.algorithm), bytes(c.message)))).toBe(c.digest);
  });

  it.each(vectors.domainTags.map((c) => [JSON.stringify(c.tag), c] as const))("domain tag %s", (_, c) => {
    expect(outcome(DomainTag.of(c.tag))).toEqual({ outcome: c.outcome });
  });

  it.each(vectors.algorithms.map((c) => [JSON.stringify(c.name), c] as const))("hash function name %s", (_, c) => {
    const r = parseHashAlgorithm(c.name);
    expect(outcome(r)).toEqual({ outcome: c.outcome });
    if (r.ok) expect(r.value).toBe(c.name);
  });

  it.each(vectors.digestHex.map((c) => [c.algorithm, JSON.stringify(c.hex).slice(0, 40), c] as const))("%s digest from hex %s", (_, __, c) => {
    const r = digestFromHex(known(c.algorithm), c.hex);
    expect(outcome(r)).toEqual(c.offset === undefined ? { outcome: c.outcome } : { outcome: c.outcome, offset: c.offset });
    if (r.ok) expect(hexOf(r.value)).toBe((c.hex.startsWith("0x") ? c.hex.slice(2) : c.hex).toLowerCase());
  });

  it.each(vectors.expansions.map((c) => [c.algorithm, c.dst.length / 2, c.length, c] as const))(
    "%s expand_message_xmd, a %i-byte DST, %i bytes",
    (_, __, ___, c) => {
      const r = expandMessageXmd(known(c.algorithm), bytes(c.message), bytes(c.dst), Number(c.length));
      expect(outcome(r)).toEqual(c.refusal === undefined ? { outcome: c.outcome } : { outcome: c.outcome, refusal: c.refusal });
      expect(r.ok ? hexOf(r.value) : undefined, "an output exactly when accepted").toBe(c.output);
    },
  );

  test("coverage (conformance.md section 6): every HashError kind has a row, and every expansion refusal", () => {
    // a Record over the SDK's kinds: a kind added to hash-errors.cddl does not compile until it is listed here
    const coverage: Record<HashErrorKind, true> = { InvalidLength: true, InvalidHex: true, InvalidDomainTag: true, InvalidExpansion: true, UnknownAlgorithm: true };
    const refusals: Record<ExpansionRefusal, true> = { emptyDst: true, outputLength: true };
    const pinned = new Set<string>([...vectors.domainTags, ...vectors.algorithms, ...vectors.digestHex, ...vectors.expansions].map((c) => c.outcome));
    expect(Object.keys(coverage).filter((k) => !pinned.has(k))).toEqual([]);
    const refused = new Set(vectors.expansions.flatMap((c) => (c.refusal === undefined ? [] : [c.refusal])));
    expect(Object.keys(refusals).filter((k) => !refused.has(k as ExpansionRefusal))).toEqual([]);
  });
});

/** A hash call's outcome as a row records it: "accepted", or the kind, with its normative offset or refusal. */
function outcome(r: Result<unknown, HashError | TypeMismatch>): { outcome: string; offset?: bigint; refusal?: ExpansionRefusal } {
  if (r.ok) return { outcome: "accepted" };
  const e = r.error;
  return e.kind === "InvalidHex" ? { outcome: e.kind, offset: BigInt(e.offset) } : e.kind === "InvalidExpansion" ? { outcome: e.kind, refusal: e.refusal } : { outcome: e.kind };
}

function known(name: string): HashAlgorithm {
  return expectOk(parseHashAlgorithm(name), "a known algorithm");
}

describe("versioned_trie_v3.json state keys", () => {
  const { StateKey } = models.versionedTrie;
  test("exactly 34 state-key rows, 23 of them refused by the schema, 4 of those by their size", () => {
    expect(stateKeys.stateKeys).toHaveLength(34);
    expect(stateKeys.stateKeys.filter((c) => c.schema !== "accepted")).toHaveLength(23);
    // the size first: a key over 256 bytes (or empty) is refused by its length, whatever its pattern
    expect(stateKeys.stateKeys.flatMap((c) => (c.schema !== "accepted" && c.schema.error.kind === "TypeMismatch" && c.schema.error.reason.kind === "TextLength" ? [c.key.length] : []))).toEqual([257, 0, 129, 257]);
  });
  it.each(stateKeys.stateKeys.map((c) => [JSON.stringify(c.key).slice(0, 40), c] as const))("state key %s matches the schema pattern as the reference does", (_, c) => {
    // the decoder's whole refusal: the encoder's reason, at the root
    const decoded = StateKey.decode(expectOk(Value.text(c.key), "text"));
    const reason = c.schema === "accepted" ? null : c.schema.error.kind === "TypeMismatch" ? c.schema.error.reason : undefined;
    expect(decoded.ok ? "accepted" : decoded.error, "the decoder agrees, refusing at the root with the row's reason").toEqual(reason === null ? "accepted" : { path: [], reason });
    // the encoder's whole refusal, as the row holds it (a TypeMismatch of the state key's size, else of its pattern)
    const encoded = StateKey.encode(c.key);
    expect(encoded.ok ? "accepted" : { error: encoded.error }, "the encoder agrees, refusing with the row's whole error").toEqual(c.schema);
  });
});

describe("merkle_v3.json commitment limits", () => {
  test("exactly 8 rows", () => {
    expect(merkle.commitmentLimits).toHaveLength(8);
  });

  it.each(merkle.commitmentLimits.map((c) => [`${c.name} within ${c.maxBytes.toString()}`, c] as const))("%s: the reference's outcome", (_, c) => {
    const v = builtFrom(c.value, c.steps);
    // the tag byte and a byte string's raw bytes, or any other value's encoding, count against the limit
    const r = valueCommitmentWithin(v, Number(c.maxBytes));
    expect(r.ok ? "accepted" : { encodeError: r.error }).toEqual(c.outcome);
    expect(r.ok ? hexOf(r.value) : undefined).toBe(c.commitment);
    if (c.maxBytes >= BigInt(cbor.MAX_ENCODED_BYTES)) expect(valueCommitment(v), "without a limit").toStrictEqual(r);
  });
});

describe("merkle_v3.json value commitments", () => {
  const leafTag = expectOk(DomainTag.of("dilf4s/merkle/leaf/v1"), "leaf tag");
  it.each(merkle.valueCommitments.map((c) => [c.cbor, c] as const))("value %s commits as the reference does", (_, c) => {
    const value = expectOk(cbor.decode(bytes(c.cbor)), "decodes");
    const commitment = expectOk(valueCommitment(value), "encodes");
    expect(hexOf(commitment), "commitment").toBe(c.commitment);
    expect(hexOf(taggedHash("SHA-256", leafTag, commitment)), "leaf hash").toBe(c.leafHash);
  });
});

/** `inner` in place of each text "$" of `template`: one wrap of a built value, the inner value shared, never copied. */
function substitute(template: Value, inner: Value): Value {
  switch (template.kind) {
    case "text":
      return template.value === "$" ? inner : template;
    case "array":
      return expectOk(ArrayValue.of(template.items.map((x) => substitute(x, inner))), "a template array");
    case "map":
      return expectOk(MapValue.of(template.entries().map(([k, x]) => [k, substitute(x, inner)] as const)), "a template map");
    case "null":
    case "bool":
    case "int":
    case "rational":
    case "bytes":
      return template;
  }
}

/** A limit row's value: its leaf (canonical CBOR), then each wrap, built with shared parts. */
function builtFrom(leaf: string, steps: readonly { readonly template: string; readonly times: bigint }[] | undefined): Value {
  let v = expectOk(cbor.decode(bytes(leaf)), "the leaf decodes");
  for (const step of steps ?? []) {
    const t = expectOk(cbor.decode(bytes(step.template)), "the template decodes");
    for (let i = 0n; i < step.times; i++) v = substitute(t, v);
  }
  return v;
}
