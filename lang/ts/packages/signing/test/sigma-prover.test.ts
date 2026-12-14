// The sigma prover (`docs/specs/sigma.md` section 7), as Rust's `signing/tests/sigma_prover.rs` checks its own: every
// valid proof of `sigma_dilf4s_v2.json` reproduced byte for byte from its seed, the refusal of every
// `sigma_refusals_v3.json` row whose proposition does not decode, the reference's recorded proofs of wide thresholds,
// the closed GAP-40 nonce reuse, the prover's own behaviour and its arguments' types. Every proof made is checked by the
// verifier, at its exact length, for its message only.
import { describe, expect, it, test, vi } from "vitest";

import { ArrayValue, BytesValue, cbor, type HostType, IntValue, MapValue, models, TextValue, type Value } from "@kd5ujc/dilf4s-core";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { sigma, type SigmaProverError, type SigmaProverRefusal } from "../src/index.js";
import { expectErr, expectOk, h, hexOf, loadVectors, utf8 } from "./vectors.js";

type SigmaProposition = models.sigmaVectors.SigmaProposition;
type SigmaKind = models.sigmaVectors.SigmaKind;

const { Proposition } = sigma;
const Q = secp256k1.Point.Fn.ORDER;

/** What a JavaScript caller, or a cast, can pass past the types. */
const bad = (x: unknown): never => x as never;

// ------------------------------------------------------------------ canonical values

const text = (s: string): Value => expectOk(TextValue.of(s), "text");
const bytes = (b: Uint8Array): Value => expectOk(BytesValue.of(b), "bytes");
const int = (n: bigint): Value => expectOk(IntValue.of(n), "an integer");
const array = (vs: readonly Value[]): Value => expectOk(ArrayValue.of(vs), "an array");
const map = (entries: readonly (readonly [string, Value])[]): Value => expectOk(MapValue.of(entries), "a map");

/** The canonical form of a vector proposition: its hex fields as bytes. */
function toValue(p: SigmaProposition): Value {
  const entries: (readonly [string, Value])[] = [["type", text(p.type)]];
  for (const key of ["pk", "g", "h", "u", "v"] as const) {
    const x = p[key];
    if (x !== undefined) entries.push([key, bytes(h(x))]);
  }
  if (p.k !== undefined) entries.push(["k", int(p.k)]);
  if (p.children !== undefined) entries.push(["children", array(p.children.map(toValue))]);
  return map(entries);
}

/** `w·G`, compressed. */
const point = (w: bigint): Uint8Array => secp256k1.Point.BASE.multiply(w).toBytes(true);
const dlogForm = (pk: Uint8Array): Value => map([["type", text("dlog")], ["pk", bytes(pk)]]);
const tupleForm = (g: Uint8Array, hh: Uint8Array, u: Uint8Array, v: Uint8Array): Value =>
  map([["type", text("dhtuple")], ["g", bytes(g)], ["h", bytes(hh)], ["u", bytes(u)], ["v", bytes(v)]]);
const andForm = (cs: readonly Value[]): Value => map([["type", text("and")], ["children", array(cs)]]);
const orForm = (cs: readonly Value[]): Value => map([["type", text("or")], ["children", array(cs)]]);
const thresholdForm = (k: number, cs: readonly Value[]): Value => map([["type", text("threshold")], ["k", int(BigInt(k))], ["children", array(cs)]]);
const decoded = (v: Value): sigma.Proposition => expectOk(Proposition.fromValue(v), "a proposition");
const dlog = (w: bigint): Value => dlogForm(point(w));

/** A secret as the smallest big-endian bytes of its value: the prover reads a secret of any length. */
function secret(w: bigint): Uint8Array {
  const out: number[] = [];
  for (let v = w; v > 0n; v >>= 8n) out.unshift(Number(v & 0xffn));
  return Uint8Array.from(out.length === 0 ? [0] : out);
}

/** `n` as 32 big-endian bytes. */
const be32 = (n: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * (31 - i))) & 0xffn));
const beToBig = (b: Uint8Array): bigint => b.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
const concat = (...parts: readonly Uint8Array[]): Uint8Array => Uint8Array.from(parts.flatMap((p) => [...p]));

/** The proposition's proof from `secrets` under `seed`, which the verifier accepts for `message` and no other. */
function proved(p: sigma.Proposition, secrets: readonly Uint8Array[], message: Uint8Array, seed: Uint8Array, what = "a proof"): Uint8Array {
  const proof = expectOk(sigma.proveWithSeed(p, secrets, message, seed), what);
  expect(proof.length, `${what}: its length`).toBe(p.proofLength);
  expect(sigma.verify(p, proof, message), `${what}: the verifier accepts it`).toEqual({ ok: true, value: true });
  expect(sigma.verify(p, proof, concat(message, Uint8Array.of(0))), `${what}: for its message only`).toEqual({ ok: true, value: false });
  return proof;
}

const unsatisfied = { ok: false, error: { kind: "UnsatisfiedProposition" } };
const mismatch = (expected: HostType, position: number, element?: number): unknown => ({
  ok: false,
  error: { kind: "TypeMismatch", reason: element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element } },
});

// ------------------------------------------------------------------ the reference's proofs

/** The seed of a case of `sigma_dilf4s_v2.json`: its name, after a prefix. */
const vectorSeed = (name: string): Uint8Array => utf8(`dilf4s sigma vector: ${name}`);

/** The 20 cases whose proofs the reference made, each from the seed its name gives. */
const VALID = [
  "dlog",
  "dhtuple",
  "and of two",
  "and of one",
  "ring of two, the first signs",
  "ring of three, the middle signs",
  "ring of three, the last signs",
  "or of one",
  "2-of-3, the first two",
  "2-of-3, the outer two",
  "1-of-2 threshold",
  "2-of-2 threshold",
  "3-of-5",
  "and with or",
  "or with and",
  "or of a threshold and a key",
  "threshold over connectives and a DH tuple",
  "ZeroJoin half-mix, Bob spends",
  "ZeroJoin full-mix, Alice spends",
  "ZeroJoin full-mix, Bob spends",
] as const;

const TAMPERINGS: readonly SigmaKind[] = ["other-message", "flipped-response", "flipped-challenge", "trailing-byte", "truncated"];

/** A valid proof as a tampering of `kind` makes it (`tools/sigma-vectors`): the proof itself for another message. */
function tamperedAs(kind: SigmaKind, proof: Uint8Array): Uint8Array {
  const flipped = (at: number): Uint8Array => proof.map((b, i) => (i === at ? b ^ 1 : b));
  switch (kind) {
    case "other-message":
      return proof;
    case "flipped-response":
      return flipped(proof.length - 1);
    case "flipped-challenge":
      return flipped(0);
    case "trailing-byte":
      return concat(proof, Uint8Array.of(0));
    case "truncated":
      return proof.subarray(0, proof.length - 1);
    case "valid":
      return proof;
  }
}

describe("sigma_dilf4s_v2.json: every valid proof reproduced from its seed", { timeout: 120_000 }, () => {
  const vectors = loadVectors("sigma_dilf4s_v2.json", models.sigmaDilf4sVectors.SigmaDilf4sVectors);

  test("120 cases: the 20 valid ones proved again byte for byte, through both entry points; each tampered once in each of 5 ways", () => {
    expect(vectors.cases.length, "cases").toBe(120);
    const valid = new Map(vectors.cases.filter((c) => c.kind === "valid").map((c) => [c.name, c] as const));
    expect([...valid.keys()].sort(), "the valid cases, by name").toEqual([...VALID].sort());
    for (const [name, c] of valid) {
      const form = toValue(c.proposition);
      const secrets = c.secrets.map(h);
      const [message, expected] = [h(c.message), h(c.proof)];
      expect(hexOf(proved(decoded(form), secrets, message, vectorSeed(name), name)), name).toBe(hexOf(expected));
      expect(hexOf(expectOk(sigma.proveValueWithSeed(form, secrets, message, vectorSeed(name)), name)), `${name}: from the canonical form`).toBe(hexOf(expected));
    }
    const tampered = new Set<string>();
    for (const c of vectors.cases.filter((x) => x.kind !== "valid")) {
      const what = `${c.name} (${c.kind})`;
      const of = valid.get(c.name);
      expect(of, `${what}: its valid case`).toBeDefined();
      if (of === undefined) continue;
      expect([c.proposition, c.secrets], `${what}: the valid case's proposition and secrets`).toEqual([of.proposition, of.secrets]);
      expect(c.message === of.message, `${what}: its message is the valid case's but for other-message`).toBe(c.kind !== "other-message");
      if (c.kind === "other-message") expect(c.message, `${what}: the generator's other message`).toBe(`0x${hexOf(utf8("another message"))}`);
      expect(c.proof, `${what}: the valid proof, tampered as its kind says`).toBe(`0x${hexOf(tamperedAs(c.kind, h(of.proof)))}`);
      if (c.kind === "other-message") {
        const ours = proved(decoded(toValue(c.proposition)), c.secrets.map(h), h(c.message), vectorSeed(c.name), what);
        expect(hexOf(ours), `${what}: another message, another proof`).not.toBe(c.proof.slice(2));
      }
      const key = `${c.name}\u0000${c.kind}`;
      expect(tampered.has(key), `${what}: once`).toBe(false);
      tampered.add(key);
    }
    expect([...tampered].sort(), "each valid case tampered once in each way").toEqual(VALID.flatMap((n) => TAMPERINGS.map((k) => `${n}\u0000${k}`)).sort());
  });
});

// ------------------------------------------------------------------ sigma_refusals_v3.json

/** The rows whose proposition does not decode: the prover refuses each, holding the row's refusal whole. */
const REFUSED_PROPOSITIONS = [
  "not-an-object",
  "unknown-type",
  "missing-field",
  "extra-field",
  "pk-not-bytes",
  "identity-pk",
  "empty-and",
  "threshold-k-0",
  "threshold-k-over-n",
  "pk-32-bytes",
  "pk-prefix-05",
  "pk-x-equal-to-p",
  "pk-off-curve",
  "bad-proposition-and-short-proof",
  "bad-point-and-short-proof",
] as const;

/** The other rows hold `dlog(42·G)`, which the prover proves from 42; under the file's seed, `valid`'s proof is its row's. */
const PROVABLE = ["valid", "other-message", "short-proof", "long-proof", "empty-proof", "response-out-of-range"] as const;

describe("sigma_refusals_v3.json: the prover on every row", { timeout: 60_000 }, () => {
  test("21 rows: 15 refused as InvalidProposition holding the row's error, 6 proved", () => {
    const vectors = loadVectors("sigma_refusals_v3.json", models.sigmaRefusalVectors.SigmaRefusalVectors);
    expect(vectors.cases.length, "rows").toBe(21);
    const [refused, provable] = [new Set<string>(), new Set<string>()];
    for (const row of vectors.cases) {
      const form = expectOk(cbor.decode(h(row.proposition)), `${row.name}: canonical CBOR`);
      const message = h(row.message);
      const ours = sigma.proveValueWithSeed(form, [Uint8Array.of(42)], message, vectorSeed("refusals"));
      const outcome = row.outcome;
      if (typeof outcome !== "string" && (outcome.error.kind === "InvalidProposition" || outcome.error.kind === "InvalidPoint")) {
        expect(ours, row.name).toEqual({ ok: false, error: { kind: "InvalidProposition", error: outcome.error } });
        refused.add(row.name);
      } else {
        const proof = expectOk(ours, row.name);
        expect(sigma.verifyValue(form, proof, message), `${row.name}: the proof verifies`).toEqual({ ok: true, value: true });
        if (row.name === "valid") expect(hexOf(proof), "valid: the row's proof").toBe(row.proof);
        provable.add(row.name);
      }
    }
    expect([...refused].sort(), "the refused propositions").toEqual([...REFUSED_PROPOSITIONS].sort());
    expect([...provable].sort(), "the rows the prover proves").toEqual([...PROVABLE].sort());
  });
});

// ------------------------------------------------------------------ wide thresholds

describe("wide thresholds prove as the reference recorded", { timeout: 120_000 }, () => {
  const ws = Array.from({ length: 255 }, (_, i) => 1000n + BigInt(i));
  const keys = ws.map(dlog);
  const secrets = (from: number, to: number): Uint8Array[] => ws.slice(from, to).map(secret);
  const cases: readonly (readonly [string, () => Value, () => Uint8Array[], string])[] = [
    ["1-of-255", () => thresholdForm(1, keys), () => secrets(0, 1), "6e0efc7fbc2f53bf4edee173cf1b28f960ab61cf50c0fcb17329b1fb37e9cefd"],
    ["128-of-255", () => thresholdForm(128, keys), () => secrets(0, 128), "d3a70688e86ca8b9e6e5461d91400289c22a4fc9a52c3c641c661b1aeb2a3ccd"],
    ["255-of-255", () => thresholdForm(255, keys), () => secrets(0, 255), "542ccfc4708049be53ae4da7ba2b64109e1353abf4efc4dccd62c2e168fb7a17"],
    ["or(2-of-6, key 200), by the key", () => orForm([thresholdForm(2, keys.slice(0, 6)), dlog(1200n)]), () => secrets(200, 201), "d30f4f25f747c0ed5daa1b05d094992b1aecbc89211cd4d59911cdb743b40304"],
    ["2-of-6", () => thresholdForm(2, keys.slice(0, 6)), () => secrets(0, 2), "3fa4ef7e97f3fbdcf9b326cf29ceadccdd8783cbce81486392c32ccd3a8037e8"],
  ];

  it.each(cases)("%s", (name, form, known, digest) => {
    const proof = proved(decoded(form()), known(), utf8("bench"), new Uint8Array(32).fill(7), name);
    expect(hexOf(sha256(proof)), name).toBe(digest);
  });
});

// ------------------------------------------------------------------ GAP-40

describe("GAP-40: the v1 key's unframed input repeated a nonce; the v2 key does not", { timeout: 60_000 }, () => {
  test("two calls whose v1 key inputs are byte for byte the same draw different nonces", () => {
    const w = 42n;
    const pk = point(w);
    const p = decoded(dlogForm(pk));
    // the statement (section 7): the dlog leaf's transcript with an empty commitment
    const s = concat(Uint8Array.of(0x01, 0x00, 39, 0x10, 0x01, 0x08, 0xcd), pk, Uint8Array.of(0x73, 0x00, 0x00, 0x00));
    expect(s.length, "a dlog's statement").toBe(44);
    const t = new Uint8Array((32 - (s.length % 32)) % 32).fill(0x55);
    const x = concat(s, t);
    expect(x.length % 32, "S ‖ T is whole 32-byte secrets").toBe(0);
    const xs = Array.from({ length: x.length / 32 }, (_, i) => x.slice(32 * i, 32 * i + 32));
    for (const [i, xi] of xs.entries()) {
      const v = beToBig(xi);
      expect(v >= 1n && v < Q, `x_${String(i + 1)} is a usable secret`).toBe(true);
    }
    const seed = new Uint8Array(32).fill(9);
    const m2 = utf8("pay Mallory");
    const m1 = concat(t, s, m2);
    const v1 = utf8("dilf4s/sigma/prover/v1");
    const inputA = concat(v1, seed, be32(w), s, m1);
    const inputB = concat(v1, seed, be32(w), ...xs, s, m2);
    expect(hexOf(inputA), "the two calls' v1 key inputs are the same bytes").toBe(hexOf(inputB));

    const a = proved(p, [secret(w)], m1, seed, "call A");
    const b = proved(p, [secret(w), ...xs], m2, seed, "call B");
    // a single dlog's proof is e (24 bytes) ‖ z (32), and z = r + e·w mod q
    const nonce = (proof: Uint8Array): bigint => (((beToBig(proof.subarray(24)) - beToBig(proof.subarray(0, 24)) * w) % Q) + Q) % Q;
    expect(nonce(a) === nonce(b), "the two nonces").toBe(false);
  });
});

// ------------------------------------------------------------------ the prover's own behaviour

describe("the prover's own behaviour", { timeout: 120_000 }, () => {
  test("every connective shape proves, for its message only, at its exact length; another seed gives another proof", () => {
    const keys = [3n, 5n, 9n].map(dlog);
    const stranger = dlog(7n);
    const s = (ws: readonly bigint[]): Uint8Array[] => ws.map(secret);
    // ZeroJoin (sigma.md section 8): Alice's x, Bob's y, and (c1, c2) = (y·G, xy·G)
    const [x, y] = [11n, 13n];
    const [g, gx, c1, c2] = [point(1n), point(x), point(y), point(x * y)];
    const dhtX = tupleForm(g, c1, gx, c2);
    const more = [dlog(21n), dlog(22n)];
    const [k0, k1, k2] = keys as [Value, Value, Value];
    const cases: readonly (readonly [string, Value, Uint8Array[]])[] = [
      ["dlog", k0, s([3n])],
      ["and", andForm([k0, k1]), s([3n, 5n])],
      ["ring of three, signed by the second", orForm(keys), s([5n])],
      ["ring with a stranger, signed by the last", orForm([stranger, k2]), s([9n])],
      ["2-of-3 by the first and the last", thresholdForm(2, keys), s([3n, 9n])],
      ["3-of-4 nested in an and", andForm([k0, thresholdForm(3, [...keys, stranger])]), s([3n, 5n, 9n])],
      ["an or of thresholds", orForm([thresholdForm(1, [stranger]), thresholdForm(2, keys)]), s([3n, 5n])],
      ["ZeroJoin: Bob spends the half-mix", orForm([tupleForm(g, gx, c2, c1), tupleForm(g, gx, c1, c2)]), s([y])],
      ["ZeroJoin: Alice spends her full-mix output", orForm([dlogForm(c2), tupleForm(g, c1, gx, c2)]), s([x])],
      ["ZeroJoin: Bob spends his", orForm([dlogForm(c1), tupleForm(g, c2, gx, c1)]), s([y])],
      ["an and of a key and a DH tuple", andForm([k0, dhtX]), s([3n, x])],
      ["(A or B) and (C or D), signed by B and C", andForm([orForm([k0, k1]), orForm(more)]), s([5n, 21n])],
      ["an or of an and and a threshold, signed through the threshold", orForm([andForm([stranger, k0]), thresholdForm(2, keys)]), s([5n, 9n])],
      ["a 2-of-3 of keys in an and with a DH tuple", andForm([thresholdForm(2, keys), dhtX]), s([3n, 9n, x])],
    ];
    expect(cases.length).toBe(14);
    for (const [name, form, ws] of cases) {
      const p = decoded(form);
      const one = proved(p, ws, utf8("msg"), Uint8Array.of(1), name);
      expect(hexOf(proved(p, ws, utf8("msg"), Uint8Array.of(2), name)), `${name}: another seed`).not.toBe(hexOf(one));
    }
  });

  test("every k-of-n threshold and ring up to five keys proves from every satisfying set of secrets, and only those", () => {
    let [provedCount, refusedCount] = [0, 0];
    for (let n = 1; n <= 5; n++) {
      const ws = Array.from({ length: n }, (_, i) => 1_000_003n * BigInt(i + 1) + 1n);
      const keys = ws.map(dlog);
      for (let k = 1; k <= n; k++) {
        const p = decoded(thresholdForm(k, keys));
        for (let known = 0; known < 1 << n; known++) {
          const secrets = ws.filter((_, i) => (known & (1 << i)) !== 0).map(secret);
          const what = `${String(k)}-of-${String(n)} from ${known.toString(2)}`;
          if (secrets.length >= k) {
            proved(p, secrets, utf8("msg"), Uint8Array.of(known), what);
            provedCount += 1;
          } else {
            expect(sigma.proveWithSeed(p, secrets, utf8("msg"), Uint8Array.of(0)), what).toEqual(unsatisfied);
            refusedCount += 1;
          }
        }
      }
      const ring = decoded(orForm(keys));
      for (const w of ws) proved(ring, [secret(w)], utf8("msg"), Uint8Array.of(1), `a ring of ${String(n)} by ${String(w)}`);
    }
    // Σ_n Σ_k |{subsets of at least k}| and the rest of the 2^n subsets per k
    expect([provedCount, refusedCount]).toEqual([1 + 4 + 12 + 32 + 80, 1 + 4 + 12 + 32 + 80]);
  });

  test("the deepest proposition proves through each of its keys", () => {
    const level = (c: Value, i: number): Value => (i % 3 === 0 ? andForm([c]) : i % 3 === 1 ? orForm([c, dlog(5n)]) : thresholdForm(1, [dlog(7n), c]));
    let deepest = dlog(3n);
    for (let i = 1; i < sigma.MAX_DEPTH; i++) deepest = level(deepest, i);
    const p = decoded(deepest);
    expect(p.depth).toBe(64);
    for (const w of [3n, 5n, 7n]) proved(p, [secret(w)], utf8("msg"), Uint8Array.of(1), `through ${String(w)}`);
  });

  test("a secret is an integer of any length; one outside [1, q) witnesses nothing; every usable one enters the randomness, in order", () => {
    const p = decoded(dlog(42n));
    const m = utf8("m");
    const one = Uint8Array.of(1);
    const noScalars: readonly (readonly [string, Uint8Array])[] = [
      ["empty", new Uint8Array(0)],
      ["zero", Uint8Array.of(0)],
      ["40 zero bytes", new Uint8Array(40)],
      ["q", be32(Q)],
      ["q + 42 with a leading byte", concat(Uint8Array.of(1), be32(Q + 42n))],
      ["42 + q", be32(42n + Q)],
    ];
    for (const [name, s] of noScalars) expect(sigma.proveWithSeed(p, [s], m, one), name).toEqual(unsatisfied);
    expect(sigma.proveWithSeed(p, [secret(7n)], m, one), "another key's secret").toEqual(unsatisfied);
    expect(sigma.proveWithSeed(p, [], m, one), "no secret").toEqual(unsatisfied);
    const short = proved(p, [secret(42n)], m, one, "42 in one byte");
    const wide = new Uint8Array(40);
    wide[39] = 42;
    expect(hexOf(proved(p, [wide], m, one)), "42 in 40 bytes").toBe(hexOf(short));
    expect(hexOf(proved(p, [be32(42n)], m, one)), "42 in 32 bytes").toBe(hexOf(short));
    expect(hexOf(proved(p, [be32(Q), secret(42n)], m, one)), "q is left out").toBe(hexOf(short));
    const withOther = proved(p, [secret(7n), secret(42n)], m, one);
    expect(hexOf(withOther), "7 enters the randomness").not.toBe(hexOf(short));
    expect(hexOf(proved(p, [secret(42n), secret(7n)], m, one)), "in its order").not.toBe(hexOf(withOther));
  });

  test("many secrets are read in order wherever the witness stands; empty ones witness nothing", () => {
    const p = decoded(dlog(42n));
    const m = utf8("m");
    const one = Uint8Array.of(1);
    const others = Array.from({ length: 200 }, (_, i) => BigInt(i + 1)).filter((w) => w !== 42n);
    const last = proved(p, [...others.map(secret), secret(42n)], m, one, "the witness last of 200");
    expect(hexOf(last), "every usable secret enters the randomness").not.toBe(hexOf(proved(p, [secret(42n)], m, one)));
    expect(hexOf(proved(p, Array.from({ length: 150 }, () => secret(42n)), m, one)), "150 copies of 42: the count enters it").not.toBe(hexOf(proved(p, [secret(42n)], m, one)));
    expect(sigma.proveWithSeed(p, Array.from({ length: 1 << 16 }, () => new Uint8Array(0)), m, one), "65,536 empty secrets").toEqual(unsatisfied);
  });

  test("a DH tuple is proved only from its witness, and its proof holds for it alone", () => {
    const [w, hh] = [4242n, 99n];
    const [g, gh, gw, ghw] = [point(1n), point(hh), point(w), point(hh * w)];
    const proof = proved(decoded(tupleForm(g, gh, gw, ghw)), [secret(w)], utf8("msg"), Uint8Array.of(1), "the tuple");
    const other = point(5n);
    const notDh = tupleForm(g, gh, gw, point(hh * (w + 1n)));
    for (const [name, form] of [
      ["u and v swapped", tupleForm(g, gh, ghw, gw)],
      ["not a DH tuple", notDh],
      ["another base g", tupleForm(other, gh, gw, ghw)],
      ["another base h", tupleForm(g, other, gw, ghw)],
    ] as const) {
      expect(sigma.verify(decoded(form), proof, utf8("msg")), name).toEqual({ ok: true, value: false });
    }
    expect(sigma.proveWithSeed(decoded(notDh), [secret(w)], utf8("msg"), Uint8Array.of(1)), "a tuple that is not DH").toEqual(unsatisfied);
  });
});

// ------------------------------------------------------------------ prove and proveValue

/** A source of randomness that counts its calls and gives 0, 1, 2, ... across them. */
function counted(): { readonly random: (n: number) => Uint8Array; readonly asked: number[] } {
  const asked: number[] = [];
  let next = 0;
  return {
    asked,
    random: (n) => {
      asked.push(n);
      return Uint8Array.from({ length: n }, () => next++ & 0xff);
    },
  };
}

describe("the fixed-seed prover draws nothing from the platform's generator", { timeout: 60_000 }, () => {
  test("with crypto.getRandomValues failing after start-up, every shape proves as before, byte for byte", () => {
    const [g, hh] = [point(3n), point(5n)];
    const cases: readonly (readonly [string, Value, readonly Uint8Array[]])[] = [
      ["dlog", dlog(42n), [secret(42n)]],
      ["dhtuple", tupleForm(g, hh, point(3n * 11n), point(5n * 11n)), [secret(11n)]],
      ["2-of-3", thresholdForm(2, [dlog(1n), dlog(2n), dlog(3n)]), [secret(1n), secret(3n)]],
      ["or", orForm([dlog(7n), andForm([dlog(8n), dlog(9n)])]), [secret(8n), secret(9n)]],
    ];
    const seed = new Uint8Array(32).fill(4);
    const control = cases.map(([name, form, ws]) => hexOf(expectOk(sigma.proveValueWithSeed(form, ws, utf8(name), seed), name)));
    const failing = vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(() => {
      throw new Error("no randomness");
    });
    expect(() => secp256k1.Point.BASE.multiply(5n), "noble's blinded multiply needs it").toThrow("no randomness");
    failing.mockClear();
    const proofs = cases.map(([name, form, ws]) => {
      const fromForm = hexOf(expectOk(sigma.proveValueWithSeed(form, ws, utf8(name), seed), name));
      const fromDecoded = hexOf(expectOk(sigma.proveWithSeed(decoded(form), ws, utf8(name), seed), name));
      return [fromForm, fromDecoded];
    });
    const calls = failing.mock.calls.length;
    failing.mockRestore();
    expect(calls, "the generator never asked").toBe(0);
    expect(proofs, "the proofs as with the generator").toEqual(control.map((c) => [c, c]));
  });
});

describe("prove and proveValue draw their seed from the caller's source", { timeout: 60_000 }, () => {
  const form = dlog(42n);
  const p = decoded(form);
  const m = utf8("m");
  const seedOf = (from: number): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => from + i);

  test("the source is called once, with 32, and the proof is proveWithSeed's under what it gave", () => {
    const { random, asked } = counted();
    const proof = expectOk(sigma.prove(p, [secret(42n)], m, random), "prove");
    expect(asked, "one draw of 32").toEqual([32]);
    expect(sigma.SEED_LENGTH).toBe(32);
    expect(hexOf(proof), "the seed drawn").toBe(hexOf(proved(p, [secret(42n)], m, seedOf(0))));
    const again = expectOk(sigma.proveValue(form, [secret(42n)], m, random), "proveValue");
    expect(asked, "the next draw").toEqual([32, 32]);
    expect(hexOf(again), "the next seed").toBe(hexOf(proved(p, [secret(42n)], m, seedOf(32))));
  });

  test("a form that does not decode is refused whole, and nothing is drawn", () => {
    const { random, asked } = counted();
    const noKey = map([["type", text("dlog")]]);
    expect(sigma.proveValue(noKey, [secret(42n)], m, random)).toEqual({
      ok: false,
      error: { kind: "InvalidProposition", error: { kind: "InvalidProposition", reason: { kind: "Fields", proposition: "dlog", count: 1 } } },
    });
    expect(asked, "nothing drawn").toEqual([]);
  });

  test("secrets that do not satisfy the proposition are UnsatisfiedProposition", () => {
    const { random } = counted();
    expect(sigma.prove(p, [secret(7n)], m, random)).toEqual(unsatisfied);
    expect(sigma.proveValue(form, [], m, random)).toEqual(unsatisfied);
  });

  test("what the source gives that is not 32 bytes is a TypeMismatch of randomness at argument 3", () => {
    const gives = (x: unknown) => (): Uint8Array => bad(x);
    const notRandomness = mismatch("randomness", 3);
    for (const [name, x] of [
      ["null", null],
      ["a number array", Array.from({ length: 32 }, () => 1)],
      ["16-bit words", new Uint16Array(32)],
      ["text", "x".repeat(32)],
      ["31 bytes", new Uint8Array(31)],
      ["33 bytes", new Uint8Array(33)],
      ["no bytes", new Uint8Array(0)],
    ] as const) {
      expect(sigma.prove(p, [secret(42n)], m, gives(x)), `prove: ${name}`).toStrictEqual(notRandomness);
      expect(sigma.proveValue(form, [secret(42n)], m, gives(x)), `proveValue: ${name}`).toStrictEqual(notRandomness);
    }
  });

  test("what the source throws propagates, the same object", () => {
    const thrown = new Error("the generator failed");
    const failing = (): Uint8Array => {
      throw thrown;
    };
    for (const call of [() => sigma.prove(p, [secret(42n)], m, failing), () => sigma.proveValue(form, [secret(42n)], m, failing)]) {
      let caught: unknown = undefined;
      try {
        call();
      } catch (e) {
        caught = e;
      }
      expect(caught, "the source's own exception").toBe(thrown);
    }
  });

  test("the source runs after the message and secrets are copied: what it changes changes nothing proved", () => {
    const message = utf8("m");
    const key = secret(42n);
    const rewriting = (n: number): Uint8Array => {
      message.fill(0x21);
      key.fill(0x07);
      return new Uint8Array(n).fill(3);
    };
    const proof = expectOk(sigma.prove(p, [key], message, rewriting), "prove");
    expect(hexOf(proof), "the message and secret as given").toBe(hexOf(proved(p, [secret(42n)], utf8("m"), new Uint8Array(32).fill(3))));
  });
});

// ------------------------------------------------------------------ arguments of the wrong type

/** A Proxy of `target`, recording every trap that runs. */
function trapped<T extends object>(target: T): { readonly proxy: T; readonly traps: string[] } {
  const traps: string[] = [];
  const handler: ProxyHandler<T> = {};
  for (const name of ["get", "has", "ownKeys", "getOwnPropertyDescriptor", "getPrototypeOf"] as const) {
    Reflect.set(handler, name, (...args: unknown[]) => {
      traps.push(name);
      return Reflect.apply(Reflect.get(Reflect, name) as (...a: unknown[]) => unknown, undefined, args);
    });
  }
  return { proxy: new Proxy(target, handler), traps };
}

const revoked = (target: object): never => {
  const { proxy, revoke } = Proxy.revocable(target, {});
  revoke();
  return bad(proxy);
};

/** A Proxy of `target` that revokes itself as its first read returns. */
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

describe("the prover's arguments of the wrong type are a TypeMismatch, in argument order, before anything is read", { timeout: 60_000 }, () => {
  const form = dlog(42n);
  const p = decoded(form);
  const m = utf8("m");
  const seed = Uint8Array.of(1);
  const random = (n: number): Uint8Array => new Uint8Array(n);
  const secrets = [secret(42n)];
  type Call = (proposition: unknown, secrets: unknown, message: unknown, last: unknown) => unknown;
  const entries: readonly (readonly [string, Call, unknown, unknown, HostType, HostType])[] = [
    ["proveWithSeed", (a, b, c, d) => sigma.proveWithSeed(bad(a), bad(b), bad(c), bad(d)), p, seed, "sigmaProposition", "bytes"],
    ["proveValueWithSeed", (a, b, c, d) => sigma.proveValueWithSeed(bad(a), bad(b), bad(c), bad(d)), form, seed, "value", "bytes"],
    ["prove", (a, b, c, d) => sigma.prove(bad(a), bad(b), bad(c), bad(d)), p, random, "sigmaProposition", "randomness"],
    ["proveValue", (a, b, c, d) => sigma.proveValue(bad(a), bad(b), bad(c), bad(d)), form, random, "value", "randomness"],
  ];
  const notBytes = (): unknown[] => [null, undefined, 0, "", {}, { length: 0 }, [], new Uint16Array(4), Array.from(m)];

  it.each(entries)("%s: each argument in turn", (_, call, proposition, last, propositionType, lastType) => {
    const ok = (r: unknown): void => {
      expect((r as { ok: boolean }).ok, "the well-typed call proves").toBe(true);
    };
    ok(call(proposition, secrets, m, last));
    const fakes: unknown[] = [null, {}, p === proposition ? form : p, revoked({}), new Proxy(proposition as object, {})];
    for (const f of fakes) expect(call(f, secrets, m, last), "the proposition").toStrictEqual(mismatch(propositionType, 0));
    for (const x of [null, undefined, 0, "", {}, { length: 1, 0: secrets[0] }, m, revoked([])]) {
      expect(call(proposition, x, m, last), "the secrets").toStrictEqual(mismatch("array", 1));
    }
    // an array whose prototype is a revoked Proxy is no array even when empty, never read as no secrets
    const emptyOnRevoked: unknown[] = [];
    Object.setPrototypeOf(emptyOnRevoked, revoked({}));
    expect(call(proposition, emptyOnRevoked, m, last), "secrets on a revoked prototype").toStrictEqual(mismatch("array", 1));
    expect(call(proposition, emptyOnRevoked, null, last), "secrets on a revoked prototype, before the message").toStrictEqual(mismatch("array", 1));
    expect(call(proposition, [], m, last), "an ordinary empty array: refused for its own reason").toStrictEqual({ ok: false, error: { kind: "UnsatisfiedProposition" } });
    for (const x of notBytes()) {
      expect(call(proposition, [secret(42n), x], m, last), "a secret").toStrictEqual(mismatch("bytes", 1, 1));
      expect(call(proposition, secrets, x, last), "the message").toStrictEqual(mismatch("bytes", 2));
    }
    expect(call(proposition, revokingAfterFirstRead([secret(42n), secret(7n)]), m, last), "secrets revoked as they are read").toStrictEqual(mismatch("array", 1));
    const lasts: unknown[] = lastType === "bytes" ? notBytes() : [null, undefined, 0, "", {}, new Uint8Array(32), revoked(random)];
    for (const x of lasts) expect(call(proposition, secrets, m, x), "the last argument").toStrictEqual(mismatch(lastType, 3));
    // in argument order: the first argument not of its type is the one refused
    expect(call(null, null, null, null)).toStrictEqual(mismatch(propositionType, 0));
    expect(call(proposition, null, null, null)).toStrictEqual(mismatch("array", 1));
    expect(call(proposition, [null], null, null)).toStrictEqual(mismatch("bytes", 1, 0));
    expect(call(proposition, secrets, null, null)).toStrictEqual(mismatch("bytes", 2));
  });

  it.each(entries)("%s: a proposition of the wrong type is refused before the secrets are read", (_, call, _proposition, last, propositionType) => {
    const { proxy, traps } = trapped([secret(42n)]);
    expect(call(null, proxy, m, last)).toStrictEqual(mismatch(propositionType, 0));
    expect(traps, "no trap of the secrets ran").toEqual([]);
  });

  it.each(entries)("%s: the message's and last argument's types are checked before anything is copied, in argument order", (_, call, proposition, last, _p, lastType) => {
    /** Secrets whose items are getters, each counting its reads. */
    const counting = (items: readonly unknown[]): { readonly secrets: unknown[]; readonly reads: number[] } => {
      const reads = items.map(() => 0);
      const out: unknown[] = [];
      items.forEach((x, i) => {
        Object.defineProperty(out, i, {
          enumerable: true,
          get: () => {
            reads[i] = (reads[i] ?? 0) + 1;
            return x;
          },
        });
      });
      return { secrets: out, reads };
    };
    const notLast = lastType === "bytes" ? null : {};
    const wrongLast = counting([secret(42n), secret(7n)]);
    expect(call(proposition, wrongLast.secrets, m, notLast), "the last argument, once every secret is bytes").toStrictEqual(mismatch(lastType, 3));
    expect(wrongLast.reads, "each secret read once, by type").toEqual([1, 1]);
    const wrongMessage = counting([secret(42n), secret(7n)]);
    expect(call(proposition, wrongMessage.secrets, null, last), "the message, once every secret is bytes").toStrictEqual(mismatch("bytes", 2));
    expect(wrongMessage.reads, "each secret read once, by type").toEqual([1, 1]);
    expect(call(proposition, [secret(42n), 5], m, notLast), "a secret before the last argument").toStrictEqual(mismatch("bytes", 1, 1));
    expect(call(proposition, [secret(42n), 5], null, notLast), "a secret before the message").toStrictEqual(mismatch("bytes", 1, 1));
    const fine = counting([secret(42n), secret(7n)]);
    expect((call(proposition, fine.secrets, m, last) as { ok: boolean }).ok, "a well-typed call proves").toBe(true);
    expect(fine.reads, "each secret read once, as it is copied").toEqual([1, 1]);
  });

  test("a source that a secret's getter revokes is no source: refused, never called", () => {
    for (const [name, call] of [
      ["prove", (secrets: unknown, random: unknown) => sigma.prove(p, bad(secrets), m, bad(random))],
      ["proveValue", (secrets: unknown, random: unknown) => sigma.proveValue(form, bad(secrets), m, bad(random))],
    ] as const) {
      let called = 0;
      const { proxy, revoke } = Proxy.revocable((n: number): Uint8Array => {
        called += 1;
        return new Uint8Array(n);
      }, {});
      const secrets: unknown[] = [];
      Object.defineProperty(secrets, 0, {
        enumerable: true,
        get: () => {
          revoke();
          return secret(42n);
        },
      });
      expect(call(secrets, proxy), name).toStrictEqual(mismatch("randomness", 3));
      expect(called, `${name}: the source never called`).toBe(0);
    }
  });

  test("a form over the weight bound is refused from its cached weight, after every argument's type and before anything is copied", () => {
    // a dlog weighs 15 plus its key's length
    const heavy = map([["type", text("dlog")], ["pk", bytes(new Uint8Array(Number(sigma.MAX_WEIGHT) - 14).fill(2))]]);
    expect(heavy.weight, "one over the bound").toBe(sigma.MAX_WEIGHT + 1n);
    const overweight = { ok: false, error: { kind: "InvalidProposition", error: { kind: "InvalidProposition", reason: { kind: "Weight", max: Number(sigma.MAX_WEIGHT) } } } };
    let drawn = 0;
    const source = (n: number): Uint8Array => {
      drawn += 1;
      return new Uint8Array(n);
    };
    expect(sigma.proveValueWithSeed(heavy, [], m, seed), "with a seed").toStrictEqual(overweight);
    expect(sigma.proveValue(heavy, [secret(42n)], m, source), "with a source").toStrictEqual(overweight);
    expect(drawn, "nothing drawn").toBe(0);
    // the types still first, in argument order
    expect(sigma.proveValueWithSeed(heavy, bad([secret(42n), 5]), m, seed), "a secret").toStrictEqual(mismatch("bytes", 1, 1));
    expect(sigma.proveValueWithSeed(heavy, [], bad(null), seed), "the message").toStrictEqual(mismatch("bytes", 2));
    expect(sigma.proveValueWithSeed(heavy, [], m, bad(null)), "the seed").toStrictEqual(mismatch("bytes", 3));
    expect(sigma.proveValue(heavy, [], m, bad(null)), "the source").toStrictEqual(mismatch("randomness", 3));
    // a source a secret's getter revokes is refused as no source, not as the weight
    const { proxy, revoke } = Proxy.revocable(source, {});
    const revoking: unknown[] = [];
    Object.defineProperty(revoking, 0, {
      enumerable: true,
      get: () => {
        revoke();
        return secret(42n);
      },
    });
    expect(sigma.proveValue(heavy, bad(revoking), m, proxy), "revoked by a getter").toStrictEqual(mismatch("randomness", 3));
    expect(drawn, "still nothing drawn").toBe(0);
  });

  test("the types first: a form that does not decode, with secrets that are not an array, is the secrets' refusal", () => {
    const noKey = map([["type", text("dlog")]]);
    expect(sigma.proveValueWithSeed(noKey, bad(null), m, seed)).toStrictEqual(mismatch("array", 1));
    expect(sigma.proveValueWithSeed(noKey, secrets, m, bad(null))).toStrictEqual(mismatch("bytes", 3));
    expect(sigma.proveValue(noKey, secrets, m, bad(null))).toStrictEqual(mismatch("randomness", 3));
    expect(expectErr(sigma.proveValueWithSeed(noKey, secrets, m, seed), "the form").kind).toBe("InvalidProposition");
  });

  test("a later secret's getter cannot change an earlier one: each is copied as it is read", () => {
    const first = secret(42n);
    const given: unknown[] = [first];
    Object.defineProperty(given, 1, {
      get: () => {
        first.fill(0x07);
        return secret(7n);
      },
    });
    const ours = expectOk(sigma.proveWithSeed(p, bad(given), m, seed), "the secrets as read");
    expect(hexOf(ours)).toBe(hexOf(proved(p, [secret(42n), secret(7n)], m, seed)));
  });

  test("refusals are typed: the prover's kinds as the schema names them", () => {
    const refusal: SigmaProverRefusal = expectErr(sigma.proveWithSeed(p, [], m, seed), "unsatisfied");
    const kinds: Record<SigmaProverError["kind"], true> = {
      InvalidProposition: true,
      InvalidChildren: true,
      UnsatisfiedProposition: true,
      InvalidChallengeLength: true,
      MissingWitness: true,
      ExpectedRealNode: true,
      UnexpectedRealChild: true,
      InvalidRealChildCount: true,
    };
    expect(Object.keys(kinds).length).toBe(8);
    expect(refusal).toEqual({ kind: "UnsatisfiedProposition" });
  });
});
