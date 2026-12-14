/**
 * The versioned trie (docs/specs/versioned-trie.md): state keys and namespaces, version keys, the top trie that binds a
 * head to one root, every check of Scala's `VersionedTrieVerifier`, proof / delta / snapshot-chunk decoding, the
 * chunk-by-chunk snapshot reader against a trusted head, and a replica that follows deltas.
 *
 * Every exported function and method checks its arguments once before it reads them: an argument of the wrong type is
 * core's `TypeMismatch` (check.ts). A plain object a caller passes (a head, a proof, a delta, a chunk, a snapshot) has
 * each field read once into a frozen copy this module owns, its bytes copied from their own memory; past that check
 * the verifiers work on owned data only. A version key the caller supplies is the caller's code: what it returns is
 * checked before it is used.
 */
import { BytesValue, cbor, codec, decodeUtf8, err, isValue, MapValue, models, ok, Preview, utf8Length, type HashAlgorithm, type HostType, type Result, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { argumentType, isArrayLength, isReadableArray, isRevokedProxy, keepGiven, mint, misused, ownCopy, readGuarded, receiverType, REVOKED, toHexOf, valueType } from "@kd5ujc/dilf4s-core/internal";

import { ascii, bytesEqual, compareBytes, concatBytes, copyBytes, fromAscii, isAscii } from "./bytes.js";
import { invalidLength } from "./causes.js";
import { algorithmArg, foldIterable, isMeasuredBytes, isObject, isSized, measured, Oversized, readArray, readArrayItems, readPair, valueArg, type Measured } from "./check.js";
import { bitsOf, decodeInput } from "./input.js";
import * as trie from "./trie.js";
import { TRIE } from "./trie-internal.js";
import { provideReaderShares } from "./versioned-internal.js";
import { TrieMap } from "./trie-map.js";

/**
 * The token this module's constructors take, private to it (no other module, shipped file or not, can reach it): a
 * constructor is private to TypeScript alone, so JavaScript can call one (`new`, `Reflect.construct`); without the
 * token it reads nothing it is given and stamps no brand (core's `mint`), so no check here accepts what it builds.
 */
const TOKEN: unique symbol = Symbol("dilf4s-proofs: versioned");
type Token = typeof TOKEN;

/**
 * Why a state key or namespace was refused, in the order of docs/specs/versioned-trie.md section 2: generated from
 * `shared/schemas/codec-errors.cddl` (`models.codecErrors`), with the reference's and the Rust SDK's kinds and fields.
 */
export type StateKeyError = models.codecErrors.StateKeyError;

/**
 * Typed failures of the versioned trie. The generated family comes from `shared/schemas/proofs-errors.cddl`
 * (`models.proofsErrors`). Native snapshot budget refusals extend its `TooLarge` case. Versions appear as their version
 * keys' full lowercase hex. The store-only kinds (`Empty`, `VersionConflict`, `CommitRewrite`, `NotRetained`, `Store`)
 * do not arise in this SDK.
 */
export type VersionedTrieError = models.proofsErrors.VersionedTrieError | SnapshotBudgetExceeded | CallerKeyRefused;

/** Which recomputed root a `RootMismatch` names. */
type Component = models.proofsErrors.VtRootComponent;

/** A versioned-trie refusal, or an argument of the wrong type: what the exported functions here may refuse with. */
export type VersionedRefusal = VersionedTrieError | TypeMismatch;

/** The budget is checked before the profile, head or snapshot is read. */
export interface InvalidSnapshotBudget {
  readonly kind: "InvalidSnapshotBudget";
  readonly field: "budget" | SnapshotResource;
}

/** Refusals when starting a snapshot reader or restoring a whole snapshot. */
export type SnapshotReadRefusal = VersionedRefusal | InvalidSnapshotBudget;

type R<T> = Result<T, VersionedTrieError>;
/** The result of a function a caller reaches: its refusals, or a `TypeMismatch`. */
type C<T> = Result<T, VersionedRefusal>;

type MalformedReason = models.proofsErrors.VtMalformedReason;
type SnapshotRefusal = models.proofsErrors.VtSnapshotRefusal;

const malformed = (reason: MalformedReason): R<never> => err({ kind: "Malformed", reason });
const notCovered = (query: models.proofsErrors.VtProofQuery): R<never> => err({ kind: "NotCovered", query });
const viaTrie = <T>(r: Result<T, trie.TrieError>): R<T> => (r.ok ? r : err({ kind: "Trie", error: r.error }));
/** {@link viaTrie} of the trie's value hash, whose `TypeMismatch` (of a value its caller already checked) is passed on as it is. */
const viaTrieHash = <T>(r: Result<T, trie.TrieError | TypeMismatch>): C<T> => {
  if (r.ok) return r;
  return r.error.kind === "TypeMismatch" ? err(r.error) : err({ kind: "Trie", error: r.error });
};

/**
 * A version key's refusal of the version it was given (its own argument 0: `ArgumentType` at position 0) as the
 * refusal `as` of the caller's argument that held the version, given what the key expected, the refusal a caller's key
 * gave kept beside it as it was beside the key's (core's `keepGiven`: `codec.givenRefusal` finds it); the key's other
 * refusals (a caller's key's result not of its type, a function of it revoked) as they are, as is every refusal
 * without `as`.
 */
function asArgument<T>(r: C<T>, as: AsArgument | undefined): C<T> {
  if (r.ok || as === undefined || r.error.kind !== "TypeMismatch") return r;
  const reason = r.error.reason;
  return reason.kind === "ArgumentType" && reason.position === 0 ? err(keepGiven(r.error, as(reason.expected, reason.element))) : r;
}

/**
 * The caller's argument that held a version, as {@link asArgument} names it: given what the key expected, and the
 * element of the version the key refused, when it named one. A version that is the caller's argument itself keeps that
 * element; one inside a domain object, or an item of a list of claims, is named by the object or by the claim's index.
 */
type AsArgument = (expected: HostType, element?: number) => TypeMismatch;

/** A record or model that does not decode or encode: `Malformed`, holding the codec's refusal as the wire holds it. */
const valueRefusal = (e: codec.ModelError): R<never> => malformed({ kind: "Value", cause: codec.refusalOfModel(e) });
/** A digest of `actual` bytes where the hashing's are `h.size`, refused as `subject`. */
const invalidDigest = (h: trie.TrieHashing, subject: models.proofsErrors.VtDigestSubject, actual: number): R<never> =>
  malformed({ kind: "InvalidDigest", subject, error: invalidLength(h.algorithm, h.size, actual) });
/** A snapshot that breaks a rule of section 7. */
const snapshotRefusal = (refusal: SnapshotRefusal): VersionedTrieError => ({ kind: "Malformed", reason: { kind: "Snapshot", refusal } });
// a claimed root of the wrong width (a delta's) is named by its width, never hex-encoded whole (conformance.md section 8)
const mismatch = (component: Component, expected: Measured, computed: Uint8Array): R<never> =>
  err({ kind: "RootMismatch", component, expected: trustedRootOf(expected, computed.length), computed: toHexOf(computed) });

/**
 * A version key as a refusal names it: its full lowercase hex, never truncated. Every key reaching a refusal is checked
 * at its version key's width, at most `trie.MAX_FIXED_BYTES` (1024), so the text is at most 2048 characters
 * (versioned-trie.md section 2).
 */
const versionHex = (key: Uint8Array): models.proofsErrors.VersionKeyHex => toHexOf(key);

/** A root as a refusal names it: its hex at the digest's width, otherwise its width (an oversized one's, uncopied). */
const trustedRootOf = (root: Measured, width: number): models.proofsErrors.TrustedRoot => (isSized(root, width) ? { kind: "Digest", hex: toHexOf(root) } : { kind: "Width", bytes: root.length });

/**
 * A caller's trusted root narrowed to a digest of the hashing's size, or `Malformed` naming it by its length (an
 * oversized one's, uncopied, so it is never hex-encoded whole): refused before the proof is read, decoded or hashed
 * (cheap checks first, conformance.md sections 5 and 8).
 */
const trustedRoot = (root: Measured, h: trie.TrieHashing): R<Uint8Array> => (isSized(root, h.size) ? ok(root) : invalidDigest(h, "root", root.length));

// ------------------------------------------------------------------ keys (section 2)

export const MAX_SEGMENT_LENGTH = models.limits.STATE_KEY_MAX_SEGMENT_LENGTH;
export const MAX_SEGMENTS = models.limits.STATE_KEY_MAX_SEGMENTS;
export const MAX_KEY_LENGTH = models.limits.STATE_KEY_MAX_LENGTH;

/** Whether `x`, which holds no `/`, is a segment: the state-key pattern reads it, once, as `[a-z0-9][a-z0-9._-]*`. */
const isSegment = (x: string): boolean => codec.matches("[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*", x);

const KEY = mint();
const NAMESPACE = mint();
const PROFILE = mint();
const STATE = mint();
const READER = mint();
const REPLICA = mint();

let isKey!: (x: unknown) => x is StateKey;
let createKey!: (s: string) => StateKey;

/** `x`, the argument at `position`, if it is a {@link StateKey} made by `StateKey.parse` or `fromBytes` (a private-brand check). */
const keyArg = (x: unknown, position: number): Result<StateKey, TypeMismatch> => (isKey(x) ? ok(x) : err(argumentType("stateKey", position)));

/** A state key: `segment *("/" segment)`, each segment `[a-z0-9][a-z0-9._-]*`, within the length limits. */
export class StateKey {
  private constructor(
    token: Token,
    readonly value: string,
  ) {
    // without the token none of the caller's arguments is kept: every field is a fixed default
    if (token !== TOKEN) this.value = "";
    if (token === TOKEN) KEY.stamp(this);
    Object.freeze(this);
  }

  static {
    isKey = (x): x is StateKey => KEY.has(x);
    createKey = (s) => new StateKey(TOKEN, s);
  }

  /**
   * Refusals come in the order of versioned-trie.md section 2: empty; over `MAX_KEY_LENGTH` UTF-8 bytes; over
   * `MAX_SEGMENTS` segments; then each segment in order, its grammar before its length. The length is measured before
   * the text is split, and only within `MAX_KEY_LENGTH` code units (a UTF-8 length is never shorter), so a refusal costs
   * O(MAX_KEY_LENGTH) whatever the input; it names a segment by its position, never its text. What is not a string
   * (from a JavaScript caller, or a cast) is a `TypeMismatch`, never converted.
   */
  static parse(s: string): Result<StateKey, StateKeyError | TypeMismatch> {
    return typeof (s as unknown) === "string" ? parseKey(s) : err(argumentType("text", 0));
  }

  /**
   * The key of trie-key bytes (UTF-8). Bytes longer than `MAX_KEY_LENGTH` are refused by their length, before they are
   * read; then bytes that are not well-formed UTF-8; then {@link StateKey.parse}. What is not a `Uint8Array` is a
   * `TypeMismatch`; the bytes are measured through a plain view of their own memory, their own `length` not believed,
   * and copied once.
   */
  static fromBytes(bytes: Uint8Array): Result<StateKey, StateKeyError | TypeMismatch> {
    // within the key's bound: longer bytes are refused by their length, uncopied
    const b = ownCopy(bytes, MAX_KEY_LENGTH);
    if (b === undefined) return err(argumentType("bytes", 0));
    return typeof b === "number" ? err({ kind: "TooLong", limit: MAX_KEY_LENGTH }) : keyFromBytes(b);
  }

  /** The trie key: the UTF-8 (here ASCII) bytes. */
  bytes(): Uint8Array {
    return ascii(this.value);
  }

  /** The key as a diagnostic names it (docs/specs/conformance.md section 8). */
  preview(): Preview {
    return Preview.of(this.value);
  }

  toString(): string {
    return this.value;
  }
}
Object.freeze(StateKey);
Object.freeze(StateKey.prototype);

/** {@link StateKey.parse} of a string. */
function parseKey(s: string): Result<StateKey, StateKeyError> {
  if (s.length === 0) return err({ kind: "Empty" });
  // refused by its length alone: a preview would measure the whole text
  if (s.length > MAX_KEY_LENGTH) return err({ kind: "TooLong", limit: MAX_KEY_LENGTH });
  const utf8 = utf8Length(s);
  if (!utf8.ok || utf8.value > MAX_KEY_LENGTH) return err({ kind: "TooLong", limit: MAX_KEY_LENGTH });
  const segments = s.split("/");
  if (segments.length > MAX_SEGMENTS) return err({ kind: "TooManySegments", key: Preview.of(s), limit: MAX_SEGMENTS });
  // the grammar is ASCII, so a segment that passes it has as many characters as bytes
  const at = segments.findIndex((x) => !isSegment(x) || x.length > MAX_SEGMENT_LENGTH);
  if (at < 0) return ok(createKey(s));
  return isSegment(segments[at] ?? "")
    ? err({ kind: "SegmentTooLong", key: Preview.of(s), segment: at, limit: MAX_SEGMENT_LENGTH })
    : err({ kind: "InvalidSegment", key: Preview.of(s), segment: at });
}

/** {@link StateKey.fromBytes} of plain bytes. */
function keyFromBytes(bytes: Uint8Array): Result<StateKey, StateKeyError> {
  if (bytes.length > MAX_KEY_LENGTH) return err({ kind: "TooLong", limit: MAX_KEY_LENGTH });
  if (isAscii(bytes)) return parseKey(fromAscii(bytes));
  const text = decodeUtf8(bytes);
  return text === undefined ? err({ kind: "NotUtf8" }) : parseKey(text);
}

let isNamespace!: (x: unknown) => x is StateNamespace;

/** A namespace `ns`, naming the keys below `ns/`; its prefix is `utf8(ns + "/")`. */
export class StateNamespace {
  private constructor(
    token: Token,
    readonly value: string,
  ) {
    // without the token none of the caller's arguments is kept: every field is a fixed default
    if (token !== TOKEN) this.value = "";
    if (token === TOKEN) NAMESPACE.stamp(this);
    Object.freeze(this);
  }

  static {
    isNamespace = (x): x is StateNamespace => NAMESPACE.has(x);
  }

  static readonly MAX_LENGTH = models.limits.STATE_NAMESPACE_MAX_LENGTH;

  /** A namespace: a state key leaving room for one more segment (`NamespaceFull`); what is not a string is a `TypeMismatch`. */
  static parse(s: string): Result<StateNamespace, StateKeyError | TypeMismatch> {
    if (typeof (s as unknown) !== "string") return err(argumentType("text", 0));
    const k = parseKey(s);
    if (!k.ok) return k;
    const slashes = s.split("/").length - 1;
    return s.length <= StateNamespace.MAX_LENGTH && slashes < MAX_SEGMENTS - 1 ? ok(new StateNamespace(TOKEN, s)) : err({ kind: "NamespaceFull", namespace: Preview.of(s) });
  }

  prefix(): Uint8Array {
    return ascii(`${this.value}/`);
  }

  /** The namespace as a diagnostic names it (docs/specs/conformance.md section 8). */
  preview(): Preview {
    return Preview.of(this.value);
  }

  /** Whether `key` lies below this namespace; what is not a `StateKey` is a `TypeMismatch`. */
  contains(key: StateKey): Result<boolean, TypeMismatch> {
    if (!isNamespace(this)) return err(receiverType("stateNamespace"));
    const k = keyArg(key, 0);
    return k.ok ? ok(k.value.value.startsWith(`${this.value}/`)) : k;
  }

  toString(): string {
    return this.value;
  }
}
Object.freeze(StateNamespace);
Object.freeze(StateNamespace.prototype);

// ------------------------------------------------------------------ version keys

/**
 * How a version becomes a history-trie key: a fixed `width` and an unsigned big-endian encoding, so that comparing
 * versions and comparing their keys as unsigned bytes always agree. `width` is part of what a verifier trusts. A
 * version key may be the caller's own; this module checks what it gives (a `Result`, and bytes of `width`) before using
 * it, as a `TypeMismatch` otherwise.
 */
export interface VersionKey<V> {
  readonly width: number;
  /** The version's key: exactly `width` bytes; a version of the wrong type is a `TypeMismatch`. */
  encode(version: V): C<Uint8Array>;
  /** The version of a key; bytes that are not a `Uint8Array` are a `TypeMismatch`. */
  decode(bytes: Uint8Array): C<V>;
}

type VersionRefusal = models.proofsErrors.VersionRefusal;
const invalidVersion = (reason: VersionRefusal): Result<never, VersionedTrieError> => err({ kind: "InvalidVersion", reason });

/**
 * The refusals this module's own version keys create, each frozen, by its identity: a caller's key that delegates to one
 * of this module's and returns its refusal has that exact object handed on ({@link keyResult}). An object the caller
 * built is never handed on, whatever it holds.
 */
const KEY_REFUSALS = new WeakMap<object, VersionedRefusal>();

/**
 * A version-of-the-wrong-type refusal of this module's version keys: an object of their own, never one shared with the
 * package's argument checks (core's `argumentType`), frozen and recorded as theirs once, when this module loads, so what a
 * caller's key hands on is classified by identity alone, whatever was called before.
 */
function keyMismatch(expected: HostType): TypeMismatch {
  // the key's own argument 0, the version: a caller's call names its own argument where it passed one (asArgument)
  const m = argumentType(expected, 0);
  KEY_REFUSALS.set(m, m);
  return m;
}

/** What this module's keys refuse a version of the wrong type by: a `bigint` for the Long keys, bytes otherwise. */
const KEY_NOT_A_BIGINT = keyMismatch("integer");
const KEY_NOT_BYTES = keyMismatch("bytes");

/** A refusal of one of this module's version keys: frozen, and recorded as the module's own. */
function keyRefusal(reason: VersionRefusal): Result<never, VersionedTrieError> {
  const error: VersionedTrieError = { kind: "InvalidVersion", reason };
  Object.freeze(reason);
  Object.freeze(error);
  KEY_REFUSALS.set(error, error);
  return err(error);
}

/** A key of `actual` bytes where the version key's are `width`. */
const encodedWidth = (width: number, actual: number): Result<never, VersionedTrieError> => keyRefusal({ kind: "EncodedWidth", expected: width, actual: BigInt(actual) });

/** The version keys this module made: their results need no check. */
const OWN_KEYS = new WeakSet();
/** This module's `VersionKey.bytes` keys, with their widths: their versions are bytes the module copies ({@link ownVersion}). */
const BYTE_KEYS = new WeakMap<object, number>();

function bigEndian(width: number, max: bigint): VersionKey<bigint> {
  const key: VersionKey<bigint> = Object.freeze({
    width,
    encode: (v: bigint): C<Uint8Array> => {
      if (typeof (v as unknown) !== "bigint") return err(KEY_NOT_A_BIGINT);
      if (v < 0n || v > max) return keyRefusal({ kind: "ValueRange", negative: v < 0n, bits: bitsOf(v < 0n ? -v : v), maximum: max });
      const out = new Uint8Array(width);
      let x = v;
      for (let i = width - 1; i >= 0; i--) {
        out[i] = Number(x & 0xffn);
        x >>= 8n;
      }
      return ok(out);
    },
    decode: (bytes: Uint8Array): C<bigint> => {
      // within the key's width: longer bytes are refused by their length, uncopied
      const b = ownCopy(bytes, width);
      if (b === undefined) return err(KEY_NOT_BYTES);
      const got = typeof b === "number" ? b : b.length;
      if (typeof b === "number" || got !== width) return encodedWidth(width, got);
      let v = 0n;
      for (const x of b) v = (v << 8n) | BigInt(x);
      return v <= max ? ok(v) : keyRefusal({ kind: "EncodedRange", bits: bitsOf(v), maximum: max });
    },
  });
  OWN_KEYS.add(key);
  return key;
}

export const VersionKey = Object.freeze({
  /**
   * Scala's `VersionKey.unsignedLong`: a non-negative 64-bit signed integer as `width` (1..8) bytes. At width 8 the
   * largest version is `2^63 - 1`, as for a JVM `Long`. A width that is not a number is a `TypeMismatch`.
   */
  unsignedLong(width: number): C<VersionKey<bigint>> {
    if (typeof (width as unknown) !== "number") return err(argumentType("number", 0));
    if (!Number.isInteger(width) || width < 1 || width > 8) return invalidVersion({ kind: "Width", format: "unsignedLong", maximum: 8 });
    return ok(bigEndian(width, width === 8 ? 2n ** 63n - 1n : 2n ** BigInt(8 * width) - 1n));
  },

  /** The default, Scala's `VersionKey.long`: 8 bytes, `0..2^63 - 1` (the JLVM's `int_to_bytes [v, 8]`). */
  long: bigEndian(8, 2n ** 63n - 1n),

  /**
   * A version that is its own key: `width` bytes (1 to `trie.MAX_FIXED_BYTES`), in unsigned byte order; Scala's
   * `VersionKey.bytes` and the Rust SDK's `BytesKey`. A width that is not a number is a `TypeMismatch`; a version that
   * is not bytes is one too, and bytes of another length are `InvalidVersion`, refused by their length, uncopied.
   */
  bytes(width: number): C<VersionKey<Uint8Array>> {
    if (typeof (width as unknown) !== "number") return err(argumentType("number", 0));
    if (!Number.isInteger(width) || width < 1 || width > trie.MAX_FIXED_BYTES) return invalidVersion({ kind: "Width", format: "bytes", maximum: trie.MAX_FIXED_BYTES });
    return ok(bytesKey(width));
  },
} as const);

/** {@link VersionKey.bytes}: encoding and decoding alike copy bytes of exactly `width`. */
function bytesKey(width: number): VersionKey<Uint8Array> {
  const own = (bytes: Uint8Array): C<Uint8Array> => {
    // a version read in longer than the width is kept as its length alone (ownVersion), refused here as the bytes were
    const b = Oversized.is(bytes) ? bytes.length : ownCopy(bytes, width);
    if (b === undefined) return err(KEY_NOT_BYTES);
    const got = typeof b === "number" ? b : b.length;
    return typeof b === "number" || got !== width ? encodedWidth(width, got) : ok(b);
  };
  const key: VersionKey<Uint8Array> = Object.freeze({ width, encode: own, decode: own });
  OWN_KEYS.add(key);
  BYTE_KEYS.set(key, width);
  return key;
}

/**
 * A caller's version key result, checked: a `Result` of its type. What is not one is no result of the type the key's
 * function must give (`ValueType` `callerResult`). A refusal one of this module's own keys made is handed on by its
 * identity; any other error is the key's own, `InvalidVersion{CallerKey}` holding it as its cause, unread.
 */
function keyResult<T>(r: unknown, value: (v: unknown) => T | undefined): C<T> {
  const bad = valueType("callerResult");
  if (!isObject(r)) return err(bad);
  const isOk: unknown = readGuarded(r, "ok");
  // every read after the first guarded: a getter run by an earlier one may have revoked what is read next, and a
  // REVOKED value or error is refused, never kept
  if (isOk === true) {
    const read: unknown = readGuarded(r, "value");
    const v = read === REVOKED ? undefined : value(read);
    return v === undefined ? err(bad) : ok(v);
  }
  if (isOk !== false) return err(bad);
  // a refusal one of this module's own keys created (a caller's key delegating to it) is handed on as it is: that exact
  // frozen object, found by its identity, so no property of it is read. Any other error is the key's own (CallerKey),
  // kept as the cause exactly as given: none of its properties is read, so none of its code runs
  const e: unknown = readGuarded(r, "error");
  if (e === REVOKED) return err(bad);
  const own = isObject(e) ? KEY_REFUSALS.get(e) : undefined;
  if (own !== undefined) return err(own);
  const refused: CallerKeyRefused = { kind: "InvalidVersion", reason: { kind: "CallerKey" }, cause: e };
  return err(refused);
}

/**
 * A caller's version key, checked once (an object whose `width` is an integer from 1 to `trie.MAX_FIXED_BYTES`, the
 * widest the history trie keys, and whose
 * `encode` and `decode` are functions, each read once), as a frozen key whose every result is checked: an encoding
 * must be bytes of `width` (copied), a decoding any value. This module's own keys are used as they are.
 */
function versionKeyArg<V>(x: unknown, position: number): Result<VersionKey<V>, TypeMismatch> {
  if (isObject(x) && OWN_KEYS.has(x)) return ok(x as VersionKey<V>);
  const bad = argumentType("versionKey", position);
  // a function of the key revoked since it was checked: the key, a hand-made encoder and decoder, misused
  const revoked = misused("revokedFunction");
  if (!isObject(x)) return err(bad);
  const width: unknown = readGuarded(x, "width");
  const encode: unknown = readGuarded(x, "encode");
  const decode: unknown = readGuarded(x, "decode");
  if (typeof width !== "number" || !Number.isInteger(width) || width < 1 || width > trie.MAX_FIXED_BYTES) return err(bad);
  if (typeof encode !== "function" || typeof decode !== "function" || isRevokedProxy(encode) || isRevokedProxy(decode)) return err(bad);
  return ok(
    Object.freeze({
      width,
      encode: (v: V): C<Uint8Array> =>
        // checked again at each call: caller code may have revoked a Proxy of the function since
        isRevokedProxy(encode)
          ? err(revoked)
          : keyResult(Reflect.apply(encode, x, [v]), (b) => {
              // measured before it is copied: an encoding of another width is refused, never copied whole
              const own = ownCopy(b, width);
              return typeof own !== "number" && own?.length === width ? own : undefined;
            }),
      decode: (b: Uint8Array): C<V> => {
        // exposed as the profile's versionKey: its input is a caller's too, so it passes core's boundary within the
        // key's width (owned, measured by its internal length) before the caller's decoder sees a copy of its own
        const own = ownCopy(b, width);
        if (own === undefined) return err(argumentType("bytes", 0));
        const got = typeof own === "number" ? own : own.length;
        if (typeof own === "number" || got !== width) return encodedWidth(width, got);
        return isRevokedProxy(decode) ? err(revoked) : keyResult(Reflect.apply(decode, x, [own]), (v) => v as V);
      },
    }),
  );
}

// ------------------------------------------------------------------ the model

/** What one root commits to: the head version, the state root at it, and the history root. */
export interface Head<V> {
  readonly version: V;
  readonly stateRoot: Uint8Array;
  readonly historyRoot: Uint8Array;
}

/** A version asked about, with its state root if it was committed. */
export interface At<V> {
  readonly version: V;
  readonly stateRoot?: Uint8Array;
}

/** A decoded proof (section 5): the head, the whole top trie, and optional history and state parts. */
export interface VersionedTrieProof<V> {
  readonly head: Head<V>;
  readonly top: trie.TrieProof;
  readonly at?: At<V>;
  readonly history?: trie.TrieProof;
  readonly state?: trie.TrieProof;
}

/** One version's change: the head before it (none for the first commit), the head after it, and the writes. */
export interface Delta<V> {
  readonly parent?: Head<V>;
  readonly head: Head<V>;
  readonly upserts: readonly (readonly [StateKey, Value])[];
  readonly removes: readonly StateKey[];
}

/** One snapshot chunk (section 7). */
export type SnapshotChunk<V> =
  | { readonly kind: "head"; readonly head: Head<V> }
  | { readonly kind: "state"; readonly entries: readonly (readonly [StateKey, Value])[] }
  | { readonly kind: "history"; readonly versions: readonly (readonly [V, Uint8Array])[] };

/** A whole snapshot: the head, every current entry in key order, every committed version in order. */
export interface Snapshot<V> {
  readonly head: Head<V>;
  readonly entries: readonly (readonly [StateKey, Value])[];
  readonly history: readonly (readonly [V, Uint8Array])[];
}

/** Combined limits for state and history. Both must be non-negative safe integers. */
export interface SnapshotBudget {
  readonly items: number;
  readonly bytes: number;
}

export type SnapshotResource = keyof SnapshotBudget;

/**
 * A native `TooLarge` refusal of a snapshot reader's total of a resource (`SnapshotTotal`), carrying the exact total the
 * refused chunk would have reached; only the budget's limit crosses the wire.
 */
/**
 * A caller's own version key refused a version with an error this module did not make: on the wire `CallerKey`; the
 * key's error is kept as its `cause`, exactly as the key gave it and never read (a caller's object may run code when
 * read), so the caller can inspect what its own key said.
 */
export interface CallerKeyRefused extends Extract<models.proofsErrors.VersionedTrieError, { readonly kind: "InvalidVersion" }> {
  readonly reason: Extract<VersionRefusal, { readonly kind: "CallerKey" }>;
  readonly cause: unknown;
}

export interface SnapshotBudgetExceeded extends Extract<models.proofsErrors.VersionedTrieError, { readonly kind: "TooLarge" }> {
  readonly subject: Extract<models.proofsErrors.VtLimitSubject, { readonly kind: "SnapshotTotal" }>;
  readonly reached: bigint;
}

/** The largest value, in canonical CBOR bytes, so that every entry fits one snapshot chunk. */
export const MAX_VALUE_BYTES = models.limits.VERSIONED_MAX_VALUE_BYTES;
/** The deepest value: every record carrying one (a map, an array and a map around it) stays within depth 256. */
export const MAX_VALUE_DEPTH = models.limits.VERSIONED_MAX_VALUE_DEPTH;
export const MAX_CHUNK_ENTRIES = models.limits.VERSIONED_MAX_CHUNK_ENTRIES;
/** The largest snapshot chunk, refused before it is decoded. */
export const MAX_CHUNK_BYTES = models.limits.VERSIONED_MAX_CHUNK_BYTES;

/**
 * The top trie's slots: each the one byte of its key, as a number (as Rust's `u8`s), since a module's bytes would be
 * shared with every caller and no typed array of any elements can be frozen. The module keeps its own keys.
 */
export const VERSION_SLOT = 0x00;
/** The state root's slot. */
export const STATE_SLOT = 0x01;
/** The history root's slot. */
export const HISTORY_SLOT = 0x02;
const SLOTS = Object.freeze({ version: Uint8Array.of(VERSION_SLOT), state: Uint8Array.of(STATE_SLOT), history: Uint8Array.of(HISTORY_SLOT) });


/**
 * A digest a caller passes (a root, a head's or a claim's), copied through core's boundary within the profile's `size`,
 * as a {@link Measured} value (an `Oversized` past the bound, never copied); `undefined` for what is not a `Uint8Array`.
 * The boundary refuses nothing past the bound: a digest is hashed, compared, encoded or returned only once a size check
 * has narrowed it to bytes, at the stage the wire form checks it.
 */
function digestField(x: unknown, size: number): Measured | undefined {
  const own = ownCopy(x, size);
  return own === undefined ? undefined : measured(own);
}

/** A head as a caller passes it, its roots measured: a {@link Head} only once both are sized ({@link VersionedTrie}'s `#sizedHead`). */
interface MeasuredHead<V> {
  readonly version: V;
  readonly stateRoot: Measured;
  readonly historyRoot: Measured;
}

/** A version asked about, as a caller's proof gives it: its state root measured. */
interface MeasuredAt<V> {
  readonly version: V;
  readonly stateRoot?: Measured;
}

/** A caller's proof as read: its head and its `at` measured, its tries this package's own. */
interface MeasuredProof<V> {
  readonly head: MeasuredHead<V>;
  readonly top: trie.TrieProof;
  readonly at?: MeasuredAt<V>;
  readonly history?: trie.TrieProof;
  readonly state?: trie.TrieProof;
}

/** A caller's delta as read: its heads measured. */
interface MeasuredDelta<V> {
  readonly parent?: MeasuredHead<V>;
  readonly head: MeasuredHead<V>;
  readonly upserts: readonly (readonly [StateKey, Value])[];
  readonly removes: readonly StateKey[];
}

/** A snapshot chunk as read: a head, or versions, with their roots measured. */
type MeasuredChunk<V> =
  | { readonly kind: "head"; readonly head: MeasuredHead<V> }
  | { readonly kind: "state"; readonly entries: readonly (readonly [StateKey, Value])[] }
  | { readonly kind: "history"; readonly versions: readonly (readonly [V, Measured])[] };

/** The profile's own checks of measured heads, for the reader and the replica. */
let sameHeadOf!: <V>(p: VersionedTrie<V>, a: MeasuredHead<V>, b: MeasuredHead<V>) => C<boolean>;
let rootOfHead!: <V>(p: VersionedTrie<V>, h: MeasuredHead<V>, as: AsArgument) => C<Uint8Array>;
let sizedHeadOf!: <V>(p: VersionedTrie<V>, h: MeasuredHead<V>) => R<Head<V>>;
let decodeReaderChunk!: <V>(p: VersionedTrie<V>, bytes: unknown, bound: CheckChunkSize, refusal: TypeMismatch) => C<SnapshotChunk<V>>;

/**
 * A version of `key`'s as it is read in or handed out. One of a `VersionKey.bytes` key is the caller's bytes until it
 * is copied: it is copied once, as it is read, through core's boundary (from any realm, by its internal slots, so no
 * Proxy trap, subclass accessor or iterator runs), and again as it is handed out, as every root is, so nothing the
 * caller does to an array it passed or was given changes one kept. One longer than the key's width is kept as its
 * length alone (an `Oversized`, never copied), which the key refuses as it refused the bytes. A `bigint` needs no copy,
 * and a caller's own key's version is the caller's own value, which the key checks when it encodes it.
 */
function ownVersion<V>(key: VersionKey<V>, v: V): V {
  const width = BYTE_KEYS.get(key);
  if (width === undefined) return v;
  const own = ownCopy(v, width);
  return (typeof own === "object" ? own : typeof own === "number" ? measured(own) : v) as V;
}

/**
 * A caller's head, its fields read once into a frozen copy: the version (checked when encoded) and two roots (copied).
 * One that is not a head, or a part of it not of its type, is refused as the argument at `position` that is not
 * `expected`: the head itself, or the argument that holds it (a proof, a chunk, a snapshot, a delta).
 */
function headArg<V>(x: unknown, expected: HostType, position: number, p: VersionedTrie<V>): Result<MeasuredHead<V>, TypeMismatch> {
  if (!isObject(x)) return err(argumentType(expected, position));
  // each read guarded: a getter run by an earlier read may have revoked the head; a byte version copied as read
  const version: unknown = ownVersion(p.versionKey, readGuarded(x, "version"));
  // each root owned within the profile's size, else Oversized (never copied), which its size check refuses
  const stateRoot = digestField(readGuarded(x, "stateRoot"), p.hashing.size);
  const historyRoot = digestField(readGuarded(x, "historyRoot"), p.hashing.size);
  if (stateRoot === undefined || historyRoot === undefined) return err(argumentType(expected, position));
  return ok(Object.freeze({ version: version as V, stateRoot, historyRoot }));
}

/** An optional `TrieProof` field: absent (`undefined`), or one made by `trie.ts`; anything else is `refusal`. */
function optionalProof(x: unknown, refusal: TypeMismatch): Result<trie.TrieProof | undefined, TypeMismatch> {
  return x === undefined ? ok(undefined) : TRIE.isProof(x) ? ok(x) : err(refusal);
}

/**
 * A caller's proof, the argument at `position`, its fields read once into a frozen copy: a head, the top `TrieProof`,
 * and the optional parts. One that is not a proof, or a part of it not of its type, is a `versionedTrieProof` refusal.
 */
function proofArg<V>(x: unknown, p: VersionedTrie<V>, position: number): Result<MeasuredProof<V>, TypeMismatch> {
  const bad = argumentType("versionedTrieProof", position);
  if (!isObject(x)) return err(bad);
  const head = headArg<V>(readGuarded(x, "head"), "versionedTrieProof", position, p);
  if (!head.ok) return head;
  const top: unknown = readGuarded(x, "top");
  if (!TRIE.isProof(top)) return err(bad);
  const history = optionalProof(readGuarded(x, "history"), bad);
  if (!history.ok) return history;
  const state = optionalProof(readGuarded(x, "state"), bad);
  if (!state.ok) return state;
  const atField: unknown = readGuarded(x, "at");
  let at: MeasuredAt<V> | undefined;
  if (atField !== undefined) {
    if (!isObject(atField)) return err(bad);
    const version: unknown = ownVersion(p.versionKey, readGuarded(atField, "version"));
    const s: unknown = readGuarded(atField, "stateRoot");
    if (version === REVOKED || s === REVOKED) return err(bad);
    const stateRoot = s === undefined ? undefined : digestField(s, p.hashing.size);
    if (s !== undefined && stateRoot === undefined) return err(bad);
    at = Object.freeze(stateRoot === undefined ? { version: version as V } : { version: version as V, stateRoot });
  }
  return ok(
    Object.freeze({
      head: head.value,
      top,
      ...(at === undefined ? {} : { at }),
      ...(history.value === undefined ? {} : { history: history.value }),
      ...(state.value === undefined ? {} : { state: state.value }),
    }),
  );
}

/** A `[StateKey, Value]` entry of a caller's chunk, snapshot or delta; one not of its type is `refusal`, the whole argument's. */
const entryArg =
  (refusal: TypeMismatch) =>
  (e: unknown): Result<readonly [StateKey, Value], TypeMismatch> => {
    const pair = readPair(e);
    if (pair === undefined) return err(refusal);
    const k: unknown = readGuarded(pair, 0);
    const v: unknown = readGuarded(pair, 1);
    return isKey(k) && isValue(v) ? ok([k, v] as const) : err(refusal);
  };

/** A `[version, root]` entry of a caller's chunk or snapshot; one not of its type is `refusal`, the whole argument's. */
const versionArg =
  <V>(p: VersionedTrie<V>, refusal: TypeMismatch) =>
  (e: unknown): Result<readonly [V, Measured], TypeMismatch> => {
    const pair = readPair(e);
    if (pair === undefined) return err(refusal);
    // Copy the version and root as read, within their bounds, before another getter can change them.
    const version: unknown = ownVersion(p.versionKey, readGuarded(pair, 0));
    const root = digestField(readGuarded(pair, 1), p.hashing.size);
    return root === undefined || version === REVOKED ? err(refusal) : ok([version as V, root] as const);
  };

/** {@link VersionedTrie.checkValue} of a key and a value already checked to be of their types. */
function checkedValueLength(key: StateKey, value: Value): R<number> {
  const subject: models.proofsErrors.VtLimitSubject = { kind: "StateValue", key: key.preview() };
  if (value.depth > MAX_VALUE_DEPTH) return err({ kind: "TooDeep", subject, depth: value.depth, limit: MAX_VALUE_DEPTH });
  const length = cbor.encodedLengthWithin(value, MAX_VALUE_BYTES);
  if (length.ok) return length;
  return length.error.kind === "TooLarge" ? err({ kind: "TooLarge", subject, limit: MAX_VALUE_BYTES }) : valueRefusal({ kind: "Canonical", cause: length.error });
}

/** An entry of a verified listing: a state key and its value hash. */
export type StateEntry = readonly [StateKey, Uint8Array];

let createState!: (p: trie.VerifiedTrieProof, h: trie.TrieHashing) => VerifiedState;
const notAState = (): TypeMismatch => receiverType("verifiedState");

/** A state proof checked against its state root: what it shows about keys, namespaces and ranges. */
export class VerifiedState {
  readonly #proof: trie.VerifiedTrieProof;
  readonly #hashing: trie.TrieHashing;
  private constructor(token: Token, proof: trie.VerifiedTrieProof, hashing: trie.TrieHashing) {
    this.#proof = proof;
    this.#hashing = hashing;
    // without the token no method answers: a state built from outside never stands for a verified proof
    if (token === TOKEN) STATE.stamp(this);
    Object.freeze(this);
  }

  static {
    createState = (p, h) => new VerifiedState(TOKEN, p, h);
  }

  /** The key's value hash, or `null` if it is proven absent; not covered is an error. What is not a `StateKey` is a `TypeMismatch`. */
  lookup(key: StateKey): C<Uint8Array | null> {
    if (!STATE.has(this)) return err(notAState());
    const k = keyArg(key, 0);
    return k.ok ? this.#lookup(k.value) : k;
  }

  #lookup(key: StateKey): R<Uint8Array | null> {
    const l = viaTrie(TRIE.lookup(this.#proof, key.bytes()));
    if (!l.ok) return l;
    switch (l.value.kind) {
      case "present":
        return ok(l.value.valueHash);
      case "absent":
        return ok(null);
      case "notCovered":
        return notCovered({ kind: "Key", key: key.preview() });
    }
  }

  /**
   * Whether the key holds `value` (`null` or a null value: is absent), as Scala's `VersionedTrieVerifier.holds`: the
   * key is looked up first, and a claimed value is hashed only when the key is present and the value passes
   * {@link VersionedTrie.checkValue}. A value no commit could store is `false`, so a claim built with shared parts
   * costs at most the 1 MiB measure, never its expansion. A key that is not a `StateKey`, or a value that is neither
   * `null` nor a canonical value (an object posing as a null value included), is a `TypeMismatch`, never a claim.
   */
  holds(key: StateKey, value: Value | null): C<boolean> {
    if (!STATE.has(this)) return err(notAState());
    const k = keyArg(key, 0);
    if (!k.ok) return k;
    const v = value === null ? ok(null) : valueArg(value, 1);
    if (!v.ok) return v;
    const l = this.#lookup(k.value);
    if (!l.ok) return l;
    const claimed = v.value === null || v.value.kind === "null" ? null : v.value;
    if (l.value === null || claimed === null) return ok(l.value === null && claimed === null);
    if (!checkedValueLength(k.value, claimed).ok) return ok(false);
    const h = TRIE.valueHash(this.#hashing, claimed);
    return h.ok ? ok(bytesEqual(l.value, h.value)) : viaTrieHash(h);
  }

  /** Every entry under the namespace, complete; what is not a `StateNamespace` is a `TypeMismatch`. */
  namespace(ns: StateNamespace): C<readonly StateEntry[]> {
    if (!STATE.has(this)) return err(notAState());
    if (!isNamespace(ns)) return err(argumentType("stateNamespace", 0));
    return keyed({ kind: "Namespace", namespace: ns.preview() }, TRIE.prefix(this.#proof, ns.prefix()));
  }

  /** Every entry in `[from, until)`, complete; no `until` is unbounded. Bounds that are not `StateKey`s are a `TypeMismatch`. */
  range(from: StateKey, until?: StateKey): C<readonly StateEntry[]> {
    if (!STATE.has(this)) return err(notAState());
    const f = keyArg(from, 0);
    if (!f.ok) return f;
    const u = until === undefined ? ok(undefined) : keyArg(until, 1);
    if (!u.ok) return u;
    const query: models.proofsErrors.VtProofQuery = u.value === undefined ? { kind: "StateRange", from: f.value.preview() } : { kind: "StateRange", from: f.value.preview(), until: u.value.preview() };
    return keyed(query, TRIE.range(this.#proof, f.value.bytes(), u.value?.bytes()));
  }
}
Object.freeze(VerifiedState);
Object.freeze(VerifiedState.prototype);

function keyed(query: models.proofsErrors.VtProofQuery, listing: trie.Listing): R<readonly StateEntry[]> {
  if (listing.kind === "notCovered") return notCovered(query);
  const out: StateEntry[] = [];
  for (const e of listing.entries) {
    const k = keyFromBytes(e.key);
    if (!k.ok) return err({ kind: "Key", error: k.error });
    out.push([k.value, e.valueHash]);
  }
  return ok(out);
}

const sameEntries = (listing: readonly trie.TrieEntry[], expected: readonly trie.TrieEntry[]): boolean =>
  listing.length === expected.length && listing.every((x, i) => bytesEqual(x.key, expected[i]?.key ?? new Uint8Array(0)) && bytesEqual(x.valueHash, expected[i]?.valueHash ?? new Uint8Array(0)));

let isProfile!: (x: unknown) => x is VersionedTrie<unknown>;
/** The refusal of a profile method called on a profile built by calling the constructor from outside. */
const notAProfile = (): TypeMismatch => receiverType("versionedTrie");

/** `x` if it is a {@link VersionedTrie} made by `VersionedTrie.of` (a private-brand check). */
const profileArg = <V>(x: unknown, position: number): Result<VersionedTrie<V>, TypeMismatch> => (isProfile(x) ? ok(x as VersionedTrie<V>) : err(argumentType("versionedTrie", position)));

/** A key mode of the profile's, its refusal (none for the module's own arguments) the trie's. */
const modeOf = (m: Result<trie.KeyMode, trie.TrieError | TypeMismatch>): C<trie.KeyMode> => (m.ok || m.error.kind === "TypeMismatch" ? (m as C<trie.KeyMode>) : err({ kind: "Trie", error: m.error }));

/**
 * A versioned trie's verification profile: the hash algorithm and the version key, both part of what a verifier
 * trusts along with the root. Every check is the one a JLVM program makes with the trie operations (section 9); the
 * verifier supplies every key, so no proof can redirect a query, and "not covered" is an error, never a negative answer.
 */
export class VersionedTrie<V> {
  readonly hashing: trie.TrieHashing;
  readonly topMode: trie.KeyMode;
  readonly stateMode: trie.KeyMode;
  readonly historyMode: trie.KeyMode;
  private constructor(
    token: Token,
    hashing: trie.TrieHashing,
    readonly versionKey: VersionKey<V>,
    modes: readonly [trie.KeyMode, trie.KeyMode, trie.KeyMode],
  ) {
    // without the token none of the caller's arguments is read or kept: the fields are this module's own defaults
    const own = token === TOKEN;
    this.hashing = own ? hashing : TRIE.defaultHashing;
    if (!own) this.versionKey = VersionKey.long as VersionKey<V>;
    [this.topMode, this.stateMode, this.historyMode] = own ? modes : [TRIE.defaultMode, TRIE.defaultMode, TRIE.defaultMode];
    if (own) PROFILE.stamp(this);
    Object.freeze(this);
  }

  static {
    isProfile = (x): x is VersionedTrie<unknown> => PROFILE.has(x);
    sameHeadOf = (p, a, b) => p.#sameHead(a, b);
    rootOfHead = (p, h, as) => p.#root(h, as);
    sizedHeadOf = (p, h) => p.#sizedHead(h);
    decodeReaderChunk = (p, bytes, bound, refusal) => p.#decodeChunkArg(bytes, bound, refusal);
  }

  /**
   * The profile over `algorithm` and `versionKey`. An algorithm that is not a `HashAlgorithm`, or a version key that is
   * not an object with an integer `width` (1 to `trie.MAX_FIXED_BYTES`) and `encode` and `decode` functions, is a
   * `TypeMismatch`; a caller's version key is wrapped so that what it returns is checked (see {@link VersionKey}).
   */
  static of<V>(algorithm: HashAlgorithm, versionKey: VersionKey<V>): C<VersionedTrie<V>> {
    const a = algorithmArg(algorithm, 0);
    if (!a.ok) return a;
    const k = versionKeyArg<V>(versionKey, 1);
    if (!k.ok) return k;
    // every argument is this module's own, checked above: none of these refuses, and a refusal would be handed on as
    // it is (a mode's as the trie's, as the reference's modes are)
    const hashing = trie.TrieHashing.of(a.value);
    if (!hashing.ok) return hashing;
    const top = modeOf(trie.KeyMode.fixed(1));
    if (!top.ok) return top;
    const state = modeOf(trie.KeyMode.variable(MAX_KEY_LENGTH));
    if (!state.ok) return state;
    const history = modeOf(trie.KeyMode.fixed(k.value.width));
    return history.ok ? ok(new VersionedTrie(TOKEN, hashing.value, k.value, [top.value, state.value, history.value])) : history;
  }

  /** The hash a trie commits for a value: `valueHash(commit(v))`; one too large to commit is `Trie.TooLarge`. */
  valueHash(value: Value): C<Uint8Array> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const v = valueArg(value, 0);
    return v.ok ? viaTrieHash(TRIE.valueHash(this.hashing, v.value)) : v;
  }

  /**
   * The hash a trie commits for a byte string: the top trie's slots and the history trie's state roots. One whose
   * commitment (the tag byte, then its bytes) is over `cbor.MAX_ENCODED_BYTES` is `Trie.TooLarge`, as {@link valueHash}
   * refuses it, from its length, never read.
   */
  bytesHash(b: Uint8Array): C<Uint8Array> {
    if (!PROFILE.has(this)) return err(notAProfile());
    // measured within the ceiling, then one snapshot (core's boundary): a longer one refused from its length, uncopied
    const own = ownCopy(b, cbor.MAX_ENCODED_BYTES - 1);
    if (own === undefined) return err(argumentType("bytes", 0));
    return typeof own === "number" ? viaTrieHash(err({ kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES })) : ok(TRIE.bytesHash(this.hashing, own));
  }

  #bytesHash(b: Uint8Array): Uint8Array {
    return TRIE.bytesHash(this.hashing, b);
  }

  /**
   * A value every wire format can carry: at most 253 levels deep and 1 MiB of canonical CBOR. The size is measured
   * without encoding, and refused at once when the value's weight (a lower bound on its length) is already over, so a
   * value built with shared parts costs O(1 MiB) at most. A refusal carries the limit, never a measured size. A key that
   * is not a `StateKey`, or a value that is not a canonical value, is a `TypeMismatch`, before either is read.
   */
  checkValue(key: StateKey, value: Value): C<undefined> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const k = keyArg(key, 0);
    if (!k.ok) return k;
    const v = valueArg(value, 1);
    if (!v.ok) return v;
    const checked = checkedValueLength(k.value, v.value);
    return checked.ok ? ok(undefined) : checked;
  }

  /** The root a head commits to: the top trie of `0x00 -> vkey`, `0x01 -> stateRoot`, `0x02 -> historyRoot`. */
  root(head: Head<V>): C<Uint8Array> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const h = headArg<V>(head, "versionedHead", 0, this);
    return h.ok ? this.#root(h.value, () => argumentType("versionedHead", 0)) : h;
  }

  /** `head`'s root, a version its key refuses as the caller's argument `as` names it. */
  #root(head: MeasuredHead<V>, as?: AsArgument): C<Uint8Array> {
    const vkey = asArgument(this.versionKey.encode(head.version), as);
    if (!vkey.ok) return vkey;
    const sized = this.#sizedHead(head);
    return sized.ok ? this.#rootOf(vkey.value, sized.value) : sized;
  }

  /**
   * A measured head as a {@link Head}: both roots of the profile's digest size, or `Malformed` as the wire form refuses
   * them (after the version). The one way from a caller's head to one that is committed, encoded, compared or kept.
   */
  #sizedHead(head: MeasuredHead<V>): R<Head<V>> {
    const size = this.hashing.size;
    const { stateRoot, historyRoot } = head;
    if (!isSized(stateRoot, size)) return invalidDigest(this.hashing, "stateRoot", stateRoot.length);
    if (!isSized(historyRoot, size)) return invalidDigest(this.hashing, "historyRoot", historyRoot.length);
    return ok(Object.freeze({ version: head.version, stateRoot, historyRoot }));
  }

  /** The root of a head whose version is already encoded (`vkey`, bytes the module owns): no version is read again. */
  #rootOf(vkey: Uint8Array, head: Head<V>): R<Uint8Array> {
    return viaTrie(
      TRIE.trieRoot(this.hashing, this.topMode, [
        [SLOTS.version, this.#bytesHash(vkey)],
        [SLOTS.state, this.#bytesHash(head.stateRoot)],
        [SLOTS.history, this.#bytesHash(head.historyRoot)],
      ]),
    );
  }

  /** Whether two heads are equal: the same version key and roots. Heads are checked as {@link root} checks one. */
  sameHead(a: Head<V>, b: Head<V>): C<boolean> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const x = headArg<V>(a, "versionedHead", 0, this);
    if (!x.ok) return x;
    const y = headArg<V>(b, "versionedHead", 1, this);
    return y.ok ? this.#sameHead(x.value, y.value, () => argumentType("versionedHead", 0), () => argumentType("versionedHead", 1)) : y;
  }

  /** Whether two heads are the same, a version its key refuses as the caller's argument `asA` or `asB` names it. */
  #sameHead(ma: MeasuredHead<V>, mb: MeasuredHead<V>, asA?: AsArgument, asB?: AsArgument): C<boolean> {
    const ka = asArgument(this.versionKey.encode(ma.version), asA);
    if (!ka.ok) return ka;
    const kb = asArgument(this.versionKey.encode(mb.version), asB);
    if (!kb.ok) return kb;
    const a = this.#sizedHead(ma);
    if (!a.ok) return a;
    const b = this.#sizedHead(mb);
    if (!b.ok) return b;
    return ok(bytesEqual(ka.value, kb.value) && bytesEqual(a.value.stateRoot, b.value.stateRoot) && bytesEqual(a.value.historyRoot, b.value.historyRoot));
  }

  // ---------------------------------------------------------------- wire forms

  #digest(b: Uint8Array): R<Uint8Array> {
    return b.length === this.hashing.size ? ok(copyBytes(b)) : invalidDigest(this.hashing, "encoded", b.length);
  }

  #fromWireHead(w: models.versionedTrie.VersionedTrieHead): C<Head<V>> {
    const version = this.versionKey.decode(w.v);
    if (!version.ok) return version;
    const s = this.#digest(w.s);
    if (!s.ok) return s;
    const h = this.#digest(w.h);
    if (!h.ok) return h;
    return ok(Object.freeze({ version: version.value, stateRoot: s.value, historyRoot: h.value }));
  }

  /** A head from its canonical value (`versioned-trie-head`); one heavier than `MAX_PROOF_WEIGHT` is `Malformed`. */
  decodeHead(value: Value): C<Head<V>> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const v = valueArg(value, 0);
    if (!v.ok) return v;
    const w = decodeInput(models.versionedTrie.VersionedTrieHead, v.value);
    return w.ok ? this.#fromWireHead(w.value) : valueRefusal({ kind: "Decode", failure: w.error });
  }

  /** A head's canonical value; a head is checked as {@link root} checks one. */
  encodeHead(head: Head<V>): C<Value> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const h = headArg<V>(head, "versionedHead", 0, this);
    if (!h.ok) return h;
    const v = asArgument(this.versionKey.encode(h.value.version), () => argumentType("versionedHead", 0));
    if (!v.ok) return v;
    const sized = this.#sizedHead(h.value);
    if (!sized.ok) return sized;
    // its parts bounded by the profile (a version key at most MAX_FIXED_BYTES long, and two digests of the algorithm), it
    // is built from them with no weight budget, which it could not exceed: its only refusal is the data model's
    const fields: [string, Value][] = [];
    for (const [k, b] of [
      ["v", v.value],
      ["s", sized.value.stateRoot],
      ["h", sized.value.historyRoot],
    ] as const) {
      const x = BytesValue.of(b);
      if (!x.ok) return valueRefusal({ kind: "Canonical", cause: x.error });
      fields.push([k, x.value]);
    }
    const m = MapValue.of(fields);
    return m.ok ? m : valueRefusal({ kind: "Canonical", cause: m.error });
  }

  /** A proof from its canonical value (`versioned-trie-proof`); one heavier than `MAX_PROOF_WEIGHT` is `Malformed`. */
  decodeProof(value: Value): C<VersionedTrieProof<V>> {
    // a profile built by calling the constructor from outside holds the caller's hashing and modes: it never mints a proof
    if (!PROFILE.has(this)) return err(notAProfile());
    const v = valueArg(value, 0);
    if (!v.ok) return v;
    const w = decodeInput(models.versionedTrie.VersionedTrieProof, v.value);
    if (!w.ok) return valueRefusal({ kind: "Decode", failure: w.error });
    const head = this.#fromWireHead(w.value.head);
    if (!head.ok) return head;
    const top = viaTrie(TRIE.fromRecords(this.hashing, w.value.top));
    if (!top.ok) return top;
    let at: At<V> | undefined;
    if (w.value.at !== undefined) {
      const version = this.versionKey.decode(w.value.at.v);
      if (!version.ok) return version;
      const s = w.value.at.s === undefined ? ok(undefined) : this.#digest(w.value.at.s);
      if (!s.ok) return s;
      at = Object.freeze(s.value === undefined ? { version: version.value } : { version: version.value, stateRoot: s.value });
    }
    const part = (records: models.trie.TrieProof | undefined): R<trie.TrieProof | undefined> => (records === undefined ? ok(undefined) : viaTrie(TRIE.fromRecords(this.hashing, records)));
    const history = part(w.value.history);
    if (!history.ok) return history;
    const state = part(w.value.state);
    if (!state.ok) return state;
    return ok(
      Object.freeze({
        head: head.value,
        top: top.value,
        ...(at === undefined ? {} : { at }),
        ...(history.value === undefined ? {} : { history: history.value }),
        ...(state.value === undefined ? {} : { state: state.value }),
      }),
    );
  }

  /**
   * A delta from its canonical value (`versioned-trie-delta`); one heavier than `MAX_PROOF_WEIGHT` is `Malformed`,
   * refused before it is decoded (its values are its own, so the whole delta is bounded).
   */
  decodeDelta(value: Value): C<Delta<V>> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const v = valueArg(value, 0);
    if (!v.ok) return v;
    const w = decodeInput(models.versionedTrie.VersionedTrieDelta, v.value);
    if (!w.ok) return valueRefusal({ kind: "Decode", failure: w.error });
    const parent = w.value.parent === undefined ? ok(undefined) : this.#fromWireHead(w.value.parent);
    if (!parent.ok) return parent;
    const head = this.#fromWireHead(w.value.head);
    if (!head.ok) return head;
    const upserts: (readonly [StateKey, Value])[] = [];
    for (const u of w.value.upserts) {
      const k = parseKey(u.k);
      if (!k.ok) return err({ kind: "Key", error: k.error });
      upserts.push([k.value, u.v]);
    }
    const removes: StateKey[] = [];
    for (const r of w.value.removes) {
      const k = parseKey(r);
      if (!k.ok) return err({ kind: "Key", error: k.error });
      removes.push(k.value);
    }
    return ok(Object.freeze({ ...(parent.value === undefined ? {} : { parent: parent.value }), head: head.value, upserts, removes }));
  }

  /**
   * A snapshot chunk from canonical CBOR, refused by size before it is decoded; order is the reader's to check. What is
   * not a `Uint8Array` is a `TypeMismatch`; the bytes are measured by their internal length.
   */
  decodeChunk(bytes: Uint8Array): C<SnapshotChunk<V>> {
    if (!PROFILE.has(this)) return err(notAProfile());
    return this.#decodeChunkArg(bytes);
  }

  /** {@link decodeChunk} of a caller's bytes: what is not bytes is `refusal` (the call's argument 0 unless given). */
  #decodeChunkArg(bytes: unknown, bound?: CheckChunkSize, refusal: TypeMismatch = argumentType("bytes", 0)): C<SnapshotChunk<V>> {
    // within the chunk bound: a longer chunk is refused by its length, uncopied
    const b = ownCopy(bytes, MAX_CHUNK_BYTES);
    if (b === undefined) return err(refusal);
    return typeof b === "number" ? err({ kind: "TooLarge", subject: { kind: "SnapshotChunk" }, limit: MAX_CHUNK_BYTES }) : this.#decodeChunk(b, bound);
  }

  #decodeChunk(bytes: Uint8Array, bound?: CheckChunkSize): C<SnapshotChunk<V>> {
    const value = cbor.decode(bytes);
    if (!value.ok) return valueRefusal({ kind: "Canonical", cause: value.error });
    const w = models.versionedTrie.VersionedTrieSnapshotChunk.decode(value.value);
    if (!w.ok) return valueRefusal({ kind: "Decode", failure: w.error });
    const c = w.value;
    if ("head" in c) {
      const head = this.#fromWireHead(c.head);
      return head.ok ? ok({ kind: "head", head: head.value }) : head;
    }
    if ("state" in c) {
      const outside = bound?.("state", c.state.length);
      if (outside !== undefined) return err(outside);
      const entries: (readonly [StateKey, Value])[] = [];
      for (const u of c.state) {
        const k = parseKey(u.k);
        if (!k.ok) return err({ kind: "Key", error: k.error });
        entries.push([k.value, u.v]);
      }
      return ok({ kind: "state", entries });
    }
    const outside = bound?.("history", c.history.length);
    if (outside !== undefined) return err(outside);
    const versions: (readonly [V, Uint8Array])[] = [];
    for (const x of c.history) {
      const v = this.versionKey.decode(x.v);
      if (!v.ok) return v;
      const s = this.#digest(x.s);
      if (!s.ok) return s;
      versions.push([v.value, s.value]);
    }
    return ok({ kind: "history", versions });
  }

  // ---------------------------------------------------------------- verification (section 6)

  #verified(mode: trie.KeyMode, root: Uint8Array, part: models.proofsErrors.VtProofPart, proof: trie.TrieProof | undefined): R<trie.VerifiedTrieProof> {
    return proof === undefined ? malformed({ kind: "MissingProof", part }) : viaTrie(TRIE.check(this.hashing, mode, root, proof));
  }

  /** The checked arguments every rule starts from: a root (a snapshot, of the digest's size) and a proof (a frozen copy). */
  #args(root: unknown, proof: unknown): C<readonly [Uint8Array, MeasuredProof<V>]> {
    // the trusted root copied first: the proof's getters, and a caller's version key later, are caller code
    const r = digestField(root, this.hashing.size);
    if (r === undefined) return err(argumentType("bytes", 0));
    const p = proofArg<V>(proof, this, 1);
    if (!p.ok) return p;
    const t = trustedRoot(r, this.hashing);
    return t.ok ? ok([t.value, p.value]) : t;
  }

  /**
   * The trusted root (copied) and the version asked about, encoded once into bytes the module owns, both before the
   * proof's fields are read: a proof's getter (caller code) cannot change the query, which is only ever used as these
   * bytes from then on.
   */
  #asking(root: unknown, u: V, uAt: number): C<readonly [Uint8Array, Uint8Array]> {
    const r = digestField(root, this.hashing.size);
    if (r === undefined) return err(argumentType("bytes", 0));
    // the root's width before the version's encoding: each caller argument's shape in order (conformance.md section 5)
    const t = trustedRoot(r, this.hashing);
    if (!t.ok) return t;
    const k = asArgument(this.versionKey.encode(u), (expected, element) => argumentType(expected, uAt, element));
    return k.ok ? ok([t.value, k.value]) : k;
  }

  /**
   * Rule 1: the head binds to `root`, and the proof's top trie holds the head's values in slots 0x00..0x02. The head,
   * with its version's key, encoded once here and used as these bytes from then on.
   */
  #bind(root: Uint8Array, proof: MeasuredProof<V>): C<{ readonly head: Head<V>; readonly vkey: Uint8Array }> {
    // the head's version encoded once: its root, its slot and every history check after use these bytes, so a version
    // (a caller's object, a Proxy) is never read again
    const encoded = asArgument(this.versionKey.encode(proof.head.version), () => argumentType("versionedTrieProof", 1));
    if (!encoded.ok) return encoded;
    const vkey = encoded.value;
    // a head binds only with roots of the profile's size (the wire form refuses others after the version)
    const sized = this.#sizedHead(proof.head);
    if (!sized.ok) return sized;
    const head = sized.value;
    const claimed = this.#rootOf(vkey, head);
    if (!claimed.ok) return claimed;
    if (!bytesEqual(claimed.value, root)) return mismatch("root", root, claimed.value);
    const top = this.#verified(this.topMode, root, "top", proof.top);
    if (!top.ok) return top;
    const slots: readonly (readonly [models.proofsErrors.VtTopSlot, Uint8Array, Uint8Array])[] = [
      ["version", SLOTS.version, vkey],
      ["stateRoot", SLOTS.state, head.stateRoot],
      ["historyRoot", SLOTS.history, head.historyRoot],
    ];
    for (const [slot, key, value] of slots) {
      const l = viaTrie(TRIE.lookup(top.value, key));
      if (!l.ok) return l;
      if (l.value.kind === "notCovered") return notCovered({ kind: "TopSlot", slot });
      if (l.value.kind !== "present" || !bytesEqual(l.value.valueHash, this.#bytesHash(value))) return malformed({ kind: "WrongTopSlot", slot });
    }
    return ok({ head, vkey });
  }

  #history(head: Head<V>, proof: MeasuredProof<V>): R<trie.VerifiedTrieProof> {
    return this.#verified(this.historyMode, head.historyRoot, "history", proof.history);
  }

  /** The proof's `at`, if it names the version asked about, whose key (`ukey`) the rule encoded before reading the proof. */
  #asked(proof: MeasuredProof<V>, ukey: Uint8Array): C<MeasuredAt<V>> {
    const at = proof.at;
    if (at === undefined) return malformed({ kind: "MissingVersion" });
    const a = asArgument(this.versionKey.encode(at.version), () => argumentType("versionedTrieProof", 1));
    if (!a.ok) return a;
    return bytesEqual(a.value, ukey) ? ok(at) : malformed({ kind: "VersionMismatch", actual: versionHex(a.value), expected: versionHex(ukey) });
  }

  /** The state root of the version keyed `ukey` per the history trie: the root if committed, `null` if proven never committed. */
  #versionRoot(head: Head<V>, proof: MeasuredProof<V>, ukey: Uint8Array): C<Uint8Array | null> {
    const at = this.#asked(proof, ukey);
    if (!at.ok) return at;
    const hist = this.#history(head, proof);
    if (!hist.ok) return hist;
    const l = viaTrie(TRIE.lookup(hist.value, ukey));
    if (!l.ok) return l;
    const version = versionHex(ukey);
    const s = at.value.stateRoot;
    switch (l.value.kind) {
      case "notCovered":
        return notCovered({ kind: "Version", version });
      case "present":
        if (s === undefined) return malformed({ kind: "CommittedVersionClaimedAbsent", version });
        // only a state root of the profile's size is hashed, and returned: a committed root has that size
        if (!isSized(s, this.hashing.size)) return invalidDigest(this.hashing, "stateRoot", s.length);
        return bytesEqual(l.value.valueHash, this.#bytesHash(s)) ? ok(s) : malformed({ kind: "WrongHistoricalStateRoot", version });
      case "absent":
        return s === undefined ? ok(null) : malformed({ kind: "AbsentVersionClaimedPresent", version });
    }
  }

  /**
   * Rule 7: the head bound to `root`, with the head invariant: the history holds the head version with the head's
   * state root, and nothing after it. The history part is a range proof from the head version up. A root that is not a
   * `Uint8Array`, or a proof that is not a `VersionedTrieProof` (its fields read once each), is a `TypeMismatch`.
   */
  verifyHead(root: Uint8Array, proof: VersionedTrieProof<V>): C<Head<V>> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const a = this.#args(root, proof);
    if (!a.ok) return a;
    const [r, p] = a.value;
    const bound = this.#bind(r, p);
    if (!bound.ok) return bound;
    const { head, vkey } = bound.value;
    const hist = this.#history(head, p);
    if (!hist.ok) return hist;
    const tail = TRIE.range(hist.value, vkey, undefined);
    if (tail.kind === "notCovered") return notCovered({ kind: "HistoryFromHead" });
    return sameEntries(tail.entries, [{ key: vkey, valueHash: this.#bytesHash(head.stateRoot) }]) ? ok(head) : malformed({ kind: "InvalidHeadHistory" });
  }

  /** Rule 2: a proof about the current state, checked against the head's state root. Arguments as {@link verifyHead}. */
  verifyState(root: Uint8Array, proof: VersionedTrieProof<V>): C<VerifiedState> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const a = this.#args(root, proof);
    if (!a.ok) return a;
    const [r, p] = a.value;
    const bound = this.#bind(r, p);
    if (!bound.ok) return bound;
    if (p.at !== undefined) return malformed({ kind: "HistoricalProofForCurrent" });
    const state = this.#verified(this.stateMode, bound.value.head.stateRoot, "state", p.state);
    return state.ok ? ok(createState(state.value, this.hashing)) : state;
  }

  /**
   * Rule 3: version `u`'s state root if the head's history committed it, `null` if it provably never did. Arguments as
   * {@link verifyHead}; `u` is checked by the version key.
   */
  verifyVersion(root: Uint8Array, proof: VersionedTrieProof<V>, u: V): C<Uint8Array | null> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const q = this.#asking(root, u, 2);
    if (!q.ok) return q;
    const [r, ukey] = q.value;
    const p = proofArg<V>(proof, this, 1);
    if (!p.ok) return p;
    const bound = this.#bind(r, p.value);
    return bound.ok ? this.#versionRoot(bound.value.head, p.value, ukey) : bound;
  }

  /** Rule 4: the state of a past version `u`, its root taken from the history trie. Arguments as {@link verifyVersion}. */
  verifyHistoricalKey(root: Uint8Array, proof: VersionedTrieProof<V>, u: V): C<VerifiedState> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const q = this.#asking(root, u, 2);
    if (!q.ok) return q;
    const [r, ukey] = q.value;
    const p = proofArg<V>(proof, this, 1);
    if (!p.ok) return p;
    const bound = this.#bind(r, p.value);
    if (!bound.ok) return bound;
    const s = this.#versionRoot(bound.value.head, p.value, ukey);
    if (!s.ok) return s;
    if (s.value === null) return err({ kind: "UnknownVersion", version: versionHex(ukey) });
    const state = this.#verified(this.stateMode, s.value, "state", p.value.state);
    return state.ok ? ok(createState(state.value, this.hashing)) : state;
  }

  /**
   * Rule 6: whether `claimed` is exactly the committed versions in `[from, until)` with their state roots, in order.
   * Arguments as {@link verifyVersion}; `claimed` must be an array of `[version, Uint8Array]` arrays (read by index).
   */
  verifyVersions(root: Uint8Array, proof: VersionedTrieProof<V>, from: V, until: V | null, claimed: readonly (readonly [V, Uint8Array])[]): C<boolean> {
    if (!PROFILE.has(this)) return err(notAProfile());
    // the trusted root copied and the query encoded before anything else is read: the claims' and the proof's getters
    // are caller code, and from here the query is only these bytes
    const q = this.#asking(root, from, 2);
    if (!q.ok) return q;
    const [r, fk] = q.value;
    const uk = until === null ? ok(undefined) : asArgument(this.versionKey.encode(until), (expected, element) => argumentType(expected, 3, element));
    if (!uk.ok) return uk;
    // each claim's version encoded as soon as it is read, before its root or a later claim is read (their getters, or
    // the proof's, may change a version object read before), and its root copied: only these bytes are compared
    const claims = readArray(claimed, "array", 4, (e, i): C<{ readonly key: Uint8Array; readonly root: Uint8Array }> => {
      const bad = err(argumentType("versionRoot", 4, i));
      const pair = readPair(e);
      if (pair === undefined) return bad;
      const version: unknown = readGuarded(pair, 0);
      if (version === REVOKED) return bad;
      const k = asArgument(this.versionKey.encode(version as V), () => argumentType("versionRoot", 4, i));
      if (!k.ok) return k;
      // a claimed state root is a digest argument: of another width it is malformed, refused as it is read, before the
      // proof (conformance.md section 5, stage 1), never a listing that merely does not match
      const s = digestField(readGuarded(pair, 1), this.hashing.size);
      if (s === undefined) return bad;
      return isSized(s, this.hashing.size) ? ok({ key: k.value, root: s }) : invalidDigest(this.hashing, "stateRoot", s.length);
    });
    if (!claims.ok) return claims;
    const p = proofArg<V>(proof, this, 1);
    if (!p.ok) return p;
    const bound = this.#bind(r, p.value);
    if (!bound.ok) return bound;
    const hist = this.#history(bound.value.head, p.value);
    if (!hist.ok) return hist;
    const listing = TRIE.range(hist.value, fk, uk.value);
    if (listing.kind === "notCovered") return notCovered(uk.value === undefined ? { kind: "Versions", from: versionHex(fk) } : { kind: "Versions", from: versionHex(fk), until: versionHex(uk.value) });
    // the claimed roots are hashed only now, the proof bound and the range covered, each as it is compared
    const entries = listing.entries;
    const claimsOf = claims.value;
    return ok(entries.length === claimsOf.length && entries.every((x, i) => {
      const c = claimsOf[i];
      return c !== undefined && bytesEqual(x.key, c.key) && bytesEqual(x.valueHash, this.#bytesHash(c.root));
    }));
  }

  /**
   * Rule 5: the latest committed version `p <= t` and its state root, or `null` if every committed version is after
   * `t`. The history part lists `[vkey(p), vkey(t) || 0x00)` as exactly `p`. Arguments as {@link verifyVersion}.
   */
  verifyAsOf(root: Uint8Array, proof: VersionedTrieProof<V>, t: V): C<{ readonly version: V; readonly stateRoot: Uint8Array } | null> {
    if (!PROFILE.has(this)) return err(notAProfile());
    const q = this.#asking(root, t, 2);
    if (!q.ok) return q;
    const [r, tkey] = q.value;
    const pa = proofArg<V>(proof, this, 1);
    if (!pa.ok) return pa;
    const p = pa.value;
    const b = this.#bind(r, p);
    if (!b.ok) return b;
    const hist = this.#history(b.value.head, p);
    if (!hist.ok) return hist;
    const bound = concatBytes([tkey, Uint8Array.of(0)]);
    let found: { readonly pkey: Uint8Array; readonly version: V; readonly stateRoot: Measured } | undefined;
    if (p.at !== undefined) {
      const pkey = asArgument(this.versionKey.encode(p.at.version), () => argumentType("versionedTrieProof", 1));
      if (!pkey.ok) return pkey;
      const s = p.at.stateRoot;
      if (s === undefined) return malformed({ kind: "MissingAsOfStateRoot" });
      if (compareBytes(pkey.value, tkey) > 0) return malformed({ kind: "AnswerAfterTarget", answer: versionHex(pkey.value), target: versionHex(tkey) });
      found = { pkey: pkey.value, version: p.at.version, stateRoot: s };
    }
    const listing = TRIE.range(hist.value, found?.pkey ?? new Uint8Array(0), bound);
    if (listing.kind === "notCovered") return notCovered({ kind: "HistoryThrough", version: versionHex(tkey) });
    const notTheAnswer = malformed({ kind: "WrongAsOfHistory", target: versionHex(tkey) });
    if (found === undefined) return sameEntries(listing.entries, []) ? ok(null) : notTheAnswer;
    // only a state root of the profile's size is hashed, and returned: an answer with any other is never the history's
    const answer = found.stateRoot;
    if (!isSized(answer, this.hashing.size)) return notTheAnswer;
    if (!sameEntries(listing.entries, [{ key: found.pkey, valueHash: this.#bytesHash(answer) }])) return notTheAnswer;
    return ok({ version: found.version, stateRoot: answer });
  }
}
Object.freeze(VersionedTrie);
Object.freeze(VersionedTrie.prototype);

// ------------------------------------------------------------------ snapshots (section 7)

type Stage = "head" | "state" | "history" | "done";
type DataChunkKind = "state" | "history";
type CheckChunkSize = (kind: DataChunkKind, length: number) => VersionedTrieError | undefined;

function budgetArg(budget: unknown): Result<SnapshotBudget, InvalidSnapshotBudget> {
  if (!isObject(budget)) return err({ kind: "InvalidSnapshotBudget", field: "budget" });
  const items = readGuarded(budget, "items");
  if (typeof items !== "number" || !Number.isSafeInteger(items) || items < 0) return err({ kind: "InvalidSnapshotBudget", field: "items" });
  const bytes = readGuarded(budget, "bytes");
  if (typeof bytes !== "number" || !Number.isSafeInteger(bytes) || bytes < 0) return err({ kind: "InvalidSnapshotBudget", field: "bytes" });
  return ok({ items, bytes });
}

/**
 * A caller's chunk, the argument at `position`, its fields read once into a frozen copy: its kind, then its head,
 * entries or versions. One that is not a chunk, or a part of it not of its type, is a `snapshotChunk` refusal.
 */
function chunkArg<V>(x: unknown, p: VersionedTrie<V>, bound: CheckChunkSize, position: number): C<MeasuredChunk<V>> {
  const bad = argumentType("snapshotChunk", position);
  if (!isObject(x)) return err(bad);
  const kind: unknown = readGuarded(x, "kind");
  switch (kind) {
    case "head": {
      const head = headArg<V>(readGuarded(x, "head"), "snapshotChunk", position, p);
      return head.ok ? ok(Object.freeze({ kind, head: head.value })) : head;
    }
    case "state": {
      const entries = readArray<readonly [StateKey, Value], VersionedRefusal>(readGuarded(x, "entries"), "snapshotChunk", position, entryArg(bad), (n) => bound(kind, n));
      return entries.ok ? ok(Object.freeze({ kind, entries: entries.value })) : entries;
    }
    case "history": {
      const versions = readArray<readonly [V, Measured], VersionedRefusal>(readGuarded(x, "versions"), "snapshotChunk", position, versionArg(p, bad), (n) => bound(kind, n));
      return versions.ok ? ok(Object.freeze({ kind, versions: versions.value })) : versions;
    }
    default:
      return err(bad);
  }
}

const notAReader = (): TypeMismatch => receiverType("snapshotReader");
let feedSnapshot!: <V>(r: SnapshotReader<V>, snapshot: unknown) => C<Replica<V>>;
/** {@link SnapshotReader.feedBytes} of a reader `start` made, bytes that are not bytes refused as `refusal`. */
let feedBytesAt!: <V>(r: SnapshotReader<V>, bytes: unknown, refusal: TypeMismatch) => C<SnapshotReader<V>>;

type KeyedVersion<V> = readonly [version: V, stateRoot: Uint8Array, key: Uint8Array];
type BufferedData<V> =
  | { readonly kind: "state"; readonly entries: readonly (readonly [StateKey, Value])[] }
  | { readonly kind: "history"; readonly versions: readonly KeyedVersion<V>[] };

interface BufferedChunk<V> {
  readonly data: BufferedData<V>;
  readonly previous: BufferedChunk<V> | undefined;
}

interface ReaderProgress<V> {
  readonly stage: Stage;
  readonly totals: SnapshotBudget;
  readonly lastKey?: Uint8Array;
  readonly lastVersion?: Uint8Array;
  readonly headKey?: Uint8Array;
  readonly chunks?: BufferedChunk<V>;
}

/**
 * Checks a snapshot chunk by chunk against a head the caller already trusts, refusing it at the first chunk that
 * breaks a rule: one head chunk first, the trusted head; then state chunks with strictly increasing keys and no null,
 * oversized or overdeep value; then history chunks with strictly increasing versions, none after the trusted version,
 * which ends the snapshot with the trusted state root. Each data chunk holds 1 to 1024 items, within the combined
 * state and history budget. A feed returns a new reader on success and leaves this reader unchanged. Only
 * {@link finish} exposes the entries, through a replica whose roots have been verified.
 */
export class SnapshotReader<V> {
  readonly #trusted: Head<V>;
  readonly #budget: SnapshotBudget;
  readonly #progress: ReaderProgress<V>;

  private constructor(
    token: Token,
    readonly profile: VersionedTrie<V>,
    trusted: Head<V>,
    budget: SnapshotBudget,
    progress: ReaderProgress<V>,
  ) {
    this.#trusted = trusted;
    this.#budget = budget;
    this.#progress = progress;
    if (token === TOKEN) READER.stamp(this);
    Object.freeze(this);
  }

  /** The head the reader checks the snapshot against (a copy). */
  get trusted(): Head<V> {
    return copyHead(this.#trusted, this.profile.versionKey);
  }

  static {
    feedSnapshot = (r, snapshot) => r.#feedSnapshot(snapshot);
    feedBytesAt = (r, bytes, refusal) => {
      const c = decodeReaderChunk(r.profile, bytes, (kind, length) => r.#checkChunkSize(kind, length), refusal);
      return c.ok ? r.#feed(c.value) : c;
    };
    // one list of accepted chunks: a feed keeps it, or appends one node whose previous is the list it had
    provideReaderShares(
      (next, previous) =>
        READER.has(next) &&
        READER.has(previous) &&
        (next.#progress.chunks === previous.#progress.chunks || (next.#progress.chunks !== undefined && next.#progress.chunks.previous === previous.#progress.chunks)),
    );
  }

  /**
   * A reader against `trusted` under `profile`. A profile that is not a `VersionedTrie`, or a head that is not a `Head`
   * (its fields read once, its roots copied), is a `TypeMismatch`. The budget is read and checked first.
   */
  static start<V>(profile: VersionedTrie<V>, trusted: Head<V>, budget: SnapshotBudget): Result<SnapshotReader<V>, SnapshotReadRefusal> {
    const b = budgetArg(budget);
    if (!b.ok) return b;
    const p = profileArg<V>(profile, 0);
    if (!p.ok) return p;
    const h = headArg<V>(trusted, "versionedHead", 1, p.value);
    if (!h.ok) return h;
    // the reader keeps the trusted head: only one with roots of the profile's size (Malformed otherwise)
    const sized = sizedHeadOf(p.value, h.value);
    return sized.ok ? ok(new SnapshotReader(TOKEN, p.value, sized.value, b.value, { stage: "head", totals: { items: 0, bytes: 0 } })) : sized;
  }

  #next(changes: Partial<ReaderProgress<V>>): SnapshotReader<V> {
    return new SnapshotReader(TOKEN, this.profile, this.#trusted, this.#budget, { ...this.#progress, ...changes });
  }

  #overBudget(resource: SnapshotResource, amount: number): SnapshotBudgetExceeded | undefined {
    const limit = this.#budget[resource];
    const total = this.#progress.totals[resource];
    // Accepted totals and individual chunk amounts are safe integers. Compute a refusal's sum without rounding.
    if (amount <= limit - total) return undefined;
    return { kind: "TooLarge", subject: { kind: "SnapshotTotal", resource }, limit, reached: BigInt(total) + BigInt(amount) };
  }

  #checkChunkSize(kind: DataChunkKind, length: number): VersionedTrieError | undefined {
    return length < 1 || length > MAX_CHUNK_ENTRIES ? snapshotRefusal({ kind: "ChunkSize", part: kind, actual: length, maximum: MAX_CHUNK_ENTRIES }) : undefined;
  }

  #keep(data: BufferedData<V>, items: number, bytes: number, changes: Partial<ReaderProgress<V>>): C<SnapshotReader<V>> {
    const outside = this.#overBudget("bytes", bytes);
    if (outside !== undefined) return err(outside);
    const totals = { items: this.#progress.totals.items + items, bytes: this.#progress.totals.bytes + bytes };
    return ok(this.#next({ ...changes, totals, chunks: { data, previous: this.#progress.chunks } }));
  }

  /** Decodes and feeds one chunk of canonical CBOR within the reader's remaining budget. */
  feedBytes(bytes: Uint8Array): C<SnapshotReader<V>> {
    if (!READER.has(this)) return err(notAReader());
    const c = decodeReaderChunk(this.profile, bytes, (kind, length) => this.#checkChunkSize(kind, length), argumentType("bytes", 0));
    return c.ok ? this.#feed(c.value) : c;
  }

  /** Feeds one chunk; one that is not a `SnapshotChunk` (its fields read once into a copy) is a `TypeMismatch`. */
  feed(chunk: SnapshotChunk<V>): C<SnapshotReader<V>> {
    if (!READER.has(this)) return err(notAReader());
    // a caller's array is not walked past a refusal its length alone shows: the chunk's count, then the item total
    const c = chunkArg<V>(chunk, this.profile, (kind, length) => this.#checkChunkSize(kind, length) ?? this.#overBudget("items", length), 0);
    return c.ok ? this.#feed(c.value) : c;
  }

  #feed(chunk: MeasuredChunk<V>): C<SnapshotReader<V>> {
    const bad = (refusal: SnapshotRefusal): R<never> => err(snapshotRefusal(refusal));
    const key = this.profile.versionKey;
    const { stage, lastKey, lastVersion, headKey } = this.#progress;
    if (stage === "head") {
      if (chunk.kind !== "head") return bad({ kind: "MissingInitialHead" });
      const same = sameHeadOf(this.profile, chunk.head, this.#trusted);
      if (!same.ok) return same;
      return same.value ? ok(this.#next({ stage: "state" })) : bad({ kind: "UntrustedHead" });
    }
    if (chunk.kind === "head") return bad({ kind: "RepeatedHead" });
    if (stage === "state" && chunk.kind === "state") {
      const es = chunk.entries;
      // placed and of 1..1024 items: the item total, before its entries' rules (versioned-trie.md §7)
      const overItems = this.#overBudget("items", es.length);
      if (overItems !== undefined) return err(overItems);
      let bytes = 0;
      for (const [k, v] of es) {
        if (v.kind === "null") return bad({ kind: "NullValue", key: k.preview() });
        const c = checkedValueLength(k, v);
        if (!c.ok) return c;
        bytes += k.value.length + c.value; // StateKey's grammar is ASCII.
      }
      let previous = lastKey;
      for (const [k] of es) {
        const b = k.bytes();
        if (previous !== undefined && compareBytes(previous, b) >= 0) return bad({ kind: "KeysOutOfOrder", previous: Preview.of(toHexOf(previous)), next: Preview.of(toHexOf(b)) });
        previous = b;
      }
      return this.#keep(chunk, es.length, bytes, previous === undefined ? {} : { lastKey: previous });
    }
    if (stage === "done") return bad({ kind: "AfterHeadVersion" });
    if (chunk.kind === "state") return bad({ kind: "StateAfterHistory" });
    const vs = chunk.versions;
    // every state root of the hashing's size (as the wire form decodes it), then the item total, then the versions'
    // keys: Rust and Scala decode the roots first and encode the versions after the item total
    const size = this.profile.hashing.size;
    for (const [, s] of vs) {
      if (!isSized(s, size)) return invalidDigest(this.profile.hashing, "stateRoot", s.length);
    }
    const overItems = this.#overBudget("items", vs.length);
    if (overItems !== undefined) return err(overItems);
    const sized: KeyedVersion<V>[] = [];
    let bytes = 0;
    for (const [u, s] of vs) {
      const k = key.encode(u);
      if (!k.ok) return k;
      // narrowed to bytes above, before any is compared or kept
      const root = s as Uint8Array;
      sized.push([u, root, k.value]);
      bytes += k.value.length + root.length;
    }
    // the trusted head's version encoded once, for the first history chunk, and carried: never read again
    const hk = headKey === undefined ? key.encode(this.#trusted.version) : ok(headKey);
    if (!hk.ok) return hk;
    let previous = lastVersion;
    for (const [, , k] of sized) {
      if (previous !== undefined && compareBytes(previous, k) >= 0) return bad({ kind: "VersionsOutOfOrder", previous: versionHex(previous), next: versionHex(k) });
      previous = k;
    }
    for (const [, s, k] of sized) {
      if (compareBytes(k, hk.value) > 0) return bad({ kind: "VersionAfterHead", version: versionHex(k) });
      if (bytesEqual(k, hk.value) && !bytesEqual(s, this.#trusted.stateRoot)) return bad({ kind: "WrongHeadStateRoot" });
    }
    return this.#keep({ kind: "history", versions: sized }, vs.length, bytes, {
      stage: previous !== undefined && bytesEqual(previous, hk.value) ? "done" : "history",
      ...(previous === undefined ? {} : { lastVersion: previous }),
      headKey: hk.value,
    });
  }

  /** Feeds a caller's whole snapshot, argument 2 of `Replica.fromSnapshot`: one not of its type, or a part, is a `snapshot` refusal. */
  #feedSnapshot(snapshot: unknown): C<Replica<V>> {
    const bad = argumentType("snapshot", 2);
    if (!isObject(snapshot)) return err(bad);
    const head = headArg<V>(readGuarded(snapshot, "head"), "snapshot", 2, this.profile);
    if (!head.ok) return head;
    // An in-memory snapshot's head is a claim. Check its entries against the caller's trusted head.
    const state = SnapshotReader.#feedArray(
      this.#next({ stage: "state" }),
      readGuarded(snapshot, "entries"),
      bad,
      "state",
      entryArg(bad),
      (entries) => ({ kind: "state", entries }),
    );
    if (!state.ok) return state;
    const history = SnapshotReader.#feedArray(
      state.value,
      readGuarded(snapshot, "history"),
      bad,
      "history",
      versionArg(this.profile, bad),
      (versions) => ({ kind: "history", versions }),
    );
    return history.ok ? history.value.finish() : history;
  }

  static #feedArray<V, T>(
    initial: SnapshotReader<V>,
    x: unknown,
    refusal: TypeMismatch,
    kind: DataChunkKind,
    item: (e: unknown, i: number) => Result<T, TypeMismatch>,
    chunk: (items: readonly T[]) => MeasuredChunk<V>,
  ): C<SnapshotReader<V>> {
    if (!isReadableArray(x)) return err(refusal);
    const length = readGuarded(x, "length");
    if (!isArrayLength(length)) return err(refusal);
    let reader = initial;
    for (let start = 0; start < length; start += MAX_CHUNK_ENTRIES) {
      const end = Math.min(start + MAX_CHUNK_ENTRIES, length);
      // a caller's array is not walked past a refusal its length alone shows: the chunk's count, then the item total
      const outside = reader.#checkChunkSize(kind, end - start) ?? reader.#overBudget("items", end - start);
      if (outside !== undefined) return err(outside);
      // the snapshot's own refusal for a revoked array: readArrayItems names it as the snapshot, argument 2
      const items = readArrayItems(x, "snapshot", 2, item, start, end);
      if (!items.ok) return items;
      const fed = reader.#feed(chunk(items.value));
      if (!fed.ok) return fed;
      reader = fed.value;
    }
    return ok(reader);
  }

  /** Rebuilds both roots and returns the replica after they match the trusted head. */
  finish(): C<Replica<V>> {
    if (!READER.has(this)) return err(notAReader());
    if (this.#progress.stage !== "done") return err(snapshotRefusal({ kind: "IncompleteHistory" }));
    const chunks: BufferedData<V>[] = [];
    for (let chunk = this.#progress.chunks; chunk !== undefined; chunk = chunk.previous) chunks.push(chunk.data);
    return buildReplica(this.profile, this.#trusted, chunks.reverse());
  }
}
Object.freeze(SnapshotReader);
Object.freeze(SnapshotReader.prototype);

// ------------------------------------------------------------------ replicas

interface StateSlot {
  readonly key: StateKey;
  readonly value: Value;
}

interface VersionSlot<V> {
  readonly version: V;
  readonly stateRoot: Uint8Array;
}

const copyHead = <V>(h: Head<V>, key: VersionKey<V>): Head<V> => Object.freeze({ version: ownVersion(key, h.version), stateRoot: copyBytes(h.stateRoot), historyRoot: copyBytes(h.historyRoot) });

/** Whether sorted `keys` hold one key twice: compared, never hashed. */
const repeats = (keys: readonly Uint8Array[]): boolean => keys.some((k, i) => i > 0 && compareBytes(keys[i - 1] ?? k, k) === 0);

/** Whether sorted `keys` hold `key`, by binary search. */
function holds(keys: readonly Uint8Array[], key: Uint8Array): boolean {
  let [lo, hi] = [0, keys.length];
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const c = compareBytes(keys[mid] ?? key, key);
    if (c === 0) return true;
    if (c < 0) lo = mid + 1;
    else hi = mid;
  }
  return false;
}

/**
 * A caller's delta, the argument at `position`, its fields read once into a frozen copy: an optional parent head, a
 * head, upserts and removes. One that is not a delta, or a part of it not of its type, is a `delta` refusal.
 */
function deltaArg<V>(x: unknown, p: VersionedTrie<V>, position: number): Result<MeasuredDelta<V>, TypeMismatch> {
  const bad = argumentType("delta", position);
  if (!isObject(x)) return err(bad);
  const parentField: unknown = readGuarded(x, "parent");
  const parent = parentField === undefined ? ok(undefined) : headArg<V>(parentField, "delta", position, p);
  if (!parent.ok) return parent;
  const head = headArg<V>(readGuarded(x, "head"), "delta", position, p);
  if (!head.ok) return head;
  const upserts = readArray(readGuarded(x, "upserts"), "delta", position, entryArg(bad));
  if (!upserts.ok) return upserts;
  const removes = readArray(readGuarded(x, "removes"), "delta", position, (k) => (isKey(k) ? ok(k) : err(bad)));
  if (!removes.ok) return removes;
  return ok(Object.freeze({ ...(parent.value === undefined ? {} : { parent: parent.value }), head: head.value, upserts: upserts.value, removes: removes.value }));
}

const notAReplica = (): TypeMismatch => receiverType("replica");
let replicaOf!: <V>(profile: VersionedTrie<V>, head: Head<V>, state: TrieMap<StateSlot>, versions: TrieMap<VersionSlot<V>>) => Replica<V>;

/**
 * A replica of a versioned trie, held in memory and checked locally (section 7). It starts empty, or from a snapshot
 * checked against a head the caller already trusts, and follows deltas, recomputing both roots, so a forged root, a
 * dropped write or a gap is caught by the replica itself. The state and the history are each one persistent trie that
 * holds the entries and caches every node's hash: a delta re-hashes only the paths of the keys it changes, O(changed
 * keys x key length) whatever the state's size, and shares the rest with the replica it was applied to. No key a peer
 * sends is ever put in a `Map` or `Set`: keys are walked bit by bit, or compared.
 */
export class Replica<V> {
  // the replica owns every root it holds: heads and roots come in from callers and go out as copies, so no caller can
  // change a verified replica through a shared array
  readonly #head: Head<V> | null;
  // runtime-private, as the head is: the tries' nodes and slots are the replica's own, shared with the replicas it was
  // built from and the ones built from it, and reachable through no property
  readonly #state: TrieMap<StateSlot>;
  readonly #versions: TrieMap<VersionSlot<V>>;

  private constructor(
    token: Token,
    readonly profile: VersionedTrie<V>,
    head: Head<V> | null,
    state: TrieMap<StateSlot>,
    versions: TrieMap<VersionSlot<V>>,
  ) {
    this.#state = state;
    this.#versions = versions;
    // without the token the caller's head is never read, and the replica's views answer as an empty one's
    this.#head = token !== TOKEN || head === null ? null : copyHead(head, profile.versionKey);
    if (token === TOKEN) REPLICA.stamp(this);
    Object.freeze(this);
  }

  /** The head, or `null` before the first delta (a copy). */
  get head(): Head<V> | null {
    return this.#head === null ? null : copyHead(this.#head, this.profile.versionKey);
  }

  /** An empty replica under `profile`; one that is not a `VersionedTrie` is a `TypeMismatch`. */
  static empty<V>(profile: VersionedTrie<V>): Result<Replica<V>, TypeMismatch> {
    const p = profileArg<V>(profile, 0);
    return p.ok ? ok(new Replica(TOKEN, p.value, null, TrieMap.empty(p.value.hashing, p.value.stateMode), TrieMap.empty(p.value.hashing, p.value.historyMode))) : p;
  }

  /** The commitment root of the head, or `null` before the first delta. */
  root(): C<Uint8Array | null> {
    if (!REPLICA.has(this)) return err(notAReplica());
    return this.#head === null ? ok(null) : this.profile.root(this.#head);
  }

  /** The current value of `key`, if any: one walk down its path. What is not a `StateKey` is a `TypeMismatch`. */
  get(key: StateKey): Result<Value | undefined, TypeMismatch> {
    if (!REPLICA.has(this)) return err(notAReplica());
    const k = keyArg(key, 0);
    return k.ok ? ok(this.#state.get(k.value.bytes())?.value) : k;
  }

  /** The number of current entries. */
  get size(): number {
    return REPLICA.has(this) ? this.#state.size : 0;
  }

  /** Every current entry, in key order (none for a replica built from outside). */
  entries(): readonly (readonly [StateKey, Value])[] {
    return REPLICA.has(this) ? this.#state.values().map((s) => [s.key, s.value] as const) : [];
  }

  /** Every committed version with its state root, in order (none for a replica built from outside). */
  history(): readonly (readonly [V, Uint8Array])[] {
    return REPLICA.has(this) ? this.#versions.values().map((s) => [ownVersion(this.profile.versionKey, s.version), copyBytes(s.stateRoot)] as const) : [];
  }

  /**
   * Restores an in-memory snapshot against `trusted` within `budget`. Its arrays are read by index, at most
   * `MAX_CHUNK_ENTRIES` entries per chunk, and the replica is returned after both roots match.
   */
  static fromSnapshot<V>(profile: VersionedTrie<V>, trusted: Head<V>, snapshot: Snapshot<V>, budget: SnapshotBudget): Result<Replica<V>, SnapshotReadRefusal> {
    const start = SnapshotReader.start(profile, trusted, budget);
    return start.ok ? feedSnapshot(start.value, snapshot) : start;
  }

  /**
   * Reads a snapshot's chunks of canonical CBOR against `trusted` within `budget`, then verifies and restores it. `chunks` is read
   * once, as `for...of` reads it, each chunk fed as it is read (its iterator closed on a refusal); a chunk that is not a
   * `Uint8Array`, or what `for...of` would throw a `TypeError` for, is a `TypeMismatch`.
   */
  static restore<V>(profile: VersionedTrie<V>, trusted: Head<V>, chunks: Iterable<Uint8Array>, budget: SnapshotBudget): Result<Replica<V>, SnapshotReadRefusal> {
    const start = SnapshotReader.start(profile, trusted, budget);
    if (!start.ok) return start;
    // each chunk an element of argument 2: one that is not bytes is refused as that element
    const fed = foldIterable<SnapshotReader<V>, VersionedRefusal>(chunks, 2, start.value, (reader, c, i) => feedBytesAt(reader, c, argumentType("bytes", 2, i)));
    return fed.ok ? fed.value.finish() : fed;
  }

  /**
   * The replica after `delta`, which must chain from this head, raise the version, write no key twice nor both write
   * and remove one, carry only values every wire format can, and whose claimed head must be what the replica computes.
   * This replica is unchanged either way. A delta that is not a `Delta` (its fields read once each, its arrays by index,
   * its keys `StateKey`s and its values canonical values) is a `TypeMismatch`.
   */
  applyDelta(delta: Delta<V>): C<Replica<V>> {
    if (!REPLICA.has(this)) return err(notAReplica());
    const d = deltaArg<V>(delta, this.profile, 0);
    return d.ok ? this.#apply(d.value) : d;
  }

  #apply(delta: MeasuredDelta<V>): C<Replica<V>> {
    const p = this.profile;
    const parent = this.root();
    if (!parent.ok) return parent;
    const claimed = delta.parent === undefined ? ok(null) : rootOfHead(p, delta.parent, () => argumentType("delta", 0));
    if (!claimed.ok) return claimed;
    const same = parent.value === null || claimed.value === null ? parent.value === claimed.value : bytesEqual(parent.value, claimed.value);
    if (!same) {
      // the replica's root and the delta's claimed parent's, each absent for none
      const expected = parent.value === null ? {} : { expected: { kind: "Digest", hex: toHexOf(parent.value) } as const };
      const computed = claimed.value === null ? {} : { computed: toHexOf(claimed.value) };
      return err({ kind: "RootMismatch", component: "parent", ...expected, ...computed });
    }
    const nk = asArgument(p.versionKey.encode(delta.head.version), () => argumentType("delta", 0));
    if (!nk.ok) return nk;
    if (this.#head !== null) {
      const hk = p.versionKey.encode(this.#head.version);
      if (!hk.ok) return hk;
      if (compareBytes(nk.value, hk.value) <= 0) return err({ kind: "VersionNotIncreasing", head: versionHex(hk.value), next: versionHex(nk.value) });
    }
    const written = delta.upserts.map(([k]) => k.bytes()).sort(compareBytes);
    if (delta.removes.some((k) => holds(written, k.bytes()))) return malformed({ kind: "WriteRemoveOverlap" });
    if (repeats(written)) return malformed({ kind: "DuplicateWrite" });
    for (const [k, v] of delta.upserts) {
      if (v.kind === "null") return malformed({ kind: "NullUpsert", key: k.preview() });
      const c = checkedValueLength(k, v);
      if (!c.ok) return c;
    }
    // new tries sharing every untouched subtree with this replica's, which stay as they are
    let state = this.#state;
    for (const k of delta.removes) {
      const next = viaTrie(state.delete(k.bytes()));
      if (!next.ok) return next;
      state = next.value;
    }
    for (const [key, value] of delta.upserts) {
      const h = viaTrieHash(TRIE.valueHash(p.hashing, value));
      if (!h.ok) return h;
      const next = viaTrie(state.set(key.bytes(), { key, value }, h.value));
      if (!next.ok) return next;
      state = next.value;
    }
    const s = state.root;
    // the claimed roots compared as bytes: one past the digest's size (Oversized) matches no root
    const claimedState = delta.head.stateRoot;
    if (!isMeasuredBytes(claimedState) || !bytesEqual(s, claimedState)) return mismatch("state", claimedState, s);
    const versions = viaTrie(this.#versions.set(nk.value, { version: delta.head.version, stateRoot: s }, TRIE.bytesHash(p.hashing, s)));
    if (!versions.ok) return versions;
    const h = versions.value.root;
    const claimedHistory = delta.head.historyRoot;
    if (!isMeasuredBytes(claimedHistory) || !bytesEqual(h, claimedHistory)) return mismatch("history", claimedHistory, h);
    return ok(new Replica(TOKEN, p, Object.freeze({ version: delta.head.version, stateRoot: s, historyRoot: h }), state, versions.value));
  }

  static {
    replicaOf = (profile, head, state, versions) => new Replica(TOKEN, profile, head, state, versions);
  }
}
Object.freeze(Replica);
Object.freeze(Replica.prototype);

/** Rebuilds sorted state and history using the version keys captured as each chunk was fed. */
function buildReplica<V>(profile: VersionedTrie<V>, trusted: Head<V>, chunks: readonly BufferedData<V>[]): C<Replica<V>> {
  const entries: (readonly [Uint8Array, StateSlot, Uint8Array])[] = [];
  for (const chunk of chunks) {
    if (chunk.kind !== "state") continue;
    for (const [key, value] of chunk.entries) {
      const h = viaTrieHash(TRIE.valueHash(profile.hashing, value));
      if (!h.ok) return h;
      entries.push([key.bytes(), { key, value }, h.value]);
    }
  }
  const state = viaTrie(TrieMap.fromSorted(profile.hashing, profile.stateMode, entries));
  if (!state.ok) return state;
  if (!bytesEqual(state.value.root, trusted.stateRoot)) return mismatch("state", trusted.stateRoot, state.value.root);
  const versions: (readonly [Uint8Array, VersionSlot<V>, Uint8Array])[] = [];
  for (const chunk of chunks) {
    if (chunk.kind !== "history") continue;
    for (const [version, stateRoot, key] of chunk.versions) {
      versions.push([key, { version, stateRoot }, TRIE.bytesHash(profile.hashing, stateRoot)]);
    }
  }
  const history = viaTrie(TrieMap.fromSorted(profile.hashing, profile.historyMode, versions));
  if (!history.ok) return history;
  if (!bytesEqual(history.value.root, trusted.historyRoot)) return mismatch("history", trusted.historyRoot, history.value.root);
  return ok(replicaOf(profile, trusted, state.value, history.value));
}
