import { bitLengthOf } from "./bigint.js";
import { CANONICAL_MAX_ENCODED_BYTES } from "./generated/limits.js";
import { isReadableArray, isRevokedProxy, readGuarded } from "./guard.js";
import { isArrayLength } from "./iterator.js";
import { isPreview, MAX_DECODED_PREVIEW_LENGTH, Preview, previewRefusal } from "./preview.js";

import type {
  BuildError,
  CanonicalError,
  CanonicalErrorKind,
  CodecMisuse,
  DecodeReason,
  DecodeReasonKind,
  DecodeRefusal,
  EncodeError,
  HostType,
  IntegerBound,
  JsonDecoderPath,
  JsonDecoderPathKind,
  JsonDecoderReason,
  JsonDecoderReasonKind,
  JsonKind,
  JsonSyntaxReason,
  NonCanonicalReason,
  NotJson,
  NumberBound,
  NumberBoundKind,
  NumberError,
  PathSegment,
  PathSegmentKind,
  PreviewRefusal,
  ProfilePattern,
  RenderError,
  SchemaReason,
  SchemaReasonKind,
  UnsupportedItem,
  UnsupportedItemKind,
  ValueKind,
} from "./generated/codec_errors.js";

/**
 * Why a canonical value, encoding or JSON text was refused: generated from `shared/schemas/codec-errors.cddl`, with the
 * same kinds and fields as the reference's and the Rust SDK's. A refusal describes caller input by its size or by a
 * {@link Preview}, never by the input itself (docs/specs/conformance.md section 8).
 */
export type { CanonicalError, CanonicalErrorKind, JsonSyntaxReason, NonCanonicalReason, NotJson, NumberBound, UnsupportedItem };

/**
 * Why a canonical value is not a typed model's shape (`decode-reason` of `shared/schemas/codec-errors.cddl`), and its
 * parts: a {@link DecodeFailure}'s reason, the same in every SDK.
 */
export type { CodecMisuse, DecodeReason, DecodeReasonKind, IntegerBound, PathSegment, PreviewRefusal, ProfilePattern, ValueKind };

/**
 * Why a value is outside its schema, or an argument outside its host type (`schema-reason`): `TypeMismatch`'s reason,
 * and its parts. A host case names what the call takes there ({@link HostType}), never what it was given.
 */
export type { HostType, JsonDecoderPath, JsonDecoderReason, JsonKind, SchemaReason, SchemaReasonKind };

/**
 * The codec families of `shared/schemas/codec-errors.cddl` this SDK's functions return: an encoding past a limit
 * (`EncodeError`), a JSON rendering past one (`RenderError`, a canonical refusal nested as its cause), a number that is
 * no canonical number (`NumberError`), a built value that does not build (`BuildError`), and bytes or text refused as a
 * typed model, as the wire holds it (`DecodeRefusal`).
 */
export type { BuildError, DecodeRefusal, EncodeError, NumberError, RenderError };

/**
 * The refusal of a value outside its schema, or of an argument that is not of its static type (a JavaScript caller's,
 * or one cast past the types), found in O(1) before it is read: `CanonicalError`'s `TypeMismatch`. `reason` says what
 * was expected, never what was given.
 */
export type TypeMismatch = Extract<CanonicalError, { readonly kind: "TypeMismatch" }>;

/**
 * A value whose canonical CBOR, commitment or JSON is longer than a limit, found without producing more than the limit.
 * It carries the limit only: how far past it the value goes is never measured (docs/specs/conformance.md).
 */
export type TooLarge = Extract<EncodeError, { readonly kind: "TooLarge" }>;

/**
 * `x`, every plain object and array in it frozen, however deep (a refusal's tree: its previews are frozen when made).
 * Iterative, over the few levels a refusal nests, until the worklist is empty (an `undefined` part ends nothing). Only
 * for a tree this package built (a literal, or a reader's copy): it reads every enumerable property, so it is never
 * given a caller's object, whose getters it would run and whose cycles it would follow.
 */
function deepFrozen<T>(x: T): T {
  const todo: unknown[] = [x];
  while (todo.length > 0) {
    const v = todo.pop();
    if (typeof v !== "object" || v === null || !(Array.isArray(v) || Object.getPrototypeOf(v) === Object.prototype)) continue;
    Object.freeze(v);
    const parts: readonly unknown[] = Object.values(v);
    todo.push(...parts);
  }
  return x;
}

/**
 * A `TypeMismatch` of `reason`, frozen throughout: a reason this SDK built (never a caller's object, which the public
 * `codec.typeMismatch` copies first).
 */
export const typeMismatch = (reason: SchemaReason): TypeMismatch => deepFrozen({ kind: "TypeMismatch", reason });

/**
 * The refusal of the argument at `position` (from 0, a method's receiver not counted) that is not `expected`; with
 * `element`, of that element of an array or iterable argument (from 0), the argument itself being one.
 */
export const argumentType = (expected: HostType, position: number, element?: number): TypeMismatch =>
  typeMismatch(element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element });

/** The refusal of a method's receiver that is not `expected`: an object posing as one this SDK made. */
export const receiverType = (expected: HostType): TypeMismatch => typeMismatch({ kind: "ReceiverType", expected });

/** The refusal of a part of a typed value an encoder walks that is not `expected`, the host type its codec takes. */
export const valueType = (expected: HostType): TypeMismatch => typeMismatch({ kind: "ValueType", expected });

/** The encode side of a codec used against its contract (`Misuse`): the decode side's `Misuse` of the same member. */
export const misused = (misuse: CodecMisuse): TypeMismatch => typeMismatch({ kind: "Misuse", misuse });

/**
 * `e`, the refusal of a call made on the caller's behalf whose one argument a refusal can name is the caller's argument
 * `position`: an `ArgumentType` of it names `position` (its expected type and element kept), any other refusal is `e`.
 * Read by its typed kind alone.
 */
export const rebased = (e: CanonicalError, position: number): CanonicalError =>
  e.kind === "TypeMismatch" && e.reason.kind === "ArgumentType" ? keepGiven(e, argumentType(e.reason.expected, position, e.reason.element)) : e;

/** A path step to the value at map key `key`, previewed (it may be the caller's). */
export const keySegment = (key: string): PathSegment => ({ kind: "Key", key: Preview.of(key) });

/** A path step to the array element at `index`. */
export const indexSegment = (index: number): PathSegment => ({ kind: "Index", index });

/**
 * Why a canonical value is not the expected type, and where: `path` runs from the root, a step a map key (previewed, as
 * it may be the caller's) or an array index, so a key `"[3]"` and the index 3 are distinct steps; `reason` is typed
 * (`decode-reason` of `shared/schemas/codec-errors.cddl`, the same in every SDK) and quotes caller input only through a
 * preview.
 */
export interface DecodeFailure {
  readonly path: readonly PathSegment[];
  readonly reason: DecodeReason;
  /**
   * TypeScript only: a hand-made codec's own `Canonical` cause, as it gave it (an `Error` keeps its identity, stack and
   * chain), beside the validated snapshot in `reason`, which rendering and wire encoding read. Absent for every other
   * failure; nothing reads it but the caller.
   */
  readonly cause?: unknown;
}

export function decodeFailure(reason: DecodeReason, path: readonly PathSegment[] = []): DecodeFailure {
  return { path: [...path], reason };
}

/** `failure`, one level further down (under `segment`), its retained cause kept. */
export function at(failure: DecodeFailure, segment: PathSegment): DecodeFailure {
  return placed(failure, [segment, ...failure.path]);
}

/** The most path steps a {@link DecodeRefusal} holds: the rest are counted in its `depth`. */
export const MAX_REFUSAL_PATH = 16;

/**
 * `failure` as the wire holds it (`decode-refusal`'s `Decode`): its reason, the first {@link MAX_REFUSAL_PATH} steps of
 * its path, and the whole path's length. The retained cause, which no other SDK has, is not part of it.
 */
export const refusalOf = (failure: DecodeFailure): DecodeRefusal => ({ kind: "Decode", reason: failure.reason, path: failure.path.slice(0, MAX_REFUSAL_PATH), depth: failure.path.length });

/**
 * The retained cause of each failure this package built with one, by the failure object: a failure's own `cause`
 * property is never read to find it, so a foreign object's getter can neither run nor forge one. Its keys are compared
 * by identity, which runs no caller code, a revoked Proxy's included.
 */
const retained = new WeakMap<object, unknown>();

/** A failure at `path` for `reason`, keeping `cause` beside it (and in {@link retained}). Internal to this package. */
export function withCause(path: readonly PathSegment[], reason: DecodeReason, cause: unknown): DecodeFailure {
  const failure: DecodeFailure = { path, reason, cause };
  retained.set(failure, cause);
  return failure;
}

/**
 * Whether `failure` is one this package built with a retained cause, and the cause, by its identity alone (no property
 * of it is read). Internal to this package.
 */
export function retainedCause(failure: object): { readonly cause: unknown } | undefined {
  return retained.has(failure) ? { cause: retained.get(failure) } : undefined;
}

/**
 * The refusal each hand-made encoder gave, by the validated snapshot this package made of it (see {@link givenRefusal}):
 * keyed by identity, as {@link retained} is, so no property of either is read to find it.
 */
const givenRefusals = new WeakMap<object, object>();

/**
 * A hand-made encoder's refusal `given`, read once as a canonical refusal ({@link readCanonicalError}) into a frozen
 * snapshot that keeps `given` beside it, or `undefined` when it is none. A snapshot this package made carries the
 * refusal it kept forward, so the one kept is the first hand-made encoder's. Internal to this package.
 */
export function snapshotRefusal(given: unknown): CanonicalError | undefined {
  const snapshot = readCanonicalError(given);
  return snapshot === undefined || typeof given !== "object" || given === null ? undefined : keeping(given, deepFrozen(snapshot));
}

/**
 * {@link snapshotRefusal} for what a typed encoder may refuse: a canonical refusal, or a value past the encode's weight
 * budget, `TooLarge`, its limit a size bound (0 to the encoding ceiling). The kind is read once, then that kind's
 * fields.
 */
export function snapshotEncodeRefusal(given: unknown): CanonicalError | TooLarge | undefined {
  const snapshot = readFamily(given, ENCODE_REFUSAL);
  return snapshot === undefined || typeof given !== "object" || given === null ? undefined : keeping(given, deepFrozen(snapshot));
}

/** `snapshot`, with `given` kept beside it: the refusal `given` kept, when it is a snapshot of this package's. */
function keeping<E extends CanonicalError | TooLarge>(given: object, snapshot: E): E {
  givenRefusals.set(snapshot, givenRefusals.get(given) ?? given);
  return snapshot;
}

/**
 * `to`, a refusal remade from `from` (its argument renamed, say), with the refusal as given kept beside `from` kept
 * beside `to` too, so a remapping never loses it. Internal to this SDK's packages.
 */
export function keepGiven<E extends CanonicalError>(from: CanonicalError, to: E): E {
  const kept = givenRefusals.get(from);
  if (kept !== undefined) givenRefusals.set(to, kept);
  return to;
}

/**
 * The object a hand-made encoder (a `leaf`'s function, a codec made otherwise) gave for refusal `e`, as it gave it (an
 * `Error` keeps its identity, stack and chain), when `e` is the validated snapshot this package made of it; `undefined`
 * for every other refusal (anything else, a JavaScript caller's primitive included). Found by `e`'s identity: no
 * property of it is read. Nothing reads it but the caller.
 */
export const givenRefusal = (e: CanonicalError | TooLarge): object | undefined => givenRefusals.get(e);

/** `failure` at `path`: its reason, and its retained cause when this package retained one. Internal to this package. */
export function placed(failure: DecodeFailure, path: readonly PathSegment[]): DecodeFailure {
  const kept = retainedCause(failure);
  return kept === undefined ? { path, reason: failure.reason } : withCause(path, failure.reason, kept.cause);
}

/** What {@link describeFailure} gives for something that is not a {@link DecodeFailure}. */
export const NOT_A_FAILURE = "<not a decode failure>";

/** A path as text: `<root>` when empty, else its steps joined by `.`, a key as its preview's short form, an index as `[i]`. */
export const describePath = (path: readonly PathSegment[]): string =>
  path.length === 0 ? "<root>" : path.map((s) => (s.kind === "Key" ? s.key.short() : `[${s.index.toString()}]`)).join(".");

/**
 * `failure` as text: its path from the root ({@link describePath}), then its reason ({@link describeReason}). Something
 * that is not a `DecodeFailure` (from a JavaScript caller, or a cast) is {@link NOT_A_FAILURE}: its path must be an array
 * of path segments ({@link readSegments}) and its reason a decode reason ({@link readReason}), each read once.
 */
export function describeFailure(failure: DecodeFailure): string {
  const read = readDecodeFailure(failure);
  return read === undefined ? NOT_A_FAILURE : `${describePath(read.path)}: ${describeReason(read.reason)}`;
}

/**
 * `x` read as a {@link DecodeFailure} into a snapshot: its path, an array of path segments ({@link readSegments}), and
 * its reason, a decode reason ({@link readReason}), each read once; `undefined` for anything else. The snapshot keeps
 * no retained cause. Internal to this SDK's packages.
 */
export function readDecodeFailure(x: unknown): DecodeFailure | undefined {
  if (typeof x !== "object" || x === null || isRevokedProxy(x)) return undefined;
  const path: unknown = Reflect.get(x, "path");
  // guarded, as is each segment's read: a getter run by an earlier read may have revoked what is read next
  const reason = readReason(readGuarded(x, "reason"));
  const segments = readSegments(path);
  return segments === undefined || reason === undefined ? undefined : { path: segments, reason };
}

/** What each misuse of a codec says (the reason a TypeScript caller's schema or argument gives, never an input's). */
const MISUSE: Readonly<Record<CodecMisuse, string>> = {
  schemaFunctions: "the schema's functions are not functions",
  schemaIntegerBounds: "the schema's integer bounds are not bigints",
  schemaSizeBounds: "the schema's size bounds are not a range of sizes",
  schemaPattern: "the schema's pattern is not one of the shared patterns",
  schemaTextLiteral: "the schema's literal is not a string",
  schemaIntegerLiteral: "the schema's literal is not a bigint",
  schemaName: "the schema's name is not a string",
  schemaCases: "the schema's enumeration or family cases are not of their type",
  schemaFields: "the schema's fields are not an object of record fields",
  schemaNames: "the schema's names are not arrays of strings",
  revokedFunction: "the schema's function is a revoked Proxy",
  notAValue: "expected a canonical value",
  weightBudget: "the weight budget is not a bigint",
  notAResult: "a hand-made codec gave what is not a Result",
  notACodec: "the schema's codec is not a codec",
  circularCodec: "the codec refers to itself without reading or writing a container",
  noDecoder: "a codec without a decoder",
  noEncoder: "a codec without an encoder",
  encodedNotAValue: "a hand-made codec's encoder gave what is not a canonical value",
};

/** An end of a range as text: exact, or a wider one by its sign and bit length; none for an unbounded end. */
const bound = (b: IntegerBound | undefined): string =>
  b === undefined ? "" : b.kind === "Exact" ? b.value.toString() : `${b.negative ? "-" : ""}<${b.bits.toString()}-bit integer>`;

const upTo = (n: number | undefined): string => (n === undefined ? "" : n.toString());

/** A refused integer as a message names it: by its sign and its magnitude's bit length, never its digits. */
const integer = (negative: boolean, bits: number): string => `${negative ? "a negative" : "an"} integer of ${bits.toString()} bits`;

/** `reason` as text, the presentation of a decode reason: nothing reads it back. */
export function describeReason(reason: DecodeReason): string {
  switch (reason.kind) {
    case "ExpectedType":
      return `expected ${reason.expected.join(" or ")}, got ${reason.actual}`;
    case "IntegerRange":
      return `${integer(reason.negative, reason.bits)} outside ${bound(reason.lower)}..${bound(reason.upper)}`;
    case "ByteLength":
      return `byte string of ${reason.actual.toString()} bytes, expected ${reason.lower.toString()}..${upTo(reason.upper)}`;
    case "TextLength":
      return `text of ${reason.actual.toString()} UTF-8 bytes, expected ${reason.lower.toString()}..${upTo(reason.upper)}`;
    case "ArrayLength":
      return `array of ${reason.actual.toString()} elements, expected ${reason.lower.toString()}..${upTo(reason.upper)}`;
    case "MissingKey":
      return `missing required key ${JSON.stringify(reason.key.head)}${reason.key.truncated ? "…" : ""}`;
    case "UnknownKeys":
      return `${reason.count.toString()} unknown ${reason.count === 1 ? "key" : "keys"}, the first ${reason.first.toString()}`;
    case "IntegerLiteral":
      return `expected ${bound(reason.expected)}, got ${integer(reason.negative, reason.actualBits)}`;
    case "TextLiteral":
      return `expected ${JSON.stringify(reason.expected.head)}${reason.expected.truncated ? "…" : ""}, got ${reason.actual.toString()}`;
    case "PatternMismatch":
      return `${reason.actual.toString()} does not match ${reason.pattern}`;
    case "UnknownTextAlternative":
      return `${reason.actual.toString()} is not an alternative`;
    case "NoMapAlternative":
      return `no alternative fits a map of ${reason.keys.toString()} keys`;
    case "UnknownEnumInteger":
      return `${integer(reason.negative, reason.actualBits)} is not a ${reason.enumName.short()}`;
    case "InvalidPreview":
      return `not a preview: ${reason.refusal}`;
    case "OverWeight":
      return `the value weighs over ${reason.limit.toString()}`;
    case "Canonical":
      return `not canonical: ${describeCanonicalKind(reason.cause)}`;
    case "Misuse":
      return MISUSE[reason.misuse];
  }
}

/** A canonical refusal by its kind, a `TypeMismatch` with its reason ({@link describeSchemaReason}). */
const describeCanonicalKind = (cause: CanonicalError): string => (cause.kind === "TypeMismatch" ? `TypeMismatch (${describeSchemaReason(cause.reason)})` : cause.kind);

/** A JSON decoder's reason as text. */
const describeJsonDecoderReason = (r: JsonDecoderReason): string => {
  switch (r.kind) {
    case "WrongType":
      return `expected ${r.expected.toString()}, got ${r.actual}`;
    case "MissingField":
      return "a required field is missing";
    case "Custom":
      return r.reason.toString();
  }
};

/** Where a JSON decoder refused, as text: unnamed, or its path, the steps past the first 16 counted. */
const describeJsonDecoderPath = (p: JsonDecoderPath): string =>
  p.kind === "Unnamed" ? "" : ` at ${describePath(p.segments)}${p.depth > p.segments.length ? ` (${(p.depth - p.segments.length).toString()} steps more)` : ""}`;

/**
 * `reason` as text, the presentation of a schema reason (`TypeMismatch`'s): what does not fit, never the value, and a
 * host case by the host type expected and where. Nothing reads it back.
 */
export function describeSchemaReason(reason: SchemaReason): string {
  switch (reason.kind) {
    case "ScaleBound":
      return `the scale bound ${reason.actual.toString()} is not an integer from 0 to ${reason.maximum.toString()}`;
    case "JsonDecoderRefusal":
      return `JSON decoder refusal: ${describeJsonDecoderReason(reason.reason)}${describeJsonDecoderPath(reason.path)}`;
    case "IntegerRange":
      return `${integer(reason.negative, reason.bits)} outside ${bound(reason.lower)}..${bound(reason.upper)}`;
    case "ByteLength":
      return `byte string of ${reason.actual.toString()} bytes, expected ${reason.lower.toString()}..${upTo(reason.upper)}`;
    case "TextLength":
      return `text of ${reason.actual.toString()} UTF-8 bytes, expected ${reason.lower.toString()}..${upTo(reason.upper)}`;
    case "ArrayLength":
      return `array of ${reason.actual.toString()} elements, expected ${reason.lower.toString()}..${upTo(reason.upper)}`;
    case "PatternMismatch":
      return `${reason.actual.toString()} does not match ${reason.pattern}`;
    case "IntegerLiteral":
      return `expected ${bound(reason.expected)}, got ${integer(reason.negative, reason.actualBits)}`;
    case "TextLiteral":
      return `expected ${reason.expected.toString()}, got ${reason.actual.toString()}`;
    case "UnknownTextAlternative":
      return `${reason.actual.toString()} is not an alternative`;
    case "UnknownEnumCase":
      return `not a case of ${reason.enumName.short()}`;
    case "NoAlternative":
      return `no alternative of ${reason.choiceName.short()} fits`;
    case "InvalidPreview":
      return `not a preview: ${reason.refusal}`;
    case "Misuse":
      return MISUSE[reason.misuse];
    case "ArgumentType":
      return `argument ${reason.position.toString()}${reason.element === undefined ? "" : `, element ${reason.element.toString()},`} is not ${HOST_TYPES[reason.expected]}`;
    case "ReceiverType":
      return `the receiver is not ${HOST_TYPES[reason.expected]}`;
    case "ValueType":
      return `a part of the value is not ${HOST_TYPES[reason.expected]}`;
  }
}

/** Each host type as text: a presentation, never read back. */
const HOST_TYPES: Readonly<Record<HostType, string>> = Object.freeze({
  boolean: "a boolean",
  integer: "a bigint",
  natural: "a bigint from 0",
  number: "a number",
  wholeNumber: "a number with an integer value",
  int64: "a number with an integer value from -2^63 to 2^63 - 1",
  safeSize: "a whole number from 0 to 2^53 - 1",
  uint32: "an integer from 0 to 2^32 - 1",
  uint64: "an integer from 0 to 2^64 - 1",
  text: "a string",
  scalarText: "a string without unpaired surrogates",
  character: "one character",
  bytes: "a Uint8Array",
  function: "a function",
  array: "an array",
  iterable: "an iterable",
  iteratorResult: "an iterator's step result (an object)",
  record: "an object of named fields",
  map: "a map",
  mapEntry: "a [key, value] array",
  options: "an options object",
  optional: "an optional value (Java's Optional)",
  value: "a canonical value",
  rational: "a RationalValue",
  mapShape: "a MapShape",
  preview: "a Preview",
  hashAlgorithm: "a hash algorithm's name",
  domainTag: "a DomainTag",
  hashState: "a hash state",
  hashing: "a Hashing made by startHash or TaggedHash.start",
  taggedHash: "a TaggedHash",
  buildStep: "a built-value step",
  callerResult: "a result of the type the function must give",
  backends: "the native backends the SDK loaded (Java's Backends)",
  bloomFilter: "a BloomFilter",
  signatureScheme: "a signature scheme's name",
  signingScheme: "a signing scheme's name",
  vrfSuite: "a VRF suite's name",
  signingKey: "a SigningKey",
  blsSigningKey: "a BLS12-381-PoP SigningKey",
  verifyingKey: "a verifying key",
  signature: "a signature",
  vrfProof: "a VRF proof",
  extendedKey: "an extended key",
  childIndex: "a child index",
  secret: "a secret",
  randomness: "a source of randomness",
  noRandomness: "no randomness",
  mnemonic: "a mnemonic",
  wordList: "a word list",
  wordListLanguage: "a word list's language (Java's Bip39.Language)",
  message32: "a 32-byte message",
  kesSum: "a sum KES key",
  kesProduct: "a product KES key",
  cardanoSumKes: "a Cardano sum KES key",
  kesConstruction: "a KES construction (Java's Kes.Construction)",
  kesKey: "a KES key of its construction",
  sigmaProposition: "a sigma proposition",
  groth16VerifyingKey: "a Groth16 verifying key",
  fr: "a BN254 scalar field element",
  pointPair: "a pair of curve points' bytes",
  merkleHashing: "a Merkle tree's hashing",
  merkleHead: "a Merkle head",
  inclusionProof: "an inclusion proof",
  consistencyProof: "a consistency proof",
  proofOfAlgorithm: "a proof of the hashing's algorithm",
  poseidonMerkleProof: "a Poseidon Merkle proof",
  positionedLeaf: "a [position, leaf] pair",
  keyMode: "a trie's key mode",
  trieHashing: "a trie's hashing",
  segment: "a trie key segment",
  trieProof: "a trie proof",
  verifiedTrieProof: "a verified trie proof",
  trieRecord: "a trie record",
  trieEntry: "a trie entry",
  keyValue: "a [key, value] trie pair",
  keyValueHash: "a [key, valueHash] pair",
  stateKey: "a state key",
  stateNamespace: "a state namespace",
  versionKey: "a version key",
  versionedTrie: "a versioned trie",
  versionedHead: "a versioned head",
  versionedTrieProof: "a versioned-trie proof",
  versionRoot: "a [version, root] pair",
  stateEntry: "a [stateKey, value] pair",
  verifiedState: "a verified state",
  snapshotChunk: "a snapshot chunk",
  snapshotReader: "a snapshot reader",
  snapshot: "a snapshot",
  delta: "a delta",
  replica: "a replica",
  program: "a Program",
  compiledProgram: "a Compiled program",
  bindings: "host Bindings",
  gasSchedule: "a published gas schedule",
  programSource: "a Program or an Input",
  givenProgram: "a Program, a Compiled program or an Input",
  givenData: "a canonical value or an Input",
  input: "a program's or data's text or canonical CBOR (Java's Jlvm.Input)",
} satisfies Record<HostType, string>);

// ------------------------------------------------------------------------------------------------ reading a reason

/** Every member of a closed type, from a record keyed by it, so a member added to the schema does not compile unlisted. */
const membersOf = (listed: Readonly<Record<string, true>>): readonly string[] => Object.freeze(Object.keys(listed));

const VALUE_KINDS = membersOf({ null: true, bool: true, int: true, rational: true, text: true, bytes: true, array: true, map: true } satisfies Record<ValueKind, true>);
const PATTERNS = membersOf({
  "([0-9a-f]{2})*": true,
  "0x([0-9a-f]{2})*": true,
  "0|[1-9][0-9]*": true,
  "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*": true,
} satisfies Record<ProfilePattern, true>);
const JSON_SYNTAX_REASONS = membersOf({
  expectedValue: true,
  expectedMemberName: true,
  expectedColon: true,
  expectedCommaOrBracket: true,
  expectedCommaOrBrace: true,
  trailingContent: true,
  unterminatedString: true,
  controlCharacter: true,
  invalidEscape: true,
} satisfies Record<JsonSyntaxReason, true>);
const NON_CANONICAL_REASONS = membersOf({
  nonShortestArgument: true,
  keyOrder: true,
  nullMapValue: true,
  bignumLeadingZero: true,
  bignumInRange: true,
  bignumNotBytes: true,
  rationalNotPair: true,
  rationalNotInteger: true,
  rationalDenominator: true,
  rationalNotReduced: true,
} satisfies Record<NonCanonicalReason, true>);
const NOT_JSON = membersOf({ bytes: true, "non-terminating rational": true, "over-long number": true } satisfies Record<NotJson, true>);
const PREVIEW_REFUSALS = membersOf({ headTooLong: true, lengthBelowHead: true, headNotFull: true } satisfies Record<PreviewRefusal, true>);
const MISUSES = Object.freeze(Object.keys(MISUSE));
const HOST_TYPE_MEMBERS = Object.freeze(Object.keys(HOST_TYPES));
const JSON_KINDS = membersOf({ null: true, boolean: true, number: true, string: true, array: true, object: true } satisfies Record<JsonKind, true>);

/** A size: a safe integer from 0. */
const isSize = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
/**
 * A 64-bit size: a bigint from 0 to 2^63 - 1, a field a caller's own 64-bit value can reach (a length or offset in
 * bytes; conformance.md section 6, "The integer rule").
 */
const isWideSize = (x: unknown): x is bigint => typeof x === "bigint" && x >= 0n && x <= 9223372036854775807n;
/** A size bound: a whole number from 0 to the encoding ceiling, the most any size bound is (conformance.md section 6). */
const isSizeBound = (x: unknown): x is number => isSize(x) && x <= CANONICAL_MAX_ENCODED_BYTES;
const member = (x: unknown, of: readonly string[]): x is string => typeof x === "string" && of.includes(x);

/** `x`'s field `k`, read once, guarded: a getter or Proxy trap run by an earlier read may have revoked `x`. */
const field = (x: object, k: string): unknown => readGuarded(x, k);

/** The widest end a refusal holds exactly. */
const MAX_EXACT_BITS = 128;

/*
 * The readers below copy what a caller gave into a fresh snapshot. Each reads its fields one at a time, in the schema's
 * order (codec-errors.cddl, the order the other SDKs' decoders read them), and refuses at the first that is not of its
 * type, before reading the next: a field after an invalid one is never read.
 */

/** An object (not a revoked Proxy) to read fields of. */
const isObjectToRead = (x: unknown): x is object => typeof x === "object" && x !== null && !isRevokedProxy(x);

/** An integer from 0 to 255. */
const upTo255 = (x: unknown): x is number => isSize(x) && x <= 255;

/** A 32-bit signed integer. */
const isInt32 = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= -2147483648 && x <= 2147483647;

/** A field that is a size, or `undefined`. */
const sizeOf = (x: unknown): number | undefined => (isSize(x) ? x : undefined);

/** A field that is a size bound, or `undefined`. */
const sizeBoundOf = (x: unknown): number | undefined => (isSizeBound(x) ? x : undefined);

/**
 * An integer bound, as a fresh copy, or `undefined` for anything else: an `Exact` end from -2^128 to 2^128 - 1, or a
 * `Wide` one past that, by its sign and its magnitude's bit length (more than 128), as a refusal holds an end.
 */
function readBound(x: unknown): IntegerBound | undefined {
  if (!isObjectToRead(x)) return undefined;
  const kind = field(x, "kind");
  if (kind === "Exact") {
    const value = field(x, "value");
    return typeof value === "bigint" && bitLengthOf(value) <= MAX_EXACT_BITS ? { kind, value } : undefined;
  }
  if (kind !== "Wide") return undefined;
  const negative = field(x, "negative");
  if (typeof negative !== "boolean") return undefined;
  const bits = field(x, "bits");
  return isSize(bits) && bits > MAX_EXACT_BITS ? { kind, negative, bits } : undefined;
}

/**
 * A preview a codec would write: one {@link Preview.of} built, or one decoded (brand-checked), whose head and length the
 * preview decoder accepts (`previewRefusal`), so `Preview.notText` is none. A preview is frozen and its fields are its
 * own, so reading them runs no caller code.
 */
const isWirePreview = (x: unknown): x is Preview => isPreview(x) && x.length <= MAX_DECODED_PREVIEW_LENGTH && previewRefusal(x.head, x.length) === undefined;

/**
 * `x`, an object of a closed family, as a fresh snapshot: its `kind`, read once, is one of `readers`' keys (own keys
 * only: a caller's kind is never looked up past them), and that kind's reader reads its fields into the snapshot, or
 * gives `undefined` at the first that is not of its type. Nothing reads `x` again.
 */
function readFamily<K extends string, T>(x: unknown, readers: Readonly<Record<K, (x: object) => T | undefined>>): T | undefined {
  if (!isObjectToRead(x)) return undefined;
  const kind = field(x, "kind");
  return typeof kind === "string" && Object.hasOwn(readers, kind) ? readers[kind as K](x) : undefined;
}

/** A number bound (`number-bound`), each kind's fields read into a snapshot. */
const NUMBER_BOUND: Readonly<Record<NumberBoundKind, (x: object) => NumberBound | undefined>> = Object.freeze<Record<NumberBoundKind, (x: object) => NumberBound | undefined>>({
  Digits: (x: object) => {
    const digits = field(x, "digits");
    if (!isSize(digits)) return undefined;
    const limit = field(x, "limit");
    return isSize(limit) ? { kind: "Digits", digits, limit } : undefined;
  },
  Scale: (x: object) => {
    const scale = field(x, "scale");
    if (!isInt32(scale)) return undefined;
    const limit = field(x, "limit");
    return isSize(limit) ? { kind: "Scale", scale, limit } : undefined;
  },
  Exponents: (x: object) => {
    const exponents = field(x, "exponents");
    if (!isSize(exponents)) return undefined;
    const limit = field(x, "limit");
    return isSize(limit) ? { kind: "Exponents", exponents, limit } : undefined;
  },
});

/** An unsupported CBOR item (`unsupported-item`), each kind's field read into a snapshot. */
const UNSUPPORTED_ITEM: Readonly<Record<UnsupportedItemKind, (x: object) => UnsupportedItem | undefined>> = Object.freeze<
  Record<UnsupportedItemKind, (x: object) => UnsupportedItem | undefined>
>({
  FloatOrSimple: (x: object) => {
    const info = field(x, "info");
    return upTo255(info) ? { kind: "FloatOrSimple", info } : undefined;
  },
  SimpleValue: (x: object) => {
    const value = field(x, "value");
    return upTo255(value) ? { kind: "SimpleValue", value } : undefined;
  },
  IndefiniteLength: () => ({ kind: "IndefiniteLength" }),
  ReservedInfo: (x: object) => {
    const info = field(x, "info");
    return upTo255(info) ? { kind: "ReservedInfo", info } : undefined;
  },
  Tag: (x: object) => {
    const tag = field(x, "tag");
    return typeof tag === "bigint" && tag >= 0n && tag < 2n ** 64n ? { kind: "Tag", tag } : undefined;
  },
  NonTextKey: () => ({ kind: "NonTextKey" }),
});

/** A canonical refusal whose one field is its `limit`, a size, read into a snapshot. */
const withLimit =
  (kind: "RationalTooWide" | "IntegerTooWide" | "DepthExceeded") =>
  (x: object): CanonicalError | undefined => {
    const limit = field(x, "limit");
    return isSize(limit) ? { kind, limit } : undefined;
  };

/** A canonical refusal whose one field is its `offset`, a 64-bit size, read into a snapshot. */
const withOffset =
  (kind: "UnexpectedEnd" | "TrailingBytes" | "InvalidUtf8") =>
  (x: object): CanonicalError | undefined => {
    const offset = field(x, "offset");
    return isWideSize(offset) ? { kind, offset } : undefined;
  };

/**
 * An optional field of `x`, read once: absent (`undefined`), what `read` makes of it, or `null` when it is there but
 * not of its type.
 */
function optionalField<T>(x: object, key: string, read: (v: unknown) => T | undefined): T | undefined | null {
  const v = field(x, key);
  if (v === undefined) return undefined;
  return read(v) ?? null;
}

/** A path step (`path-segment`): a map key, as a codec writes a preview, or an array index, a size. */
const PATH_SEGMENT: Readonly<Record<PathSegmentKind, (x: object) => PathSegment | undefined>> = Object.freeze<Record<PathSegmentKind, (x: object) => PathSegment | undefined>>({
  Key: (x: object) => {
    const key = field(x, "key");
    return isWirePreview(key) ? { kind: "Key", key } : undefined;
  },
  Index: (x: object) => {
    const index = field(x, "index");
    return isSize(index) ? { kind: "Index", index } : undefined;
  },
});

/**
 * `x` as a path, a fresh array of fresh steps, or `undefined` when it is not one: an array (read by index, its length
 * once, each step once and read as {@link PATH_SEGMENT} reads one) of at most `max` steps. Internal to this package.
 */
export function readSegments(x: unknown, max: number = Number.MAX_SAFE_INTEGER): readonly PathSegment[] | undefined {
  const length: unknown = isReadableArray(x) ? (x as readonly unknown[]).length : undefined;
  if (!isArrayLength(length) || length > max) return undefined;
  const out: PathSegment[] = [];
  for (let i = 0; i < length; i++) {
    const s = readFamily(readGuarded(x as readonly unknown[], i), PATH_SEGMENT);
    if (s === undefined) return undefined;
    out.push(s);
  }
  return out;
}

/** A JSON decoder's reason (`json-decoder-reason`), each kind's fields read into a snapshot. */
const JSON_DECODER_REASON: Readonly<Record<JsonDecoderReasonKind, (x: object) => JsonDecoderReason | undefined>> = Object.freeze<
  Record<JsonDecoderReasonKind, (x: object) => JsonDecoderReason | undefined>
>({
  WrongType: (x: object) => {
    const expected = field(x, "expected");
    if (!isWirePreview(expected)) return undefined;
    const actual = field(x, "actual");
    return member(actual, JSON_KINDS) ? { kind: "WrongType", expected, actual: actual as JsonKind } : undefined;
  },
  MissingField: () => ({ kind: "MissingField" }),
  Custom: (x: object) => {
    const reason = field(x, "reason");
    return isWirePreview(reason) ? { kind: "Custom", reason } : undefined;
  },
});

/** Where a JSON decoder refused (`json-decoder-path`): unnamed, or at most 16 steps and the whole path's length. */
const JSON_DECODER_PATH: Readonly<Record<JsonDecoderPathKind, (x: object) => JsonDecoderPath | undefined>> = Object.freeze<
  Record<JsonDecoderPathKind, (x: object) => JsonDecoderPath | undefined>
>({
  Unnamed: () => ({ kind: "Unnamed" }),
  Path: (x: object) => {
    const segments = readSegments(field(x, "segments"), MAX_REFUSAL_PATH);
    if (segments === undefined) return undefined;
    const depth = field(x, "depth");
    return isSize(depth) ? { kind: "Path", segments, depth } : undefined;
  },
});

/**
 * The size fields of a length reason: `actual` (a byte string's, a 64-bit size; a text's or an array's, a size), then
 * the bounds `lower` and an optional `upper` (size bounds, never past the encoding ceiling), each read before the next.
 */
function lengthFields<A extends number | bigint>(
  x: object,
  isActual: (v: unknown) => v is A,
): { readonly actual: A; readonly lower: number; readonly upper?: number } | undefined {
  const actual = field(x, "actual");
  if (!isActual(actual)) return undefined;
  const lower = field(x, "lower");
  if (!isSizeBound(lower)) return undefined;
  const upper = optionalField(x, "upper", sizeBoundOf);
  if (upper === null) return undefined;
  return { actual, lower, ...(upper === undefined ? {} : { upper }) };
}

/** The host type a host case expects, read once: one of {@link HOST_TYPES}' keys, or `undefined`. */
const hostTypeOf = (x: object): HostType | undefined => {
  const expected = field(x, "expected");
  return member(expected, HOST_TYPE_MEMBERS) ? (expected as HostType) : undefined;
};

/**
 * A schema reason (`schema-reason`, `TypeMismatch`'s): each kind with its fields, read into a snapshot in the schema's
 * order, each of its type before the next is read. Keyed by the generated kinds, so a kind added to the schema does
 * not compile until it is read here.
 */
const SCHEMA_REASON: Readonly<Record<SchemaReasonKind, (x: object) => SchemaReason | undefined>> = Object.freeze<Record<SchemaReasonKind, (x: object) => SchemaReason | undefined>>({
  ScaleBound: (x: object) => {
    const actual = field(x, "actual");
    if (!isInt32(actual)) return undefined;
    const maximum = field(x, "maximum");
    return isInt32(maximum) ? { kind: "ScaleBound", actual, maximum } : undefined;
  },
  JsonDecoderRefusal: (x: object) => {
    const reason = readFamily(field(x, "reason"), JSON_DECODER_REASON);
    if (reason === undefined) return undefined;
    const path = readFamily(field(x, "path"), JSON_DECODER_PATH);
    return path === undefined ? undefined : { kind: "JsonDecoderRefusal", reason, path };
  },
  IntegerRange: (x: object) => {
    const negative = field(x, "negative");
    if (typeof negative !== "boolean") return undefined;
    const bits = field(x, "bits");
    if (!isSize(bits)) return undefined;
    const lower = optionalField(x, "lower", readBound);
    if (lower === null) return undefined;
    const upper = optionalField(x, "upper", readBound);
    if (upper === null) return undefined;
    return { kind: "IntegerRange", negative, bits, ...(lower === undefined ? {} : { lower }), ...(upper === undefined ? {} : { upper }) };
  },
  ByteLength: (x: object) => {
    const f = lengthFields(x, isWideSize);
    return f === undefined ? undefined : { kind: "ByteLength", ...f };
  },
  TextLength: (x: object) => {
    const f = lengthFields(x, isSize);
    return f === undefined ? undefined : { kind: "TextLength", ...f };
  },
  // an encoded array's length is 64-bit (an array of a zero-sized type may be any length in another SDK's memory)
  ArrayLength: (x: object) => {
    const f = lengthFields(x, isWideSize);
    return f === undefined ? undefined : { kind: "ArrayLength", ...f };
  },
  PatternMismatch: (x: object) => {
    const pattern = field(x, "pattern");
    if (!member(pattern, PATTERNS)) return undefined;
    const actual = field(x, "actual");
    return isWirePreview(actual) ? { kind: "PatternMismatch", pattern: pattern as ProfilePattern, actual } : undefined;
  },
  IntegerLiteral: (x: object) => {
    const expected = readBound(field(x, "expected"));
    if (expected === undefined) return undefined;
    const negative = field(x, "negative");
    if (typeof negative !== "boolean") return undefined;
    const actualBits = field(x, "actualBits");
    return isSize(actualBits) ? { kind: "IntegerLiteral", expected, negative, actualBits } : undefined;
  },
  TextLiteral: (x: object) => {
    const expected = field(x, "expected");
    if (!isWirePreview(expected)) return undefined;
    const actual = field(x, "actual");
    return isWirePreview(actual) ? { kind: "TextLiteral", expected, actual } : undefined;
  },
  UnknownTextAlternative: (x: object) => {
    const actual = field(x, "actual");
    return isWirePreview(actual) ? { kind: "UnknownTextAlternative", actual } : undefined;
  },
  UnknownEnumCase: (x: object) => {
    const enumName = field(x, "enumName");
    return isWirePreview(enumName) ? { kind: "UnknownEnumCase", enumName } : undefined;
  },
  NoAlternative: (x: object) => {
    const choiceName = field(x, "choiceName");
    return isWirePreview(choiceName) ? { kind: "NoAlternative", choiceName } : undefined;
  },
  InvalidPreview: (x: object) => {
    const refusal = field(x, "refusal");
    return member(refusal, PREVIEW_REFUSALS) ? { kind: "InvalidPreview", refusal: refusal as PreviewRefusal } : undefined;
  },
  Misuse: (x: object) => {
    const misuse = field(x, "misuse");
    return member(misuse, MISUSES) ? { kind: "Misuse", misuse: misuse as CodecMisuse } : undefined;
  },
  ArgumentType: (x: object) => {
    const expected = hostTypeOf(x);
    if (expected === undefined) return undefined;
    const position = field(x, "position");
    if (!isSize(position)) return undefined;
    const element = optionalField(x, "element", sizeOf);
    if (element === null) return undefined;
    return { kind: "ArgumentType", expected, position, ...(element === undefined ? {} : { element }) };
  },
  ReceiverType: (x: object) => {
    const expected = hostTypeOf(x);
    return expected === undefined ? undefined : { kind: "ReceiverType", expected };
  },
  ValueType: (x: object) => {
    const expected = hostTypeOf(x);
    return expected === undefined ? undefined : { kind: "ValueType", expected };
  },
});

/**
 * `x` as a schema reason, a fresh copy of what was read, or `undefined` when it is not one (see {@link SCHEMA_REASON}).
 * Internal to this package: a caller codec's `TypeMismatch` is read through it.
 */
export const readSchemaReason = (x: unknown): SchemaReason | undefined => readFamily(x, SCHEMA_REASON);

/**
 * `x` as a canonical refusal (`canonical-error`), a fresh copy of what was read, or `undefined` when it is not one: its
 * kind one of the family's, each of that kind's fields of its type (see {@link CANONICAL_ERROR}). Internal to this
 * package: a hand-made encoder's refusal is read through it.
 */
export const readCanonicalError = (x: unknown): CanonicalError | undefined => readFamily(x, CANONICAL_ERROR);


/**
 * A canonical refusal (`canonical-error`): each kind with its fields, read into a snapshot in the schema's order and
 * each of its type before the next is read (closed choices from their lists, previews as a codec writes them, nested
 * families read the same way). Keyed by the generated kinds, so a kind added to the schema does not compile until it
 * is read here.
 */
const CANONICAL_ERROR: Readonly<Record<CanonicalErrorKind, (x: object) => CanonicalError | undefined>> = Object.freeze<
  Record<CanonicalErrorKind, (x: object) => CanonicalError | undefined>
>({
  UnpairedSurrogate: () => ({ kind: "UnpairedSurrogate" }),
  DuplicateKey: (x: object) => {
    const key = field(x, "key");
    return isWirePreview(key) ? { kind: "DuplicateKey", key } : undefined;
  },
  RationalTooWide: withLimit("RationalTooWide"),
  IntegerTooWide: withLimit("IntegerTooWide"),
  JsonSyntax: (x: object) => {
    const offset = field(x, "offset");
    if (!isSize(offset)) return undefined;
    const reason = field(x, "reason");
    return member(reason, JSON_SYNTAX_REASONS) ? { kind: "JsonSyntax", offset, reason: reason as JsonSyntaxReason } : undefined;
  },
  InvalidNumber: (x: object) => {
    const length = optionalField(x, "length", sizeOf);
    if (length === null) return undefined;
    const offset = optionalField(x, "offset", sizeOf);
    if (offset === null) return undefined;
    const bound = optionalField(x, "bound", (b) => readFamily(b, NUMBER_BOUND));
    if (bound === null) return undefined;
    return {
      kind: "InvalidNumber",
      ...(length === undefined ? {} : { length }),
      ...(offset === undefined ? {} : { offset }),
      ...(bound === undefined ? {} : { bound }),
    };
  },
  NotJsonRepresentable: (x: object) => {
    const what = field(x, "what");
    return member(what, NOT_JSON) ? { kind: "NotJsonRepresentable", what: what as NotJson } : undefined;
  },
  TypeMismatch: (x: object) => {
    const reason = readFamily(field(x, "reason"), SCHEMA_REASON);
    return reason === undefined ? undefined : { kind: "TypeMismatch", reason };
  },
  UnexpectedEnd: withOffset("UnexpectedEnd"),
  TrailingBytes: withOffset("TrailingBytes"),
  DepthExceeded: withLimit("DepthExceeded"),
  NonCanonical: (x: object) => {
    const offset = field(x, "offset");
    if (!isWideSize(offset)) return undefined;
    const reason = field(x, "reason");
    return member(reason, NON_CANONICAL_REASONS) ? { kind: "NonCanonical", offset, reason: reason as NonCanonicalReason } : undefined;
  },
  Unsupported: (x: object) => {
    const offset = field(x, "offset");
    if (!isWideSize(offset)) return undefined;
    const item = readFamily(field(x, "item"), UNSUPPORTED_ITEM);
    return item === undefined ? undefined : { kind: "Unsupported", offset, item };
  },
  InvalidUtf8: withOffset("InvalidUtf8"),
});

/**
 * A typed encoder's refusal: a canonical refusal's kinds, and `TooLarge` with a size bound as its limit (`0` to the
 * encoding ceiling, which no budget as applied passes).
 */
const ENCODE_REFUSAL: Readonly<Record<CanonicalErrorKind | "TooLarge", (x: object) => CanonicalError | TooLarge | undefined>> = Object.freeze<
  Record<CanonicalErrorKind | "TooLarge", (x: object) => CanonicalError | TooLarge | undefined>
>({
  ...CANONICAL_ERROR,
  TooLarge: (x: object) => {
    const limit = field(x, "limit");
    return isSizeBound(limit) ? { kind: "TooLarge", limit } : undefined;
  },
});

/** A value-kind array of 1 to 8 members, read by index (its length once), as a fresh copy. */
function readKinds(x: unknown): readonly ValueKind[] | undefined {
  const length: unknown = isReadableArray(x) ? (x as readonly unknown[]).length : undefined;
  if (!isArrayLength(length) || length < 1 || length > 8) return undefined;
  const out: ValueKind[] = [];
  for (let i = 0; i < length; i++) {
    const k: unknown = readGuarded(x as readonly unknown[], i);
    if (!member(k, VALUE_KINDS)) return undefined;
    out.push(k as ValueKind);
  }
  return out;
}

/**
 * `x` as a decode reason, a fresh copy of what was read, or `undefined` when it is not one: an object (not a revoked
 * Proxy) whose `kind`, read once, is a decode-reason kind, and that kind's fields, read in the schema's order, each of
 * its type before the next is read. A `Canonical` reason's cause must be a canonical refusal, one of `CanonicalError`'s
 * kinds with that kind's fields of their types, and is copied as the rest is, so rendering and encoding the reason read
 * only the snapshot, never the caller's object again. A preview must be one a codec writes (brand-checked, and as the
 * preview decoder accepts it), kept as the `Preview` it is; an integer bound is exact within 128 bits and wide past
 * them. Internal to this package: a hand-made codec's refusal is read through it.
 */
export function readReason(x: unknown): DecodeReason | undefined {
  return readReasonGiven(x)?.reason;
}

/**
 * {@link readReason}, and a `Canonical` reason's cause as the caller gave it (the object read, never read again): a
 * hand-made codec's failure keeps it beside the snapshot (`DecodeFailure.cause`). Internal to this package.
 */
export function readReasonGiven(x: unknown): { readonly reason: DecodeReason; readonly cause?: unknown } | undefined {
  if (!isObjectToRead(x)) return undefined;
  const kind: unknown = field(x, "kind");
  const only = (reason: DecodeReason | undefined): { readonly reason: DecodeReason } | undefined => (reason === undefined ? undefined : { reason });
  switch (kind) {
    case "ExpectedType": {
      const expected = readKinds(field(x, "expected"));
      if (expected === undefined) return undefined;
      const actual = field(x, "actual");
      return member(actual, VALUE_KINDS) ? { reason: { kind, expected, actual: actual as ValueKind } } : undefined;
    }
    case "IntegerRange": {
      const negative = field(x, "negative");
      if (typeof negative !== "boolean") return undefined;
      const bits = field(x, "bits");
      if (!isSize(bits)) return undefined;
      const lower = optionalField(x, "lower", readBound);
      if (lower === null) return undefined;
      const upper = optionalField(x, "upper", readBound);
      if (upper === null) return undefined;
      return { reason: { kind, negative, bits, ...(lower === undefined ? {} : { lower }), ...(upper === undefined ? {} : { upper }) } };
    }
    case "ByteLength": {
      const f = lengthFields(x, isWideSize);
      return only(f === undefined ? undefined : { kind, ...f });
    }
    case "TextLength":
    case "ArrayLength": {
      const f = lengthFields(x, isSize);
      return only(f === undefined ? undefined : { kind, ...f });
    }
    case "MissingKey": {
      const key = field(x, "key");
      return only(isWirePreview(key) ? { kind, key } : undefined);
    }
    case "UnknownKeys": {
      const count = field(x, "count");
      if (!isSize(count)) return undefined;
      const first = field(x, "first");
      return only(isWirePreview(first) ? { kind, count, first } : undefined);
    }
    case "IntegerLiteral": {
      const expected = readBound(field(x, "expected"));
      if (expected === undefined) return undefined;
      const negative = field(x, "negative");
      if (typeof negative !== "boolean") return undefined;
      const actualBits = field(x, "actualBits");
      return only(isSize(actualBits) ? { kind, expected, negative, actualBits } : undefined);
    }
    case "TextLiteral": {
      const expected = field(x, "expected");
      if (!isWirePreview(expected)) return undefined;
      const actual = field(x, "actual");
      return only(isWirePreview(actual) ? { kind, expected, actual } : undefined);
    }
    case "PatternMismatch": {
      const pattern = field(x, "pattern");
      if (!member(pattern, PATTERNS)) return undefined;
      const actual = field(x, "actual");
      return only(isWirePreview(actual) ? { kind, pattern: pattern as ProfilePattern, actual } : undefined);
    }
    case "UnknownTextAlternative": {
      const actual = field(x, "actual");
      return only(isWirePreview(actual) ? { kind, actual } : undefined);
    }
    case "NoMapAlternative": {
      const keys = field(x, "keys");
      return only(isSize(keys) ? { kind, keys } : undefined);
    }
    case "UnknownEnumInteger": {
      const enumName = field(x, "enumName");
      if (!isWirePreview(enumName)) return undefined;
      const negative = field(x, "negative");
      if (typeof negative !== "boolean") return undefined;
      const actualBits = field(x, "actualBits");
      return only(isSize(actualBits) ? { kind, enumName, negative, actualBits } : undefined);
    }
    case "InvalidPreview": {
      const refusal = field(x, "refusal");
      return only(member(refusal, PREVIEW_REFUSALS) ? { kind, refusal: refusal as PreviewRefusal } : undefined);
    }
    case "OverWeight": {
      const limit = field(x, "limit");
      return only(typeof limit === "bigint" && limit >= 0n && limit < 2n ** 64n ? { kind, limit } : undefined);
    }
    case "Canonical": {
      // the cause read once: its snapshot is the reason's, and the object as given is kept beside it
      const given = field(x, "cause");
      const cause = readFamily(given, CANONICAL_ERROR);
      return cause === undefined ? undefined : { reason: { kind, cause }, cause: given };
    }
    case "Misuse": {
      const misuse = field(x, "misuse");
      return only(member(misuse, MISUSES) ? { kind, misuse: misuse as CodecMisuse } : undefined);
    }
    default:
      return undefined;
  }
}
