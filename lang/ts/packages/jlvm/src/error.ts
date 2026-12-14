/**
 * Every way a parse or an evaluation can fail (`JlvmError.scala`), typed as `shared/schemas/jlvm-errors.cddl` types it:
 * the kinds, sites, reasons, roles, counts and constructs are the generated ones, so a native failure's wire form
 * ({@link toWire}) is the reference's for the same input. A native failure differs from its wire form only where
 * TypeScript keeps more, each typed: a decoder's whole failure (its retained cause included), the refusal under a
 * reason the wire names alone (a non-terminating decimal, a negative magnitude, an encoding past its bound), the gas
 * limit as given, the gas an evaluation needed, and an evaluator's own fault. None is rendered into the error: a message
 * is {@link messageOf}'s presentation, made here and nowhere else.
 */
import { describeFailure, err, models, refusalOf, type CanonicalError, type cbor, type codec, type DecodeFailure, type Err, type json, type Preview, type TypeMismatch, Value } from "@kd5ujc/dilf4s-core";
import { bitLengthOf, isResult, readDecodeFailure, readGuarded } from "@kd5ujc/dilf4s-core/internal";

import { opFromWire, type JlvmOp } from "./op.js";

/** A parse or evaluation failure on the wire (generated): what {@link toWire} gives for every {@link JlvmError}. */
export type JlvmWireError = models.jlvmErrors.JlvmError;

/** The kind of a {@link JlvmError} (generated). */
export type JlvmErrorKind = models.jlvmErrors.JlvmErrorKind;

/** Where an operation-level error arose: an operation's own wire name, or `var` (generated). */
export type JlvmSite = models.jlvmErrors.JlvmSite;

/** A value's kind, as the data model names it (the wire's `value-kind`). */
export type ValueKind = Value["kind"];

/** What built a value a bound refused: an operation, or an array or object literal (generated). */
export type Construct = models.jlvmErrors.JlvmConstruct;

/** How many arguments a call takes (generated). */
export type ArgumentCount = models.jlvmErrors.JlvmArgumentCount;

export const exactly = (count: number): ArgumentCount => ({ kind: "Exactly", count });
export const between = (min: number, max: number): ArgumentCount => ({ kind: "Between", min, max });
export const atLeast = (min: number): ArgumentCount => ({ kind: "AtLeast", min });

/** A name that reads like an operation but was removed (generated). */
export type RemovedOp = models.jlvmErrors.JlvmRemovedOp;

/** A name heading an array that reads as a call (generated). */
export type CallName = models.jlvmErrors.JlvmCallName;

/** Why a `var` path does not parse (generated). */
export type PathRefusal = models.jlvmErrors.JlvmPathRefusal;

/** Which argument, or which part of one, a refusal is about (generated). */
export type Role = models.jlvmErrors.JlvmRole;

/** A tree head's role in a Merkle operation (generated). */
export type TreeHead = models.jlvmErrors.JlvmTreeHead;

/** A Crypto error's cause: the family that refused, and its typed refusal (generated). */
export type JlvmCryptoCause = models.jlvmErrors.JlvmCryptoCause;

/** A cryptographic family, by its normative name. */
export type CryptoFamily = JlvmCryptoCause["kind"];

/** The typed refusal of family `F` (generated). */
export type FamilyError<F extends CryptoFamily> = Extract<JlvmCryptoCause, { readonly kind: F }>["error"];

/** The role of an operation's argument with no more particular one. */
export const ARGUMENT: Role = Object.freeze({ kind: "Argument" });

/** The kinds an operand may have, in the order the reference lists them at its site. */
export type Expected = readonly [ValueKind, ...ValueKind[]];

const kinds = (...ks: Expected): Expected => Object.freeze(ks);

/** The lists of kinds the operations expect, each in the reference's order. */
export const KINDS = Object.freeze({
  number: kinds("int", "rational"),
  int: kinds("int"),
  text: kinds("text"),
  bytes: kinds("bytes"),
  array: kinds("array"),
  map: kinds("map"),
  bytesOrText: kinds("bytes", "text"),
  textOrArray: kinds("text", "array"),
  textOrInt: kinds("text", "int"),
  bytesOrNull: kinds("bytes", "null"),
});

/**
 * Why a program is not one of this language version: the wire's reasons, a decoder's failure kept whole. `IndexFault`
 * is another SDK's own fault (a fallible deduplicating index); this SDK's index cannot fail, so it never gives one.
 */
export type MalformedReason =
  | Exclude<models.jlvmErrors.JlvmMalformedReason, { readonly kind: "Decode" | "IndexFault" }>
  | { readonly kind: "Decode"; readonly cause: DecodeFailure };

/** Why an operand has the wrong kind (generated). */
export type TypeReason = models.jlvmErrors.JlvmTypeReason;

/** Why arithmetic has no result: the wire's reasons, a non-terminating decimal with core's refusal kept. */
export type ArithmeticReason =
  | Exclude<models.jlvmErrors.JlvmArithmeticReason, { readonly kind: "NonTerminatingDecimal" }>
  | { readonly kind: "NonTerminatingDecimal"; readonly negative: boolean; readonly numeratorBits: number; readonly denominatorBits: number; readonly cause: json.DecimalError };

/** Why a value of the right kind is outside an operation's domain: the wire's reasons, a negative magnitude's refusal kept. */
export type DomainReason = Exclude<models.jlvmErrors.JlvmDomainReason, { readonly kind: "NegativeInteger" }> | { readonly kind: "NegativeInteger"; readonly cause: TypeMismatch };

/**
 * An evaluator's own fault in a cryptographic operation, never an input's (the wire's `Unavailable`): a facility built
 * once, at load, that is not there, or a package refusing an argument's JavaScript type, which every argument passed
 * to it has.
 */
export type CryptoFault =
  | { readonly kind: "Sp1Groth16Key"; readonly cause: FamilyError<"Groth16"> }
  | { readonly kind: "MerkleHashing"; readonly cause: TypeMismatch }
  | { readonly kind: "TrieHashing"; readonly cause: TypeMismatch }
  | { readonly kind: "ArgumentType"; readonly family: CryptoFamily; readonly cause: TypeMismatch }
  | { readonly kind: "KeyMode"; readonly cause: FamilyError<"Trie"> | TypeMismatch };

/** A family's refusal of an argument: the reason a `Crypto` error holding the family's typed refusal has. */
export type Refusal = Extract<models.jlvmErrors.JlvmCryptoReason, { readonly kind: "Refused" }>;

/** Why a cryptographic operation refused its input: the wire's reasons, an evaluator's fault kept typed. */
export type CryptoReason = Exclude<models.jlvmErrors.JlvmCryptoReason, { readonly kind: "Unavailable" }> | { readonly kind: "Unavailable"; readonly fault: CryptoFault };

/**
 * Which resource bound a program or value passed: the wire's reasons, with the gas limit as the caller gave it and the
 * encoder's refusal under an encoding bound kept.
 */
export type LimitReason =
  | Exclude<models.jlvmErrors.JlvmLimitReason, { readonly kind: "ValueEncoding" | "NegativeGas" | "GasRange" | "ProgramEncoding" }>
  | { readonly kind: "ValueEncoding"; readonly op: JlvmOp; readonly max: number; readonly cause?: cbor.EncodeError }
  | { readonly kind: "NegativeGas"; readonly requested: bigint }
  | { readonly kind: "GasRange"; readonly requested: bigint; readonly max: number }
  | { readonly kind: "ProgramEncoding"; readonly max: number; readonly cause: cbor.EncodeError };

/**
 * A parse or evaluation failure, native: its wire form's fields (`JlvmError.scala`), each reason with what TypeScript
 * keeps beside it, and for `OutOfGas` the gas the evaluation needed, which is informative (jlvm.md section 3).
 */
export type JlvmError =
  | { readonly kind: "Malformed"; readonly reason: MalformedReason }
  | { readonly kind: "Type"; readonly op: JlvmSite; readonly reason: TypeReason }
  | { readonly kind: "Arity"; readonly op: JlvmSite; readonly expected: ArgumentCount; readonly actual: number }
  | { readonly kind: "Arithmetic"; readonly op: JlvmSite; readonly reason: ArithmeticReason }
  | { readonly kind: "Domain"; readonly op: JlvmSite; readonly reason: DomainReason }
  | { readonly kind: "Crypto"; readonly op: JlvmSite; readonly reason: Refusal; readonly cause: JlvmCryptoCause }
  | { readonly kind: "Crypto"; readonly op: JlvmSite; readonly reason: Exclude<CryptoReason, Refusal>; readonly cause?: never }
  | { readonly kind: "Limit"; readonly reason: LimitReason }
  | { readonly kind: "OutOfGas"; readonly required: number; readonly available: number };

export const malformed = (reason: MalformedReason): JlvmError => ({ kind: "Malformed", reason });
export const typeError = (op: JlvmSite, reason: TypeReason): JlvmError => ({ kind: "Type", op, reason });
export const arity = (op: JlvmSite, expected: ArgumentCount, actual: number): JlvmError => ({ kind: "Arity", op, expected, actual });
export const arithmetic = (op: JlvmSite, reason: ArithmeticReason): JlvmError => ({ kind: "Arithmetic", op, reason });
export const domain = (op: JlvmSite, reason: DomainReason): JlvmError => ({ kind: "Domain", op, reason });
export const limit = (reason: LimitReason): JlvmError => ({ kind: "Limit", reason });

/** A `Crypto` error the operation's own checks make: no normative cause. */
export const cryptoError = (op: JlvmSite, reason: Exclude<CryptoReason, Refusal>): JlvmError => ({ kind: "Crypto", op, reason });

/** A `Crypto` error holding family `cause.kind`'s refusal of the argument `role`: its normative cause. */
export const refusedError = (op: JlvmSite, cause: JlvmCryptoCause, role: Role = ARGUMENT): JlvmError => ({ kind: "Crypto", op, reason: { kind: "Refused", role }, cause });

/** A type error for an operand that is none of the `expected` kinds. */
export const expectedKind = (op: JlvmSite, expected: Expected, v: Value, role: Role = ARGUMENT): JlvmError => typeError(op, { kind: "Expected", expected, actual: v.kind, role });

/** The construct of an operation's result. */
export const operation = (op: JlvmOp): Construct => ({ kind: "Operation", op });

/** A canonical refusal of `op`'s result: a depth bound, a duplicate key or a number past the data model's bounds. */
export const canonicalLimit = (op: JlvmOp, cause: CanonicalError): JlvmError => limit({ kind: "Canonical", construct: operation(op), cause });

/** A failed result holding `e`. */
export const fail = (e: JlvmError): Err<JlvmError> => err(e);

// ---- the wire form

/**
 * The wire view of `e` (`jlvm-errors.cddl`): its kind, site, typed reason and normative cause, nothing TypeScript keeps
 * beside them. Total: `e` is first read into a snapshot ({@link readJlvmError}), and something that is not a JLVM error
 * is {@link NOT_A_JLVM_ERROR}, never a throw. An exception the caller's own code raises (a getter, a trap) propagates.
 */
export function toWire(e: JlvmError): JlvmWireError | typeof NOT_A_JLVM_ERROR {
  const read = readJlvmError(e);
  return read === undefined ? NOT_A_JLVM_ERROR : wireOf(read);
}

/** {@link toWire} of an error this module read or made. */
function wireOf(e: JlvmError): JlvmWireError {
  switch (e.kind) {
    case "Malformed":
      return { kind: "Malformed", reason: malformedWire(e.reason) };
    case "Type":
      return { kind: "Type", op: e.op, reason: e.reason };
    case "Arity":
      return { kind: "Arity", op: e.op, expected: e.expected, actual: e.actual };
    case "Arithmetic":
      return { kind: "Arithmetic", op: e.op, reason: arithmeticWire(e.reason) };
    case "Domain":
      return { kind: "Domain", op: e.op, reason: domainWire(e.reason) };
    case "Crypto":
      return e.cause === undefined ? { kind: "Crypto", op: e.op, reason: cryptoWire(e.reason) } : { kind: "Crypto", op: e.op, reason: e.reason, cause: e.cause };
    case "Limit":
      return { kind: "Limit", reason: limitWire(e.reason) };
    case "OutOfGas":
      return { kind: "OutOfGas", available: e.available };
  }
}

function malformedWire(r: MalformedReason): models.jlvmErrors.JlvmMalformedReason {
  if (r.kind !== "Decode") return r;
  // core's wire form of a decoder's failure: its reason, the first steps of its path, and the path's length
  const d = refusalOf(r.cause);
  return d.kind === "Decode" ? d : { kind: "Canonical", cause: d.cause };
}

const arithmeticWire = (r: ArithmeticReason): models.jlvmErrors.JlvmArithmeticReason =>
  r.kind === "NonTerminatingDecimal" ? { kind: "NonTerminatingDecimal", negative: r.negative, numeratorBits: r.numeratorBits, denominatorBits: r.denominatorBits } : r;

const domainWire = (r: DomainReason): models.jlvmErrors.JlvmDomainReason => (r.kind === "NegativeInteger" ? { kind: "NegativeInteger" } : r);

const cryptoWire = (r: CryptoReason): models.jlvmErrors.JlvmCryptoReason => (r.kind === "Unavailable" ? { kind: "Unavailable" } : r);

/** The bit length of a positive gas limit, exact: how the wire names one past the largest. */
const bitLength = (n: bigint): number => bitLengthOf(n);

function limitWire(r: LimitReason): models.jlvmErrors.JlvmLimitReason {
  switch (r.kind) {
    case "ValueEncoding":
      return { kind: "ValueEncoding", op: r.op, max: r.max };
    case "NegativeGas":
      return { kind: "NegativeGas" };
    case "GasRange":
      return { kind: "GasRange", bits: bitLength(r.requested), max: r.max };
    case "ProgramEncoding":
      return { kind: "ProgramEncoding", max: r.max };
    case "NumberBits":
    case "ValueWeight":
    case "Canonical":
    case "DedupElements":
    case "SurfaceDepth":
    case "ProgramSize":
    case "ProgramDepth":
    case "CanonicalDepth":
    case "CanonicalWeight":
      return r;
  }
}

// ---- presentation: the only place a reason becomes text

/**
 * An error's message: its reason's presentation (`JlvmError.message`). Total, as {@link toWire} is: `e` is first read
 * into a snapshot, and something that is not a JLVM error is {@link NOT_A_JLVM_ERROR}.
 */
export function messageOf(e: JlvmError): string | typeof NOT_A_JLVM_ERROR {
  const read = readJlvmError(e);
  return read === undefined ? NOT_A_JLVM_ERROR : messageText(read);
}

/** {@link messageOf} of an error this module read or made. */
function messageText(e: JlvmError): string {
  switch (e.kind) {
    case "Malformed":
      return malformedMessage(e.reason);
    case "Type":
      return typeMessage(e.reason);
    case "Arity":
      return `takes ${countMessage(e.expected)} arguments, got ${e.actual.toString()}`;
    case "Arithmetic":
      return arithmeticMessage(e.reason);
    case "Domain":
      return domainMessage(e.reason);
    case "Crypto":
      return e.cause === undefined ? cryptoMessage(e.reason) : `${roleMessage(e.reason.role)}: ${e.cause.kind} refused it (${e.cause.error.kind})`;
    case "Limit":
      return limitMessage(e.reason);
    case "OutOfGas":
      return `out of gas: ${e.required.toString()} required, ${e.available.toString()} available`;
  }
}

/** A value kind as the language names it: numbers are one kind, text is a string and a map an object. */
export function kindLabel(k: ValueKind): string {
  switch (k) {
    case "null":
      return "null";
    case "bool":
      return "boolean";
    case "int":
      return "an integer";
    case "rational":
      return "a rational";
    case "text":
      return "a string";
    case "bytes":
      return "bytes";
    case "array":
      return "an array";
    case "map":
      return "an object";
  }
}

/** What to write instead of a removed operation. */
export function removedHint(op: RemovedOp): string {
  switch (op) {
    case "prove_dlog_verify":
      return 'use a one-leaf sigma_verify over {"type": "dlog"} (docs/specs/sigma.md)';
    case "prove_dhtuple_verify":
      return 'use a one-leaf sigma_verify over {"type": "dhtuple"} (docs/specs/sigma.md)';
    case "mpt_verify":
    case "smt_verify":
      return "use trie_verify (docs/specs/trie.md)";
    case "mpt_prefix_verify":
      return "use trie_prefix_verify (docs/specs/trie.md)";
    case "noop":
      return "omit it: it does nothing";
  }
}

function countMessage(c: ArgumentCount): string {
  switch (c.kind) {
    case "Exactly":
      return c.count.toString();
    case "Between":
      return `${c.min.toString()} to ${c.max.toString()}`;
    case "AtLeast":
      return `at least ${c.min.toString()}`;
  }
}

const preview = (p: Preview): string => p.toString();

/** A call name as written: an operation's own spelling (a short name, never truncated), `var`, or the removed name. */
function spelling(c: CallName): string {
  switch (c.kind) {
    case "Operation":
      return c.name.short();
    case "Variable":
      return "var";
    case "Removed":
      return c.op;
  }
}

function pathMessage(r: PathRefusal): string {
  switch (r.kind) {
    case "EmptyPathSegment":
      return `empty segment in var path ${preview(r.path)}`;
    case "EmptyBindingName":
      return `empty binding name in ${preview(r.path)}`;
  }
}

function malformedMessage(r: MalformedReason): string {
  switch (r.kind) {
    case "Canonical":
      return `not canonical JSON or CBOR: ${r.cause.kind}`;
    case "Data":
      return `the data: not canonical JSON or CBOR: ${r.cause.kind}`;
    case "Render":
      return r.cause.kind === "TooLarge" ? `the value is too large to render (over ${r.cause.limit.toString()} bytes)` : `no JSON surface form: ${r.cause.cause.kind}`;
    case "Decode":
      return `not a canonical program: ${describeFailure(r.cause)}`;
    case "NotJson":
      return "not JSON";
    case "HexTextSurface":
      return "a value with 0x-hex text has no JSON surface form";
    case "MissingSubexpression":
      return "a node without its sub-expression";
    case "ObjectShape":
      return 'object takes an object: {"object": {key: expression, ...}}';
    case "VarPathShape":
      return "a var path is text, an integer, or an expression computing one";
    case "VarArguments":
      return "var takes a path, or [path, default]";
    case "UnquotedDefault":
      return 'a var default is a literal value: quote an object or array default with {"literal": ...}';
    case "VarPath":
      return pathMessage(r.refusal);
    case "UnspellablePath":
      return `the var path ${preview(r.path)} has no text form: use the exact-segment form`;
    case "NullDefault":
      return "a var default is never null: the canonical form cannot tell it from no default";
    case "SpreadUnsupported":
      return `${r.op} does not spread its argument`;
    case "SpreadArgumentList":
      return `a spread ${r.op} takes one expression, not an argument list`;
    case "SpreadKind":
      return `a spread ${r.op} takes an array, and its argument is always ${kindLabel(r.actual)}`;
    case "BindingShadow":
      return `${preview(r.path)} starts with ${preview(r.name)}, which let binds: read the binding with a leading '$', the data as {"var": [[name, ...]]}, or a callback element's field as "$current." and the name`;
    case "ObjectKey":
      return `an object literal's keys are distinct text: ${r.cause.kind}`;
    case "FormArguments":
      return `${r.op} takes ${countMessage(r.expected)} arguments, got ${r.actual.toString()}`;
    case "BindingName":
      return `let cannot bind ${preview(r.name)}: names are non-empty, without '.' or a leading '$'`;
    case "BindingShape":
      return "a let binding is [name, expression]";
    case "BindingsShape":
      return "let takes [bindings, body]";
    case "DuplicateBinding":
      return "let binds a name twice";
    case "UnboundBinding":
      return `the binding ${preview(r.name)} is not bound`;
    case "UnsupportedOperation":
      return `${r.op} has no ${r.form} form`;
    case "ArrayCall": {
      const name = spelling(r.call);
      const call = r.call.kind === "Removed" ? `"${name}" is not an operation: ${removedHint(r.call.op)}` : `write the call as {"${name}": [...]}`;
      return `an array may not start with "${name}", which reads as a call: ${call}; quote data as {"literal": [...]}, or start it with {"literal": "${name}"}`;
    }
    case "RemovedOperation":
      return `"${r.op}" is not an operation: ${removedHint(r.op)}`;
    case "UnknownOperation":
      return `unknown operation ${preview(r.name)}: write single-key data as {"object": {...}} or {"literal": {...}}`;
  }
}

/** Which argument a refusal is about, as text. */
function roleMessage(r: Role): string {
  switch (r.kind) {
    case "Input":
      return `input[${r.index.toString()}]`;
    case "Sibling":
      return `sibling[${r.index.toString()}]`;
    case "Pair":
      return `pair[${r.index.toString()}]`;
    case "PairG1":
      return `pair[${r.index.toString()}].g1`;
    case "PairG2":
      return `pair[${r.index.toString()}].g2`;
    case "HeadRoot":
      return `${r.head}.root`;
    case "Argument":
      return "an argument";
    case "Key":
      return "key";
    case "Keys":
      return "keys";
    case "Mode":
      return "mode";
    case "Entries":
      return "entries";
    case "Prefix":
      return "prefix";
    case "From":
      return "from";
    case "Until":
      return "until";
    case "Root":
      return "root";
    case "Leaf":
      return "leaf";
    case "Rfc6962Leaf":
      return "an rfc6962 leaf";
    case "Index":
      return "index";
    case "Siblings":
      return "siblings";
    case "Depth":
      return "depth";
    case "Vkey":
      return "vkey";
    case "PublicValues":
      return "publicValues";
    case "Proof":
      return "proof";
    case "PublicKey":
      return "pk";
    case "Alpha":
      return "alpha";
    case "A":
      return "a";
    case "B":
      return "b";
    case "Point":
      return "point";
    case "Scalar":
      return "scalar";
    case "Sum":
      return "a + b";
    case "Pairing":
      return "a pair";
    case "Path":
      return "a computed path";
    case "Segment":
      return "a path segment";
    case "Spread":
      return "a spread argument";
  }
}

function faultMessage(f: CryptoFault): string {
  switch (f.kind) {
    case "Sp1Groth16Key":
      return `SP1's Groth16 verifying key is unavailable: ${f.cause.kind}`;
    case "MerkleHashing":
      return `SHA-256 Merkle hashing is unavailable: ${f.cause.kind}`;
    case "TrieHashing":
      return `SHA-256 trie hashing is unavailable: ${f.cause.kind}`;
    case "ArgumentType":
      return `${f.family} refused an argument's JavaScript type (${f.cause.kind})`;
    case "KeyMode":
      return `the trie refused a key mode's construction (${f.cause.kind})`;
  }
}

function cryptoMessage(r: Exclude<CryptoReason, Refusal>): string {
  switch (r.kind) {
    case "Unavailable":
      return faultMessage(r.fault);
    case "NoRecoveredKey":
      return "the signature recovers no key (r or s out of range, high s, or r not an x-coordinate)";
    case "ByteWidth":
      return `${roleMessage(r.role)}: expected ${r.expected.toString()} bytes, got ${r.actual.toString()}`;
    case "PairCount":
      return `at most ${r.max.toString()} pairs, got ${r.actual.toString()}`;
    case "PairWidth":
      return `pair[${r.index.toString()}]: expected [g1, g2], got ${r.actual.toString()} elements`;
    case "TreeSize":
      return `${r.head}.size is a tree size`;
    case "TreeHead":
      return `${r.head} is a tree head {root, size}`;
  }
}

function typeMessage(r: TypeReason): string {
  switch (r.kind) {
    case "Expected": {
      const where = r.role.kind === "Argument" ? "" : `${roleMessage(r.role)}: `;
      return `${where}expected ${r.expected.map(kindLabel).join(" or ")}, got ${kindLabel(r.actual)}`;
    }
    case "Entry":
      return "an entry is [key, value], with a value";
    case "Ordering":
      return `cannot order ${kindLabel(r.left)} and ${kindLabel(r.right)}`;
    case "Length":
      return `cannot take the length of ${kindLabel(r.actual)}`;
    case "TextRendering":
      return `cannot render ${kindLabel(r.actual)} as text`;
    case "Membership":
      return `cannot look for ${kindLabel(r.needle)} in ${kindLabel(r.haystack)}`;
    case "ResultText":
      return `the result is not well-formed text: ${r.cause.kind}`;
  }
}

function arithmeticMessage(r: ArithmeticReason): string {
  switch (r.kind) {
    case "DivisionByZero":
      return "division by zero";
    case "ExponentRange":
      return `the exponent must be an integer in -${r.limit.toString()}..${r.limit.toString()}`;
    case "NonTerminatingDecimal":
      return `a ${r.negative ? "negative " : ""}rational of ${r.numeratorBits.toString()}/${r.denominatorBits.toString()} bits has no finite decimal form (${r.cause.kind})`;
  }
}

function domainMessage(r: DomainReason): string {
  switch (r.kind) {
    case "EmptySeparator":
      return "the separator must not be empty";
    case "InvalidHex":
      return "expected 0x followed by an even number of lowercase hex digits";
    case "NegativeInteger":
      return `negative integer (${r.cause.kind})`;
    case "PathSegmentWidth":
      return "an integer path segment must fit in 64 bits";
    case "IntegerWidth":
      return `the width must be in 0..${r.max.toString()}`;
    case "IntegerDoesNotFit":
      return `the integer does not fit in ${r.width.toString()} bytes`;
    case "ComputedPath":
      return pathMessage(r.refusal);
    case "MerkleProfile":
      return 'the only optional profile is "rfc6962"';
    case "TrieModeShape":
      return 'a mode is {"fixed": n} or {"variable": max}';
    case "TrieMode":
      return `the trie refuses the mode: ${r.reason.kind}`;
  }
}

function constructMessage(c: Construct): string {
  switch (c.kind) {
    case "Operation":
      return c.op;
    case "ArrayLiteral":
      return "array";
    case "ObjectLiteral":
      return "object";
  }
}

function limitMessage(r: LimitReason): string {
  switch (r.kind) {
    case "NumberBits":
      return `${r.op}: a number exceeds ${r.max.toString()} bits`;
    case "ValueWeight":
      return `${constructMessage(r.construct)}: the result exceeds weight ${r.max.toString()}`;
    case "Canonical":
      return r.cause.kind === "DepthExceeded" ? `${constructMessage(r.construct)}: nests deeper than ${r.cause.limit.toString()}` : `${constructMessage(r.construct)}: ${r.cause.kind}`;
    case "ValueEncoding":
      return `${r.op}: a value's encoding is over ${r.max.toString()} bytes`;
    case "DedupElements":
      return `${r.op}: an array has more than ${r.max.toString()} elements`;
    case "SurfaceDepth":
      return `the program's JSON surface nests ${r.actual.toString()} deep, deeper than ${r.max.toString()}`;
    case "ProgramSize":
      return `the program is larger than ${r.max.toString()}`;
    case "ProgramDepth":
      return `the program nests deeper than ${r.max.toString()}`;
    case "CanonicalDepth":
      return `the program nests deeper than its canonical form allows (${r.max.toString()} levels)`;
    case "CanonicalWeight":
      return `the form weighs more than any program's, ${r.max.toString()}`;
    case "ProgramEncoding":
      return `the program's encoding is over ${r.max.toString()} bytes (${r.cause.kind})`;
    case "NegativeGas":
      return "a gas limit is negative";
    case "GasRange":
      return `a gas limit of ${bitLength(r.requested).toString()} bits is over 2^53 - 1`;
  }
}

// ---- reading an error a caller passes

/** What {@link siteOf} gives for something that is not a JLVM error: a typed sentinel, so the input is never echoed. */
export const NOT_A_JLVM_ERROR: unique symbol = Symbol("not a JLVM error");

/**
 * Where an operation-level error arose: its normative `op`; `undefined` for `Malformed`, `Limit` and `OutOfGas`.
 * What a caller passes past the types is read once per field, guarded, and something that is not a JLVM error (not an
 * object, a revoked Proxy, one revoked while it is read, an unknown kind, or an `op` that is no site) is
 * {@link NOT_A_JLVM_ERROR}. An exception the caller's own code raises (a getter, a trap) propagates.
 */
export function siteOf(e: JlvmWireError | JlvmError): JlvmSite | undefined | typeof NOT_A_JLVM_ERROR {
  const given: unknown = e;
  if (!isResult(given)) return NOT_A_JLVM_ERROR;
  const kind: unknown = readGuarded(given, "kind");
  switch (kind) {
    case "Type":
    case "Arity":
    case "Arithmetic":
    case "Domain":
    case "Crypto": {
      const op: unknown = readGuarded(given, "op");
      return isSite(op) ? op : NOT_A_JLVM_ERROR;
    }
    case "Malformed":
    case "Limit":
    case "OutOfGas":
      return undefined;
    default:
      return NOT_A_JLVM_ERROR;
  }
}

/** Whether `x` is a site: an operation's own wire name, or `var`. */
function isSite(x: unknown): x is JlvmSite {
  return x === "var" || (typeof x === "string" && opFromWire(x) !== undefined);
}

/**
 * `x` read through the generated codec `c`: encoded (which reads each field once and checks it, a revoked Proxy
 * included, never throwing) and decoded back into a snapshot of this module's own; `undefined` when `x` is not a `T`
 * within its schema's bounds. No text is made: the round trip is through the canonical data model.
 */
function through<T>(c: codec.Codec<T>, x: unknown): T | undefined {
  const encoded = c.encode(x as T);
  const decoded = encoded.ok ? c.decode(encoded.value) : undefined;
  return decoded?.ok === true ? decoded.value : undefined;
}

/**
 * `x` as a generated codec reads it, its `kind` the one this module has read already, so no field of the caller's is
 * read twice. Every other field the codec reads is read from `x` once, guarded, with `x` itself as the receiver (a
 * getter's `this` is `x`, so one reading `x`'s private fields works as it would on `x`), and is core's `REVOKED` once
 * caller code has revoked `x`, which the codec refuses. The view is a Proxy of an empty object of its own, never of `x`:
 * the engine checks no invariant against `x` (which, revoked meanwhile, would throw), and the codec asks the view
 * nothing but its fields.
 */
const kindRead = (x: object, kind: string): object => new Proxy(Object.create(null) as object, { get: (_, k) => (k === "kind" ? kind : readGuarded(x, k)) });

/** A field of `x` (an object or not), read once and guarded; `undefined` when `x` is no object to read. */
const fieldOf = (x: unknown, key: string): unknown => (isResult(x) ? readGuarded(x, key) : undefined);

/** A canonical refusal `x`, read as a snapshot ({@link through}). */
const canonicalOf = (x: unknown): CanonicalError | undefined => through(models.codecErrors.CanonicalError, x);

/** A `TypeMismatch` `x`, read as a snapshot. */
function typeMismatchOf(x: unknown): TypeMismatch | undefined {
  const e = canonicalOf(x);
  return e?.kind === "TypeMismatch" ? e : undefined;
}

/** Why a rational has no decimal (`json.DecimalError`), read as a snapshot. */
function decimalErrorOf(x: unknown): json.DecimalError | undefined {
  const e = canonicalOf(x);
  if (e?.kind === "TypeMismatch") return e;
  return e?.kind === "NotJsonRepresentable" && (e.what === "non-terminating rational" || e.what === "over-long number") ? { kind: e.kind, what: e.what } : undefined;
}

/**
 * A reader for each kind of a union, given the caller's object once its `kind` has been read as that kind: a kind
 * added to the union is a compile error until it has one, and a kind outside it has none.
 */
type ReadersOf<U extends { readonly kind: string }> = Readonly<Record<U["kind"], (x: object) => U | undefined>>;

/** The reader of `kind` among `readers`, if it names one of their kinds (own keys only: never `__proto__` or `toString`). */
function readerOf<U extends { readonly kind: string }>(readers: ReadersOf<U>, kind: unknown): ((x: object) => U | undefined) | undefined {
  return typeof kind === "string" && Object.hasOwn(readers, kind) ? readers[kind as U["kind"]] : undefined;
}

/** A hashing fault's cause: a TypeMismatch, read as a snapshot. */
const hashingFault =
  (kind: "MerkleHashing" | "TrieHashing") =>
  (x: object): CryptoFault | undefined => {
    const cause = typeMismatchOf(readGuarded(x, "cause"));
    return cause === undefined ? undefined : { kind, cause };
  };

/** The readers of an evaluator's native faults ({@link CryptoFault}): each reads that kind's fields in order. */
const FAULT_READERS: ReadersOf<CryptoFault> = Object.freeze<ReadersOf<CryptoFault>>({
  Sp1Groth16Key: (x: object): CryptoFault | undefined => {
    const cause = through(models.cryptoErrors.Groth16Error, readGuarded(x, "cause"));
    return cause === undefined ? undefined : { kind: "Sp1Groth16Key", cause };
  },
  MerkleHashing: hashingFault("MerkleHashing"),
  TrieHashing: hashingFault("TrieHashing"),
  ArgumentType: (x: object): CryptoFault | undefined => {
    const family: unknown = readGuarded(x, "family");
    if (!isTextOf(models.jlvmErrors.JlvmCryptoCauseKind, family)) return undefined;
    const cause = typeMismatchOf(readGuarded(x, "cause"));
    return cause === undefined ? undefined : { kind: "ArgumentType", family, cause };
  },
  KeyMode: (x: object): CryptoFault | undefined => {
    const given: unknown = readGuarded(x, "cause");
    if (!isResult(given)) return undefined;
    // one discriminant, read once, chooses the one codec that reads the rest: a canonical TypeMismatch, or a trie's
    // refusal (whose kinds hold no TypeMismatch)
    const causeKind: unknown = readGuarded(given, "kind");
    if (typeof causeKind !== "string") return undefined;
    const cause = causeKind === "TypeMismatch" ? typeMismatchOf(kindRead(given, causeKind)) : through(models.proofsErrors.TrieError, kindRead(given, causeKind));
    return cause === undefined ? undefined : { kind: "KeyMode", cause };
  },
});

/** A native fault of an evaluator's ({@link CryptoFault}), read as a snapshot: its kind, then that kind's fields in order. */
function faultOf(x: unknown): CryptoFault | undefined {
  if (!isResult(x)) return undefined;
  return readerOf(FAULT_READERS, readGuarded(x, "kind"))?.(x);
}

/** A malformed program's reason, read as a snapshot: the wire's, or a decoder's failure (its retained cause not kept). */
function malformedOf(r: unknown): MalformedReason | undefined {
  if (!isResult(r)) return undefined;
  const kind: unknown = readGuarded(r, "kind");
  if (typeof kind !== "string") return undefined;
  if (kind === "Decode") {
    const cause = readDecodeFailure(readGuarded(r, "cause"));
    return cause === undefined ? undefined : { kind, cause };
  }
  const wire = through(models.jlvmErrors.JlvmMalformedReason, kindRead(r, kind));
  return wire === undefined || wire.kind === "Decode" || wire.kind === "IndexFault" ? undefined : wire;
}

/** An arithmetic reason, read as a snapshot: the wire's, a non-terminating decimal with its refusal. */
function arithmeticOf(r: unknown): ArithmeticReason | undefined {
  const wire = through(models.jlvmErrors.JlvmArithmeticReason, r);
  if (wire?.kind !== "NonTerminatingDecimal") return wire;
  const cause = decimalErrorOf(fieldOf(r, "cause"));
  return cause === undefined ? undefined : { ...wire, cause };
}

/** A domain reason, read as a snapshot: the wire's, a negative magnitude with its refusal. */
function domainOf(r: unknown): DomainReason | undefined {
  const wire = through(models.jlvmErrors.JlvmDomainReason, r);
  if (wire?.kind !== "NegativeInteger") return wire;
  const cause = typeMismatchOf(fieldOf(r, "cause"));
  return cause === undefined ? undefined : { kind: "NegativeInteger", cause };
}

/** A cryptographic reason, read as a snapshot: the wire's, or `Unavailable` with the evaluator's fault. */
function cryptoReasonOf(r: unknown): CryptoReason | undefined {
  if (!isResult(r)) return undefined;
  const kind: unknown = readGuarded(r, "kind");
  if (typeof kind !== "string") return undefined;
  if (kind === "Unavailable") {
    const fault = faultOf(readGuarded(r, "fault"));
    return fault === undefined ? undefined : { kind, fault };
  }
  const wire = through(models.jlvmErrors.JlvmCryptoReason, kindRead(r, kind));
  return wire === undefined || wire.kind === "Unavailable" ? undefined : wire;
}

/** A resource bound's reason, read as a snapshot: the wire's, or one of the four TypeScript keeps more of. */
function limitOf(r: unknown): LimitReason | undefined {
  if (!isResult(r)) return undefined;
  const kind: unknown = readGuarded(r, "kind");
  if (typeof kind !== "string") return undefined;
  switch (kind) {
    case "NegativeGas": {
      const requested: unknown = readGuarded(r, "requested");
      return typeof requested === "bigint" && requested < 0n ? { kind, requested } : undefined;
    }
    case "GasRange": {
      const requested: unknown = readGuarded(r, "requested");
      if (typeof requested !== "bigint") return undefined;
      // the evaluator's one bound (its message names it), and a limit past it, checked before its bit length is taken
      const max: unknown = readGuarded(r, "max");
      if (max !== MAX_GAS_LIMIT || requested <= BigInt(MAX_GAS_LIMIT)) return undefined;
      // its wire form, checked by the codec: the requested limit's exact bit length, and the bound it exceeds
      const wire = through(models.jlvmErrors.JlvmLimitReason, { kind, bits: bitLength(requested), max });
      return wire?.kind === kind ? { kind, requested, max: MAX_GAS_LIMIT } : undefined;
    }
    default: {
      const wire = through(models.jlvmErrors.JlvmLimitReason, kindRead(r, kind));
      if (wire === undefined || wire.kind === "NegativeGas" || wire.kind === "GasRange") return undefined;
      if (wire.kind === "ValueEncoding") {
        const given: unknown = readGuarded(r, "cause");
        const cause = given === undefined ? undefined : through(models.codecErrors.EncodeError, given);
        if (given !== undefined && cause === undefined) return undefined;
        return cause === undefined ? { kind: wire.kind, op: wire.op, max: wire.max } : { kind: wire.kind, op: wire.op, max: wire.max, cause };
      }
      if (wire.kind === "ProgramEncoding") {
        const cause = through(models.codecErrors.EncodeError, readGuarded(r, "cause"));
        return cause === undefined ? undefined : { kind: wire.kind, max: wire.max, cause };
      }
      return wire;
    }
  }
}

/** The largest gas limit (`jlvm-max-gas-limit`, `gas.ts`'s `MAX_GAS_LIMIT`), the bound every `GasRange` names. */
const MAX_GAS_LIMIT: number = models.limits.JLVM_MAX_GAS_LIMIT;

/** The gas meter's saturation point (`gas.ts`'s `GAS_CAP`, 2^53): the largest `required` an `OutOfGas` error holds. */
const GAS_SATURATION = 2 ** 53;

/**
 * What a caller passes as a {@link JlvmError}, read into a snapshot of this module's own: each field it holds is read
 * once, guarded, cheapest first (the kind, then a site, then the reasons and causes), and checked as `jlvm-errors.cddl`
 * types it (the wire's parts through their generated codecs, what TypeScript keeps beside them by its own type), so the
 * snapshot is one, whatever was passed. `undefined` for something that is not a JLVM error: not an object, a revoked
 * Proxy (or one revoked while it is read), an unknown kind, a site that is none, a field missing, of another type or past
 * its schema's bound, a gas amount or bound no evaluation gives, or a `Crypto` error whose cause is not present exactly when its
 * reason is `Refused`. A snapshot keeps no retained or kept cause (a decoder's, a foreign call's). An exception the
 * caller's own code raises (a getter, a trap) propagates.
 */
function readJlvmError(given: unknown): JlvmError | undefined {
  if (!isResult(given)) return undefined;
  return readerOf(ERROR_READERS, readGuarded(given, "kind"))?.(given);
}

/** The readers of each kind of {@link JlvmError}, given the caller's object once its kind has been read: see {@link readJlvmError}. */
const ERROR_READERS: ReadersOf<JlvmError> = Object.freeze<ReadersOf<JlvmError>>({
  Malformed: (given: object): JlvmError | undefined => {
    const reason = malformedOf(readGuarded(given, "reason"));
    return reason === undefined ? undefined : { kind: "Malformed", reason };
  },
  Type: (given: object): JlvmError | undefined => {
    const op: unknown = readGuarded(given, "op");
    if (!isSite(op)) return undefined;
    const wire = through(models.jlvmErrors.JlvmError, { kind: "Type", op, reason: readGuarded(given, "reason") });
    return wire?.kind === "Type" ? wire : undefined;
  },
  Arity: (given: object): JlvmError | undefined => {
    const op: unknown = readGuarded(given, "op");
    if (!isSite(op)) return undefined;
    const expected: unknown = readGuarded(given, "expected");
    const actual: unknown = readGuarded(given, "actual");
    const wire = through(models.jlvmErrors.JlvmError, { kind: "Arity", op, expected, actual });
    return wire?.kind === "Arity" ? wire : undefined;
  },
  Arithmetic: (given: object): JlvmError | undefined => {
    const op: unknown = readGuarded(given, "op");
    if (!isSite(op)) return undefined;
    const reason = arithmeticOf(readGuarded(given, "reason"));
    return reason === undefined ? undefined : { kind: "Arithmetic", op, reason };
  },
  Domain: (given: object): JlvmError | undefined => {
    const op: unknown = readGuarded(given, "op");
    if (!isSite(op)) return undefined;
    const reason = domainOf(readGuarded(given, "reason"));
    return reason === undefined ? undefined : { kind: "Domain", op, reason };
  },
  Crypto: (given: object): JlvmError | undefined => {
    const op: unknown = readGuarded(given, "op");
    if (!isSite(op)) return undefined;
    const reason = cryptoReasonOf(readGuarded(given, "reason"));
    if (reason === undefined) return undefined;
    const cause: unknown = readGuarded(given, "cause");
    // jlvm-errors.cddl: a cause exactly when the reason is Refused, and then a family's whole refusal
    if (reason.kind !== "Refused") return cause === undefined ? { kind: "Crypto", op, reason } : undefined;
    const refused = through(models.jlvmErrors.JlvmCryptoCause, cause);
    return refused === undefined ? undefined : { kind: "Crypto", op, reason, cause: refused };
  },
  Limit: (given: object): JlvmError | undefined => {
    const reason = limitOf(readGuarded(given, "reason"));
    return reason === undefined ? undefined : { kind: "Limit", reason };
  },
  OutOfGas: (given: object): JlvmError | undefined => {
    const required: unknown = readGuarded(given, "required");
    if (typeof required !== "number" || !Number.isInteger(required) || required < 0 || required > GAS_SATURATION) return undefined;
    const wire = through(models.jlvmErrors.JlvmError, { kind: "OutOfGas", available: readGuarded(given, "available") });
    // the meter stops an evaluation only when what it needs is past what it has
    return wire?.kind === "OutOfGas" && required > wire.available ? { kind: "OutOfGas", required, available: wire.available } : undefined;
  },
});

// ---- the committed form (docs/specs/zk-jlvm.md section 2)

/**
 * What a zk-JLVM statement commits to of `e` (`zk-jlvm.cddl` `zk-jlvm-error`): its kind, its site, and its cause's
 * family and kind. What a caller passes past the types is read as {@link siteOf} reads it, once per field and guarded,
 * cheapest first, and something that is not a JLVM error is {@link NOT_A_JLVM_ERROR}: not an object, a revoked Proxy,
 * an unknown kind, an `op` that is no site, or a `Crypto` error whose reason is not one of its kinds, whose cause is
 * not present exactly when that reason is `Refused`, or whose cause is no family's refusal. An exception the caller's
 * own code raises (a getter, a trap) propagates.
 */
export function committedError(e: JlvmError): models.zkJlvm.ZkJlvmError | typeof NOT_A_JLVM_ERROR {
  const given: unknown = e;
  if (!isResult(given)) return NOT_A_JLVM_ERROR;
  const kind: unknown = readGuarded(given, "kind");
  switch (kind) {
    case "Malformed":
    case "Limit":
    case "OutOfGas":
      return { error: kind };
    case "Type":
    case "Arity":
    case "Arithmetic":
    case "Domain": {
      const op: unknown = readGuarded(given, "op");
      return isSite(op) ? { error: kind, op } : NOT_A_JLVM_ERROR;
    }
    case "Crypto": {
      const op: unknown = readGuarded(given, "op");
      if (!isSite(op)) return NOT_A_JLVM_ERROR;
      const reason: unknown = readGuarded(given, "reason");
      const reasonKind: unknown = isResult(reason) ? readGuarded(reason, "kind") : undefined;
      if (!isTextOf(models.jlvmErrors.JlvmCryptoReasonKind, reasonKind)) return NOT_A_JLVM_ERROR;
      const cause: unknown = readGuarded(given, "cause");
      // jlvm-errors.cddl: a cause exactly when the reason is Refused
      if ((reasonKind === "Refused") !== (cause !== undefined)) return NOT_A_JLVM_ERROR;
      if (cause === undefined) return { error: kind, op };
      const committed = committedCause(cause);
      return committed === NOT_A_JLVM_ERROR ? NOT_A_JLVM_ERROR : { error: kind, op, cause: committed };
    }
    default:
      return NOT_A_JLVM_ERROR;
  }
}

/**
 * A cause as a statement commits it: its family's key and its family's kind. The kind is first found among the
 * family's own kinds (its generated kind codec's), comparing text with a handful of short names, and only then read
 * into the committed form by the generated `zk-jlvm-cause` decoder.
 */
function committedCause(cause: unknown): models.zkJlvm.ZkJlvmCause | typeof NOT_A_JLVM_ERROR {
  if (!isResult(cause)) return NOT_A_JLVM_ERROR;
  const family = causeFamily(readGuarded(cause, "kind"));
  if (family === undefined) return NOT_A_JLVM_ERROR;
  const error: unknown = readGuarded(cause, "error");
  const kind: unknown = isResult(error) ? readGuarded(error, "kind") : undefined;
  if (!isTextOf(family.kinds, kind)) return NOT_A_JLVM_ERROR;
  const text = Value.text(kind);
  const form = text.ok ? Value.map([[family.key, text.value]]) : undefined;
  const committed = form?.ok === true ? models.zkJlvm.ZkJlvmCause.decode(form.value) : undefined;
  return committed?.ok === true ? committed.value : NOT_A_JLVM_ERROR;
}

/** Whether `x` is one of the texts a generated text-choice codec (a kind enum) holds, as that enum's type. */
function isTextOf<K extends string>(kinds: codec.Codec<K>, x: unknown): x is K {
  const shape = kinds.shape;
  return typeof x === "string" && shape.kind === "union" && shape.texts.includes(x);
}

/** A cause family's statement key (`zk-jlvm.cddl` `zk-jlvm-cause`) and its generated kind codec. */
interface CauseFamily {
  readonly key: "signing" | "sigma" | "zk" | "groth16" | "vrf" | "hash" | "merkle" | "trie" | "poseidon" | "poseidonMerkle";
  readonly kinds: codec.Codec<string>;
}

/** A cause's family, or `undefined` for what names no family (`jlvm-crypto-cause-kind`). */
function causeFamily(family: unknown): CauseFamily | undefined {
  switch (family) {
    case "Signing":
      return { key: "signing", kinds: models.cryptoErrors.CryptoErrorKind };
    case "Sigma":
      return { key: "sigma", kinds: models.cryptoErrors.SigmaErrorKind };
    case "Zk":
      return { key: "zk", kinds: models.cryptoErrors.ZkErrorKind };
    case "Groth16":
      return { key: "groth16", kinds: models.cryptoErrors.Groth16ErrorKind };
    case "Vrf":
      return { key: "vrf", kinds: models.cryptoErrors.VrfErrorKind };
    case "Hash":
      return { key: "hash", kinds: models.hashErrors.HashErrorKind };
    case "Merkle":
      return { key: "merkle", kinds: models.proofsErrors.MerkleErrorKind };
    case "Trie":
      return { key: "trie", kinds: models.proofsErrors.TrieErrorKind };
    case "Poseidon":
      return { key: "poseidon", kinds: models.proofsErrors.PoseidonErrorKind };
    case "PoseidonMerkle":
      return { key: "poseidonMerkle", kinds: models.proofsErrors.PoseidonMerkleErrorKind };
    default:
      return undefined;
  }
}
