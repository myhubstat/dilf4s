/**
 * Host bindings (jlvm.md section 4.1): names a program reads as `$name`, each bound to a canonical value, null
 * included. A name bound to null is bound: it reads as null, where an unbound name is `Malformed`. That is why they are
 * not a canonical map, which holds no null.
 */
import { isValue, Preview, type CanonicalError, type Result, type TypeMismatch, type Value } from "@kd5ujc/dilf4s-core";
import { argumentType, close, compareCodePoints, isArrayLength, isReadableArray, isResult, isWellFormed, openWith, readGuarded, readStep, walksAsArray } from "@kd5ujc/dilf4s-core/internal";

/** The key the constructor takes, private to this module: without it, what it builds is no bindings. */
const KEY: unique symbol = Symbol("bindings");

/** A name bound twice: core's `DuplicateKey`, the name previewed, as a canonical map refuses a key given twice. */
export type DuplicateName = Extract<CanonicalError, { readonly kind: "DuplicateKey" }>;

/** Why {@link Bindings.of} made no bindings: an argument not of its type, or a name bound twice. */
export type BindingsError = TypeMismatch | DuplicateName;

/** The refusal of the entries (argument 0), or of their entry `i`, that is not of its type. */
const refused = (e: TypeMismatch): { readonly ok: false; readonly error: TypeMismatch } => ({ ok: false, error: e });
const NOT_ITERABLE = argumentType("iterable", 0);

/**
 * Keeps the `i`th entry read, a `[name, value]` array (its two items read once each, guarded), or the refusal of the
 * entry: not an array, a name that is not a string, or a value that is not a canonical value.
 */
function entry(kept: (readonly [string, Value])[], e: unknown, i: number): TypeMismatch | undefined {
  if (!isReadableArray(e)) return argumentType("mapEntry", 0, i);
  // guarded: the name's read (a Proxy's trap) may have revoked the entry; neither check takes REVOKED
  const name: unknown = readGuarded(e, 0);
  const value: unknown = readGuarded(e, 1);
  if (typeof name !== "string") return argumentType("text", 0, i);
  if (!isValue(value)) return argumentType("value", 0, i);
  kept.push([name, value]);
  return undefined;
}

/** The bindings of `kept`, sorted by code point, unless a name is bound twice (`DuplicateKey`, the name previewed). */
function sorted(kept: (readonly [string, Value])[]): Result<Bindings, BindingsError> {
  kept.sort((a, b) => compareCodePoints(a[0], b[0]));
  for (let i = 1; i < kept.length; i++) {
    const name = kept[i]?.[0];
    if (name !== undefined && name === kept[i - 1]?.[0]) return { ok: false, error: { kind: "DuplicateKey", key: Preview.of(name) } };
  }
  return { ok: true, value: make(kept) };
}

// set once, by the static block
let isBindingsOf!: (x: object) => boolean;
let make!: (entries: readonly (readonly [string, Value])[]) => Bindings;
let entriesOf!: (b: Bindings) => readonly (readonly [string, Value])[];

/**
 * Names bound to values, null included, sorted by code point and found by binary search: names are compared, never
 * hashed. Made only by {@link Bindings.of}.
 */
export class Bindings {
  readonly #entries: readonly (readonly [string, Value])[];
  /** Whether {@link Bindings.of} made it, with its key: JavaScript can call a private constructor. */
  readonly #made: boolean;
  private constructor(key: symbol, entries: readonly (readonly [string, Value])[]) {
    this.#made = key === KEY;
    this.#entries = this.#made ? entries : [];
    Object.freeze(this);
  }

  static {
    isBindingsOf = (x) => #made in x && x.#made;
    make = (entries) => new Bindings(KEY, entries);
    entriesOf = (b) => b.#entries;
  }

  /** No bindings. */
  static readonly none: Bindings = new Bindings(KEY, []);

  /**
   * The bindings of `entries`, read once, in order, as `for...of` reads them: each a `[name, value]` array whose name
   * is a string and whose value a canonical value (a null value too), and no name twice (`DuplicateKey`, the name
   * previewed). Anything else is a `TypeMismatch` (of the entries, or of their entry by its position in the order read),
   * as is an iteration protocol of the wrong shape (where `for...of` throws a `TypeError`) and a revoked Proxy anywhere
   * in it. Read with core's iterator helpers, as `MapValue.of` reads its entries; an exception
   * raised by the caller's own code (an iterator, a getter, a trap) propagates, the iterator closed first.
   */
  static of(entries: Iterable<readonly [string, Value]>): Result<Bindings, BindingsError> {
    const given: unknown = entries;
    // an object, or a function, as for...of accepts either; a revoked Proxy is neither to read
    if (!isResult(given)) return refused(NOT_ITERABLE);
    const method: unknown = Reflect.get(given, Symbol.iterator);
    const kept: (readonly [string, Value])[] = [];
    // an array the intrinsic iterator would walk is read as it would, by index, with nothing to close
    if (walksAsArray(given, method)) {
      for (let i = 0; ; i++) {
        // the length each step, as the array iterator reads it, each read guarded: one may have revoked the array
        const length: unknown = readGuarded(given, "length");
        if (!isArrayLength(length)) return refused(NOT_ITERABLE);
        if (i >= length) break;
        const bad = entry(kept, readGuarded(given, i), i);
        if (bad !== undefined) return refused(bad);
      }
      return sorted(kept);
    }
    const read = openWith<unknown>(given, method);
    if (read === undefined) return refused(NOT_ITERABLE);
    // as for...of: the iterator is closed for a refusal, or a throw, while an entry is read, never for one from its own
    // next() or from reading its result
    let reading = false;
    try {
      for (let i = 0; ; i++) {
        const r = readStep(read.next());
        if (r === undefined) return refused(argumentType("iteratorResult", 0));
        if (r.done) return sorted(kept);
        reading = true;
        const bad = entry(kept, r.value, i);
        if (bad !== undefined) return refused(bad);
        reading = false;
      }
    } finally {
      if (reading) close(read);
    }
  }

  /** The value bound to `name` (null if bound to null), or `undefined` if unbound: O(log n) comparisons. */
  get(name: string): Value | undefined {
    // a name that is not a string (from a JavaScript caller) names no binding
    if (typeof (name as unknown) !== "string") return undefined;
    let [lo, hi] = [0, this.#entries.length];
    for (; lo < hi; ) {
      const mid = (lo + hi) >>> 1;
      const e = this.#entries[mid];
      if (e === undefined) return undefined;
      const c = compareCodePoints(e[0], name);
      if (c === 0) return e[1];
      if (c < 0) lo = mid + 1;
      else hi = mid;
    }
    return undefined;
  }

  /** The number of names bound. */
  get size(): number {
    return this.#entries.length;
  }
}

// the class and its prototype frozen: no caller can replace `get`, which the machine calls, or `none`
Object.freeze(Bindings);
Object.freeze(Bindings.prototype);

/** Whether `x` is {@link Bindings} this package made: its private field, never its prototype. O(1). */
export function isBindings(x: unknown): x is Bindings {
  return typeof x === "object" && x !== null && isBindingsOf(x);
}

/**
 * The entries of bindings {@link Bindings.of} made, sorted by code point (UTF-8 byte order): a proved call's bindings
 * digest reads them in that order (`proved.ts`). For this package's own use; the package does not export it.
 */
export const bindingEntries = (b: Bindings): readonly (readonly [string, Value])[] => entriesOf(b);

/**
 * The first name of `b` that is not text (it holds a lone surrogate), in code-point order with a lone surrogate as its
 * own code point, or `undefined`: the entries are sorted in that order, so the first found is the first. One pass over
 * the names, O(their total length). For this package's own use; the package does not export it.
 */
export function firstNotText(b: Bindings): string | undefined {
  for (const [name] of entriesOf(b)) if (!isWellFormed(name)) return name;
  return undefined;
}
