/**
 * The one sanctioned catch: `attempt` gives a foreign call's value, or what it threw under the call's closed tag, kept
 * whole; `keepThrown` keeps that beside a refusal by the refusal's identity, and `thrownCause` gives it back, reading
 * nothing of the refusal.
 */
import { describe, expect, it } from "vitest";

import { ArrayValue, BloomFilter, codec, hashCommitment, hashParts, MapValue, NullValue, thrownCause, type Thrown } from "../src/index.js";
import { attempt, isArrayGuarded, isReadableArray, isRevokedProxy, keepThrown, MapShape, readGuarded, REVOKED } from "../src/internal.js";
import { expectOk } from "./vectors.js";

describe("attempt", () => {
  it("gives the call's value, with or without an argument", () => {
    expect(attempt("arrayIsArray", Array.isArray, [])).toStrictEqual({ ok: true, value: true });
    expect(attempt("jsonParse", () => JSON.parse("[1]") as unknown)).toStrictEqual({ ok: true, value: [1] });
  });

  it("passes exactly the arguments given: none, or the one, even when it is undefined", () => {
    const count = (...given: readonly unknown[]): number => given.length;
    expect(attempt("jsonParse", count), "none").toStrictEqual({ ok: true, value: 0 });
    expect(attempt("jsonParse", count, undefined), "one").toStrictEqual({ ok: true, value: 1 });
  });

  it("gives what the call threw under its tag, kept whole and frozen, never its text", () => {
    const r = attempt("jsonParse", (t: string): unknown => JSON.parse(t), "{");
    expect(r.ok).toBe(false);
    const thrown = r.ok ? undefined : r.error;
    expect(thrown === undefined ? undefined : Object.keys(thrown), "a tag and what was thrown").toEqual(["call", "thrown"]);
    expect(thrown?.call).toBe("jsonParse");
    expect(thrown?.thrown).toBeInstanceOf(SyntaxError);
    expect(Object.isFrozen(thrown)).toBe(true);
    const revoked = Proxy.revocable([], {});
    revoked.revoke();
    const intrinsic = attempt("arrayIsArray", Array.isArray, revoked.proxy);
    expect(intrinsic.ok ? undefined : intrinsic.error.thrown, "an engine intrinsic's throw").toBeInstanceOf(TypeError);
  });

  it("keeps a thrown value that is no Error as it is", () => {
    const value = { not: "an error" };
    const r = attempt("jsonParse", (): never => {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- the point is a foreign call that throws no Error
      throw value;
    });
    expect(r).toStrictEqual({ ok: false, error: { call: "jsonParse", thrown: value } });
    expect(r.ok ? undefined : r.error.thrown, "its identity").toBe(value);
  });
});

describe("the guard, for an object whose prototypes reach a revoked Proxy", () => {
  const revoked = Proxy.revocable({ kind: "x" }, {});
  revoked.revoke();

  it("answers it as revoked, and reads it as REVOKED, never a throw, at any depth", () => {
    const below: object = Object.create(revoked.proxy) as object;
    const further: object = Object.create(below) as object;
    for (const [label, o] of [
      ["its prototype", below],
      ["its prototype's prototype", further],
    ] as const) {
      expect(isRevokedProxy(o), label).toBe(true);
      expect(readGuarded(o, "kind"), label).toBe(REVOKED);
    }
    expect(isRevokedProxy(Object.create(null) as object), "no prototype").toBe(false);
    expect(readGuarded(Object.create({ kind: "y" }) as object, "kind"), "an ordinary chain").toBe("y");
  });

  it("refuses an array whose prototype is one even when it is empty, as a reader refuses a non-array, never taking it as empty", () => {
    const empty: unknown[] = [];
    Object.setPrototypeOf(empty, revoked.proxy);
    expect(isArrayGuarded(empty), "an array by its brand").toBe(true);
    expect(isReadableArray(empty), "no array a reader takes").toBe(false);
    expect(isReadableArray([]), "an ordinary empty array").toBe(true);
    const notAnArray = (position: number): unknown => ({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "array", position } } });
    expect(ArrayValue.of(empty as never), "ArrayValue.of").toStrictEqual(notAnArray(0));
    expect(hashParts("SHA-256", empty as never), "hashParts").toStrictEqual(notAnArray(1));
    expect(hashCommitment("SHA-256", empty as never, NullValue.instance), "hashCommitment's prefix").toStrictEqual(notAnArray(1));
    expect(hashCommitment("SHA-256", empty as never, 5 as never), "hashCommitment's prefix, before its value").toStrictEqual(notAnArray(1));
    expect(BloomFilter.ledger().add(empty as never), "a Bloom filter's items").toStrictEqual(notAnArray(0));
    expect(BloomFilter.ledger().addValues(empty as never), "a Bloom filter's values").toStrictEqual(notAnArray(0));
    expect(ArrayValue.of([]).ok, "an ordinary empty array, taken").toBe(true);
    expect(codec.oneOfText("a", empty as never), "codec.oneOfText's alternatives, never asked for a method").toStrictEqual(notAnArray(1));
    expect(codec.oneOfText("a", 5 as never), "alternatives that are not an array").toStrictEqual(notAnArray(1));
    expect(codec.oneOfText("a", ["b", "a"]).ok, "one of ordinary alternatives").toBe(true);
    const during = Proxy.revocable(["b", "c", "a"], {
      get: (t, k, r) => {
        if (k === "1") during.revoke();
        return Reflect.get(t, k, r) as unknown;
      },
    });
    expect(codec.oneOfText("a", during.proxy), "alternatives an alternative's read revokes: no array, never a text not among them").toStrictEqual(notAnArray(1));
    const entry: unknown[] = ["k", NullValue.instance];
    Object.setPrototypeOf(entry, revoked.proxy);
    expect(MapValue.of([entry as never]), "a map entry whose prototype is one: no entry").toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "mapEntry", position: 0, element: 0 } },
    });
    // an internal map shape's keys and its values (the JLVM's own arrays), read by index: a hole asks the prototype
    const holes: unknown[] = [];
    holes.length = 2;
    Object.setPrototypeOf(holes, revoked.proxy);
    expect(MapShape.of(holes as never), "MapShape.of's keys").toStrictEqual(notAnArray(0));
    const shape = expectOk(MapShape.of(["a", "b"]), "a shape");
    expect(shape.map(holes as never), "a shape's values").toStrictEqual(notAnArray(0));
    expect(shape.map([NullValue.instance]).ok, "ordinary values, one missing, taken").toBe(true);
    const revokedBy = (at: string, target: unknown[]) => {
      const r = Proxy.revocable(target, {
        get: (t, k, rcv) => {
          if (k === at) r.revoke();
          return Reflect.get(t, k, rcv) as unknown;
        },
      });
      return r.proxy;
    };
    expect(MapShape.of(revokedBy("0", ["a", "b"]) as never), "keys a key's read revokes").toStrictEqual(notAnArray(0));
    expect(shape.map(revokedBy("0", [NullValue.instance, NullValue.instance]) as never), "values a value's read revokes").toStrictEqual(notAnArray(0));
    // a map entry a text map's encoder reads from its iterable of entries
    const textMap = codec.textMap(codec.uint);
    expect(textMap.encode([entry] as never), "an entry whose prototype is one: no entry").toStrictEqual({
      ok: false,
      error: { kind: "TypeMismatch", reason: { kind: "ValueType", expected: "mapEntry" } },
    });
    expect(textMap.encode(new Map([["k", 1n]])).ok, "an ordinary entry, encoded").toBe(true);
  });

  it("asks each link again once a prototype trap, which the walk runs, has revoked one already passed", () => {
    const self = Proxy.revocable(Object.create({ kind: "z" }) as object, {
      getPrototypeOf: (t) => {
        self.revoke();
        return Reflect.getPrototypeOf(t);
      },
    });
    expect(isRevokedProxy(self.proxy), "revoked by its own trap during the walk").toBe(true);
    const outer = Proxy.revocable({}, {});
    const middle = new Proxy(Object.create(outer.proxy) as object, {
      getPrototypeOf: (t) => {
        outer.revoke();
        return Reflect.getPrototypeOf(t);
      },
    });
    expect(readGuarded(Object.create(middle) as object, "kind"), "a deeper link revoked by a trap above it").toBe(REVOKED);
  });

  it("asks 4096 prototypes whole, and refuses a longer chain, revoked past the bound or not, and an endless one", () => {
    /** An object with `links` prototypes, the last `bottom`, `Object.prototype` (or none) not counted. */
    const chainOf = (bottom: object, links: number): object => {
      let o = bottom;
      for (let i = 1; i < links; i++) o = Object.create(o) as object;
      return Object.create(o) as object;
    };
    const asked = Proxy.revocable({ kind: "w" }, {});
    asked.revoke();
    expect(isRevokedProxy(chainOf({ kind: "w" }, 4096)), "4096 prototypes, every one asked").toBe(false);
    expect(readGuarded(chainOf({ kind: "w" }, 4096), "kind"), "read through 4096").toBe("w");
    expect(isRevokedProxy(chainOf(Object.create(null) as object, 4096)), "4096 ending in a null prototype").toBe(false);
    expect(isRevokedProxy(chainOf(asked.proxy, 4096)), "a revoked 4096th, asked").toBe(true);
    expect(isRevokedProxy(chainOf(revoked.proxy, 4097)), "a revoked 4097th, past the walk").toBe(true);
    expect(readGuarded(chainOf(revoked.proxy, 4097), "kind"), "read through it").toBe(REVOKED);
    expect(isRevokedProxy(chainOf({ kind: "w" }, 4097)), "4097, none revoked: refused all the same").toBe(true);
    const endless: object = new Proxy({}, { getPrototypeOf: () => endless });
    expect(isRevokedProxy(endless), "a trap's endless chain").toBe(true);
  });
});

describe("keepThrown and thrownCause", () => {
  const cause: Thrown<"jsonParse"> = Object.freeze({ call: "jsonParse", thrown: new SyntaxError("x") });

  it("keep a cause beside the refusal it led to, by identity, leaving the refusal's shape as it was", () => {
    const refusal = Object.freeze({ kind: "NotAPoint" });
    expect(keepThrown(refusal, cause), "the refusal itself").toBe(refusal);
    expect(thrownCause(refusal)).toBe(cause);
    expect(refusal).toStrictEqual({ kind: "NotAPoint" });
    expect(thrownCause({ kind: "NotAPoint" }), "an equal copy keeps nothing").toBeUndefined();
  });

  it("give nothing for what no throw led to, or what is no object, and read nothing of a refusal", () => {
    for (const x of [undefined, null, 5, "NotAPoint", Symbol("s"), {}]) expect(thrownCause(x)).toBeUndefined();
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    expect(thrownCause(revoked.proxy), "a revoked Proxy is not read").toBeUndefined();
    const reads: PropertyKey[] = [];
    const watched = new Proxy({}, { get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r) as unknown), getPrototypeOf: (t) => (reads.push("prototype"), Reflect.getPrototypeOf(t)) });
    expect(thrownCause(watched)).toBeUndefined();
    expect(reads).toEqual([]);
  });
});
