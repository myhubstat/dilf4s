import { describe, expect, expectTypeOf, it } from "vitest";

import { RationalValue, taggedHash, type ArrayValue, type BoolValue, type DomainTag, type IntValue, type NullValue, type Value } from "../src/index.js";
import { expectOk } from "./vectors.js";

// every public member of a class, as an object literal can hold them: what a structural look-alike at best is
type LookAlike<T> = { [K in keyof T]: T[K] };

// Each `expectTypeOf` is the test: typecheck fails if a structural look-alike were accepted as a canonical value, which
// would let invariants (reduced rationals, bounded depth) be bypassed without a cast.
describe("canonical values only come from their factories", () => {
  it("object literals are not values", () => {
    // a RationalValue is not structural
    expectTypeOf<LookAlike<RationalValue>>().not.toExtend<RationalValue>();
    // nor is an ArrayValue
    expectTypeOf<LookAlike<ArrayValue>>().not.toExtend<ArrayValue>();
    // nor an IntValue
    expectTypeOf<LookAlike<IntValue>>().not.toExtend<IntValue>();
    // nor a BoolValue
    expectTypeOf<LookAlike<BoolValue>>().not.toExtend<BoolValue>();
    // nor a NullValue
    expectTypeOf<LookAlike<NullValue>>().not.toExtend<NullValue>();
    // nor is a DomainTag: only DomainTag.of validates the grammar
    expectTypeOf<LookAlike<DomainTag>>().not.toExtend<DomainTag>();
    const forged: unknown[] = [
      { kind: "rational", depth: 0, numerator: 2n, denominator: 2n },
      { kind: "array", depth: 1, items: [] },
      { kind: "int", depth: 0, value: 1n },
      { kind: "bool", depth: 0, value: true },
      { kind: "null", depth: 0 },
      { value: "Not A Tag" },
    ];
    // so an unchecked tag cannot reach a hash, and one cast past the types is refused at run time
    expectTypeOf<typeof taggedHash>().not.toExtend<(algorithm: "SHA-256", tag: LookAlike<DomainTag>, message: Uint8Array) => unknown>();
    const unchecked = { value: "Not A Tag" } as unknown as DomainTag;
    expect(taggedHash("SHA-256", unchecked, new Uint8Array())).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "domainTag", position: 1 } } });
    expect(forged.some((x) => x instanceof RationalValue)).toBe(false);
  });

  it("factory values read as before", () => {
    const half: Value = expectOk(RationalValue.number(2n, 4n), "1/2");
    expect(half.kind === "rational" && [half.numerator, half.denominator]).toEqual([1n, 2n]);
  });
});
