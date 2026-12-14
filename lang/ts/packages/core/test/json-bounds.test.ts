import { describe, expect, it } from "vitest";

import { magnitudeBitsOf, twosAndFives } from "../src/bigint.js";
import { decimalRefusal } from "../src/decimal.js";
import { json, RationalValue, Value, type Result } from "../src/index.js";
import { expectOk, int } from "./vectors.js";

// JSON numbers have at most 10,000 significant digits, counted on the text before any conversion, and render only
// within the same bounds, so that a rendering always reads back
describe("JSON number bounds", () => {
  const digits = (n: number): string => "9".repeat(n);

  it("10,000 digits read and write; leading zeros are not counted", () => {
    const ones = "1".repeat(10000);
    const v = expectOk(json.parse(ones), "parses");
    expect(json.renderWithin(v, json.MAX_RENDER_BYTES)).toEqual({ ok: true, value: ones });
    const small = expectOk(json.parse(`0.${"0".repeat(10000)}2e1`), "parses");
    expect(json.renderWithin(small, json.MAX_RENDER_BYTES)).toEqual({ ok: true, value: `0.${"0".repeat(9999)}2` });
    // within the digit and scale bounds, but past the data model's: 10,000 nines (33220 bits), 1/10^10000
    expect(json.parse(digits(10000))).toEqual({ ok: false, error: { kind: "IntegerTooWide", limit: 33219 } });
    expect(json.parse(`0.${"0".repeat(9999)}1`)).toEqual({ ok: false, error: { kind: "RationalTooWide", limit: 33219 } });
    expect(json.parse(`1e${"0".repeat(20000)}2`)).toEqual({ ok: true, value: int(100n) });
  });

  it("more digits are refused by their length", () => {
    expect(json.parse(digits(10001))).toEqual({ ok: false, error: { kind: "InvalidNumber", length: 10001, offset: 0, bound: { kind: "Digits", digits: 10001, limit: 10000 } } });
    expect(json.parse(`0.${"1".repeat(10001)}e1`)).toMatchObject({ ok: false, error: { kind: "InvalidNumber", bound: { kind: "Digits", digits: 10001 } } });
    expect(json.parse(`1e${"1".repeat(10001)}`)).toMatchObject({ ok: false, error: { kind: "InvalidNumber", bound: { kind: "Digits", digits: 10001 } } });
    // both past the bound: the significand's count, as every SDK reports it
    expect(json.parse(`${"1".repeat(10002)}e${"1".repeat(10001)}`)).toMatchObject({ ok: false, error: { kind: "InvalidNumber", bound: { kind: "Digits", digits: 10002 } } });
    expect(json.parse(`1e${"9".repeat(20)}`)).toMatchObject({ ok: false, error: { kind: "InvalidNumber", bound: { kind: "Scale", scale: -2147483648, limit: 10000 } } });
  });

  it("rendering refuses what would not read back", () => {
    // every integer renders: the widest, of either sign, has 10,000 digits
    for (const n of [(1n << 33219n) - 1n, -(1n << 33219n)]) {
      expect(json.renderWithin(int(n), json.MAX_RENDER_BYTES)).toEqual({ ok: true, value: n.toString() });
      expect(n.toString().replace("-", "").length).toBe(10000);
    }
    // 1/5^14400 (33436 bits) is no value at all (MAX_RATIONAL_BITS); 1/5^14306 (33218 bits) is, at a scale past the bound
    expect(Value.number(1n, 5n ** 14400n)).toEqual({ ok: false, error: { kind: "RationalTooWide", limit: 33219 } });
    const wide = expectOk(Value.number(1n, 5n ** 14306n), "1/5^14306");
    expect(json.renderWithin(wide, json.MAX_RENDER_BYTES)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "over-long number" } } });
    const third = expectOk(Value.number(1n, 3n), "1/3");
    expect(json.renderWithin(third, json.MAX_RENDER_BYTES)).toStrictEqual({ ok: false, error: { kind: "Canonical", cause: { kind: "NotJsonRepresentable", what: "non-terminating rational" } } });
  });

  it("a rational's decimal is found without writing it, as writing it finds, at the digit and scale bounds", () => {
    // every numerator within two of d 10^(10000 - s) and of the powers of two either side of it, of either sign, and 1
    // and 3, over denominators of every kind: the cases of the reference's and the Rust SDK's own tests
    const denominators = [2n, 5n, 10n, 3n, 7n * 2n ** 10n, 2n ** 4000n, 5n ** 4000n, 2n ** 3n * 5n ** 9997n, 2n ** 9999n * 5n, 2n ** 10000n, 5n ** 10000n, 2n ** 10001n];
    const counts = new Map<string, number>();
    for (const d of denominators) {
      const [factors] = twosAndFives(d);
      const scale = factors === undefined ? 0 : Math.max(...factors);
      const atBound = d * 10n ** BigInt(Math.max(0, 10000 - scale));
      const bits = BigInt(magnitudeBitsOf(atBound));
      const centres = [atBound, 1n << bits, 1n << (bits - 1n)];
      const numerators = [...centres.flatMap((c) => [-2n, -1n, 0n, 1n, 2n].map((delta) => c + delta)), 1n, 3n].flatMap((n) => [-n, n]);
      for (const n of numerators) {
        const v = Value.number(n, d);
        if (!v.ok || v.value.kind !== "rational") continue;
        const written = json.decimal(v.value);
        const expected = written.ok ? undefined : written.error.kind === "NotJsonRepresentable" ? written.error.what : written.error.kind;
        expect(decimalRefusal(v.value), `${n.toString()} / ${d.toString()}`).toBe(expected);
        const key = expected ?? "written";
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
    }
    expect(counts).toEqual(
      new Map([
        ["written", 170],
        ["over-long number", 102],
        ["non-terminating rational", 6],
      ]),
    );
  });

  // The seeded cases the Scala, Rust and TypeScript cores draw alike (splitmix64 from 0x6a6c766d), so that each one's
  // check is held to its own renderer on the same rationals, and the outcomes pinned below are the same three times
  // over. A case is a denominator 2^twos 5^fives, one time in twenty times 3, 7, 9, 11, 13 or 2^61 - 1, over a numerator
  // near the digit bound for it (d 10^(10000 - max(twos, fives))), near a power of two there, or of any width.
  class DecimalCases {
    static readonly #mask = (1n << 64n) - 1n;
    #state: bigint;

    constructor(seed: bigint) {
      this.#state = seed;
    }

    get state(): bigint {
      return this.#state;
    }

    next(): bigint {
      this.#state = (this.#state + 0x9e3779b97f4a7c15n) & DecimalCases.#mask;
      const mixed = ((this.#state ^ (this.#state >> 30n)) * 0xbf58476d1ce4e5b9n) & DecimalCases.#mask;
      const again = ((mixed ^ (mixed >> 27n)) * 0x94d049bb133111ebn) & DecimalCases.#mask;
      return again ^ (again >> 31n);
    }

    below(bound: bigint): bigint {
      return this.next() % bound;
    }

    // a number exactly `width` bits wide: ceil(width / 64) draws, most significant first, cut to `width` bits, its top bit set
    bits(width: bigint): bigint {
      let drawn = 0n;
      for (let i = 0n; i < (width + 63n) / 64n; i++) drawn = (drawn << 64n) | this.next();
      return (drawn & ((1n << width) - 1n)) | (1n << (width - 1n));
    }

    pick(small: bigint, near: bigint, wide: bigint): bigint {
      const which = this.below(3n);
      return which === 0n ? this.below(small) : which === 1n ? near + this.below(21n) : this.below(wide);
    }

    exponents(): readonly [bigint, bigint] {
      const kind = this.below(10n);
      if (kind < 4n) {
        const twos = this.pick(41n, 9990n, 14001n);
        return [twos, this.pick(41n, 9990n, 14307n)];
      }
      if (kind < 7n) {
        const which = this.below(3n);
        const scale = which === 0n ? 1n + this.below(10000n) : which === 1n ? 9995n + this.below(6n) : 1n + this.below(30n);
        const side = this.below(2n);
        const other = this.below(scale + 1n);
        return side === 0n ? [scale, other] : [other, scale];
      }
      const twos = this.below(3001n);
      return [twos, this.below(3001n)];
    }

    draw(): { readonly numerator: bigint; readonly denominator: bigint } {
      const extras = [3n, 7n, 9n, 11n, 13n, (1n << 61n) - 1n];
      const [twos, fives, d] = ((): readonly [bigint, bigint, bigint] => {
        for (;;) {
          const [t, f] = this.exponents();
          const extra = this.below(20n) === 0n ? (extras[Number(this.below(6n))] ?? 1n) : 1n;
          const over = (1n << t) * 5n ** f * extra;
          if (over > 1n && magnitudeBitsOf(over) <= 33219) return [t, f, over];
        }
      })();
      const bound = d * 10n ** BigInt(Math.max(0, 10000 - Number(twos > fives ? twos : fives)));
      const width = BigInt(magnitudeBitsOf(bound));
      const mode = this.below(20n);
      const numerator = (() => {
        if (mode < 8n) return bound + this.below(101n) - 50n;
        if (mode < 14n) {
          const k = width + this.below(9n) - 4n;
          return this.bits(k > 1n ? k : 1n);
        }
        if (mode < 17n) {
          const e = width + this.below(7n) - 3n;
          return (1n << (e > 0n ? e : 0n)) + this.below(7n) - 3n;
        }
        return this.bits(1n + this.below(33219n));
      })();
      return { numerator: this.below(2n) === 0n ? -numerator : numerator, denominator: d };
    }
  }

  it("a rational's decimal is found without writing it, as writing it finds, on the seeded cases every core draws alike", () => {
    // each case, in order, folds into an FNV-1a digest: its sign, the low 64 bits of its numerator's magnitude and of its
    // denominator (little-endian), and its outcome's tag (written 0, over-long 1, non-terminating 2, skipped 3). The Scala
    // and Rust cores pin the same counts, digest and final generator state, so the three draw the same cases and reach the
    // same outcomes. The pins were computed independently from canonical-encoding.md's rule: the reduced n/d is written
    // when its scale s is at most 10000 and |n| 10^s < d 10^10000.
    const mask = (1n << 64n) - 1n;
    const low = (x: bigint): readonly bigint[] => Array.from({ length: 8 }, (_, i) => ((x & mask) >> BigInt(8 * i)) & 0xffn);
    const cases = new DecimalCases(0x6a6c766dn);
    let digest = 0xcbf29ce484222325n;
    const tags = Array.from({ length: 320 }, () => {
      const { numerator: n, denominator: d } = cases.draw();
      const tag = outcome(n, d);
      for (const b of [n < 0n ? 1n : 0n, ...low(n < 0n ? -n : n), ...low(d), tag]) digest = ((digest ^ b) * 0x100000001b3n) & mask;
      return tag;
    });
    expect([0n, 1n, 2n, 3n].map((t) => tags.filter((x) => x === t).length)).toEqual([185, 111, 15, 9]);
    expect(digest).toBe(0xfedf2b59e4c168fan);
    expect(cases.state).toBe(0x7c9732a444cd8830n);
  });

  /** A case's outcome's tag, its check held to its rendering. */
  function outcome(n: bigint, d: bigint): bigint {
    // a numerator of 0 or past the width bound, or a case that reduces to an integer, is skipped
    if (n === 0n || magnitudeBitsOf(n) > 33219) return 3n;
    const v = expectOk(Value.number(n, d), `${magnitudeBitsOf(n).toString()} bits over ${magnitudeBitsOf(d).toString()} bits`);
    if (v.kind !== "rational") return 3n;
    const written = json.decimal(v);
    const refusal = written.ok ? undefined : written.error.kind === "NotJsonRepresentable" ? written.error.what : written.error.kind;
    expect(decimalRefusal(v), `${magnitudeBitsOf(n).toString()} bits over ${magnitudeBitsOf(d).toString()} bits`).toBe(refusal);
    switch (refusal) {
      case undefined:
        return 0n;
      case "over-long number":
        return 1n;
      case "non-terminating rational":
        return 2n;
      case "TypeMismatch":
        return expect.unreachable("a rational is a value json.decimal reads");
    }
  }

  it("a malformed number is described by its length and offset, never its text", () => {
    const nines = digits(10001);
    const cases: readonly (readonly [string, number])[] = [
      [`[0${nines}]`, 10002],
      [`[${nines}.]`, 10002],
      [`[1.${nines}e]`, 10004],
      [`[-${nines}e+]`, 10004],
    ];
    for (const [text, length] of cases) {
      const r = json.parse(text);
      expect(r).toEqual({ ok: false, error: { kind: "InvalidNumber", length, offset: 1 } });
      expect(JSON.stringify(r, (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v))).not.toContain("99999");
    }
  });

  it("a decimal is reduced by 2 and 5 alone, exactly as by its gcd with 10^scale", () => {
    const numerators = [0n, 1n, -1n, 2n, 5n, 10n, 16n, 25n, 125n, 640n, 3125n, -7812500n, 999n, 1000000n, 2048000000n, 5n ** 20000n, 3n * 2n ** 20000n];
    // the parts themselves (toEqual does not see private fields), or both refused as too wide (5^20000 over a small scale)
    const parts = (r: Result<Value, unknown>): readonly [string, bigint, bigint] | undefined => {
      const v = r.ok ? r.value : undefined;
      return v?.kind === "int" ? ["int", v.value, 1n] : v?.kind === "rational" ? ["rational", v.numerator, v.denominator] : undefined;
    };
    for (const n of numerators)
      for (const scale of [0, 1, 2, 3, 7, 8, 9, 64, 1000, 10000])
        expect(parts(RationalValue.decimal(n, scale))).toEqual(parts(RationalValue.number(n, 10n ** BigInt(scale))));
  });
});

describe("the exponent budget (canonical-encoding.md section 3)", () => {
  const array = (items: readonly string[], tail = "]"): string => `[${items.join(",")}${tail}`;
  // 1677 exponents of 9999 and one of 8893 spend 2^24 exactly
  const full = [...Array<string>(1677).fill("8e9999"), "8e8893"];

  it("a text's exponents together spend at most 2^24, and the number that passes it is refused unconverted", () => {
    expect(json.MAX_JSON_EXPONENTS).toBe(2 ** 24);
    expect(json.parse(array(full)).ok, "a text that spends it exactly is read").toBe(true);
    const over = array([...full, "1e1"]);
    expect(json.parse(over)).toEqual({
      ok: false,
      error: { kind: "InvalidNumber", length: 3, offset: over.length - "1e1]".length, bound: { kind: "Exponents", exponents: 2 ** 24 + 1, limit: 2 ** 24 } },
    });
    const wide = json.parse(array([...full, "9e9999"]));
    expect(!wide.ok && wide.error.kind === "InvalidNumber" && wide.error.bound?.kind, "the budget comes before the width").toBe("Exponents");
  });

  it("an exponent costs at most one past the largest scale, and digits written out cost nothing", () => {
    // 0.(10,000 zeros)1e10005 is 10^4, its exponent 10,005: after 2^24 - 10,002 it fits only as 10,001
    const capped = `0.${"0".repeat(10_000)}1e10005`;
    const before = Array<string>(1676).fill("8e9999");
    expect(json.parse(array([...before, "8e8890", capped])).ok, "a capped exponent fits as 10,001").toBe(true);
    const passes = json.parse(array([...before, "8e8892", capped]));
    expect(!passes.ok && passes.error.kind === "InvalidNumber" && passes.error.bound?.kind === "Exponents" ? passes.error.bound.exponents : 0).toBe(2 ** 24 + 1);
    // the text's length spends nothing: a 17 MiB string beside numbers without exponents
    const long = `["${"a".repeat(17 * 2 ** 20)}",12345678,2.5]`;
    expect(long.length).toBeGreaterThan(2 ** 24);
    expect(json.parse(long).ok, "a long text without exponents is read").toBe(true);
  });
});

// the offsets of JsonSyntax and InvalidNumber are informative (conformance.md §3): each SDK counts positions in its own
// text's units, UTF-16 code units here and in the reference, UTF-8 bytes in Rust and Go; ASCII text gives all the same
describe("a JSON refusal's offset counts the text's UTF-16 code units", () => {
  it("past a character outside the BMP (two units, four UTF-8 bytes) and one with a two-byte UTF-8 form", () => {
    expect(json.parse('"\u{10FFFF}"1.0')).toEqual({ ok: false, error: { kind: "JsonSyntax", offset: 4, reason: "trailingContent" } });
    expect(json.parse('["é",01]')).toEqual({ ok: false, error: { kind: "InvalidNumber", length: 2, offset: 5 } });
  });
});
