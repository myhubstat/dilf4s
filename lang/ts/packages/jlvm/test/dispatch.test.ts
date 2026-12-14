/**
 * Every operation has exactly one handler (Scala's `OpDispatchSuite`, Rust's `every_operation_has_one_handler`), and the
 * gas table of `docs/specs/jlvm.md` section 7 is this package's schedule, row for row (Rust's `gas_table.rs`): the
 * reference generates the table from its own schedule, so the implementations and the spec agree on every operation,
 * not only on those the vectors reach.
 */
import { models, Value } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { CRYPTO } from "../src/crypto.js";
import { ALL_OPS, committedError, CRYPTO_OPS, evaluate, FORM_OPS, isCrypto, isForm, isStrict, NOT_A_JLVM_ERROR, opFromWire, opNamed, parse, SCHEDULE_V2, siteOf, type JlvmOp, type OpCost, type Rate, type SizeUnit } from "../src/index.js";
import { STRICT } from "../src/ops.js";
import { readRepoFile } from "./vectors.js";

describe("dispatch", () => {
  it("the operations are exactly the generated JlvmOp's, each a form, strict or cryptographic, never two", () => {
    const shape = models.jlvm.JlvmOp.shape;
    expect(shape.kind).toBe("union");
    expect(ALL_OPS).toEqual(shape.kind === "union" ? shape.texts : []);
    // the schedule is a record over the generated type, so its keys are every operation the compiler knows
    expect([...ALL_OPS].sort()).toEqual(Object.keys(SCHEDULE_V2.costs).sort());
    expect(new Set(ALL_OPS).size).toBe(ALL_OPS.length);
    for (const op of ALL_OPS) {
      const classes = [isForm(op), isStrict(op), isCrypto(op)].filter(Boolean).length;
      expect(classes, `${op} is in ${classes.toString()} classes`).toBe(1);
      expect(opFromWire(op), `${op} is its own wire name`).toBe(op);
      expect(opNamed(op)).toBe(op);
    }
    for (const op of [...FORM_OPS, ...CRYPTO_OPS]) expect(ALL_OPS, op).toContain(op);
  });

  it("every strict operation has exactly one strict handler, and every cryptographic one exactly one cryptographic handler", () => {
    const strict = ALL_OPS.filter(isStrict);
    expect(Object.keys(STRICT).sort()).toEqual([...strict].sort());
    expect(Object.keys(CRYPTO).sort()).toEqual([...CRYPTO_OPS].sort());
    for (const op of strict) {
      // with no arguments, a handler refuses or answers: it never falls through to another operation's
      const r = STRICT[op]([]);
      if (!r.ok && "op" in r.error) expect(r.error.op, op).toBe(op);
    }
    for (const op of CRYPTO_OPS) {
      const r = CRYPTO[op]([]);
      // with no arguments, every cryptographic handler runs and refuses the arity at its own operation (no pairs is a
      // pairing's true): none is a stub, and the handler type admits no outcome but a value or a JLVM error
      if (!r.ok) expect({ kind: r.error.kind, op: siteOf(r.error) }, op).toEqual({ kind: "Arity", op });
      else expect(op, "only bn254_pairing answers no arguments").toBe("bn254_pairing");
    }
  });

  it("the aliases name their operations, and are not wire names", () => {
    for (const [alias, own] of [
      ["getKey", "get"],
      ["setKey", "set"],
      ["deleteKey", "unset"],
      ["size", "length"],
    ] as const) {
      expect(opNamed(alias)).toBe(own);
      expect(opFromWire(alias)).toBeUndefined();
    }
  });
});

const BEGIN = "<!-- gas-table: generated from GasSchedule.V2 by GasTableGen; do not edit -->";
const END = "<!-- gas-table: end -->";

const unit = (u: SizeUnit): string => (u === "None" ? "none" : `\`${u}\``);
const rate = (r: Rate): string => `${r.perUnit.toString()} per ${unit(r.unit)}`;

function row(op: JlvmOp, c: OpCost): string {
  const others: string[] = [];
  if (c.byArgument !== undefined) others.push(`argument ${c.byArgument[0].toString()}: ${rate(c.byArgument[1])}`);
  for (const r of c.extra) others.push(`plus ${rate(r)}`);
  if (c.search !== undefined) others.push(`search: ${c.search.perLevel.toString()} per level, ${c.search.perBlock.toString()} per level and key block`);
  if (c.merging !== undefined) others.push(`merging: ${c.merging.perLevel.toString()} per level and entry, ${c.merging.perBlock.toString()} per level and weight block`);
  const per = c.unit === "None" && c.perUnit === 0 ? "" : rate({ perUnit: c.perUnit, unit: c.unit });
  return `| \`${op}\` | ${c.base.toString()} | ${per} | ${others.join("; ")} |`;
}

function render(): string {
  const s = SCHEDULE_V2;
  const scalars = (
    [
      ["literal", s.literal],
      ["element", s.element],
      ["varAccess", s.varAccess],
      ["perPathSegment", s.perPathSegment],
      ["callbackRun", s.callbackRun],
      ["rendering", s.rendering],
    ] as const
  )
    .map(([k, g]) => `\`${k}\` ${g.toString()}`)
    .join(", ");
  return [
    BEGIN,
    "",
    `Schedule v${s.version.toString()}. Scalar charges: ${scalars}.`,
    "",
    "| Operation | Base | Per unit | Other rates |",
    "|---|---|---|---|",
    ...ALL_OPS.map((op) => row(op, s.costs[op])),
    "",
    END,
  ].join("\n");
}

describe("the gas table", () => {
  it("is this schedule, row for row", () => {
    const spec = readRepoFile("docs/specs/jlvm.md");
    const [b, e] = [spec.indexOf(BEGIN), spec.indexOf(END)];
    expect(b >= 0 && e > b, "jlvm.md has the gas-table markers").toBe(true);
    expect(spec.slice(b, e + END.length)).toBe(render());
  });
});

describe("the published schedule", () => {
  const run = (limit: number): string => {
    const p = parse('{"+": [1, 2]}');
    if (!p.ok) throw new Error("parses", { cause: p.error });
    const o = evaluate(p.value, Value.null, { gasLimit: limit });
    if (!o.ok) throw new Error("evaluates", { cause: o.error });
    return o.value.result.ok ? `value at ${o.value.gasUsed.toString()}` : o.value.result.error.kind;
  };

  it("is frozen throughout, so no assignment, strict or sloppy, changes an outcome", () => {
    const before = run(120);
    expect(before).toBe("OutOfGas");
    const cost = SCHEDULE_V2.costs["+"];
    // strict code (a module's): every assignment throws, and nothing changes
    expect(() => {
      (cost as { base: number }).base = 0;
    }).toThrow(TypeError);
    expect(() => {
      (cost.extra as Rate[]).push({ perUnit: 0, unit: "None" });
    }).toThrow(TypeError);
    expect(() => {
      (cost.extra[0] as { perUnit: number }).perUnit = 0;
    }).toThrow(TypeError);
    expect(() => {
      (SCHEDULE_V2 as { literal: number }).literal = 0;
    }).toThrow(TypeError);
    // sloppy code: every assignment is silently ignored
    // eslint-disable-next-line @typescript-eslint/no-implied-eval -- sloppy-mode code, which only a Function body is
    const sloppy = new Function(
      "s",
      "s.costs['+'].base = 0; s.costs['+'].extra[0].perUnit = 0; s.costs.get.search.perLevel = 0; s.costs.merge.merging.perLevel = 0; s.costs.schnorr_verify.byArgument[1].perUnit = 0; s.literal = 0;",
    ) as (s: unknown) => void;
    sloppy(SCHEDULE_V2);
    expect(SCHEDULE_V2.costs["+"].base).toBe(40);
    expect(SCHEDULE_V2.costs.get.search?.perLevel).toBe(3);
    expect(SCHEDULE_V2.costs.merge.merging?.perLevel).toBe(12);
    expect(SCHEDULE_V2.costs.schnorr_verify.byArgument?.[1].perUnit).toBe(1);
    expect(run(120)).toBe(before);
    expect(Object.isFrozen(SCHEDULE_V2.costs) && Object.isFrozen(SCHEDULE_V2.costs["+"].extra)).toBe(true);
  });

  it("is the only schedule evaluate takes: one a caller builds or copies, however alike, is refused", () => {
    const p = parse("1");
    if (!p.ok) throw new Error("parses", { cause: p.error });
    for (const schedule of [{ ...SCHEDULE_V2 }, { ...SCHEDULE_V2, costs: { ...SCHEDULE_V2.costs } }, Object.create(SCHEDULE_V2) as typeof SCHEDULE_V2]) {
      expect(evaluate(p.value, Value.null, { schedule })).toStrictEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "gasSchedule", position: 2 } } });
    }
    expect(evaluate(p.value, Value.null, { schedule: SCHEDULE_V2 }).ok).toBe(true);
  });
});

describe("siteOf", () => {
  it("names an error's site, and refuses what is not a JLVM error, guarded, never thrown on", () => {
    expect(siteOf({ kind: "Type", op: "+", reason: { kind: "Entry" } })).toBe("+");
    expect(siteOf({ kind: "Domain", op: "var", reason: { kind: "EmptySeparator" } })).toBe("var");
    expect(siteOf({ kind: "Limit", reason: { kind: "NegativeGas" } })).toBeUndefined();
    const revoked = Proxy.revocable({ kind: "Type", op: "+" }, {});
    revoked.revoke();
    const selfRevoking = Proxy.revocable(
      { kind: "Type", op: "+" },
      {
        get: (t, k, r) => {
          if (k === "kind") selfRevoking.revoke();
          return Reflect.get(t, k, r) as unknown;
        },
      },
    );
    for (const x of [revoked.proxy, selfRevoking.proxy, null, 5, "Type", { kind: "Nope" }, { kind: "Type", op: "getKey" }, { kind: "Type" }, { kind: "Arity", op: 5 }]) {
      expect(siteOf(x as never)).toBe(NOT_A_JLVM_ERROR);
    }
    // each field is read once
    const reads: PropertyKey[] = [];
    const counting = new Proxy({ kind: "Crypto", op: "sha256" }, { get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r) as unknown) });
    expect(siteOf(counting as never)).toBe("sha256");
    expect(reads).toEqual(["kind", "op"]);
  });
});

describe("committedError", () => {
  it("gives what a statement commits of an error, and refuses what is not a JLVM error, guarded, never thrown on", () => {
    expect(committedError({ kind: "Limit", reason: { kind: "NegativeGas", requested: -1n } })).toStrictEqual({ error: "Limit" });
    expect(committedError({ kind: "Type", op: "+", reason: { kind: "Entry" } } as never)).toStrictEqual({ error: "Type", op: "+" });
    expect(committedError({ kind: "Crypto", op: "sha256", reason: { kind: "Unavailable" } } as never)).toStrictEqual({ error: "Crypto", op: "sha256" });
    expect(committedError({ kind: "Crypto", op: "pmt_verify", reason: { kind: "Refused" }, cause: { kind: "PoseidonMerkle", error: { kind: "Depth" } } } as never)).toStrictEqual({
      error: "Crypto",
      op: "pmt_verify",
      cause: { poseidonMerkle: "Depth" },
    });
    const revoked = Proxy.revocable({ kind: "Limit" }, {});
    revoked.revoke();
    const refused = { kind: "Refused" };
    const notErrors: unknown[] = [
      revoked.proxy,
      null,
      undefined,
      5,
      "Limit",
      { kind: "Nope" },
      { kind: "Type", op: "getKey" },
      { kind: "Arity" },
      // a Crypto error's reason is one of its kinds, and its cause is there exactly when that reason is Refused
      { kind: "Crypto", op: "sha256" },
      { kind: "Crypto", op: "sha256", reason: { kind: "Nope" } },
      { kind: "Crypto", op: "pmt_verify", reason: refused },
      { kind: "Crypto", op: "sha256", reason: { kind: "Unavailable" }, cause: { kind: "Hash", error: { kind: "InvalidLength" } } },
      { kind: "Crypto", op: "sha256", reason: refused, cause: null },
      { kind: "Crypto", op: "sha256", reason: refused, cause: { kind: "Nope", error: { kind: "Depth" } } },
      { kind: "Crypto", op: "sha256", reason: refused, cause: { kind: "PoseidonMerkle", error: { kind: "Nope" } } },
      { kind: "Crypto", op: "sha256", reason: refused, cause: { kind: "PoseidonMerkle", error: { kind: "x".repeat(1 << 20) } } },
      { kind: "Crypto", op: "sha256", reason: refused, cause: { kind: "PoseidonMerkle", error: { kind: 5 } } },
      { kind: "Crypto", op: "sha256", reason: refused, cause: { kind: "PoseidonMerkle" } },
    ];
    notErrors.forEach((x, i) => {
      expect(committedError(x as never), `not a JLVM error ${i.toString()}`).toBe(NOT_A_JLVM_ERROR);
    });
    // each field is read once, cheapest first, and the cause's only once the reason says there is one
    const reads: PropertyKey[] = [];
    const counting = <T extends object>(o: T): T => new Proxy(o, { get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r) as unknown) });
    const e = counting({ kind: "Crypto", op: "merkle_verify", reason: counting({ kind: "Refused" }), cause: counting({ kind: "Merkle", error: counting({ kind: "RootMismatch" }) }) });
    expect(committedError(e as never)).toStrictEqual({ error: "Crypto", op: "merkle_verify", cause: { merkle: "RootMismatch" } });
    expect(reads).toEqual(["kind", "op", "reason", "kind", "cause", "kind", "error", "kind"]);
  });
});
