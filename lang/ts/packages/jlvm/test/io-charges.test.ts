/**
 * Schedule v3's input and result charges as `docs/specs/jlvm.md` section 7 states them: the reference generates the
 * line from its own constants (`IoChargesSuite.scala`), so these agree with it and with the spec (Rust's
 * `io_charges.rs`).
 */
import { cbor, Value } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { DEFAULT_GAS_LIMIT, GAS_CAP, SCHEDULE_V3, type GasSchedule } from "../src/gas.js";
import { compile as compileInput, dataCharge, evaluate, exponentCharge, Input, IO_CHARGES_V3, parse, programCharge, rationalCharge, resultCharge, type IoCharges, type JlvmError, type Outcome } from "../src/index.js";
import { run, type Ran } from "../src/machine.js";
import { compile } from "../src/node.js";
import { expectOk, readRepoFile } from "./vectors.js";

const BEGIN = "<!-- io-charges: generated from IoCharges.V3 by IoChargesGen; do not edit -->";
const END = "<!-- io-charges: end -->";

function render(io: IoCharges): string {
  const rates = (
    [
      ["programByte", io.programByte],
      ["dataByte", io.dataByte],
      ["inputRationalLimbs2", io.inputRationalLimbs2],
      ["literalExponent", io.literalExponent],
      ["resultNode", io.resultNode],
      ["resultByte", io.resultByte],
    ] as const
  )
    .map(([k, g]) => `\`${k}\` ${g.toString()}`)
    .join(", ");
  return [BEGIN, "", `Schedule v3, inputs and results: ${rates}.`, "", END].join("\n");
}

describe("schedule v3's input and result charges", () => {
  it("are the spec's", () => {
    const spec = readRepoFile("docs/specs/jlvm.md");
    const [b, e] = [spec.indexOf(BEGIN), spec.indexOf(END)];
    expect(b >= 0 && e > b, "jlvm.md has the io-charges markers").toBe(true);
    expect(spec.slice(b, e + END.length)).toBe(render(IO_CHARGES_V3));
  });

  it("are frozen", () => {
    expect(Object.isFrozen(IO_CHARGES_V3)).toBe(true);
  });

  it("charge a program and the data per byte, each at its own rate", () => {
    expect(programCharge(IO_CHARGES_V3, 0)).toBe(0);
    expect(programCharge(IO_CHARGES_V3, -1)).toBe(0);
    expect(programCharge(IO_CHARGES_V3, 4096)).toBe(208 * 4096);
    expect(programCharge(IO_CHARGES_V3, Number.MAX_SAFE_INTEGER)).toBe(GAS_CAP);
    expect(dataCharge(IO_CHARGES_V3, 0)).toBe(0);
    expect(dataCharge(IO_CHARGES_V3, -1)).toBe(0);
    expect(dataCharge(IO_CHARGES_V3, 4096)).toBe(49 * 4096);
    expect(dataCharge(IO_CHARGES_V3, Number.MAX_SAFE_INTEGER)).toBe(GAS_CAP);
  });

  it("charge a rational per squared limb: none for a head's part, a bignum's rounded up to whole limbs", () => {
    // [numerator bytes, denominator bytes, limbs]: a part of at most 8 bytes, in its head, counts 0 limbs; a bignum's
    // payload of 8k + 1 to 8k + 8 bytes k + 1 (at least 9 bytes, 2 limbs); a maximal rational's two 33,219-bit parts,
    // 4,153 bytes each, 520 each. Scala's and Rust's tests pin the same edges
    const edges: readonly (readonly [number, number, number])[] = [
      [0, 0, 8],
      [1, 0, 8],
      [2, 0, 8],
      [4, 0, 8],
      [8, 0, 8],
      [8, 8, 8],
      [9, 0, 10],
      [16, 0, 10],
      [17, 0, 11],
      [0, 9, 10],
      [8, 9, 10],
      [9, 16, 12],
      [16, 17, 13],
      [4152, 4152, 1046],
      [4153, 4153, 1048],
      [4160, 4160, 1048],
      [-1, -8, 8],
    ];
    for (const [n, d, limbs] of edges) {
      expect([n, d, rationalCharge(IO_CHARGES_V3, n, d)]).toEqual([n, d, 5 * limbs * limbs]);
    }
    expect(rationalCharge(IO_CHARGES_V3, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER)).toBe(GAS_CAP);
  });

  it("charge literals per unit of exponent magnitude", () => {
    expect(exponentCharge(IO_CHARGES_V3, 503 * 9999)).toBe(6 * 503 * 9999);
    expect(exponentCharge(IO_CHARGES_V3, Number.MAX_SAFE_INTEGER)).toBe(GAS_CAP);
    expect(exponentCharge(IO_CHARGES_V3, -1)).toBe(0);
  });

  it("charge a result per node and per byte of its encoding", () => {
    expect(resultCharge(IO_CHARGES_V3, 1, 1)).toBe(25 + 2);
    expect(resultCharge(IO_CHARGES_V3, 1, 0)).toBe(25);
    expect(resultCharge(IO_CHARGES_V3, 0, 1)).toBe(2);
    expect(resultCharge(IO_CHARGES_V3, 2 ** 24, 165_000_000)).toBe(25 * 2 ** 24 + 2 * 165_000_000);
    expect(resultCharge(IO_CHARGES_V3, Number.MAX_SAFE_INTEGER, 0)).toBe(GAS_CAP);
    expect(resultCharge(IO_CHARGES_V3, 0, Number.MAX_SAFE_INTEGER)).toBe(GAS_CAP);
    expect(resultCharge(IO_CHARGES_V3, -1, -1)).toBe(0);
  });
});

describe("a schedule with input and result charges", () => {
  // the machine takes the result's charge; an evaluation takes the inputs' before it runs (reading.ts), so the machine
  // run here on schedule v3 differs from one on its operations alone by the result's charge only
  const withIo: GasSchedule = SCHEDULE_V3;
  const opsOnly: GasSchedule = { ...SCHEDULE_V3, io: undefined };
  const limit = DEFAULT_GAS_LIMIT;

  /**
   * 60 texts, then `[acc, acc]` `doublings` times: shared, so cheap to build, and its encoding doubles each time. Its
   * node count is `62 * 2^doublings - 1`.
   */
  function doubled(doublings: number): Value {
    const text = expectOk(Value.text("abcdefgh"), "a text");
    let acc: Value = expectOk(Value.array(Array.from({ length: 60 }, () => text)), "60 texts");
    for (let i = 0; i < doublings; i++) acc = expectOk(Value.array([acc, acc]), "a doubling");
    return acc;
  }

  function ran(program: string, data: Value, schedule: GasSchedule, gasLimit: number = limit): Ran {
    return run(schedule, expectOk(compile(expectOk(parse(program), program)), program), data, undefined, gasLimit, 0);
  }

  it("charges a result within the gas left per node and per byte of its encoding", () => {
    const data = doubled(2);
    const [v1, v2] = [ran('{"var":""}', data, opsOnly), ran('{"var":""}', data, withIo)];
    const bytes = expectOk(cbor.encode(data), "the encoding").length;
    expect(data.nodes).toBe(247n);
    expect(v1.result).toEqual({ ok: true, value: data });
    expect(v2.result).toEqual({ ok: true, value: data });
    expect(v2.used).toBe(v1.used + 25 * 247 + 2 * bytes);
  });

  it("refuses a shared result the gas left cannot pay for as OutOfGas, one byte past it after its nodes", () => {
    const data = doubled(13);
    const [v1, v2] = [ran('{"var":""}', data, opsOnly), ran('{"var":""}', data, withIo)];
    const nodes = 25 * (62 * 2 ** 13 - 1);
    expect(data.nodes).toBe(BigInt(62 * 2 ** 13 - 1));
    expect(nodes < limit - v1.used, "the nodes alone are paid for").toBe(true);
    const payable = Math.floor((limit - v1.used - nodes) / 2);
    expect(v1.result).toEqual({ ok: true, value: data });
    expect(cbor.encodedLengthWithin(data, payable).ok).toBe(false);
    expect(v2.result).toEqual({ ok: false, error: { kind: "OutOfGas", required: v1.used + nodes + 2 * (payable + 1), available: limit } });
    expect(v2.used).toBe(limit);
  });

  it("refuses a result whose nodes alone the gas left cannot pay for as OutOfGas, at its node charge", () => {
    const data = doubled(14);
    const [v1, v2] = [ran('{"var":""}', data, opsOnly), ran('{"var":""}', data, withIo)];
    const nodes = 25 * (62 * 2 ** 14 - 1);
    expect(data.nodes).toBe(BigInt(62 * 2 ** 14 - 1));
    expect(nodes > limit - v1.used, "the nodes alone are over").toBe(true);
    expect(v1.result).toEqual({ ok: true, value: data });
    expect(v2.result).toEqual({ ok: false, error: { kind: "OutOfGas", required: v1.used + nodes, available: limit } });
    expect(v2.used).toBe(limit);
  });

  it("passes a result the gas left pays for exactly, and refuses it with one gas less, measured from its count and length", () => {
    const data = doubled(2);
    const used = ran('{"var":""}', data, opsOnly).used;
    const bytes = expectOk(cbor.encode(data), "the encoding").length;
    const nodes = 25 * 247;
    expect(data.weight < BigInt(bytes)).toBe(true);
    const exact = ran('{"var":""}', data, withIo, used + nodes + 2 * bytes);
    const short = ran('{"var":""}', data, withIo, used + nodes + 2 * bytes - 1);
    expect(exact.result).toEqual({ ok: true, value: data });
    expect(exact.used).toBe(used + nodes + 2 * bytes);
    expect(short.result).toEqual({ ok: false, error: { kind: "OutOfGas", required: used + nodes + 2 * bytes, available: used + nodes + 2 * bytes - 1 } });
    expect(short.used).toBe(used + nodes + 2 * bytes - 1);
    // the nodes paid and no byte: one byte past it; one gas short of the nodes: the node charge alone
    const noByte = ran('{"var":""}', data, withIo, used + nodes);
    const noNode = ran('{"var":""}', data, withIo, used + nodes - 1);
    expect(noByte.result).toEqual({ ok: false, error: { kind: "OutOfGas", required: used + nodes + 2, available: used + nodes } });
    expect(noNode.result).toEqual({ ok: false, error: { kind: "OutOfGas", required: used + nodes, available: used + nodes - 1 } });
  });

  it("charges a failure nothing for its result", () => {
    const [v1, v2] = [ran('{"/":[1,0]}', Value.null, opsOnly), ran('{"/":[1,0]}', Value.null, withIo)];
    expect(v1.result.ok).toBe(false);
    expect(v2.result).toEqual(v1.result);
    expect(v2.used).toBe(v1.used);
  });
});

describe("a lone surrogate in a program's or the data's text", () => {
  // each text's WTF-8 length, by hand: `["` 2, the surrogate 3, `"]` 2 is 7; `"` 1, 3, `x"` 2 is 6;
  // `{"cat":["a","` 13, 3, `"]}` 3 is 19; `null` and `true` 4
  const charged = (programBytes: number, dataBytes: number): number => IO_CHARGES_V3.programByte * programBytes + IO_CHARGES_V3.dataByte * dataBytes;
  const ran = (program: string, data: string, gasLimit: number): Outcome =>
    expectOk(evaluate(expectOk(Input.text(program), "program"), expectOk(Input.text(data), "data"), { gasLimit }), `${program} on ${data}`);
  const refused = (e: JlvmError, gasUsed: number): Outcome => ({ gasUsed, result: { ok: false, error: e }, warnings: [] });
  const program: JlvmError = { kind: "Malformed", reason: { kind: "Canonical", cause: { kind: "UnpairedSurrogate" } } };
  const data: JlvmError = { kind: "Malformed", reason: { kind: "Data", cause: { kind: "UnpairedSurrogate" } } };

  it("is charged as WTF-8 counts it, 3 bytes, before the text is read, and runs out one gas short", () => {
    expect(ran('"\udc00x"', "null", charged(6, 4)), "a low surrogate").toStrictEqual(refused(program, charged(6, 4)));
    const rows: readonly (readonly [string, string, number, JlvmError])[] = [
      ['["\ud800"]', "null", charged(7, 4), program],
      ['{"cat":["a","\ud800"]}', "null", charged(19, 4), program],
      ["true", '["\ud800"]', charged(4, 7), data],
    ];
    for (const [p, d, at, e] of rows) {
      expect(ran(p, d, at), `${p} on ${d}: at its charge`).toStrictEqual(refused(e, at));
      expect(ran(p, d, at - 1), `${p} on ${d}: one short`).toStrictEqual(refused({ kind: "OutOfGas", required: at, available: at - 1 }, at - 1));
    }
  });

  it("is charged the same when a program is read as given before it is compiled", () => {
    const given = expectOk(Input.text('["\ud800"]'), "program");
    const at = charged(7, 0);
    expect(compileInput(given, { gasLimit: at })).toStrictEqual({ ok: false, error: { kind: "Refused", error: program, gasUsed: at } });
    expect(compileInput(given, { gasLimit: at - 1 })).toStrictEqual({ ok: false, error: { kind: "Refused", error: { kind: "OutOfGas", required: at, available: at - 1 }, gasUsed: at - 1 } });
  });
});
