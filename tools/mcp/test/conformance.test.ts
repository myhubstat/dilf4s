/**
 * Every textual conformance vector in `shared/vectors/jlvm_v4.json`, called through `jlvm_evaluate` by an MCP client,
 * each giving the vector's value (canonical CBOR, and its surface JSON exactly when the vector records one) or its
 * error's record (kind, `op`, cause's family and kind, as a statement commits to it), its gas and its warnings. A text
 * that does not parse is a refusal, which the vectors record as that error with no gas. Each error, and each refusal
 * of a text, holds as its typed reason the row's committed error (`outcome.error`, `jlvm-errors.cddl`), compared whole
 * with the file's own JSON, never with what an implementation gives. The rows the server refuses before the JLVM reads
 * them are pinned by name with their whole refusals. Each case's gas limit is sent exactly: as a number when a
 * JavaScript number holds it, else as its digits on the stdio transport. Every proved call of
 * `shared/vectors/zk_jlvm_v4.json` gives the file's statement, whose canonical CBOR is the proof's public values.
 *
 * The cases whose bindings are built with shared parts (`built`) are heavier than any text the server accepts: each is
 * checked to be so. The cases that give their program or data as canonical CBOR, which the server takes only as text,
 * are not called: they are counted, and named by their group.
 */
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";

import { json, models } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { GAS_CAP_CEILING, MAX_TEXT_BYTES, measure, type RefusalKind, type Where } from "../src/index.js";
import { built, connected, loadVectors, repoDir, serve, settle, type Called } from "./support.js";

type Case = models.jlvmVectors.JlvmCase;

const vectors = loadVectors("jlvm_v4.json", models.jlvmVectors.JlvmVectors);
const zk = loadVectors("zk_jlvm_v4.json", models.zkJlvmVectors.ZkJlvmVectors);

/**
 * Each row's committed error, by name, as the file's JSON holds it: the typed reason a result must hold, read apart
 * from every package under test. Every integer in it is one a JavaScript number holds, as the typed decoding above
 * requires of an error's.
 */
const committed: ReadonlyMap<string, unknown> = new Map(
  (JSON.parse(readFileSync(`${repoDir}shared/vectors/jlvm_v4.json`, "utf8")) as { readonly cases: readonly { readonly name: string; readonly outcome: { readonly error?: unknown } }[] }).cases.map(
    (c) => [c.name, c.outcome.error],
  ),
);

/** The cases whose program or data the vectors give as canonical CBOR (`programCbor`, `dataCbor`), which no text argument carries. */
const encoded = vectors.cases.filter((c) => c.programCbor !== undefined || c.dataCbor !== undefined);

const textual = vectors.cases.filter((c) => c.built === undefined && c.programCbor === undefined && c.dataCbor === undefined);

/**
 * The key a statement gives each cause's family (`zk-jlvm.cddl` `zk-jlvm-cause`), written out here apart from every
 * package under test: a result must carry exactly this key.
 */
const CAUSE_KEY: Readonly<Record<models.jlvmErrors.JlvmCryptoCauseKind, string>> = {
  Signing: "signing",
  Sigma: "sigma",
  Zk: "zk",
  Groth16: "groth16",
  Vrf: "vrf",
  Hash: "hash",
  Merkle: "merkle",
  Trie: "trie",
  Poseidon: "poseidon",
  PoseidonMerkle: "poseidonMerkle",
};

/** An error's record as a statement commits it (`zk-jlvm.cddl` `zk-jlvm-error`): its kind, its `op`, and a Crypto error's cause's family key and kind. */
type Committed = Readonly<Record<string, unknown>>;

/** A result as the test compares it: a value's renderings or an error's record, the gas used and the warnings in order. */
interface Compared {
  readonly outcome: { readonly value: Readonly<Record<string, unknown>> } | { readonly error: Committed };
  readonly gas: bigint;
  readonly warnings: readonly Readonly<Record<string, unknown>>[];
}

/** A row's error as a statement commits it, built from the file's JSON. */
function record(e: models.jlvmErrors.JlvmError): Committed {
  return {
    error: e.kind,
    ...("op" in e ? { op: e.op } : {}),
    ...(e.kind === "Crypto" && e.cause !== undefined ? { cause: { [CAUSE_KEY[e.cause.kind]]: e.cause.error.kind } } : {}),
  };
}

/** A case's outcome as its row records it: the value's CBOR and JSON (or that it has none), or the error's record; its gas; its warnings. */
function expected(c: Case): Compared {
  const o = c.outcome;
  return {
    outcome: "cbor" in o ? { value: { cbor: o.cbor, ...(o.json === undefined ? { omitted: { json: "NoSurfaceForm" } } : { json: o.json }) } } : { error: record(o.error) },
    gas: c.gasUsed,
    warnings: c.warnings.map((w) => ({ kind: w.kind, path: { head: w.path.head, length: w.path.length } })),
  };
}

/** The fields of a shown error a statement commits: its informative fields (its reason, message and gas) are compared apart, or not at all. */
const COMMITTED_FIELDS: ReadonlySet<string> = new Set(["error", "op", "cause"]);

/** Whether every text of a case is within the server's measure: its UTF-8 length plus its numbers' exponents. */
function fits(c: Case): boolean {
  return [c.program, c.data, ...(c.env ?? new Map<string, string>()).values()].every((t) => measure(t, MAX_TEXT_BYTES) <= MAX_TEXT_BYTES);
}

/** A result as the server gives it, its fields as they are, each compared exactly. */
function actual(r: Called): Compared {
  const s = r.structured;
  if (s["ok"] !== true) {
    const refusal = s["refusal"] as { readonly kind: string };
    return { outcome: { error: { error: refusal.kind } }, gas: 0n, warnings: [] };
  }
  const outcome = s["outcome"] as { readonly value?: Readonly<Record<string, unknown>>; readonly error?: Readonly<Record<string, unknown>> };
  const warnings = s["warnings"] as readonly Readonly<Record<string, unknown>>[];
  const gas = BigInt(s["gasUsed"] as number);
  if (outcome.value !== undefined) {
    // a value's weight is the server's own measure, which no row records
    return { outcome: { value: Object.fromEntries(Object.entries(outcome.value).filter(([k]) => k !== "weight")) }, gas, warnings };
  }
  return { outcome: { error: Object.fromEntries(Object.entries(outcome.error ?? {}).filter(([k]) => COMMITTED_FIELDS.has(k))) }, gas, warnings };
}

/** A compared result, for a failure's report only. */
const shown = (c: Compared): string => JSON.stringify(c, (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v)).slice(0, 300);

/** The typed reason a result holds, or its omission: an error outcome's, or a refusal's; none for a value or the server's own refusal. */
function reasonOf(r: Called): Readonly<Record<string, unknown>> | undefined {
  const s = r.structured;
  const holder = s["ok"] === true ? (s["outcome"] as { readonly error?: Readonly<Record<string, unknown>> }).error : (s["refusal"] as Readonly<Record<string, unknown>>);
  if (holder === undefined) return undefined;
  if ("reason" in holder) return { reason: holder["reason"] };
  return "omitted" in holder ? { omitted: holder["omitted"] } : undefined;
}

/** The refusals the server makes of its arguments before the JLVM reads them: never a JLVM error, so never a reason. */
const ADMISSION: ReadonlySet<RefusalKind> = new Set<RefusalKind>(["InvalidArguments", "UnknownTool", "InputTooLarge", "GasLimitOutOfRange"]);

/** A refusal as a test pins it: its kind and where it arose; its message is presentation only. */
interface Admission {
  readonly kind: RefusalKind;
  readonly where: Where;
}

/** The server's own refusal of a result's arguments, or `undefined` for a result the JLVM gave (a value, an error, or its refusal of a text). */
function admissionOf(r: Called): Admission | undefined {
  if (r.structured["ok"] === true) return undefined;
  const { kind, where } = r.structured["refusal"] as Admission;
  return ADMISSION.has(kind) ? { kind, where } : undefined;
}

/**
 * The rows the server refuses before the JLVM reads them, each with its refusal: two whose texts are past its measure
 * (their exponents pass core's 2^24 budget, so they pass the measure, which counts exponents, by far); one whose limit,
 * 2^53 - 1, is past the server's highest cap; and those whose limit is past 2^53 - 1, which no integer argument the
 * server reads exactly reaches, refused as such, whatever else they hold.
 */
const ADMITTED: ReadonlyMap<string, Admission> = new Map<string, Admission>([
  ["dilf4s JSON exponent budget: a program past it is refused", { kind: "InputTooLarge", where: { argument: "program" } }],
  ["dilf4s JSON exponent budget: a binding past it is refused", { kind: "InputTooLarge", where: { argument: "bindings", binding: "x" } }],
  ["dilf4s gas limit: 2^53 - 1, the largest, is metered like any other", { kind: "GasLimitOutOfRange", where: { argument: "gasLimit" } }],
  ["dilf4s gas limit: 2^53 is Limit, with no gas used", { kind: "InvalidArguments", where: { argument: "gasLimit" } }],
  ["dilf4s gas limit: 2^53 is Limit before the program is compiled", { kind: "InvalidArguments", where: { argument: "gasLimit" } }],
  ["dilf4s gas limit: a binding that is not JSON is Malformed, even at 2^53", { kind: "InvalidArguments", where: { argument: "gasLimit" } }],
  ["reason: a gas limit of 2^54 - 1 is Limit GasRange by its exact 54 bits", { kind: "InvalidArguments", where: { argument: "gasLimit" } }],
  ["reason: a gas limit of 2^63 - 1 is Limit GasRange by its exact 63 bits", { kind: "InvalidArguments", where: { argument: "gasLimit" } }],
]);

const argsOf = (c: { readonly program: string; readonly data: string; readonly env?: ReadonlyMap<string, string> }, gasLimit: number): Readonly<Record<string, unknown>> => ({
  program: c.program,
  data: c.data,
  bindings: Object.fromEntries(c.env ?? []),
  gasLimit,
});

/**
 * `jlvm_evaluate` of `c` on the stdio transport, its gas limit written as the limit's exact digits: what a client whose
 * JSON carries any integer sends, and which no JavaScript number holds. Its result, as the in-memory client gives one.
 */
async function calledOverStdio(c: Case, limit: bigint): Promise<Called> {
  const { input, replies, close } = await serve(undefined, { gasCap: GAS_CAP_CEILING });
  const args = [`"program":${JSON.stringify(c.program)}`, `"data":${JSON.stringify(c.data)}`, `"bindings":${JSON.stringify(Object.fromEntries(c.env ?? []))}`, `"gasLimit":${limit.toString()}`];
  input.write(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jlvm_evaluate","arguments":{${args.join(",")}}}}\n`);
  await settle(() => replies().length >= 1);
  await close();
  const result = replies()[0]?.result as { readonly structuredContent: Readonly<Record<string, unknown>>; readonly isError?: boolean; readonly content: readonly { readonly text: string }[] };
  return { structured: result.structuredContent, isError: result.isError === true, text: result.content[0]?.text ?? "" };
}

describe("jlvm_v4.json through jlvm_evaluate", { timeout: 600_000 }, () => {
  it("the file holds exactly the textual and built cases this test covers", () => {
    expect(vectors.cases.length, "cases").toBe(3577);
    expect(textual.length, "textual cases").toBe(3522);
    expect(vectors.cases.filter((c) => c.built !== undefined).length, "built cases").toBe(33);
    expect(encoded.length, "cases given as canonical CBOR").toBe(22);
    expect(encoded.filter((c) => c.built !== undefined).length, "of them built").toBe(0);
    expect(
      encoded.map((c) => c.name.slice(0, c.name.indexOf(":"))).reduce((n, g) => n.set(g, (n.get(g) ?? 0) + 1), new Map<string, number>()),
      "their groups",
    ).toEqual(new Map([["contract erc721", 1], ["dilf4s input charges", 20], ["dilf4s gas limit", 1]]));
    expect(committed.size, "the file's rows, each named once").toBe(3577);
  });

  it("every text of every case a text carries is within the server's caps, but the rows past the exponent budget", () => {
    expect(textual.filter((c) => !fits(c)).map((c) => c.name)).toEqual(["dilf4s JSON exponent budget: a program past it is refused", "dilf4s JSON exponent budget: a binding past it is refused"]);
  });

  it("each textual case gives the vector's outcome, gas and warnings, its value's JSON included, and each error the row's whole error as its typed reason", async () => {
    // the highest cap, so the cases with a limit past the default run at their own
    const { call, close } = await connected({ gasCap: GAS_CAP_CEILING });
    const failures: string[] = [];
    const admitted = new Map<string, Admission>();
    const overStdio: string[] = [];
    let reasoned = 0;
    for (const c of textual) {
      const limit = c.gasLimit ?? vectors.gasLimit;
      // a limit no JavaScript number holds is sent as its digits, never rounded
      const exact = BigInt(Number(limit)) === limit;
      if (!exact) overStdio.push(c.name);
      const r = exact ? await call("jlvm_evaluate", argsOf(c, Number(limit))) : await calledOverStdio(c, limit);
      const refusal = admissionOf(r);
      if (refusal !== undefined) {
        admitted.set(c.name, refusal);
        if (reasonOf(r) !== undefined) failures.push(`${c.name}: the server's own refusal holds a reason, ${JSON.stringify(reasonOf(r))}`);
        continue;
      }
      const [want, got] = [expected(c), actual(r)];
      if (!isDeepStrictEqual(got, want)) failures.push(`${c.name}: want ${shown(want)}, got ${shown(got)}`);
      const error = committed.get(c.name);
      const wantReason = error === undefined ? undefined : { reason: error };
      if (wantReason !== undefined) reasoned++;
      if (!isDeepStrictEqual(reasonOf(r), wantReason)) failures.push(`${c.name}: reason want ${JSON.stringify(wantReason)}, got ${JSON.stringify(reasonOf(r))}`);
    }
    await close();
    expect(failures).toEqual([]);
    expect(admitted, "the rows the server refuses before the JLVM, each with its whole refusal").toEqual(ADMITTED);
    expect(overStdio, "the rows whose limit no JavaScript number holds").toEqual([
      "reason: a gas limit of 2^54 - 1 is Limit GasRange by its exact 54 bits",
      "reason: a gas limit of 2^63 - 1 is Limit GasRange by its exact 63 bits",
    ]);
    // every textual case the vectors record as an error holds the row's error as its reason, but the seven of those
    // the server refuses before the JLVM reads them
    expect(textual.filter((c) => "error" in c.outcome).length, "the textual error cases").toBe(2348);
    expect([...ADMITTED.keys()].filter((name) => committed.get(name) !== undefined).length, "the error rows refused before the JLVM").toBe(7);
    expect(reasoned, "the cases whose result holds the row's error as its typed reason").toBe(2341);
  });

  it("each case whose bindings are built with shared parts has a binding no text within the cap can carry", () => {
    const heavy = vectors.cases.filter((c) => c.built !== undefined);
    expect(heavy.length, "the built cases this test checks").toBe(33);
    for (const c of heavy) {
      const renderings = [...(c.built ?? new Map<string, models.jlvmVectors.BuiltValue>()).values()].map((b) => json.renderWithin(built(b), MAX_TEXT_BYTES));
      expect(
        renderings.some((r) => !r.ok && r.error.kind === "TooLarge"),
        `${c.name}: a binding's JSON is longer than ${MAX_TEXT_BYTES.toString()} bytes`,
      ).toBe(true);
    }
  });
});

describe("zk_jlvm_v4.json through jlvm_evaluate", { timeout: 120_000 }, () => {
  it("each call's statement is the file's, and its canonical CBOR is the proof's public values", async () => {
    const { call, close } = await connected();
    expect(zk.calls.length).toBe(10);
    // a call refused before the JLVM reads it, as its jlvm_v4.json row is: 2^53 is a number, but no safe integer
    expect(zk.calls.filter((c) => ADMITTED.has(c.name)).map((c) => c.name), "the calls refused before the JLVM").toEqual([
      "dilf4s gas limit: 2^53 is Limit, with no gas used",
    ]);
    for (const c of zk.calls) {
      const limit = Number(c.gasLimit);
      expect(BigInt(limit), `${c.name}: a limit a number holds exactly`).toBe(c.gasLimit);
      const r = await call("jlvm_evaluate", argsOf(c, limit));
      const admitted = ADMITTED.get(c.name);
      if (admitted !== undefined) {
        expect(admissionOf(r), `${c.name}: refused before the JLVM`).toEqual(admitted);
        continue;
      }
      expect(r.structured["ok"], c.name).toBe(true);
      const s = r.structured["statement"] as Readonly<Record<string, unknown>>;
      expect({ program: s["program"], input: s["input"], bindings: s["bindings"], gasUsed: s["gasUsed"] }, `${c.name}: the digests`).toEqual({
        program: c.statement.program,
        input: c.statement.input,
        bindings: c.statement.bindings,
        gasUsed: Number(c.statement.gasUsed),
      });
      expect(r.structured["statementCbor"], `${c.name}: the public values`).toBe(c.publicValues);
    }
    await close();
  });
});
