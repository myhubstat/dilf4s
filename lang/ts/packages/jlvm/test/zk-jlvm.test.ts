/**
 * `shared/vectors/zk_jlvm_v5.json` (docs/specs/zk-jlvm.md), as the reference's `ZkJlvmVectorsSuite` and Rust's
 * `zk_jlvm.rs` run it: each call's statement, computed from its texts by this package's `statement`, is the file's, and
 * its public values are that statement's canonical CBOR; `checkStatement` accepts each call's public values and refuses
 * each field changed, naming it, in its order; each real SP1 Groth16 proof the file pins verifies under the guest's key,
 * by the proofs package's verifier and through the JLVM's `groth16_verify`, and claims nothing else (other public
 * values, another key).
 */
import { cbor, json, models, type PathSegment, Preview, Value } from "@kd5ujc/dilf4s-core";
import { zk } from "@kd5ujc/dilf4s-proofs";
import { describe, expect, it } from "vitest";

import { Bindings, checkStatement, decodeStatement, evaluate, MAX_PROVED_GAS_LIMIT, parse, parseValue, publicValues, statement, type Mismatch, type ProvedCall, type Statement, type StatementField } from "../src/index.js";
import { bytes, expectOk, hex, loadVectors } from "./vectors.js";

type Call = models.zkJlvmVectors.ZkJlvmCall;
type StatementHex = models.zkJlvmVectors.ZkJlvmStatementHex;

const file = loadVectors("zk_jlvm_v5.json", models.zkJlvmVectors.ZkJlvmVectors);

/** The file's calls, by name, in its order. */
const CALLS = [
  "contract multisig_wallet: 2 of 3 owners sign",
  "contract multisig_wallet: an unrecoverable signature is an error",
  "contract erc721: mint with too little gas",
  "contract threshold_treasury: 2 of 3 sign",
  "contract vesting: release at 1333",
  "metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)",
  "metakit JsonLogicSpec: division by zero should throw error for integer division",
  "dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes",
  "dilf4s gas limit: 2^53 is Limit, with no gas used",
  "dilf4s input charges: a program that does not compile uses its input charges",
];

/** The call a row writes, read from its texts. */
function call(c: Call): ProvedCall {
  const env = [...(c.env ?? [])].map(([k, v]) => [k, expectOk(parseValue(v), k)] as const);
  return { program: expectOk(parse(c.program), "the program"), data: expectOk(parseValue(c.data), "the data"), env: expectOk(Bindings.of(env), "the bindings"), gasLimit: c.gasLimit };
}

/** The statement's hex form, as the file writes it. */
function asHex(s: models.zkJlvm.ZkJlvmStatement): StatementHex {
  const { language, schedule, gasLimit, gasUsed, outcome } = s;
  return { language, schedule, program: hex(s.program), input: hex(s.input), bindings: hex(s.bindings), gasLimit, gasUsed, outcome: "result" in outcome ? { result: hex(outcome.result) } : outcome };
}

const FIELDS: readonly StatementField[] = ["language", "schedule", "program", "input", "bindings", "gasLimit", "gasUsed", "outcome"];
/** The order `checkStatement` compares the fields in: those the call alone gives, the cheapest first, then its run's. */
const CHECK_ORDER: readonly StatementField[] = ["language", "schedule", "gasLimit", "program", "input", "bindings", "gasUsed", "outcome"];

/** `b` with its first byte's low bit flipped. */
const flip = (b: Uint8Array): Uint8Array => b.map((x, i) => (i === 0 ? x ^ 1 : x));

/**
 * `field` of `s` changed: an integer's low bit flipped, a digest's first byte's, and an outcome made another (a result's
 * digest with its first byte's low bit flipped; an error, the result of 32 zero bytes).
 */
function mutated(s: Statement, field: StatementField): Statement {
  switch (field) {
    case "language":
    case "schedule":
    case "gasLimit":
    case "gasUsed":
      return { ...s, [field]: s[field] ^ 1n };
    case "program":
    case "input":
    case "bindings":
      return { ...s, [field]: flip(s[field]) };
    case "outcome":
      return { ...s, outcome: "result" in s.outcome ? { result: flip(s.outcome.result) } : { result: new Uint8Array(32) } };
  }
}

/** The mismatch of `committed` for a call whose statement is `s`, at `field`. */
function mismatch(s: Statement, committed: Statement, field: StatementField): Mismatch {
  switch (field) {
    case "language":
    case "schedule":
    case "gasLimit":
    case "gasUsed":
      return { field, expected: s[field], committed: committed[field] };
    case "program":
    case "input":
    case "bindings":
      return { field, expected: s[field], committed: committed[field] };
    case "outcome":
      return { field, expected: s.outcome, committed: committed.outcome };
  }
}

const encoded = (s: Statement): Uint8Array => expectOk(publicValues(s), "the public values");

describe("zk_jlvm_v5.json", { timeout: 120_000 }, () => {
  it("each statement is its call's, and the public values are its canonical CBOR", () => {
    expect(file.calls.map((c) => c.name)).toEqual(CALLS);
    for (const c of file.calls) {
      const s = expectOk(statement(call(c)), `${c.name}: the statement`);
      expect(asHex(s), `${c.name}: the statement`).toEqual(c.statement);
      expect(hex(encoded(s)), `${c.name}: the public values are its encoding`).toBe(c.publicValues);
      expect(decodeStatement(bytes(c.publicValues)), `${c.name}: and decode to it`).toEqual({ ok: true, value: s });
    }
  });

  it("checkStatement accepts each call's public values and refuses each field changed, naming it, with both values", () => {
    let refused = 0;
    for (const c of file.calls) {
      const s = expectOk(decodeStatement(bytes(c.publicValues)), c.name);
      expect(checkStatement(call(c), bytes(c.publicValues)), `${c.name}: accepted`).toEqual({ ok: true, value: s });
      for (const field of FIELDS) {
        const changed = mutated(s, field);
        expect(checkStatement(call(c), encoded(changed)), `${c.name}: ${field} changed`).toEqual({ ok: false, error: { kind: "Mismatch", mismatch: mismatch(s, changed, field) } });
        refused++;
      }
    }
    expect(refused, "10 calls, each with its 8 fields changed in turn").toBe(80);
  });

  it("checkStatement refuses the first field in its order that differs", () => {
    expect(new Set(CHECK_ORDER)).toEqual(new Set(FIELDS));
    expect(CHECK_ORDER.length).toBe(8);
    for (const c of file.calls) {
      const s = expectOk(decodeStatement(bytes(c.publicValues)), c.name);
      CHECK_ORDER.forEach((first, k) => {
        // every field from the k-th in the check's order on changed: the k-th is refused
        const changed = CHECK_ORDER.slice(k).reduce(mutated, s);
        expect(checkStatement(call(c), encoded(changed)), `${c.name}: from ${first} on`).toEqual({ ok: false, error: { kind: "Mismatch", mismatch: mismatch(s, changed, first) } });
      });
    }
  });

  it("a call the guest cannot read, or public values that are not a statement, are refused with their typed case", () => {
    const first = file.calls[0] ?? expect.unreachable("a call");
    const c = call(first);
    const pv = bytes(first.publicValues);
    // the gas limit, a caller's 64-bit unsigned integer, before the public values are read
    // named by its sign and its magnitude's bit length, never its digits
    expect(statement({ ...c, gasLimit: -1 })).toEqual({ ok: false, error: { kind: "GasLimit", negative: true, bits: 1 } });
    expect(statement({ ...c, gasLimit: MAX_PROVED_GAS_LIMIT + 1n })).toEqual({ ok: false, error: { kind: "GasLimit", negative: false, bits: 65 } });
    expect(statement({ ...c, gasLimit: 1n << 4096n })).toEqual({ ok: false, error: { kind: "GasLimit", negative: false, bits: 4097 } });
    expect(checkStatement({ ...c, gasLimit: MAX_PROVED_GAS_LIMIT + 1n }, new Uint8Array([0xff]))).toEqual({ ok: false, error: { kind: "NoStatement", cause: { kind: "GasLimit", negative: false, bits: 65 } } });
    // the public values' type before the gas limit's range
    expect(checkStatement({ ...c, gasLimit: MAX_PROVED_GAS_LIMIT + 1n }, [0xff] as unknown as Uint8Array)).toEqual({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected: "bytes", position: 1 } } });
    // 2^64 - 1 is a limit: the guest reads it, and it is `Limit`, with no gas used, whatever the program
    const over = expectOk(statement({ ...c, gasLimit: MAX_PROVED_GAS_LIMIT }), "a statement");
    expect([over.outcome, over.gasLimit, over.gasUsed]).toEqual([{ error: "Limit" }, MAX_PROVED_GAS_LIMIT, 0n]);
    expect(checkStatement({ ...c, gasLimit: MAX_PROVED_GAS_LIMIT }, encoded(over))).toEqual({ ok: true, value: over });
    // a binding name that is not text: no CBOR encodes it
    const surrogate = "\ud800";
    const env = expectOk(Bindings.of([[surrogate, Value.null]]), "bindings");
    expect(statement({ ...c, env })).toEqual({ ok: false, error: { kind: "BindingName", name: Preview.of(surrogate), cause: { kind: "UnpairedSurrogate" } } });
    // of two names that are not text, the first in code-point order, a lone surrogate its own code point
    const two = expectOk(Bindings.of([[`\ue000${surrogate}`, Value.null], [surrogate, Value.null]]), "two names");
    expect(statement({ ...c, env: two })).toEqual({ ok: false, error: { kind: "BindingName", name: Preview.of(surrogate), cause: { kind: "UnpairedSurrogate" } } });
    // a value whose commitment passes the ceiling, refused where its digest is computed; every binding's before any is hashed
    const heavy = Array.from({ length: 40 }).reduce<Value>((v) => expectOk(Value.array([v, v]), "array"), Value.null);
    const ceiling = { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES };
    expect(statement({ ...c, data: heavy })).toEqual({ ok: false, error: { kind: "Input", cause: ceiling } });
    expect(checkStatement({ ...c, data: heavy }, pv)).toEqual({ ok: false, error: { kind: "NoStatement", cause: { kind: "Input", cause: ceiling } } });
    const heavyBinding = expectOk(Bindings.of([["a", Value.null], ["x", heavy]]), "bindings");
    expect(statement({ ...c, env: heavyBinding })).toEqual({ ok: false, error: { kind: "BindingValue", name: Preview.of("x"), cause: ceiling } });
    expect(checkStatement(c, new Uint8Array([...pv, 0]))).toEqual({ ok: false, error: { kind: "PublicValues", cause: { kind: "Cbor", cause: { kind: "TrailingBytes", offset: BigInt(pv.length) } } } });
    expect(checkStatement(c, new Uint8Array([0xf6]))).toEqual({ ok: false, error: { kind: "PublicValues", cause: { kind: "Statement", cause: { path: [], reason: { kind: "ExpectedType", expected: ["map"], actual: "null" } } } } });
  });

  it("public values whose outcome is no error's record are refused, even in their canonical encoding", () => {
    const first = file.calls[0] ?? expect.unreachable("a call");
    const s = expectOk(decodeStatement(bytes(first.publicValues)), "the statement");
    const hash = { hash: "InvalidLength" } as const;
    const impossible: readonly models.zkJlvm.ZkJlvmError[] = [{ error: "Type" }, { error: "Limit", op: "var" }, { error: "Arity", op: "var", cause: hash }, { error: "OutOfGas", cause: hash }];
    for (const record of impossible) {
      const pv = encoded({ ...s, outcome: record });
      expect(decodeStatement(pv)).toEqual({ ok: false, error: { kind: "ErrorRecord", record } });
      expect(checkStatement(call(first), pv)).toEqual({ ok: false, error: { kind: "PublicValues", cause: { kind: "ErrorRecord", record } } });
    }
    for (const record of [{ error: "Crypto", op: "var", cause: hash }, { error: "Limit" }] as const) {
      const changed = { ...s, outcome: record };
      expect(decodeStatement(encoded(changed))).toEqual({ ok: true, value: changed });
    }
  });

  it("an argument not of its type is a TypeMismatch, before anything is read", () => {
    const first = file.calls[0] ?? expect.unreachable("a call");
    const c = call(first);
    const mismatchAt = (expected: string, position: number) => ({ ok: false, error: { kind: "TypeMismatch", reason: { kind: "ArgumentType", expected, position } } });
    expect(statement(null as never)).toEqual(mismatchAt("record", 0));
    expect(statement({ ...c, program: {} as never })).toEqual(mismatchAt("program", 0));
    expect(statement({ ...c, data: 1 as never })).toEqual(mismatchAt("value", 0));
    expect(statement({ ...c, env: new Map() as never })).toEqual(mismatchAt("bindings", 0));
    expect(statement({ ...c, gasLimit: 1.5 })).toEqual(mismatchAt("wholeNumber", 0));
    expect(checkStatement(c, [] as never)).toEqual(mismatchAt("bytes", 1));
    expect(decodeStatement("00" as never)).toEqual(mismatchAt("bytes", 0));
    // the call's type before the public values', and its gas limit after them
    expect(checkStatement({ ...c, data: 1 as never }, [] as never)).toEqual(mismatchAt("value", 0));
    expect(checkStatement({ ...c, gasLimit: -1 }, [] as never)).toEqual(mismatchAt("bytes", 1));
    // each field is checked as it is read: none past the first not of its type is read
    const reads: string[] = [];
    const spied = (program: unknown): ProvedCall =>
      ({
        get program() {
          reads.push("program");
          return program;
        },
        get data() {
          reads.push("data");
          return c.data;
        },
        get env() {
          reads.push("env");
          return c.env;
        },
        get gasLimit() {
          reads.push("gasLimit");
          return c.gasLimit;
        },
      }) as ProvedCall;
    expect(checkStatement(spied({}), [] as never)).toEqual(mismatchAt("program", 0));
    expect(reads).toEqual(["program"]);
    reads.length = 0;
    expect(checkStatement(spied(c.program), [] as never)).toEqual(mismatchAt("bytes", 1));
    expect(reads).toEqual(["program", "data", "env", "gasLimit"]);
  });

  const run = (vkey: string, publicValues: string, proof: string): string => {
    const program = expectOk(parse(`{"groth16_verify": ["0x${vkey}", "0x${publicValues}", "0x${proof}"]}`), "the program");
    const o = expectOk(evaluate(program, Value.null), "evaluates");
    return o.result.ok ? hex(expectOk(cbor.encode(o.result.value), "encodes")) : o.result.error.kind;
  };
  const [TRUE, FALSE] = ["f5", "f4"];

  it("each pinned proof verifies under the guest's key, by the verifier and through groth16_verify, and only for its public values", () => {
    const proved = file.calls.flatMap((c) => (c.proofBytes === undefined ? [] : [[c, c.proofBytes] as const]));
    expect(proved.length, 'zk_jlvm_v5.json pins no Groth16 proof: prove one on euler (lang/rust/zk/README.md, "On euler")').toBe(1);
    for (const [c, proof] of proved) {
      expect(zk.groth16.sp1.verify(bytes(file.programVKey), bytes(c.publicValues), bytes(proof)), `${c.name}: the verifier`).toEqual({ ok: true, value: undefined });
      expect(run(file.programVKey, c.publicValues, proof), `${c.name}: groth16_verify`).toBe(TRUE);
      const flipped = bytes(c.publicValues);
      flipped[flipped.length - 1] = (flipped[flipped.length - 1] ?? 0) ^ 1;
      expect(run(file.programVKey, hex(flipped), proof), `${c.name}: not other bytes`).toBe(FALSE);
      const key = bytes(file.programVKey);
      key[31] = (key[31] ?? 0) ^ 1;
      expect(run(hex(key), c.publicValues, proof), `${c.name}: not under another key`).toBe(FALSE);
    }
  });

  it("the program key and a proof are SP1's 32 and 356 bytes in the schema: any other width is refused at its path, by its length", () => {
    const { ZkJlvmVectors } = models.zkJlvmVectors;
    const text = expectOk(json.renderWithin(expectOk(ZkJlvmVectors.encode(file), "the file"), json.MAX_RENDER_BYTES), "renders");
    const decoded = (from: string, to: string) => {
      expect(text).toContain(from);
      return ZkJlvmVectors.decode(expectOk(json.parse(text.replace(from, to)), "canonical JSON"));
    };
    const byLength = (path: readonly PathSegment[], actual: number, width: number) => ({ ok: false, error: { path, reason: { kind: "TextLength", actual, lower: width, upper: width } } });
    const at = (key: string): PathSegment => ({ kind: "Key", key: Preview.of(key) });
    for (const digits of [2, 62, 66]) {
      expect(decoded(`"programVKey":"${file.programVKey}"`, `"programVKey":"${"0".repeat(digits)}"`), `a key of ${String(digits)} hex digits`).toEqual(byLength([at("programVKey")], digits, 64));
    }
    const proof = file.calls[0]?.proofBytes;
    if (proof === undefined) throw new Error("zk_jlvm_v5.json's first call has a proof");
    for (const changed of [`${proof}00`, proof.slice(0, 710)]) {
      expect(decoded(`"proofBytes":"${proof}"`, `"proofBytes":"${changed}"`), `a proof of ${String(changed.length)} hex digits`).toEqual(byLength([at("calls"), { kind: "Index", index: 0 }, at("proofBytes")], changed.length, 712));
    }
    expect(ZkJlvmVectors.decode(expectOk(json.parse(text), "canonical JSON"))).toEqual({ ok: true, value: file });
  });
});
