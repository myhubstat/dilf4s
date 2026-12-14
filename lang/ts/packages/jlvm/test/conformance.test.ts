/**
 * The conformance vectors `shared/vectors/jlvm_v3.json`, run as the reference's `JlvmVectors.run` runs them: parse the
 * program, the data and the host bindings in code-point order of their names (the first failure is the outcome, with no
 * gas, and nothing after it is read), add the bindings built with shared parts, then evaluate with the case's gas
 * limit (the file's when absent) and the latest schedule. Every case must give the same value (canonical CBOR) or the
 * same whole error (its wire form, `jlvm-errors.cddl`, every field of which is normative), the same gas and the same
 * warnings in order. Every case runs, and every one is compared.
 *
 * `JLVM_CASE=<substring>` runs only the matching cases and prints each outcome.
 */
import { models } from "@kd5ujc/dilf4s-core";
import { describe, expect, it } from "vitest";

import { fromCanonical, opNamed, parse, render } from "../src/index.js";
import { built, compared, expected, expectOk, hex, jlvmError, loadVectors, readRepoFile, refused, run, same, shown } from "./vectors.js";

const vectors = loadVectors("jlvm_v3.json", models.jlvmVectors.JlvmVectors);

describe("jlvm_v3.json", { timeout: 600_000 }, () => {
  it("every case gives the vector's outcome, whole, its gas and its warnings", () => {
    expect(vectors.cases).toHaveLength(3563);
    expect(vectors.cases.filter((c) => "error" in c.outcome)).toHaveLength(2369);
    const filter = process.env["JLVM_CASE"];
    let passed = 0;
    const failures: string[] = [];
    for (const c of vectors.cases) {
      if (filter !== undefined && !c.name.includes(filter)) continue;
      const o = run(c, vectors.gasLimit);
      const [want, got] = [expected(c.outcome), compared(o)];
      if (filter !== undefined) console.log(`${c.name}: ${shown(got)} gas ${o.gasUsed.toString()}`);
      if (!same(want, got)) failures.push(`outcome ${c.name}: want ${shown(want)}, got ${shown(got)}`);
      else if (BigInt(o.gasUsed) !== c.gasUsed) failures.push(`gas ${c.name}: want ${c.gasUsed.toString()}, got ${o.gasUsed.toString()} (${shown(got)})`);
      else {
        // each warning is the generated type the row decodes to, compared whole: its kind and its preview's head and length
        expect(o.warnings, `${c.name}: warnings in order`).toEqual(c.warnings);
        passed++;
      }
    }
    console.log(`jlvm_v3.json: ${passed.toString()} of ${vectors.cases.length.toString()} cases pass`);
    for (const f of failures.slice(0, 60)) console.log(`  ${f}`);
    expect(failures, `${failures.length.toString()} cases differ`).toEqual([]);
    const selected = vectors.cases.filter(c => filter === undefined || c.name.includes(filter)).length;
    expect(selected, "JLVM_CASE matched no cases").not.toBe(0);
    expect(passed).toBe(selected);
  });

  it("every program the parser refuses is refused with its case row's whole error", () => {
    const refusals = readRepoFile("shared/vectors/jlvm_parse_refusals_v3.tsv").trimEnd().split("\n").map((l) => l.split("\t")[0] ?? "");
    expect(refusals).toHaveLength(77);
    const byName = new Map(vectors.cases.map((c) => [c.name, c] as const));
    for (const name of refusals) {
      const c = byName.get(name) ?? expect.unreachable(`${name} is a case`);
      const p = parse(c.program);
      const e = p.ok ? expect.unreachable(`${name}: its program is refused`) : jlvmError(p.error);
      expect(refused(e), name).toEqual(expected(c.outcome));
    }
  });

  it("every canonical form is read as its row says, its refusals whole and in the normative order (jlvm.md section 1)", () => {
    expect(vectors.decodings.length).toBe(37);
    expect(vectors.decodings.filter((d) => "error" in d.outcome)).toHaveLength(32);
    const rendered: string[] = [];
    for (const row of vectors.decodings) {
      const r = fromCanonical(built(row.form));
      const got = r.ok ? { kind: "value", cbor: hex(expectOk(r.value.encode(), "encodes")) } : refused(jlvmError(r.error));
      expect(got, row.name).toEqual(expected(row.outcome));
      if (r.ok) {
        // a form that reads as a program renders exactly, at the depth bound too
        const back = expectOk(parse(expectOk(render(r.value), `${row.name}: renders`)), `${row.name}: its rendering parses`);
        expect(hex(expectOk(back.encode(), "encodes")), row.name).toBe(hex(expectOk(r.value.encode(), "encodes")));
        rendered.push(row.name);
      }
    }
    expect(rendered).toEqual([
      "a program of shared parts reads as itself",
      "a null var default reads as none: the canonical form drops null",
      "a var default 253 arrays deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself",
      "a var default 253 maps deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself",
      "a 0x-hex map key, and text with an uppercase digit or an odd count of digits, are text: the program reads as itself",
    ]);
  });

  it("every alias parses to the program its own name writes, with the row's canonical form and identity", () => {
    expect(vectors.aliases).toHaveLength(4);
    for (const row of vectors.aliases) {
      const alias = expectOk(parse(row.program), row.alias);
      const own = expectOk(parse(row.own), row.op);
      const encoded = hex(expectOk(alias.encode(), "encodes"));
      expect(encoded, `${row.alias}: its canonical form`).toBe(row.cbor);
      expect(hex(expectOk(own.encode(), "encodes")), `${row.alias} parses as ${row.op}`).toBe(encoded);
      expect(hex(expectOk(alias.id(), "an identity")), `${row.alias}: its identity`).toBe(row.id);
      expect(opNamed(row.alias), `${row.alias} names ${row.op}`).toBe(row.op);
      expect(encoded.includes(hex(new TextEncoder().encode(row.alias))), `${row.alias}: the canonical form never names the alias`).toBe(false);
    }
  });

  it("every error kind of the schema has a row, and a row with op var", () => {
    const errors = vectors.cases.flatMap((c) => ("error" in c.outcome ? [c.outcome.error] : []));
    // keyed by the generated kinds, so a new kind does not compile until it is listed
    const kinds: { readonly [K in models.jlvmErrors.JlvmErrorKind]: K } = {
      Malformed: "Malformed",
      Type: "Type",
      Arity: "Arity",
      Arithmetic: "Arithmetic",
      Domain: "Domain",
      Crypto: "Crypto",
      Limit: "Limit",
      OutOfGas: "OutOfGas",
    };
    expect(Object.values(kinds).filter((k) => !errors.some((e) => e.kind === k)), "kinds without a row").toEqual([]);
    expect(errors.filter((e) => "op" in e && e.op === "var").length, "rows with op var").toBe(4);
  });
});
