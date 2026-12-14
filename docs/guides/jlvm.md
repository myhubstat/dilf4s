# The JLVM: what it is, how it runs, and what can be claimed for it

This guide explains the JLVM to someone deciding whether to use it, or writing about it. `docs/specs/jlvm.md` is the
normative definition; where this guide and the spec disagree, the spec wins. Paths use `parity.md`'s shorthand
(`<module>/m/` is the Scala module's `src/main/scala/xyz/kd5ujc/<module>/`, `rs/` is `lang/rust/`, `ts/` is
`lang/ts/packages/`).

## 1. What it is

The JLVM is a strict, metered, total expression language for ledgers, written in JsonLogic syntax. A result (a value
or a typed refusal, with the gas used) is a function of exactly the program, the input data, the host bindings, the gas
limit, the language version and the gas-schedule version (`jlvm.md`, introduction). Scala is the reference
implementation; Rust and TypeScript implement it independently; Java binds Scala and Python binds Rust. The shared
vectors (`shared/vectors/jlvm_v3.json`) pin every value, refusal and gas amount across them.

A program is a JSON expression:

```json
{"if": [
  {"sigma_verify": [{"var": "proposition"}, {"var": "proof"}, {"var": "message"}]},
  {"merge": [{"var": "state"}, {"object": {"owner": {"var": "newOwner"}}}]},
  {"var": "state"}
]}
```

Values are the canonical data model (`canonical-encoding.md` §1): null, booleans, exact integers and rationals (no
floating point), text, byte strings, arrays and text-keyed maps.

## 2. The program is its text

A JLVM program has two spellings of one syntax tree:

- the **surface**: the JSON above, which people and agents write and read;
- the **canonical form**: the same tree as a tagged CBOR record (`shared/schemas/jlvm.cddl`), whose tagged hash is the
  program's identity, and which hosts store, sign and prove.

Parsing the surface gives the tree; rendering the tree gives the surface; and each reads back as the other
(`jlvm.md` §1, "Rendering" and "Every program has a surface form"). The steps between the text and evaluation are
checks, never a translation into another language:

1. `CanonicalJson.parse` reads the text strictly: bounded depth, no repeated member, exact numbers.
2. The text is read as the syntax tree. Aliases (`getKey`, `size`, ...) become the operation's own name, so an alias
   never changes the identity.
3. `Program.from`, the only way to make a program in every implementation, checks the size and depth bounds, the
   shapes no surface text writes, the rendered depth and the canonical form, and last that every literal and default
   has a surface form (`lang/scala/jlvm/src/main/scala/xyz/kd5ujc/jlvm/Ast.scala:158`,
   `lang/rust/jlvm/src/ast.rs:168`, `lang/ts/packages/jlvm/src/ast.ts:457`).
4. Compilation checks each special form's shape and the bindings in scope, giving an evaluation tree of the same shape
   (`Node.compile`, `lang/scala/jlvm/src/main/scala/xyz/kd5ujc/jlvm/Node.scala:84`). It does no constant folding, no
   inlining and no lowering into another instruction set, and its result is never stored, hashed or shipped.

Names survive into the hashed form: `var` paths, `let` names, map keys and operation names are fields of the
canonical record. The operations are domain-level (`sigma_verify`, `trie_verify`, `merge`), not encodings of them.

So no compiler or decompiler sits between the program that was reviewed and the program that runs. A reviewer, human
or agent, can render any program identity's canonical form back to its exact text, including the identity an SP1
proof commits to (`zk-jlvm.md`). A deployed program needs no source verification or reproducible build to be read.

Canonical forms that no JSON text writes are refused, not read: a literal holding text in `0x`-hex form (which the
surface reads as bytes), a rational with no terminating decimal (`1/3`), or a number past the JSON digit or scale
bound. Nothing the surface can say is lost: a program computes hex text or a non-terminating rational where it needs
one (`{"cat": ["0", "xab"]}`, `{"/": [1, 3]}`), and no program computes a number past the JSON bounds, which is past
the JLVM's 4096-bit number bound too.

## 3. How it runs

The evaluator is a small-step machine with an explicit continuation stack (`Machine.direct`,
`lang/scala/jlvm/src/main/scala/xyz/kd5ujc/jlvm/Machine.scala:556`):

- **control**: the checked node being evaluated;
- **environment**: the `Scope`, holding the input data, the `$` bindings (host bindings, `let` names, `$current`,
  `$index`, `$accumulator`) and the enclosing callback frames;
- **continuation**: a stack of what to do with each value once it is computed;
- **meter**: the gas used, against the limit.

Each step returns one of five outcomes, which the loop interprets (`Step`: `Done`, `Fail`, `Charge`, `Eval`, `Note`).
The work left is held as continuations (host functions of the next value) on that explicit stack, never on the host's
call stack, so the host's stack stays constant whatever the program's nesting. A charge is paid before the work it
pays for, so no work happens past the limit.

This is the same family of machine as Cardano's CEK machine (control, environment, continuation), though not the same
machine: the CEK machine's environment binds variables to values that include closures, and its continuation is a
stack of frames held as data, while the JLVM's environment holds only data and its continuations are host functions.
The difference that matters is the language each machine runs (below).

## 4. What the language can and cannot express

The JLVM is first-order and total:

- **No user-defined functions.** There is no lambda, no closure, and no function value: every value is data. The
  callback forms' bodies (`map`, `filter`, `reduce`, `all`, `some`, `none`, `find`, `count`) are syntax, run once per
  element; they cannot be stored, passed or returned.
- **No recursion and no unbounded loop.** Iteration is only a callback over an array that has already been evaluated,
  and every array is finite. There is no `while`, no fixpoint and no self-application.
- **Every program terminates on every input**, whatever the gas limit. Gas prices the work, which still grows with the
  input (a `reduce` over a long array costs more), and bounds it; it is not what guarantees termination.
- **Expressiveness.** A `reduce` body transforms data into data, and folds nest only as deep as the program's text.
  This is iteration at base type, the fragment of Gödel's System T that gives the primitive recursive functions, so
  the JLVM cannot express a function that is not primitive recursive (Ackermann's, for one). The practical limit is
  narrower and more useful to know: nothing recurses to a depth the data chooses, so walking a tree of unknown depth
  must be a built-in operation. That is why proofs over trees are operations (`merkle_verify`, `trie_verify`,
  `pmt_verify`, `sigma_verify`), each with its own bounds.
- **Bounds checked before or during evaluation**: a program's size (2^18) and depth, a value's depth (256), a result's
  weight (2^24), a number's width (4096 bits), and the gas limit (`jlvm.md` §1, §2, §7).

## 5. Compared with the EVM and Untyped Plutus Core

| | EVM | Untyped Plutus Core on the CEK machine | JLVM |
|---|---|---|---|
| What runs | linear bytecode, with a program counter | a lambda-calculus term | a first-order expression tree |
| Control flow | jumps to any `JUMPDEST` | function application, `case` | nested expressions; `if`, `and`, `or`, `default` |
| Functions as values | no (internal calls are jumps) | yes: closures | no: values are data only |
| Iteration | jumping backwards | recursion through fixpoint combinators | callbacks over a finite array |
| Termination | the gas limit only | the execution budget only | every program terminates; gas prices the work |
| Metering | gas per opcode, plus dynamic costs: memory expansion, per word copied or hashed, cold and warm state access, storage writes (partly refunded), calls and contract creation; and per transaction, a base charge and per byte of calldata | a CPU and a memory budget, charged a constant per CEK machine step (by kind of step) and, per builtin call, cost-model functions of its arguments' sizes | gas at each node evaluated, with an operation's charge scaled by its arguments' sizes (weight, elements, squared limbs), from a versioned schedule; every charge covers the work's measured time on a validating node (below) |
| State and effects | persistent and (from Cancun) transient storage, reads of the block context and of other accounts' state, value transfers, calls to and creation of contracts, logs | none: a script is a pure function of its arguments (in V1 and V2, the redeemer and the script context, and a datum for a spending script; from Plutus V3, one script context that carries them all), and it succeeds or fails | none: a result is a function of the program, the input data, the host bindings, the gas limit and the language and gas-schedule versions (section 1); an evaluation ends with a value or a typed refusal, and any effect is the host's (a host may act on `_`-prefixed keys of the result, such as `_emit`) |
| On-chain form | opcodes | `flat`-encoded term: de Bruijn indices, names erased, data types lowered to `constr`/`case` (Plutus V3) or to functions | canonical CBOR of the syntax tree, names kept |
| Written by people? | rarely: compiled from Solidity, Vyper | rarely: compiled from Plutus Tx, Aiken, Plutarch | yes: the text is the program |
| Turing-complete language? | yes, bounded by gas | yes, bounded by the budget | no, by construction |

Both comparison targets have a source language that is compiled, and what runs is a lowering of what was written. For
the EVM the gap is from structured source to jump-based bytecode. For Plutus it is not "text versus bytes": Untyped
Plutus Core is itself a tree with a textual form that matches its binary form, but it is a compilation target. Names
are erased, data types are lowered to constructor tags or to functions, and recursion is a fixpoint, so reading
on-chain UPLC is decompiling it. Both are Turing-complete languages whose executions are bounded from outside, by gas
or by a budget; the JLVM is total as a language.

JLVM gas is priced against one anchor, `secp256k1_verify`: each charge is at least the work's time as a ratio to the
anchor's on the same backend, times the anchor's charge, at the higher of the JVM's and Rust's ratios, so neither node
backend is underpaid (`jlvm.md` §7).

## 6. Claims, stated so they hold

These hold, and the sections above say why:

- **What is reviewed is what runs.** A JLVM program has no compiled form that is deployed, stored or hashed:
  compilation only checks the tree and gives an evaluation tree of the same shape (section 2). Its JSON text and its
  canonical form, whose hash is its identity, are two spellings of one syntax tree, and each reads back as the other,
  so any program identity can be shown as the exact text that runs. EVM contracts run as bytecode compiled from
  Solidity or Vyper, and Cardano scripts as Untyped Plutus Core compiled from Plutus Tx, Aiken or Plutarch.
- **Readable by people and agents without tooling.** Operations, paths, bindings and keys keep their names on chain.
- **Total.** No user-defined functions, recursion or unbounded loops: every program terminates on every input, and gas
  prices work rather than standing in for a termination guarantee. Computations that recurse to a depth the data
  chooses are built-in operations.
- **Deterministic and portable.** Exact numbers, no floating point, one canonical encoding per value
  (`canonical-encoding.md` §2: definite lengths only, shortest forms, sorted map keys), and gas from a versioned
  schedule, the same in every implementation and pinned by shared vectors.

Avoid these, which a careful reader will reject:

- **"Structured English."** The term means constrained natural-language pseudocode. The JLVM is JSON with English
  operation names (JsonLogic syntax).
- **"Declarative,"** unqualified. The language is a pure expression language, but its evaluation order is specified
  and observable (it decides the gas used and which refusal comes first, `jlvm.md` §3, §4). "A pure, first-order
  expression language" is exact.
- **"UPLC is bytecode."** It is a term language, as the JLVM is; its distance from source is the point, not its
  encoding.
- **"The only smart-contract language without compilation."** Tezos's Michelson is written by hand and runs as
  written, and Bitcoin Script's assembly maps one to one onto its bytes. The comparison holds against the EVM and
  UPLC; the combination of readable names, domain-level operations and totality is what sets the JLVM apart.
- **"No loops."** The JLVM iterates, over finite data. It has no unbounded loop and no recursion.
