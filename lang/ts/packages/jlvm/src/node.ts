/**
 * The checked form of a program (`Node.scala`). Every special form's shape (`if`, `let`, the callbacks) is validated
 * once, by {@link compile}, so evaluation never meets a malformed form; what remains are value errors. Compilation
 * walks the program bottom up with an explicit stack, carrying the `let` names in scope as a persistent sorted set,
 * so it never recurses and never hashes a name the program chose. It numbers each name the program binds
 * ({@link Names}), so evaluation finds a binding by its number.
 */
import { BoolValue, MapValue, NullValue, Preview, type Value } from "@kd5ujc/dilf4s-core";
import { compareCodePoints, MapShape } from "@kd5ujc/dilf4s-core/internal";

import { parseVar, programExpr, sortedFields, view, type Expr, type Program, type VarRef } from "./ast.js";
import { atLeast, between, canonicalLimit, exactly, malformed, type MalformedReason, type ValueKind } from "./error.js";
import { isCrypto, isStrict, isVariadic, type CryptoOp, type JlvmOp, type StrictOp, type VariadicOp } from "./op.js";
import { bad, count, good, segmentCount, type Out } from "./values.js";

/** `and`, `or`, `default`. */
export type Logical = "and" | "or" | "default";

/** `map`, `filter`, `all`, `none`, `find`, and `count` with a callback. */
export type Iteration = "map" | "filter" | "all" | "none" | "find" | "count";

/** A `let`'s bindings, in evaluation order, each with the number of its name ({@link Names}). */
export interface Bindings {
  readonly bindings: readonly (readonly [number, Node])[];
  /** The names' segment counts, summed once: what each evaluation charges per insertion. */
  readonly nameSegments: number;
}

/** The numbers of the callbacks' names, which every program can bind: `current` and `index`, and `reduce`'s `accumulator`. */
export const CURRENT = 0;
export const INDEX = 1;
export const ACCUMULATOR = 2;

/**
 * The names a program binds, the callbacks' and every `let`'s, each numbered once: a `$name` and each binding of that
 * name meet at one number, so evaluation finds a name's innermost binding in one step whatever the nesting, as the
 * reference reads its one map of bindings (`Machine.scala` `Scope`). The `let` names are kept in core's map, each
 * bound to its number: compared, never hashed.
 */
export interface Names {
  /** The numbers of names only a `let` binds, after {@link ACCUMULATOR}. */
  readonly lets: MapValue;
  /** How many names there are: every number is below it. */
  readonly count: number;
}

/** The number of `name`, if the program binds it. */
export function nameNumber(names: Names, name: string): number | undefined {
  return callbackName(name) ?? letNameNumber(names, name);
}

/** The number of a callback's name, the same in every program. */
export function callbackName(name: string): number | undefined {
  switch (name) {
    case "current":
      return CURRENT;
    case "index":
      return INDEX;
    case "accumulator":
      return ACCUMULATOR;
    default:
      return undefined;
  }
}

/** The number of a name only a `let` binds, if a `let` of the program binds it. */
export function letNameNumber(names: Names, name: string): number | undefined {
  const n = names.lets.get(name);
  return n?.kind === "int" ? Number(n.value) : undefined;
}

/** A program checked for evaluation: its tree, and the names it binds. */
export interface Checked {
  readonly root: Node;
  readonly names: Names;
}

/** The names numbered as a program compiles: the callbacks' at first. */
class Numbering {
  #names: Names = { lets: MapValue.empty, count: ACCUMULATOR + 1 };

  get names(): Names {
    return this.#names;
  }

  /**
   * The number of `name`, numbering it if it has none. A name is program text, so well-formed, and a number is far
   * narrower than an integer can be, so neither is ever refused; each would be the canonical `Limit` of `let`.
   */
  number(name: string): Out<number> {
    const found = nameNumber(this.#names, name);
    if (found !== undefined) return good(found);
    const n = this.#names.count;
    const id = count("let", n);
    if (!id.ok) return id;
    const lets = this.#names.lets.set(name, id.value);
    if (!lets.ok) return bad(canonicalLimit("let", lets.error));
    this.#names = { lets: lets.value, count: n + 1 };
    return good(n);
  }
}

/** A node of the checked program. */
export type Node =
  | { readonly t: "const"; readonly value: Value }
  /**
   * A static path, with its segment counts (a `$name` counts as a segment), computed once. A `$name` has its number
   * if the program binds the name: a name with none only the host can bind.
   */
  | { readonly t: "read"; readonly ref: VarRef; readonly text: string; readonly default: Value | undefined; readonly all: number; readonly first: number; readonly name: number | undefined }
  /** `var` with a computed path. */
  | { readonly t: "readAt"; readonly path: Node; readonly default: Value | undefined }
  | { readonly t: "arrayOf"; readonly items: readonly Node[] }
  /** Field values in code-point order of their keys, the evaluation order; the keys' shape builds the map from them. */
  | { readonly t: "objectOf"; readonly shape: MapShape; readonly fields: readonly Node[] }
  | { readonly t: "strict"; readonly op: StrictOp; readonly args: readonly Node[] }
  /** A variadic strict operation on the elements of one array value. */
  | { readonly t: "spread"; readonly op: VariadicOp; readonly arg: Node }
  | { readonly t: "cond"; readonly branches: readonly (readonly [Node, Node])[]; readonly otherwise: Node }
  | { readonly t: "logic"; readonly kind: Logical; readonly args: readonly Node[] }
  | { readonly t: "bind"; readonly bindings: Bindings; readonly body: Node }
  | { readonly t: "each"; readonly kind: Iteration; readonly over: Node; readonly body: Node }
  /** `some`, with an optional quorum. */
  | { readonly t: "quorum"; readonly over: Node; readonly body: Node; readonly min: Node | undefined }
  /** `reduce`, with an optional initial accumulator. */
  | { readonly t: "fold"; readonly over: Node; readonly body: Node; readonly init: Node | undefined }
  | { readonly t: "lookup"; readonly op: "missing" | "missing_some"; readonly args: readonly Node[] }
  | { readonly t: "crypto"; readonly op: CryptoOp; readonly args: readonly Node[] };

/** The null literal, as a node. */
const NULL: Node = { t: "const", value: NullValue.instance };

/** The names a `let` may bind: non-empty, without `.` or a leading `$`. */
const bindable = (name: string): boolean => name.length > 0 && !name.includes(".") && !name.startsWith("$");

/**
 * The `let` names in scope: a persistent sorted set (core's map, each name bound to true), shared by every node under
 * the same scope.
 */
type Lets = MapValue;

const inScope = (lets: Lets, name: string): boolean => lets.has(name);

/** `lets` with `name` added: a name is program text, so well-formed, and true nests nothing, so it is never refused. */
const adding = (lets: Lets, name: string): Lets => {
  const added = lets.set(name, BoolValue.true);
  return added.ok ? added.value : lets;
};

/** A node's sub-expressions, each compiled in its scope, and how their nodes make the node's. */
/**
 * A subexpression to compile, in the scope it sees, and for a `let`'s, the name of the binding before it, numbered once
 * that binding's expression has compiled and before anything in its scope does.
 */
type Kid = readonly [Expr, Lets] | readonly [Expr, Lets, string];

interface Plan {
  readonly kids: readonly Kid[];
  readonly combine: (ns: readonly Node[]) => Out<Node>;
}

type Planned = Out<Node> | Plan;

const isPlan = (p: Planned): p is Plan => "kids" in p;

const all = (es: readonly Expr[], lets: Lets): readonly (readonly [Expr, Lets])[] => es.map((e) => [e, lets] as const);

/**
 * Compiles a program: bottom up, with an explicit stack. The work is linear in the program's size, times the log of its
 * scope and of the names it binds.
 */
export function compile(program: Program): Out<Checked> {
  const numbering = new Numbering();
  const root = compiled(program, numbering);
  return root.ok ? good({ root: root.value, names: numbering.names }) : root;
}

function compiled(program: Program, numbering: Numbering): Out<Node> {
  const first = plan(programExpr(program), MapValue.empty, numbering);
  if (!isPlan(first)) return first;
  const stack: { readonly plan: Plan; readonly out: Node[] }[] = [{ plan: first, out: [] }];
  for (let top = stack.at(-1); top !== undefined; top = stack.at(-1)) {
    const next = top.plan.kids[top.out.length];
    if (next !== undefined) {
      const bound = next[2];
      if (bound !== undefined) {
        const id = numbering.number(bound);
        if (!id.ok) return id;
      }
      const p = plan(next[0], next[1], numbering);
      if (!isPlan(p)) {
        if (!p.ok) return p;
        top.out.push(p.value);
      } else stack.push({ plan: p, out: [] });
      continue;
    }
    stack.pop();
    const done = top.plan.combine(top.out);
    if (!done.ok) return done;
    const below = stack.at(-1);
    if (below === undefined) return done;
    below.out.push(done.value);
  }
  // the stack is never empty before the root is combined: an evaluator's own fault, never an input's
  return bad(malformed({ kind: "MissingSubexpression" }));
}

const failed = (reason: MalformedReason): Out<Node> => bad(malformed(reason));

function plan(e: Expr, lets: Lets, numbering: Numbering): Planned {
  const v = view(e);
  switch (v.t) {
    case "lit":
      return good(v.value === undefined ? NULL : { t: "const", value: v.value });
    case "var": {
      const r = parseVar(v.path);
      if (!r.ok) return failed({ kind: "VarPath", refusal: r.error });
      const ref = r.value;
      const head = ref.path[0];
      if (!ref.bound && head !== undefined && inScope(lets, head)) {
        return failed({ kind: "BindingShadow", path: Preview.of(v.path), name: Preview.of(head) });
      }
      const counted = (p: readonly string[]): number => p.reduce((n, s) => n + segmentCount(s), 0);
      const [all, first] = ref.bound ? [segmentCount(ref.name) + counted(ref.path), 0] : [counted(ref.path), head === undefined ? 0 : segmentCount(head)];
      // a `let` around this read has numbered its names already: a name not numbered yet is no binding here
      const name = ref.bound ? nameNumber(numbering.names, ref.name) : undefined;
      return good({ t: "read", ref, text: v.path, default: v.default, all, first, name });
    }
    case "varAt": {
      const d = v.default;
      return { kids: [[v.path, lets]], combine: ([p]) => good({ t: "readAt", path: p ?? NULL, default: d }) };
    }
    case "spread": {
      const op = v.op;
      if (!isVariadic(op)) return failed({ kind: "SpreadUnsupported", op });
      return {
        kids: [[v.arg, lets]],
        combine: ([n = NULL]) => {
          const notArray = (actual: ValueKind): Out<Node> => failed({ kind: "SpreadKind", op, actual });
          if (n.t === "const" && n.value.kind !== "array") return notArray(n.value.kind);
          if (n.t === "objectOf") return notArray("map");
          return good({ t: "spread", op, arg: n });
        },
      };
    }
    case "arr":
      return { kids: all(v.items, lets), combine: (ns) => good({ t: "arrayOf", items: ns }) };
    case "map": {
      const fields = sortedFields(v.fields);
      // the keys' canonical order, found once here: building the map at run time compares, measures and encodes no key.
      // A program's keys are distinct, well-formed text, so the shape is never refused
      const shape = MapShape.of(fields.map(([k]) => k));
      if (!shape.ok) return failed({ kind: "ObjectKey", cause: shape.error });
      const s = shape.value;
      return { kids: all(fields.map(([, x]) => x), lets), combine: (ns) => good({ t: "objectOf", shape: s, fields: ns }) };
    }
    case "apply":
      return apply(v.op, v.args, lets, numbering);
  }
}

function apply(op: JlvmOp, args: readonly Expr[], lets: Lets, numbering: Numbering): Planned {
  const each = (kind: Iteration): Planned =>
    args.length === 2 ? { kids: all(args, lets), combine: ([over = NULL, body = NULL]) => good({ t: "each", kind, over, body }) } : failed({ kind: "FormArguments", op, expected: exactly(2), actual: args.length });
  if (isCrypto(op)) return { kids: all(args, lets), combine: (ns) => good({ t: "crypto", op, args: ns }) };
  // count is a callback when written with two arguments, decided by syntax
  if (op === "count") return args.length === 2 ? each("count") : { kids: all(args, lets), combine: (ns) => good({ t: "strict", op, args: ns }) };
  if (isStrict(op)) return { kids: all(args, lets), combine: (ns) => good({ t: "strict", op, args: ns }) };
  switch (op) {
    case "if":
      return {
        kids: all(args, lets),
        combine: (ns) => {
          const n = ns.length;
          const pairs = (k: number): (readonly [Node, Node])[] => Array.from({ length: k }, (_, i) => [ns[2 * i] ?? NULL, ns[2 * i + 1] ?? NULL] as const);
          if (n >= 2 && n % 2 === 0) return good({ t: "cond", branches: pairs(n / 2), otherwise: NULL });
          if (n >= 3) return good({ t: "cond", branches: pairs((n - 1) / 2), otherwise: ns[n - 1] ?? NULL });
          return failed({ kind: "FormArguments", op, expected: atLeast(2), actual: n });
        },
      };
    case "and":
    case "or":
    case "default": {
      const kind = op;
      return { kids: all(args, lets), combine: (ns) => good({ t: "logic", kind, args: ns }) };
    }
    case "let":
      return letForm(args, lets, numbering);
    case "map":
    case "filter":
    case "all":
    case "none":
    case "find":
      return each(op);
    case "some":
      if (args.length === 2 || args.length === 3) {
        return { kids: all(args, lets), combine: ([over = NULL, body = NULL, min]) => good({ t: "quorum", over, body, min }) };
      }
      return failed({ kind: "FormArguments", op, expected: between(2, 3), actual: args.length });
    case "reduce":
      if (args.length === 2 || args.length === 3) {
        return { kids: all(args, lets), combine: ([over = NULL, body = NULL, init]) => good({ t: "fold", over, body, init }) };
      }
      return failed({ kind: "FormArguments", op, expected: between(2, 3), actual: args.length });
    case "missing":
    case "missing_some": {
      const lookup = op;
      return { kids: all(args, lets), combine: (ns) => good({ t: "lookup", op: lookup, args: ns }) };
    }
  }
}

/**
 * A `let`'s `[name, expression]` pairs, or its object of bindings in code-point order of the names. Each binding is
 * read in that order, its shape and then its name, so the first binding at fault is refused, as the reference does.
 */
function bindingPairs(first: Expr | undefined): Out<readonly (readonly [string, Expr])[]> {
  const f = first === undefined ? undefined : view(first);
  if (f?.t === "map") return named(sortedFields(f.fields));
  if (f?.t !== "arr") return bad(malformed({ kind: "BindingsShape" }));
  const read: (readonly [string, Expr])[] = [];
  for (const pair of f.items) {
    const p = view(pair);
    const [n, x] = p.t === "arr" ? p.items : [];
    const nv = n === undefined ? undefined : view(n);
    if (p.t !== "arr" || p.items.length !== 2 || x === undefined || nv?.t !== "lit" || nv.value?.kind !== "text") return bad(malformed({ kind: "BindingShape" }));
    if (!bindable(nv.value.value)) return bad(malformed({ kind: "BindingName", name: Preview.of(nv.value.value) }));
    read.push([nv.value.value, x]);
  }
  return good(read);
}

/** The bindings, or the first whose name `let` cannot bind. */
function named(bindings: readonly (readonly [string, Expr])[]): Out<readonly (readonly [string, Expr])[]> {
  const unbindable = bindings.find(([n]) => !bindable(n));
  return unbindable === undefined ? good(bindings) : bad(malformed({ kind: "BindingName", name: Preview.of(unbindable[0]) }));
}

/**
 * `[[[name, expr], ...], body]`, or `[{name: expr, ...}, body]` with the bindings in code-point order of the names. The
 * arguments' shape is checked first, then each binding in order, its shape and then its name (jlvm.md section 4.2).
 */
function letForm(args: readonly Expr[], lets: Lets, numbering: Numbering): Planned {
  const [first, body] = args;
  if (args.length !== 2 || body === undefined) return failed({ kind: "BindingsShape" });
  const pairs = bindingPairs(first);
  if (!pairs.ok) return pairs;
  const bs = pairs.value;
  const sorted = bs.map((_, i) => i).sort((a, b) => compareCodePoints(bs[a]?.[0] ?? "", bs[b]?.[0] ?? ""));
  if (sorted.some((p, i) => i > 0 && bs[p]?.[0] === bs[sorted[i - 1] ?? 0]?.[0])) return failed({ kind: "DuplicateBinding" });
  // each binding sees the ones before it, and the body sees all of them
  const scopes: Lets[] = [lets];
  for (const [n] of bs) scopes.push(adding(scopes.at(-1) ?? lets, n));
  // each name is numbered once its expression compiles, before the next binding's or the body
  const kid = (x: Expr, i: number): Kid => {
    const before = bs[i - 1]?.[0];
    return before === undefined ? [x, scopes[i] ?? lets] : [x, scopes[i] ?? lets, before];
  };
  const kids: Kid[] = bs.map(([, x], i) => kid(x, i));
  kids.push(kid(body, bs.length));
  return {
    kids,
    combine: (ns) => {
      const bindings: (readonly [number, Node])[] = [];
      for (const [i, [n]] of bs.entries()) {
        const id = numbering.number(n);
        if (!id.ok) return id;
        bindings.push([id.value, ns[i] ?? NULL]);
      }
      const nameSegments = bs.reduce((n, [name]) => n + segmentCount(name), 0);
      return good({ t: "bind", bindings: { bindings, nameSegments }, body: ns[bs.length] ?? NULL });
    },
  };
}

