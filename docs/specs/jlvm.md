# dilf4s JLVM (language v1, gas schedule v3)

Status: normative. Every operation of language version 1 is specified and available.
Conformance vectors: `shared/vectors/jlvm_v5.json` (schema `shared/schemas/jlvm-vectors.cddl`). Each case is a program
and its data, each given as its text or, where the case says so, its canonical CBOR, with the outcome (a value's
canonical CBOR, or an error's kind and `op`, §3) and the gas used under schedule v3. Most are metakit's own test
programs, rewritten into this surface and stored as its text. They agree with metakit's results, except where §8 says
otherwise.
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.
An informative overview (the machine, what the language can express, and how it compares with the EVM and Untyped
Plutus Core) is `docs/guides/jlvm.md`.

The JLVM is a strict, metered expression language for ledgers, written in JsonLogic syntax. A result is a function of
exactly six things:

- the program, as given: its text or its canonical CBOR (§7, "Inputs and results");
- the input data, as given: its text or its canonical CBOR;
- the host bindings;
- the gas limit;
- the language version;
- the gas-schedule version.

## 1. Programs

**Surface.** Programs are written as JSON. The text must first pass `CanonicalJson.parse`
(`canonical-encoding.md` §3), which bounds depth, refuses a repeated member name and requires exact numbers. It is
the only JSON parser that reads a program: the accepted text is then split into its structure, with null members and
member order still visible, and each scalar, member name and literal is read by `CanonicalJson.parse` from its own
span of the text. Where a string or an integer is looked for (an array's first element, a `var` path), only a
string's or a number's span is read, so reading costs at most twice the text however deeply it nests. Then:

- **Objects.**
  - A single-key object whose key is an operation of this version is that operation. Its value gives the arguments:
    - an array is the argument list, and never spreads;
    - for a **variadic** operation (`+`, `*`, `min`, `max`, `cat`, `merge`), any other value is an expression whose
      value must be an array, and its elements are the arguments: `{"+": {"values": x}}` sums the values of `x`.
      This is decided by the syntax alone. A literal that is not an array, or an object expression, does not compile;
      any other non-array value is a `Type` error;
    - for any other operation, a non-array value is the single argument.
  - Three keywords are not operations:
    - `{"literal": x}` quotes `x`, which is not evaluated;
    - `{"object": {...}}` is a map expression with any keys, including one key that names an operation;
    - `{"var": p}` and `{"var": [p, default]}` read a variable (§4.1).
  - A single key starting with `_` is a map expression. No operation's name starts with `_`; the prefix is the
    namespace of host triggers (`_result`, `_emit`, `_spawn`).
  - Any other single-key object is a parse error.
  - Any other object is a map expression, whose fields are evaluated.
- **Aliases.** `getKey`, `setKey`, `deleteKey` and `size` are accepted for `get`, `set`, `unset` and `length`. The
  canonical form records the operation's own name, so an alias never changes a program's identity. `jlvm_v5.json`'s
  `aliases` pin each one: the program it writes, the same program with the own name, their one canonical form and
  its identity.
- **Arrays** are evaluated element-wise. There are no array-form operations.
  - An array whose first element is text naming an operation, or `var`, is a parse error, so text shaped like a call
    is never read as data by accident. The error names the call form, `{"+": [...]}`.
  - Data of that shape is quoted, `{"literal": ["+", 1, 2]}`, or given a non-text first element, as in
    `[{"literal": "+"}, {"var": "x"}]`. Rendering quotes such a first element itself.
  - The segments array of a computed `var` path (§4.1) is exempt, since it is never code.
- **JSON `null`** is the null literal.
- **Numbers**, as literals and as `var` paths, are read as canonical JSON numbers (`canonical-encoding.md` §3): at
  most 10,000 significant digits and a scale of at most 10,000, both checked on the text before any conversion, and an
  integer at most 33219 bits wide (`MaxIntegerBits`, `canonical-encoding.md` §1), and a rational's parts the same. A
  program with a wider literal or path, such as `9e9999`, `1e10000` or 10,000 nines, does not parse (`Malformed`);
  `8e9999` parses, and is past the number bound (§2) for any operation that reads it as a number.
- **Strings** of the form `0x` followed by an even number of lowercase hex digits are byte strings (§2). Every other
  string is text.

Some names read like operations but are not, and are parse errors whose message names the operation to use:
- `prove_dlog_verify` and `prove_dhtuple_verify`: a one-leaf `sigma_verify` (`sigma.md`);
- `mpt_verify` and `smt_verify`: `trie_verify`;
- `mpt_prefix_verify`: `trie_prefix_verify`;
- `noop`: nothing; omit it.

**Rendering** (`Parser.render`) writes a program's surface text, emitting `{"object": ...}` for each single-key map
expression. It is exact: parsing the rendered text gives the same program, and every program renders.

**Every program has a surface form.** Some canonical values have no JSON surface form:
- text in `0x`-hex form, anywhere in a value, which would read back as bytes. A map key never reads as bytes, so a key
  may have that form, and so may text with an uppercase hex digit or an odd number of digits;
- a rational with no terminating decimal, such as `1/3`;
- a number past the bounds JSON parsing accepts (`canonical-encoding.md` §3): more than 10,000 significant digits, or
  more than 10,000 decimal places, such as `1/2^10001`.

A syntax tree whose literal or default holds such a value is not a program (`Malformed`), however it was built, so the
surface text of every program, and of every identity, can be shown. The check refuses exactly what rendering would
refuse, and writes nothing:
- each literal and default is checked for its numbers, then searched for hex text. Its numbers are checked in the
  order its rendering writes them (an array's items in order, a map's values in code-point order of their keys), and
  the first with no decimal within the bounds refuses the value (`Render`, holding core's refusal: a `not-json` of
  `"non-terminating rational"` or `"over-long number"`). So a value with both faults is refused for its numbers, and
  only a value whose numbers all have a decimal is refused for its hex text (`HexTextSurface`);
- a number's decimal is never written. Its scale `s` comes from the denominator's factors, as in rendering; past
  10,000 it has no decimal within the bounds, and otherwise the decimal of `n/d` has at most 10,000 significant digits
  exactly when `|n|·10^s < d·10^10000`. Bit lengths decide that comparison unless the two sides are within about two
  bits of each other, and only then are the two products formed. So the check's work on a number grows with the
  widths of its parts, never with the digits it would write;
- literals and defaults are checked in the order the text writes them, and the first with no surface form is refused:
  a computed `var`'s path (and every literal in it) comes before its default, and a map expression's fields come in
  code-point order of their keys;
- a literal's rendering is never past core's rendering bound (`Render` `TooLarge`), since a program's size bounds its
  weight.

Nothing the surface can say is lost: the surface writes no such literal (a `0x`-hex string is bytes, and a JSON number
is a terminating decimal within the bounds). A program computes hex text or a non-terminating rational where it needs
one: `{"cat": ["0", "xab"]}` is the text `0xab` (`{"cat": ["0x", "ab"]}` is not: `"0x"` reads as empty bytes, and
`cat` refuses bytes beside text), and `{"/": [1, 3]}` is 1/3. A number past the JSON bounds is past the number bound
too (§2): its denominator, or its numerator, is wider than 4096 bits, so no program computes one.

**Canonical form and identity.**
- A program is the tagged syntax tree of `shared/schemas/jlvm.cddl`, not its JSON text.
- Its identity is `taggedHash_H("dilf4s/jlvm/program/v1", cbor(program))` (`canonical-encoding.md` §4).
- **One encoding per meaning.** Decoding a program's canonical form gives that program back, so programs that behave
  differently never share an identity. A syntax tree is therefore a program only if:
  - each `var` path is what its text reads back as. A data path segment holding `.` or empty, a data path whose first
    segment starts with `$`, or a binding name or segment holding `.` or empty has no text form; such keys are read
    with the exact-segment form `{"var": [[...]]}`;
  - no default is null. Canonical maps drop null, so a null default would encode as no default, which differs for
    an unbound name (§4.1). The parser reads `{"var": [p, null]}` as no default;
  - every literal and default has a surface form (above), so the canonical form and the surface text are two
    spellings of one tree: each reads back as the other.
- **Depth.** A program's canonical form must fit the value depth bound of `canonical-encoding.md`, 256 levels, and
  so must the JSON text `Parser.render` writes for it, as `CanonicalJson.parse` counts depth: every array and object,
  an empty one included. So every program has an identity and an exact rendering. An operation takes two levels (its
  map and its argument array), so at most 127 operations nest, and fewer around deep literals and defaults.
  - Text, structure or canonical form too deep is `Limit`, however the bound is reached.
  - metakit counted evaluated nodes at run time, so an untaken deep branch never counted. Here the program is bounded
    before it runs (§8 #22).
- **Size.** Compilation is not metered (a program's bytes are, §7), so a program's size is bounded before it is
  compiled: at most 2^18
  (`Program.MaxSize`), counting one per expression, plus the weight of each literal and default, plus the length in
  UTF-16 code units of each object key, binding name and path segment, plus one per segment. A larger program is
  `Limit`. `let` carries its scope forward in one pass, in a sorted set of names. Checking the canonical form builds
  sorted maps of literal keys, compared and never hashed, so compilation is O(n log n) rather than linear in this
  size. The largest conformance program is under 2^14. The host bounds the JSON text itself.

**Reading a canonical form.** A program is read back from its canonical form (`Parser.fromCanonical`), or from
that form's CBOR (`Parser.decode`). The refusals come in this order, which is normative:
1. Bytes only: CBOR decoding (`canonical-encoding.md`). A depth error is `Limit`; anything else is `Malformed`.
2. A form heavier than `jlvm-max-canonical-weight` (2^24, `limits.cddl`) is `Limit`, from its cached weight, before
   anything reads it. A program's canonical form weighs at most 40 per unit of its size (an operation's node, the
   heaviest, writes 38 besides its arguments), so 64 per unit of `Program.MaxSize` is past every program's form. A
   value built with shared parts can weigh far more than it occupies, and reading it would expand it.
3. A value that is not a `jlvm-program` of `jlvm.cddl`, anywhere in it (a root that is not a map, a version other
   than 1, an unknown operation), is `Malformed`: of several, the first reading the form in its encoded order (a
   node, then each of its arguments in order, a map's entries in its canonical key order, the shorter UTF-8 key first).
4. A `var` path that does not parse is `Malformed`: of several, the first in the same order.
5. The depth and size bounds (above) are `Limit`.
6. The shapes the canonical form rejects (a spread of a non-variadic operation, or of an array expression) are
   `Malformed`: of several, the first in evaluation order (a map's fields in code-point order of their keys). A null
   default cannot occur: the canonical form drops a null entry, so `{"var": "a", "default": null}` reads as
   `{"var": "a"}`.
7. The rendered surface's depth, and the canonical form itself, as for every program.
8. A literal or default with no surface form is `Malformed` (`Render` or `HexTextSurface`): of several, the first
   the text writes (above). This is the costliest check, since it factors every rational's denominator (above), so
   it comes last.

`jlvm_v5.json`'s `decodings` pin the order, each a form built with shared parts.

**Compilation.** Before evaluation, a program is checked into its evaluation form. These are parse errors
(`Malformed`), reported with the gas the inputs' charges took (§7, "The order of an evaluation"); compilation itself is
not metered:
- the shape of `if`, `let` and every callback form;
- binding names, and a plain path naming a `let` binding in scope;
- an array headed by an operation's name (above);
- a name that reads like an operation but is not (above);
- duplicate bindings;
- a spread whose argument can never be an array.

The canonical form also rejects a spread of a non-variadic operation, and a spread whose argument is an array
expression, so that every program has exactly one surface form.

## 2. Values

**The value domain.** Values are the canonical data model (`canonical-encoding.md` §1):
- null, booleans and numbers;
- well-formed text and byte strings;
- arrays;
- text-keyed maps, which never hold null (setting a key to null removes it).

There is one number kind: exact integers and exact rationals, so `2.0` *is* `2`.

**Weight.** A value's weight is a portable measure of its size, exactly:

| Value | Weight |
|---|---|
| null, boolean | 1 |
| integer `n` | `1 + ⌊bitLength(n)/64⌋` |
| rational `n/d` | `2 + ⌊bitLength(n)/64⌋ + ⌊bitLength(d)/64⌋` |
| text | `1 +` its length in UTF-8 bytes (not UTF-16 units: a surrogate pair is 4) |
| byte string | `1 +` its length in bytes |
| array | `1 + Σ` the weights of its elements |
| map | `1 + Σ (1 + key length + weight of the value)` over its entries, the key's length in UTF-8 bytes |

- `bitLength` is Java's `BigInteger.bitLength`: the bits of the minimal two's-complement form, without the sign bit.
  For `n >= 0` that is the bit length of `n`; for `n < 0` it is the bit length of `-n - 1`, so `-2^63` has 63 bits
  (weight 1) and `-2^63 - 1` has 64 (weight 2).
- Shared sub-values count every time they occur, so the weight is the size of the value written out in full, and it
  bounds the work of any full traversal.
- The total saturates at `2^63 - 1`.

A value's canonical CBOR (`canonical-encoding.md`) is never shorter than its weight: every node has a head of at least
one byte, text and byte strings add their length, and an integer takes at least `1 + ⌊bitLength/64⌋` bytes.

**Nodes.** A value's node count is its weight with every payload term removed:

| Value | Nodes |
|---|---|
| null, boolean, integer, text, byte string | 1 |
| rational | 2 |
| array | `1 + Σ` the node counts of its elements |
| map | `1 + Σ (1 + node count of the value)` over its entries |

- Each map key is one node, and each part of a rational is one, whatever its width or length.
- Until the weight saturates, the weight less the node count is the value's **payload**: the UTF-8 bytes of its texts
  and map keys, the bytes of its byte strings, and `⌊bitLength/64⌋` for each number part (its 64-bit limbs after the
  first). So the node count is at least 1 and never more than the weight.
- Shared sub-values count every time they occur, and the total saturates at `2^63 - 1`, as the weight does. A value
  whose weight saturates can have a node count that does not; the count saturates only where the weight has.
- Both are cached when a value is built, in the walk that builds or decodes it, so either is read in O(1).

**Bounds**, checked on every value an operation reads or produces:

| Bound | Value | Applies to | Error |
|---|---|---|---|
| Number size | 4096 bits | numerator and denominator | `Limit` |
| Result weight | 2^24 | results | `Limit` |
| Depth | 256 | values | `Limit` |
| Elements deduplicated | 2^22 | `unique`'s array, and each of `intersect`'s | `Limit` |

The number bound is far inside the data model's (33219 bits for an integer and for each part of a rational,
`canonical-encoding.md` §1), so no operation produces a number the data model refuses: a result past 4096 bits is
`Limit` first. An operand is read against the number bound before any arithmetic, so data or a literal as wide as the
data model allows (`8e9999`) is `Limit` to every operation that reads it as a number, and only passes through those
that do not (`var`, `if`, `==`).

The result-weight bound applies to every value an operation builds, a map it updates included (`set`, `unset`,
`merge`, whichever way a key is removed). It does not apply to the input data or to the host bindings, which the host
bounds: a read (`var`), and an operation that returns one of its arguments, or a part of one, as it is (`get`, `if`,
`and`, `or`, `default`, `find`, `min`, `max`, `reduce`'s accumulator), passes a heavier value through unchanged. So
only the input data or a host binding can carry a value heavier than 2^24 (§6).

The deduplication bound counts elements, not weight: `unique`'s array, and each of `intersect`'s two arrays, holds at
most 2^22 = 4,194,304 elements, and one more is `Limit`. Deduplicating costs more per element as the array grows (§7),
so the rates are priced to cover an array at the bound, and a longer one is refused rather than priced. The bound is
read from the array's length alone, after the operation's kind checks (§3) and before any element is keyed, so a
refused array costs the size charge (§7) and nothing more.

`map` holds the bound as it builds: its result weighs 1 plus its elements' weights, and it adds each body's value to a
running (saturating) sum before keeping it. The first value that takes the result past 2^24 is `Limit`, and no later
body runs (§4.3).

**Truthiness.** The falsy values are null, `false`, `0`, `""`, empty bytes, `[]` and `{}`. Every other value is truthy,
including every non-integer rational.

**Kinds** (`typeof`): `null`, `boolean`, `number`, `string`, `bytes`, `array`, `object`.

**Equality.**
- `==`, `===`, `!=` and `!==` are structural equality of canonical values.
- There is no coercion: `"1" == 1` is false, and `null !== null` is false.

**Ordering.**
- `<`, `<=`, `>` and `>=` compare a number with a number exactly, and text with text by Unicode code point (which is
  the order of the UTF-8 bytes).
- Anything else is a `Type` error.
- `<` and `<=` also take three arguments: `a < b < c`.

**Text.**
- `length` and `substr` count code points.
- `lower` and `upper` map **ASCII letters only**: `A`–`Z` to `a`–`z`, and back. Every other code point is unchanged,
  so the result has the same length, and no Unicode case table or version is involved: every implementation agrees.
  Text is still any Unicode, and no normalisation is applied, so `é` (one code point) and `e` + U+0301 stay distinct.
  Unicode case mapping is not portable: language runtimes ship different Unicode versions, and Final_Sigma needs
  context that runtimes decide differently.
- `trim` removes the `White_Space` code points from both ends: U+0009–000D, 0020, 0085, 00A0, 1680, 2000–200A, 2028,
  2029, 202F, 205F, 3000.

**Rendering numbers** (`cat`, `join`): integers in decimal, and terminating rationals as exact plain decimals
(`-2.5`). A non-terminating rational (`1/3`) is an `Arithmetic` error, once every piece's kind and width is checked
(§3, "Which refusal comes first").

## 3. Errors

An evaluation ends with a value or one of the following errors. **Either way it reports the gas it used** (§7).

| Error | Meaning |
|---|---|
| `Malformed` | Not a valid program, or a `$name` that is not bound and has no default. |
| `Type` | An argument of the wrong kind. |
| `Arity` | The wrong number of arguments. |
| `Arithmetic` | Division by zero, a bad exponent, or a non-terminating rendering. |
| `Domain` | The right kind but out of domain: malformed hex, an empty separator, a negative width. |
| `Crypto` | Malformed cryptographic input. A well-formed but invalid proof is `false`, not an error. |
| `Limit` | A bound of §2, or a gas limit over the maximum (§7). |
| `OutOfGas` | The gas limit was reached. |

**What conformance compares** (`conformance.md` §1-3). The whole error, as `shared/schemas/jlvm-errors.cddl` types
it and `jlvm_v5.json` records it: its kind, and for `Type`, `Arity`, `Arithmetic`, `Domain` and `Crypto` its
**`op`**: where it arose, the wire name of the operation that refused (its own name, never an alias), or `var` for the
read of a computed path (§4.1: a path that is neither text nor an array, text that does not parse as a path, or a
segment of the wrong kind or wider than 64 bits). The innermost operation that refuses names it:
`{"+": [1, {"abs": "x"}]}` is `Type` with `op` `abs`. Every kind but `OutOfGas` holds a typed **reason**, normative
wherever a vector records it, and never free text:

- `Malformed`: the program text's canonical refusal (`Canonical`), the data's, as text or canonical CBOR (`Data`),
  the canonical form's decode refusal with its first 16 path
  steps and depth (`Decode`), a value with no JSON surface (`Render`, `HexTextSurface`), or the surface rule the program
  breaks (a `var` path or default, a spread, a binding, an array headed by a call's name, a form's argument count, a
  removed or unknown operation), each name the caller wrote previewed (`conformance.md` §8);
- `Type`: the kinds expected, in the order the operation lists them, the kind given and the **role** of the value
  (`Expected`: an argument, a key, a proof's part, a pair by its index, a computed `var` path (`Path`), a path segment
  (`Segment`), a spread argument (`Spread`)), or two kinds an ordering, a length, a text rendering or a membership
  test does not admit;
- `Arity`: the counts the operation takes (`Exactly`, `Between`, `AtLeast`) and the count it was given;
- `Arithmetic`: division by zero, an exponent past its limit, or a rational with no decimal form, by its numerator's
  and denominator's bit lengths;
- `Domain`: the check that failed (malformed hex, an empty separator, a negative or too-wide integer, a path segment
  wider than 64 bits, a Merkle profile or trie mode that is none), a trie mode's width as the trie's own
  `trie-key-reason`, or a computed path's refusal (`ComputedPath`);
- `Crypto`: a family's refusal of an argument (`Refused`, by the argument's role, with the family's error as its
  `cause`), or the operation's own check of a width (`ByteWidth`), a pairing's pairs, a recovered key, or a tree head's
  shape and size;
- `Limit`: the bound passed: a number's width, a value's weight, canonical form or encoding, the elements an array
  deduplicates (`DedupElements`), the surface's depth, a program's size, depth, canonical depth or weight or encoding,
  or a gas limit that is negative or over the maximum (`GasRange`, by its bit length).

Every reason, role, construct, path refusal, call name and argument count a program's text or canonical form can
reach has a row of `jlvm_v5.json`. The other reasons no input reaches, and no row holds them:
- the evaluator's own faults: `NotJson`, `MissingSubexpression` and `UnsupportedOperation` (`Malformed`), which a
  parsed program never reaches, `Unavailable` (`Crypto`), a cryptographic operation the evaluator has no
  implementation of, and `IndexFault` (`Malformed`), an operation's deduplicating index found inconsistent (the Rust
  SDK's, whose lints keep that index fallible);
- a literal's rendering past core's rendering bound (`Render` holding `TooLarge`), which a program's size bound keeps
  every literal under (§1);
- programs built through an SDK's API, which neither the surface nor the canonical form reads as: a `var` path with no
  text form (`UnspellablePath`), a null default (`NullDefault`; the canonical form drops null, so a null default reads
  as none), an object key that is not text (`ObjectKey`), a program deeper than the depth bound (`ProgramDepth`; the
  canonical depth bound is reached first) and one whose encoding is past the encoding bound (`ProgramEncoding`);
- a text result that is not well-formed text (`ResultText`), which operations building text only from well-formed
  text never make;
- a negative gas limit (`NegativeGas`), which a binding's caller can write and a vector's unsigned limit cannot.

**Which refusal comes first.** An operation checks its evaluated arguments in a fixed order, and where more than one
check fails, the first is reported. The order is per operation, and part of the language; in particular (these
examples are normative, and `jlvm_v5.json`'s `dilf4s refusal order` rows pin each):
- `+`, `-` and `*` check every operand's kind and width, left to right, before any arithmetic, and `-` then checks
  its arity: `{"+": [8e9999, "a"]}` is `Limit` (the first operand is too wide), not `Type`, and
  `{"+": [1e1233, 1e1233, "a"]}` is `Type` (the third operand is refused before the too-wide sum is formed);
- `!`, `!!` and the equality operations take any kinds, so they check only their arity (the sweep's rows, `! 2 ×`,
  `!! 2 ×` and `== 1 ×` each kind, are `Arity`; `== 2 ×` each kind is a value);
- `unique` checks its arity, then that its argument is an array, then the array's length (§2); `intersect` checks its
  arity, gives `true` for a null first argument and `false` for an array and a null (§5), and otherwise checks that
  both are arrays, first then second, before either length, first then second: `intersect` of an array past 2^22
  elements and `"x"` is `Type`, and of that array and null is `false`;
- `sigma_verify` checks that its proof, then its message, is bytes before it decodes the proposition (§6):
  `{"sigma_verify": [{"type": "xor", "children": []}, 1, "0x00"]}` is `Type` (the proof), not `Crypto` (the
  proposition), and a proposition that does not decode is refused only once both are bytes;
- `cat` of text and `join` check every piece's kind and, for a number, its width, left to right, before they render
  any piece (§2, "Rendering numbers"); `join` checks its array's kind and its separator's first:
  `{"cat": [{"/": [1, 3]}, {}]}` is `Type` (the map), not `Arithmetic` (1/3 has no terminating decimal), and
  `{"cat": [{"/": [1, 3]}, 8e9999]}` is `Limit`; `join` of the same pieces gives the same refusals.

`OutOfGas` is pinned by its kind, its `available` and the gas used, which is the whole limit (§7). The gas the
evaluation would have needed is informative and not in the schema: it is more than `available`, but an implementation
may stop adding up a charge once the sum is past what is left (a spread's per-element sizing, §7), so two conforming
implementations can report different values. An SDK's native error may keep it.

The error, its reasons and its sites are generated from `shared/schemas/jlvm-errors.cddl`. Each SDK's native error
projects onto that view exhaustively, and messages are rendered from the typed error at presentation boundaries only.
`op` is typed: an operation of the closed list in `jlvm.cddl` (below), or `var`. A `Crypto` error whose reason is
`Refused` also carries, as its **`cause`**, the typed refusal of the cryptographic family the operation called
(`jlvm-crypto-cause`): a signature scheme's `CryptoError`
(`Signing`), a `SigmaError`, a BN254 `ZkError`, a `Groth16Error`, a `VrfError`, a `HashError` (a root or a Merkle
head's root of the wrong length), or a proof structure's refusal (`proofs-errors.cddl`):

- `Merkle` (`merkle_verify`, `merkle_consistency_verify`): a proof that does not decode (`Encoding`), and a leaf claim
  over `MaxProofWeight` (`TooLarge`, as the Merkle verifiers refuse it);
- `Trie` (`trie_verify`, `trie_prefix_verify`, `trie_range_verify`): a key the mode does not admit (`InvalidKey`),
  claims over `MaxProofWeight` (`TooLarge`), a proof that does not decode or breaks the mode's rules (`Encoding`,
  `InvalidProof`), and a proof that does not reach the query (`NotCovered`);
- `Poseidon` (`poseidon`, `pmt_verify`): a 32-byte field element not below `r` (`NonCanonical`, by its bit length);
- `PoseidonMerkle` (`pmt_verify`): a depth outside `1..256` (`Depth`), a number of siblings other than the depth
  (`DepthMismatch`, by the depth and the count), and an index outside `[0, 2^depth)` (`Position`, by the index's bit
  length and the depth).

It has none for the operation's own checks of its arguments' shape (a type, a width, a count, a head's fields), except
`pmt_verify`'s depth, path length and index, which are the Poseidon tree's refusals. The proof operations check in the
order `conformance.md` §5 ("Decoding order") gives: each argument's shape in argument order (a trie's root before its
key, prefix or bounds; a Merkle head before its leaf; `pmt_verify`'s depth, path length and index before its siblings),
then the claims' weight, then the proof. A well-formed proof that
proves something else is `false`, never a cause. The cause is **normative** whole, as its family's schema types it:
the vectors record it as `{"kind": family, "error": the family's error}` (`{"kind": "Sigma", "error": {"kind":
"InvalidPoint", …}}`), present exactly when the reason is `Refused`. A BN254 cause is the pure engines' refusal, as in
`zk_v3.json`: the reference's production engine, gnark, may give its own `Backend` reason in its place (`conformance.md`
§6), which no row holds. An SP1 statement commits less: the error's kind, its `op` and the cause's family and kind
(`zk-jlvm.md` §2), the same for both engines.

**Operation names.** The operations of language version 1 are a closed list, `jlvm-op` in `shared/schemas/jlvm.cddl`:
each is a rule of its own wire name (`op-not = "!"`), so every language types it, and a canonical program naming
anything else does not decode. Adding an operation changes that schema (and so the generated types), as it changes
the language. The aliases the surface accepts (§1) are not in the list: the canonical form records only own names.

## 4. Evaluation

Arguments are evaluated left to right, depth first. Only the forms below are lazy.

### 4.1 Variables

**Defaults.** A default is a literal value and is never evaluated. An object or array default must be quoted,
`{"var": ["x", {"literal": {...}}]}`, because unquoted it could be mistaken for code.

**Data paths.**
- `{"var": "a.b.0"}` reads the input data.
- Each segment is an object key, or an array index written in decimal without leading zeros and with at most 9
  digits (`0|[1-9][0-9]{0,8}`). A longer run of digits is a key, so it reads nothing from an array.
- A path is text, or an integer read as its decimal text (`{"var": 0}` is `{"var": "0"}`). Any other number,
  such as `{"var": 1.5}`, is `Malformed`.
- `""` is the whole data.
- An absent value is null, and then the default if one is given.

**Inside a callback** (decision C1), a plain path first looks in the enclosing callbacks' frames, innermost first,
then in the data:
- each callback contributes a frame. In `reduce` the frame binds `current` and `accumulator`. In every other
  callback, the frame is the element, and binds that element's keys when it is an object;
- the path is read from the innermost frame that binds its first segment; otherwise from the data;
- `""` is the innermost element (`current` in `reduce`);
- arrays are never concatenated, and a primitive element is reachable only as `""` or `$current`.

This is metakit's merged scope, without its silent collisions:
- when the frame that resolved a path is not the only one that binds its first segment (an outer frame or the data
  binds it too), the evaluation records an `AmbiguousPath` warning;
- warnings never change the result or the gas. At most 64 distinct ones are kept, and two are the same when their
  paths' previews are (the first 32 code points and the length in UTF-8 bytes);
- conformance compares warnings in first-observed order, each whole as `jlvm-errors.cddl`'s `jlvm-warning` writes it:
  its kind and its path's preview, the head and the full UTF-8 length (whether the path was truncated follows from
  them);
- finding ambiguity means every frame is searched for the first segment, so a read pays that segment's count once
  per enclosing frame (§7);
- `$current`, `$index` and `$accumulator` read the same values with no ambiguity.

**Computed paths.** In `{"var": e}` and `{"var": [e, default]}`, an object or array `e` is an expression computing the
path:
- if it evaluates to text, that text is read as a `var` path, `$` included. A malformed path, such as an empty
  segment, is a `Domain` error;
- if it evaluates to an array, its items are the exact segments of a data path: text is a key and may contain `.`; an
  integer is an index (on an object, the key that is its decimal form, so `-1` reads `"-1"`). An integer segment must
  fit in 64 bits, or it is a `Domain` error: it is checked before it is rendered. A key can therefore never redirect
  the read into another field, and the array form never reads a binding;
- any other value is a `Type` error;
- `{"var": [["a", {"var": "k"}]]}` is the array form. A literal path is quoted: `{"var": {"literal": "a.b"}}`.
- Rendering writes an object path with no default bare, `{"var": {"cat": [...]}}`, and an array path or any default
  as the argument list, so a computed path adds one JSON level, as in the canonical form.

**Bound paths.**
- `{"var": "$name.path"}` reads a binding.
- A binding is one of:
  - a host binding, supplied with the evaluation (e.g. `$ordinal`);
  - a `let` name;
  - a callback name: `$current`, `$index` or `$accumulator`.
- Inner bindings shadow outer ones.
- An unbound name is `Malformed`, unless a default is given.
- A name bound to null is bound, whether a host or a `let` binds it: it reads as null, and so does a path into it,
  and a default replaces that null as it replaces a null in the data. Only a name with no binding at all is
  `Malformed`. So a host passes a binding to null as it passes any other, never drops it, and `zk-jlvm.md` §2
  commits it with the rest. The `dilf4s host bindings:` rows of `jlvm_v5.json` pin each case.
- The host supplies its context this way (decision B): for example, the ottochain adapter binds `ordinal`,
  `epochProgress` and `lastSnapshotHash`, rather than putting them in the data.
- Host bindings must be identical on every node that evaluates the program: consensus context such as the snapshot
  ordinal, never wall-clock time or any other per-node value. Deadlines are counted in ordinals; a time a caller
  asserts is part of the input data.
- Host bindings are read as the host gives them, by name, and never merged: no binding is dropped or replaced. Before
  the program or the data is charged or read, with no gas used, an evaluation refuses, in this order: a gas limit
  outside its range (`Limit`, §7); a name the host gives twice, two keys of the same text (`Malformed`
  `DuplicateBinding`); a name that is not text, one holding a lone surrogate (`Malformed` `BindingName`, previewed),
  the first such name in code-point order with a lone surrogate as its own code point. Only then are the program and
  the data charged and read and the program compiled (§7, "The order of an evaluation"). The bindings are read once,
  after the limit, so the names checked are the names bound: an SDK that checks each binding's host type (the Java binding each entry for null, the Python binding each
  entry's `str` name and `Value`) does so then, before the names; one that need not reads none past the second
  appearance of a name given twice. A host whose map cannot hold either refusal (a Rust `BTreeMap<String, _>`) never
  reaches it.

### 4.2 Lazy forms

**`if`** takes `[c1, t1, (c2, t2)..., else]`, or the same without `else`: at least 2 arguments. The result is the
first `ti` whose `ci` is truthy, otherwise `else`, or null when there is no `else` (standard JsonLogic). Only the taken
branch is evaluated. A missing `else` is evaluated as the literal `null`, so it pays a literal's charge (§7).

**`and`, `or`, `default`** evaluate their arguments left to right and stop early:

| Form | Stops at | If none decides | With no arguments |
|---|---|---|---|
| `and` | the first falsy value, which it returns | the last value | `true` |
| `or` | the first truthy value, which it returns | the last value | `false` |
| `default` | the first truthy value, which it returns | `null` (metakit) | `null` |

**`let`** takes `[[[name, expr], ...], body]`, or `[{name: expr, ...}, body]` with the bindings in code-point order of
the names.
- Each binding sees the earlier ones, and the body sees all of them.
- A name is non-empty, has no `.`, and has no leading `$`.
- A name may not be bound twice in one `let`.
- Compiling a `let` (§1, Compilation), after the program has parsed, refuses it (`Malformed`) in this order; a fault
  the parse finds, such as an unknown operation in a binding's expression, is refused before any of them (§1):
  1. arguments other than `[bindings, body]` (`BindingsShape`), checked in O(1) before any binding is read;
  2. each binding in order, its shape (`BindingShape`, or `BindingsShape` for bindings that are neither an array nor
     an object) and then its name (`BindingName`);
  3. a name bound twice (`DuplicateBinding`);
  4. then each binding's expression and the body, in order.
- A binding is read only as `$name`.
  - A plain path whose first segment names a binding in scope is a parse error, so `{"var": "x"}` never reads the
    data where the binding `x` was meant.
  - The data's `x` is read with the exact-segment form `{"var": [["x"]]}`.
  - A callback element's `x` is read as `$current.x`.

### 4.3 Callbacks

**Collections.** The collection is evaluated first. An array iterates. Null is an empty collection (metakit). Anything
else is a `Type` error.

**Bindings.** The body runs once per element, with `$current` (the element) and `$index` bound. Plain paths also see the
element (§4.1).

**Forms.**
- `map`: the bodies' values, in order. Each is added to the result's weight before it is kept; the first that takes it
  past the result-weight bound (§2) is `Limit`, and no later body runs.
- `filter`
- `all`: false on an empty array; stops at the first falsy body.
- `none`: stops at the first truthy body.
- `find`: the first element whose body is truthy, else null; stops there.
- `count [array, body]`: the number of truthy bodies.
- `some [array, body]` or `some [array, body, min]`: at least `min` truthy bodies (default 1); stops as soon as `min`
  is reached.
- `reduce [array, body, initial]`: also binds `$accumulator`; the body's value is the next accumulator. `initial` is
  evaluated after the array.
- `reduce [array, body]`: the first element is the initial accumulator, and the body runs from the second (`$index`
  1). An empty array gives null (metakit).

**Syntactic forms.** Whether `count` is a callback is decided by syntax: `count [array]` is the length.

### 4.4 Lookups

`missing [keys...]` (or `missing [[keys...]]`) returns the keys whose data path is absent.

`missing_some [min, [keys]]` returns `[]` if at least `min` keys are present, and otherwise the missing keys.

Their paths resolve as plain `var` paths do: inside a callback the element comes first (§4.1). They never read
bindings.

## 5. Strict operations

Every argument is evaluated, then the operation is applied. There is no coercion, and no unwrapping of an evaluated
array argument; only the syntax spreads (§1).

**The one exception: absence.** Where metakit treated null as "absent", that behaviour is kept:
- `in`: a null needle gives `false`;
- `intersect`: a null subset gives `true`, and a null superset gives `false`;
- `startsWith` and `endsWith`: a null string or a null affix gives `false`;
- `keys`, `values` and `entries` of null give null;
- `cat` and `join` render null as empty.

### 5.1 Logic, comparison and arithmetic

| Operation | Semantics |
|---|---|
| `!`, `!!` | Negated truthiness, truthiness. |
| `==` `===` `!=` `!==` | Structural equality (§2). |
| `<` `<=` `>` `>=` | Ordering (§2). `<` and `<=` also take three arguments, `a < b < c` (between, as JsonLogic): both comparisons are made, so `{"<": [2, 1, "x"]}` is `Type`, not `false`. |
| `+` `*` | Exact sum or product. Of no arguments, 0 or 1, so a spread over an empty array is defined. |
| `min` `max` | Exact minimum or maximum, of at least 1 argument. |
| `-` | Negation (1 argument) or difference (2). |
| `/` | Exact division. Zero is an `Arithmetic` error. |
| `%` | Truncating remainder: `x - y·trunc(x/y)`, with the sign of `x`. |
| `abs` | Absolute value. |
| `round` | Half to even. |
| `round_half_up` | Half away from zero. |
| `floor` `ceil` | Floor and ceiling. |
| `pow` | Integer exponent in `-999..999`. The result size is checked **before** computing it. |

### 5.2 Text

| Operation | Semantics |
|---|---|
| `cat` | Concatenates strings, numbers (§2) and booleans; null is empty. When **every** argument is an array, it concatenates the arrays instead; when every argument is bytes, the bytes (as Ethereum's `abi.encodePacked` does for byte strings). Of no arguments, empty text. |
| `substr [s, start]`, `substr [s, start, len]` | Counted in code points. A negative `start` counts from the end. A negative `len` drops that many from the end. |
| `lower` `upper` `trim` | §2. |
| `startsWith` `endsWith` | Prefix or suffix test. |
| `join [array, sep]` | The pieces as rendered by `cat`, joined by `sep`. |
| `split [s, sep]` | Every piece between separators, empty ones included. An empty `sep` is a `Domain` error. |
| `length` | Code points of text, elements of an array, bytes of a byte string, entries of an object. |

### 5.3 Arrays

| Operation | Semantics |
|---|---|
| `merge` | All objects: merged left to right, the last key wins. Otherwise array arguments are concatenated and other values appended. Of no arguments, the empty object. |
| `in [needle, haystack]` | Substring, byte substring or array membership. The search is linear-time. |
| `intersect [a, b]` | Whether every element of `a` is in `b`. Each array holds at most 2^22 elements (§2). |
| `unique` | First occurrences, in order. The array holds at most 2^22 elements (§2). |
| `reverse` | Reverses the array. |
| `flatten` | Flattens one level. |
| `slice [a, start]`, `slice [a, start, end]` | JavaScript bounds. |
| `count [array]` | The length. |
| `exists` | Whether no argument is null. |

### 5.4 Objects

| Operation | Semantics |
|---|---|
| `keys` `values` `entries` | In code-point order of the keys. |
| `get [o, k]`, `get [o, k, default]` | The value at `k`, else null or the default. |
| `has [o, k]` | Whether `k` is present. |
| `set [o, k, v]` | `o` with `k` set to `v` (null removes it). |
| `unset [o, k]` | `o` without `k`. |
| `typeof` | §2. |

### 5.5 Bytes and hashing

| Operation | Semantics |
|---|---|
| `hex` | Bytes to `0x` text. |
| `unhex` | Bytes, or `0x` lowercase hex text, to bytes. |
| `hex_to_int` | The same input as `unhex`, read as an unsigned big-endian integer. |
| `bytes_to_int` | Bytes, read as an unsigned big-endian integer. |
| `int_to_bytes [n]`, `int_to_bytes [n, width]` | Unsigned, big-endian, minimal (`0` is empty), or left-padded to `width` (`0..1024`). |
| `sha256` `sha3_256` `blake2b256` `keccak256` | The 32-byte digest of bytes, or of the UTF-8 encoding of text. `keccak256` is Ethereum's Keccak-256, with the original padding, not SHA3-256's. |

**Byte strings are flat.** Every byte string an operation produces is one contiguous array, so reading a byte costs the
same however the string was built. `cat` copies its arguments into a fresh array. Its size charge, 1 per unit of each
argument's weight, already pays for every byte copied, and the result's weight is checked before the copy. This matters
on the JVM, whose byte strings (scodec `ByteVector`) are otherwise ropes: a loop that prepends would build a rope about
`sqrt(2 × gas)` levels deep, and each later byte read would walk, and recurse through, every level. Hosts pass flat
byte strings in data and bindings, as decoding a flat buffer gives.

## 6. Cryptographic operations

The backends are loaded once, at the edge (`Jlvm.load`). Every node therefore evaluates with the same complete set:
no operation's availability depends on the classpath.

All inputs are bytes. Malformed input is a `Crypto` error; a well-formed signature that does not verify is `false`.
A single-key signature verification (`ed25519_verify`, `ed25519_verify_strict`, `secp256k1_verify`, `bip340_verify`,
`bls_verify`) with several malformed inputs is refused as `signing.md` §1 orders raw verification: every width first,
in argument order, then the key's point, then the signature's rules. `bls_aggregate_verify` is refused in the
same order (`conformance.md` §5): every key's width, in order, and the signature's, then each key's point, in order,
then the signature's rules.

| Operation | Arguments | Scheme |
|---|---|---|
| `ed25519_verify` | `[key32, message, sig64]` | Ed25519 under ZIP-215 rules (`signing.md`) |
| `ed25519_verify_strict` | `[key32, message, sig64]` | Ed25519 under strict rules (`signing.md` §1.1): canonical key and `R`, neither of small order |
| `secp256k1_verify` | `[key33, message, sig64]` | ECDSA over SHA-256 of the message; compact `r‖s`, low-S |
| `bip340_verify` | `[key32, message32, sig64]` | BIP-340, in dilf4s's profile (`signing.md` §1.4): the message must be exactly 32 bytes |
| `bls_verify` | `[key48, message, sig96]` | BLS12-381, minimal-pubkey-size, proof-of-possession ciphersuite |
| `bls_aggregate_verify` | `[[key48, ...], message, sig96]` | Fast aggregate verification: one message, every key |
| `ecrecover` | `[digest32, sig65]` | Ethereum's signer recovery. `sig65` is `r ‖ s ‖ v`, with `v` in {27, 28} or {0, 1}. The result is the signer's 20-byte address. A signature that recovers no key is a `Crypto` error, never a value: Ethereum's precompile returns the zero address, and a null would likewise equal an unset owner, so a comparison would accept any signature. It recovers no key when `r` or `s` is zero or not below the order, `s` is above half the order (EIP-2's twin signature: OpenZeppelin's `ECDSA.recover` rule, stricter than the precompile), or `r` is not an x-coordinate. Other sizes, or another `v`, are malformed. |

`ed25519_verify` and `ed25519_verify_strict` decode a key the same way, so a malformed key or signature is the same
`Crypto` error under both. They differ only on keys and `R` values that are non-canonical encodings or of small order.
`ed25519_verify` may accept a signature with such a value, and `ed25519_verify_strict` always reports `false` for
it. Under a small-order key, ZIP-215 accepts
`S = 0` with a small-order `R` on every message: `ed25519_verify` is `true` for the all-zero signature under the
all-zero key. A program that authorises with `ed25519_verify` must therefore use only a key it trusts, never an unset,
zeroed or caller-supplied one. Use `ed25519_verify_strict` where the key comes from the caller, or where a signature
must bind one key and one message. Use `ed25519_verify` where every verifier must agree with ZIP-215 consensus
verification, and the key is known to be honest. Strict verification is not authorization on its own: in either mode,
a program that authorises by a signature must also bind the key to the authorised signer (fixed in the program, held
in its trusted state, or authenticated by other means, never accepted on the caller's word alone).

`bls_aggregate_verify` assumes every key carries a proof of possession, checked when the key was admitted. Without
that check, a rogue key can forge an aggregate.

**`ed25519_verify` under a small-order key is `true` for forged signatures.** ZIP-215 (`signing.md` §1.1) does not
refuse a key of small order, and under such a key a signature with `S = 0` and a small-order `R` verifies for every
message: `ed25519_verify(00…00 (32 bytes), m, 00…00 (64 bytes))` is `true` for every `m`. The operation keeps the
consensus rule and does not refuse these keys. A program that authorises by `ed25519_verify` must therefore check its
key itself. The key must be bound to the authorised signer: fixed in the program, held in its trusted state, or
authenticated by other means, never accepted on the caller's word alone. And the key must not be of small order, a
fixed key included: the program refuses such keys, or requires that whatever admitted the key refused them. A
program that stands in a small-order encoding, such as all zeros, for an unset owner key is authorised by anyone.

The BN254 family follows metakit's byte formats. G1 points are 64 bytes `x‖y`, and `(0,0)` is the point at infinity.
G2 points are 128 bytes, imaginary part first (EVM order). Field elements, coordinates included, are 32 bytes and
must be canonical (less than their modulus). A `bn254_mul` scalar is any 32 bytes, taken mod r.

| Operation | Arguments | Result |
|---|---|---|
| `poseidon` | 1–4 field elements, as separate arguments or one array | 32 bytes |
| `pmt_verify` | `[root, leaf, index, [sibling, ...], depth]`, siblings root-first, exactly `depth` of them | boolean |
| `groth16_verify` | `[vkey32, publicValues, proof]` (an SP1 Groth16 proof) | boolean |
| `ecvrf_verify` | `[key32, alpha, proof80]` (RFC 9381, Edwards25519 TAI) | `{valid: true, beta}` or `{valid: false}` |
| `bn254_add` | `[g1, g1]` | `g1` |
| `bn254_mul` | `[g1, scalar32]`, with the scalar reduced mod r | `g1` |
| `bn254_pairing` | at most 64 `[g1, g2]` pairs, as separate arguments or one array; no pairs is `true` | boolean |

`bn254_pairing` is priced by weight, so both argument forms cost the same.

`pmt_verify`'s depth is the verifier's, from the program, never from the proof (`zk.md` §4): a shorter path would fold
an inner node, or the root itself, to the root. It refuses, in order: an argument count other than five (`Arity`);
a root or leaf that is not a 32-byte field element (`Type`, `Crypto`); an index that is not an integer or siblings that
are not an array (`Type`); a depth that is not an integer (`Type`); a depth outside `1..256` (`Crypto`, cause
`PoseidonMerkle` `Depth`, named by its sign and bit length, never its value); siblings other than `depth` in number (`Crypto`, cause
`PoseidonMerkle` `DepthMismatch`); an index outside `[0, 2^depth)` (`Crypto`, cause `PoseidonMerkle` `Position`); and
a sibling that is not a field element (`Type`, `Crypto`). The depth's range, the count and the index's range are the
arguments' O(1) checks (`conformance.md` §5, "Decoding order", stage 1), so all three come before any sibling is read.
A decoded `poseidon-merkle-proof` (`zk.md` §4) differs: its position is a field of the untrusted record, checked in
stage 3, after its siblings' range in stage 2. A path of the right length that does not fold to the root is `false`.

The BN254 operations and `groth16_verify` run on gnark-crypto, through Besu's native build of the EIP-196/197
precompiles. It is loaded with the other native backends (`Jlvm.load`), pinned by checksum and vendored
(`vendor/README.md`). Every point is validated (canonical coordinates, on the curve, G2 in the subgroup) before any
arithmetic. A pure-Scala engine with the same semantics is kept as the reference, and the test suites check gnark
against it.

**Sigma protocols** over secp256k1, byte-compatible with Ergo (`sigma.md`, normative). They prove knowledge of secret
keys for a tree of `and`, `or` and `threshold` over Schnorr and Diffie-Hellman-tuple statements, without revealing
which branches the prover knew. This is what ring signatures, hidden-signer k-of-n multisig and ZeroJoin need.

| Operation | Arguments | Result |
|---|---|---|
| `sigma_verify` | `[proposition, proof, message]` | boolean |
| `schnorr_verify` | `[key33, message, proof56]`: `sigma_verify` of one `dlog` leaf (Ergo's P2PK signature) | boolean |

- A proposition is a map per node (`sigma.md` §3): `{"type": "dlog", "pk": key33}`,
  `{"type": "dhtuple", "g", "h", "u", "v"}`, `{"type": "and" | "or", "children": [...]}`, and
  `{"type": "threshold", "k": k, "children": [...]}`. Programs build it like any other value, so they choose the
  statement at run time, e.g. with `if` over a deadline.
- A proof or a message that is not bytes is `Type`, checked in that order before the proposition is decoded (cheap
  checks first, `conformance.md` §5); a proposition that does not decode is then `Crypto`, cause `Sigma`.
- The message must bind what the proof authorises (the update, with a nonce or ordinal), or the proof replays.
- Combining single-key checks with `or` or `some` proves that a particular key signed. Only one `sigma_verify` over
  an `or` or `threshold` hides which.
- Gas is priced by weight: about 45,000 per `dlog` leaf and 92,000 per `dhtuple` leaf, with proposition and proof
  together. The message pays the hashing rate, 1 per unit of weight, as `blake2b256` does.

**Authenticated structures**: dilf4s's Merkle trees (`merkle.md`) and binary Patricia tries (`trie.md`), over SHA-256.
Proofs are their canonical records (`merkle-inclusion`, `merkle-consistency`, `trie-proof`), passed as values.
A versioned trie (`versioned-trie.md`) is verified with these same trie ops. Its §9 gives the programs for:
- current keys and absence;
- namespace slices;
- version inclusion and absence;
- a key at a past version;
- the latest version at or before `t`.
- **Leaves and values commit by `commit(v)` (`merkle.md` §2):** `0x00 ‖ b` for bytes, `0x01 ‖ cbor(v)` otherwise. A
  proof of the bytes `0x6161` therefore never verifies the text `"a"`. The library builds these with
  `MerkleTree.leaf` and `Trie.putCanonical`.
- **There is no raw reading.** If a program could read a leaf or value either as its own bytes or by `commit(v)`
  under one hashing, whoever chose the reading could make a proof of the bytes `0x6161` verify the text `"a"`.
  Structures built with the byte-level APIs (`MerkleHashing.leaf`, `Trie.putValue`) are for library use. The one
  exception is the `"rfc6962"` Merkle profile, for external logs: it takes leaves as raw bytes, and must be bytes, but
  its hashing differs throughout, so no root verifies under both readings.

| Operation | Arguments | Result |
|---|---|---|
| `merkle_verify` | `[head, leaf, proof]`, or `[head, leaf, proof, "rfc6962"]` (RFC 6962 hashing, raw byte leaves) | boolean |
| `merkle_consistency_verify` | `[oldHead, newHead, proof]`, or with `"rfc6962"` | boolean |
| `trie_verify` | `[mode, root, key, value, proof]`; a null `value` claims absence | boolean |
| `trie_prefix_verify` | `[mode, root, prefix, entries, proof]` | boolean |
| `trie_range_verify` | `[mode, root, from, until, entries, proof]`; `until` null is unbounded | boolean |

- **A head is `{root, size}`**, taken from one trusted tree head. A proof whose own size differs from the head's is
  `false`: a root from a smaller tree can satisfy a proof that claims a larger size (`merkle.md` §3).
- **A mode is `{"fixed": n}` or `{"variable": max}`.** A key of the wrong length for the mode is a `Crypto` error.
- **Entries are `[key, value]` pairs in key order** (bitwise, a prefix before its extensions). True means they are
  exactly the trie's entries under the prefix, or in `[from, until)`.
- **"Not covered" is an error.** A proof that does not reach the queried key, or reaches a stub inside the queried
  prefix or range, is a `Crypto` error, never `false`: it establishes neither presence nor absence.
- **Gas** is priced by weight: 13 per unit of weight for an inclusion proof and its head (the claimed leaf at 5 per
  node and 8 per unit of weight), 8 for a consistency proof, and 15 for a trie proof, whose records are larger and
  hashed through CBOR (§7 has the rates and their measurements). A listing check
  (`trie_prefix_verify`, `trie_range_verify`) is linear in its proof's weight and its bounds: 17 per unit of weight
  over a base of 20,000.
- **Claims heavier than `MaxProofWeight`** together (a leaf, a value, a listing's values; `conformance.md` §5) are a
  `Crypto` error, refused from their weights before any is hashed and before the proof is decoded (after the key and
  the entries' shapes are checked).
- **A proof heavier than `MaxProofWeight`** (2^24, `conformance.md` §5) is a `Crypto` error, refused from its weight
  before it is decoded, as every malformed proof is. The size charge comes first, so at the default limit such a proof
  is `OutOfGas` (its weight alone costs over 2^24); a host limit that pays for it reaches the refusal. No result is
  heavier than 2^24 (§2), so only the input data or a host binding can carry one.

## 7. Gas

**Schedules.** A schedule is versioned data (`Gas.scala`, `GasSchedule.V3`). It holds:
- for every operation, a base charge, a per-unit charge and a size unit;
- optionally, a rate of their own for particular argument positions, and further rates charged on every argument;
- the scalar charges `literal`, `element`, `varAccess`, `perPathSegment`, `callbackRun` and `rendering`.
- the rates for what an evaluation reads and returns (`IoCharges`, "Inputs and results" below).

Schedule v3 replaces schedule v2. It charges the walks and the result per node (§2) as well as per unit of weight
("Walks", "Inputs and results"), with rates that sum to schedule v2's ("Changing a rate", rule 5); every other charge
is schedule v2's.

**What gas pays for.** Gas meters the work a validating node does to execute a program, on every supported node backend:
the JVM (the reference, the primary server backend) and Rust (`lang/rust/jlvm`). Prover, SP1-guest and client costs play
no part. Every charge is at least the work's cost on the **slowest** backend, within the 5% of measurement tolerance at
which a rate stays (§7, "Changing a rate"; rule 1 names the one exception), so no backend is materially underpaid and no
operation is cheaper than its work (a denial-of-service vector).

**The anchor.** `secp256k1_verify` of an 18-byte message is the unit everything is priced against: its own charge
(`7200 + weight`, 7,318 gas) is what it costs on each backend. Every other charge is the work's time **as a ratio to
the anchor's on the same backend**, times the anchor's charge, taken at the higher of the two backends' ratios. The JVM
runs the anchor in libsecp256k1 (native, through ACINQ's JNI bindings) and Rust in k256 (pure Rust), so each backend's
gas runs at its own rate (on the reference machine, about 240 gas per µs on the JVM and 120 on Rust), and an operation
is priced by how much slower than secp256k1 it is where it is slowest.

**Calibration** (`benchmarks`: `GasCases`, `GasRatios`, `ratios.py`; `lang/rust/jlvm/examples/gas_ratios.rs`). Both
harnesses time the same cases (each a program, a baseline that evaluates the same argument reads, and data, exported
by `GasRatios export`), through the evaluator on the direct driver:
- **Rounds.** A case is timed in rounds in one thread: `probe, s1, s2, reference, s2, s1, probe`, where `(s1, s2)` is
  (anchor, case) or (case, anchor), chosen at random. A round is a palindrome a few milliseconds long, so drift that
  is linear across it cancels in each ratio. The anchor, the case and the reference (`sha256` of 1024 bytes) are each
  timed net of their baselines: each occurrence times its program once and its baseline twice, and the harnesses print
  the gross batches, for `ratios.py` to take the net.
- **Deferred work.** Work an evaluation leaves behind is charged to it, never to the batch that happens to run next.
  Rust's allocator (glibc) consolidates freed small blocks only when a later request needs it, so the Rust harness
  forces that work after every batch with one 4 KiB allocation, times it on its own, and charges it to the batch that
  left it. The JVM's serial collector runs in whichever batch triggers it; each batch's and each round's collections
  are counted. A round whose two baselines of one occurrence differ by more than 5% of that unit's cost, or with a
  collection anywhere but in the case's own program batches, is rejected and counted and never sets a price, and a
  case with such rounds in more than 5% of a process's rounds is unconverged.
- **Probes.** The probe is a fixed compute-bound kernel (a chain of 2^17 xorshift steps). Before its first case, each
  process warms up the probe and the anchor, a probe and an anchor occurrence a step, judged in windows of 1024 steps
  by their median probe. It settles after at least 16 windows, once the median of its last 4 windows' levels is within
  1% of the median of the 4 before, so its first cases' rounds are not judged against a probe still compiling. A
  process that has not settled in a window ending by 120 s (checked as each window ends, from the first) stops warming
  up and is recorded as capped: its rounds are kept, but none of its cases converges. The analysis reads a warm-up's
  row only as the harnesses print it: counts not spelt as positive decimal integers, without a sign or a leading zero,
  or past 2^63 - 1, make it malformed (`MalformedRow`), a level not spelt as a positive number with one decimal, or
  above 2^53, is an invalid timing (`InvalidTiming`), and a well-formed level that is no whole nanosecond is an
  impossible warm-up (`ImpossibleWarmUp`, `FRACTIONAL_LEVEL`), as is a row that fails the analysis's other checks of
  what a harness can print. Those include a least time, which bounds the time from below by which windows had a
  positive level, not by the levels themselves. A round whose two probes differ by more than 10% (a migration or a
  clock change inside it) is rejected; so is one whose probe is more than 3 MADs from its cluster's median.
- **Clusters.** Rounds are split by probe time into two clusters when their centres differ by more than 10%
  (performance and efficiency cores), and a case's ratio is the higher of its clusters'.
- **Batches.** Each of anchor, case and reference is timed in batches of at least 250 µs. A batch's size doubles from
  1 until the fastest of three batches at that size takes that long, so one interrupted batch cannot leave a case
  timed one evaluation at a time.
- **Reference configuration.** The prices hold for a node that runs the JVM as calibrated: OpenJDK 21 pinned to one
  CPU with `-Xms4g -Xmx4g -XX:+UseSerialGC -XX:+AlwaysPreTouch` (`GasRatios.Reference`; `tools/gas/calibrate.sh`
  runs the calibration). Before it measures, `GasRatios measure` checks the settings in effect, whatever flags set
  them: Java 21, the HotSpot heap sizes, pre-touch and collector, no `ActiveProcessorCount`, and a CPU affinity of
  exactly one CPU. It refuses any other configuration and names this one in its output. A run may declare another
  fixed heap, which its output then names instead; such a run is not the reference configuration. A capacity
  measurement does so to find the heap a size needs; a measuring run does so where collections at 4 GiB land inside
  its baselines (the level-built trees of "Walks"), and its readings are indicative ("Changing a rate", rule 1). The
  serial collector runs every collection on the measuring core, inside the round of the allocation that caused it, so
  collection is paid by the work that allocated and no collector thread competes with a round. The heap is fixed and
  touched in full at start, so it never resizes and no round meets a first-touch page fault. A process times one group
  of cases from its own cases file, so it holds that group's live set alone: a `tools/gas/shape.py` suite, or `rest`,
  the cases no suite names, as each hosted campaign job and `calibrate.sh` do. The cases `shape.py`'s `EXCLUDED`
  declares, which the rounds cannot price on a backend (a baseline whose work dwarfs the case's, or a case that costs
  no more than its baseline), are timed by neither harness. 4 GiB holds each group's in the old
  generation (2.67 GiB) with room. Measured with these flags, the most left after a young collection while rounds were
  timed was about 1.6 GiB (the unnamed cases'; the lookups over maps of 2^20 entries about 1.1 GiB), and no full
  collection ran inside any group's rounds. Every case in one process held about 4.0 GiB, which this old generation
  cannot hold: such a process needs a larger heap. Rust runs the release build, pinned to one CPU. A node that runs the
  JVM otherwise (another collector, a smaller heap, collector threads sharing its cores) is outside this guarantee: its
  costs can differ in either direction, and it must measure its own.
- **Statistics.** A case's ratio in a process is the median over its rounds, with a bootstrap 95% interval, cross-
  checked against `case/reference × reference/anchor`. The JVM runs ten processes and Rust three, more where a
  price-setting case's processes are more than 5% apart. A process's heap and code layout move an operation by up to
  tens of percent, and each process is an independent start of the reference configuration: whichever layout it
  gets, a node starting the same way can get. So a case's ratio is the **highest** of its processes, not a
  percentile: a state seen in one start of ten is a state about one node in ten is in. `ratios.py` also reports the
  second-highest process and how many lie within 5% of the highest, so a lone slow process stands out. A slow
  result is kept even when the case is cheaper re-run alone, for the same reason. Re-runs alone only add
  measurements, for cases added after a full run. A case is converged when every process has an accepted round, with
  its interval within ±5% and its cross-check agreeing within 5%; its baselines disagree in at most 5% of all its
  rounds, and a collection runs outside the case's program batches in at most 5%, each share counted whatever else
  rejected those rounds; its clean baselines are verified and above its rounds' level by at most 5% of the unit's
  cost; and its warm-up settled.
- **Pricing.** A base and per-unit rates are fitted to cases at small and large sizes and at adversarial shapes (keys
  sharing long prefixes, deep maps, trees whose nodes lie scattered in memory, worst-case substring searches, long trie
  keys, ground VRF counters), so that each charge is at least the measured cost, within the 5% at which a rate stays
  ("Changing a rate", rule 1, which names the one exception). Where even an operation's slowest case lies far below its
  charge, the charge is lowered to within about 2× of that case ("Changing a rate", rule 4); ordinary inputs may lie
  much further below. A per-unit rate of 1 is the floor for work that grows with its input.
- **Changing a rate.** A program's gas budget is set against the rates in force, so rates move only on this evidence,
  by these rules:
  1. From 2026-12-13, a rate is raised when, and only when, hosted runs show a case more than 5% above its charge, the
     tolerance within which a case converges: a converged process, or, on a backend whose processes cannot converge on
     the case (as the JVM's did not on the level-built trees that priced the walks, whose collections land in the
     baselines), processes that far above it in two independent runs. Within 5% the rate stays, as `dataByte`'s does
     (below). Rates set before then stand as recorded (`ed25519_verify_strict`'s base rose on a reading 3.6% above).
     One exception stands (2026-12-16): `resultNode` stays 25 although processes on one hosted VM converged on the
     result's chains of nested arrays 20 to 23% above their charge, and rule 3 would raise it to 35, because the same
     code on the same CPU model read far lower on other VMs ("Inputs and results").
  2. Every operation whose work walks a value's tree node by node keeps cases among `tools/gas/shape.py`'s suites
     whose trees lie scattered in memory ("Walks" below): a charge sees a value's weight and node count, never where
     its nodes lie. Operations that share one walk share its cases: `!=`, `===` and `!==` evaluate `==`'s. An
     operation whose rate is at least ten times the slowest walk measured per node is exempt: `sigma_verify` walks its
     proposition at 450 a unit of weight, so at least 450 a node (no value has more nodes than weight), against about
     37 a node for the slowest walk measured on the code in force (the result encoding's chains of nested arrays around
     a zero, about one byte and one node a unit of weight: 1.36 of 27 a node on Rust, run 49695133733).
  3. A raise covers the highest reading of the case in every hosted run of it on the code it prices, at whatever heap
     it ran, converged or not, rounded up: not only the latest run's. A run of code since replaced prices nothing
     (`resultByte`'s readings of 2026-12-02 predate its encoder's rewrite of 2026-12-05).
  4. A rate is lowered only deliberately, several at once from one campaign, never as a side effect of a run. A lower
     rate breaks no program; a raised one breaks budgets set under the old one, so a raise goes to the highest reading
     (rule 3) and a lowering stops above it.
  5. A change of unit (an operation charged in another size unit, or split across two) is made as a lowering (rule 4),
     never as a raise, so that no charge rises:
     - where a charge of `r` per unit of a size (the weight, or a result's encoded bytes) comes to charge `rn` per
       node and `rw` per unit of that size, `rn + rw = r`. No size is less than the node count (§2), so a value whose
       size is its node count, as a value without payload's weight is, pays as before, and every other value pays
       less;
     - the weight rate `rw` is at least 1 (Calibration, "Pricing"), and stops above the highest reading of every
       payload-heavy case of the operation (texts, byte strings, wide numbers, long keys) in every hosted run of it
       (rule 3), as a lowering does;
     - for a kind of payload no row has measured, `rw` is at least the operation's rate per unit of weight before
       walks were priced at their slowest layout, until rows measure it;
     - the node rate keeps rule 2's cases, which `rn + rw = r` covers as `r` did, since they are values without
       payload.

     A change of unit is a change of schedule: it takes the next schedule version, as schedule v3 did, and the vector
     files whose rows it changes take their next version (`docs/guides/vectors-v4.md`).

**The default limit** is 2^24 = 16,777,216 gas, Ethereum's per-transaction cap (EIP-7825): about 70 ms of work on the
JVM and 140 ms on Rust on the reference machine. Hosts pass their own limit per evaluation.

**The limit's range.** A gas limit is an integer from 0 to 2^53 − 1 (`jlvm-max-gas-limit`, exact in every language).
- A limit at the maximum is metered like any other. Amounts saturate above every limit, so `OutOfGas` can occur at
  any limit, and the gas used is exact.
- A limit outside that range is `Limit`, with no gas used: a larger one, or a negative one where a host's types can
  hold it (a host's arithmetic gone below zero is refused, never taken as 0). It is checked first, before the
  bindings' names and before any byte of the program or the data is charged or read ("The order of an evaluation"
  below): a program or data that would not read, and a program that would not compile, are `Limit` under such a
  limit.
- Hosts cap the limits they accept. "As much gas as possible" means the host's own cap, which the host resolves before
  it evaluates.

**Size units.** An operation's size charge is summed over its evaluated arguments, each at its position's rate (by
default the operation's). For example, `sigma_verify` and `schnorr_verify` charge the message at the hashing rate,
1 per unit of weight, and the proposition and proof at the curve rate; `bls_aggregate_verify` charges each key as an
element and the message at the hashing rate, since hashing it to G2 is linear in its length. Each argument is measured in its rate's unit:
- `Elements`: the top-level entries of arrays and objects, and 1 for anything else;
- `Weight`: the weight (§2);
- `Nodes`: the node count (§2);
- `Limbs2`: for a number, the square of its 64-bit limbs, numerator and denominator together (`⌊bits/64⌋` each), plus 8
  (`GcdLimbs`, the fixed cost of a gcd) for a non-integer rational: `(8 + L)^2`; 0 for anything else;
- `RationalLimbs2`: `Limbs2` for a non-integer rational, 0 for an integer;
- `RationalWeight`: the weight of a non-integer rational, 0 for anything else (comparing two rationals multiplies
  across);
- `Arguments`: 1 for every argument, whatever it holds (`cat` takes and walks each argument, even an empty array);
- `None`: zero.

A value's weight and node count are cached (§2), so every size is read in O(1) and a size charge is taken before any
of the work it pays for.

**Map searches.** `get`, `has`, `set` and `unset` search their map (argument 0) for their key (argument 1). Besides
the base, each pays `levels × (perLevel + perBlock × ⌊length/128⌋)`, where `length` is the key's in UTF-16 units and
`levels = ⌈log2(n + 1)⌉ + 1` for a map of `n` entries: the height of a perfectly balanced tree of `n`, and one more for
the key itself. A search compares the key with one entry's per level, and each comparison reads the keys' common
prefix, so a key sharing a long prefix with the map's costs per level. The rates absorb the trees' real heights (the
JVM's red-black tree is at most twice as tall as balanced, Rust's AVL tree at most 1.45 times) and the JVM's `set` and
`unset`, which search twice. The charge is 0 when argument 0 is not a map or argument 1 not text (the operation then
fails with `Type`).

**Merging maps.** When every argument of `merge` is a map, each entry of the maps after the first is set into the
result, which holds at most all their entries. Besides the size charge, `merge` then pays
`levels × (perLevel × entries + perBlock × ⌊weight/128⌋)`, where `entries` and `weight` are those of the maps after the
first, and `levels = ⌈log2(N + 1)⌉ + 1` for the `N` entries of all of them.

The gcd that normalises a result is quadratic in its operands' size. `/` and `%` therefore also charge `Limbs2`, and
`+`, `-` and `*` also charge `RationalLimbs2`: integer sums and products are linear. `%` of rationals divides,
multiplies and subtracts, so it charges `RationalLimbs2` as well; so does `abs` (the Rust node re-checks that its result
is in lowest terms). `<`, `<=`, `>`, `>=`, `min` and `max` charge `RationalWeight`: two rationals are compared by
multiplying across (`min` and `max` return the argument they choose as it is, never reduced again).
`+`, `-`, `*`, `min` and `max` also charge per operand (`Elements`, which is 1 for a number): converting and combining
an operand has a fixed cost, which a spread over thousands of operands multiplies. `pow` is priced at its worst case,
a 4096-bit rational result.

**Work an argument's size does not bound** has charges of its own, each taken before the work:
- **Accumulators.** `+` and `*` fold left, and each step is the binary operation on the accumulator and the next
  operand. The operands are paid by the size charge; each step after the first also pays the size charge of its
  accumulator, as if it were an argument. Every intermediate is checked against the number bound (§2), so `*` of 10,000
  twos is `Limit` at the 4097th bit, not a 10,000-bit product.
- **Comparisons.** `min` and `max` fold left, keeping the first of equal operands, once every operand is read as a
  number (a non-numeric operand is `Type` before any comparison). Each comparison after the first compares the
  accumulator again, and pays the operation's own rate on it first (`perUnit(op) × weight`, 1 per unit of the
  accumulator's weight), without the `RationalWeight` and per-operand rates an operand pays ("Campaign prices"
  below has the measurements). The operands are paid by the size charge.
- **Rendering numbers** (`cat`, `join`): `rendering` per unit of `(6 + ⌊b/64⌋)^2` for each number rendered, where `b`
  bounds the bits of its decimal expansion: the numerator's bits for an integer, and `bits(p) + ⌊(7 bits(q) + 2)/3⌋`
  for a rational `p/q` (the expansion of `p/(2^a 5^c)` is `p 2^(s-a) 5^(s-c)`, `s = max(a, c)`). The conversion is
  quadratic in the expansion, which can be far longer than the number's weight: `1/2^4095` weighs 66 and renders as
  4,097 characters. Measured at about 1 gas a unit for the widest numbers; the 6 limbs are the fixed cost of a conversion (about 100 gas
  for a small integer). `cat` is charged it for every number argument before the other arguments' kinds are checked,
  so a `cat` that then fails `Type` has paid to render its numbers. `join` is charged it only for the number elements of
  its first argument, when it has exactly two arguments and the first is an array, before it checks the separator and
  the elements' kinds.
- **Pieces.** `cat` also charges per element of each argument and per argument, and `join` per element of each
  argument, at the rates in the table: a piece costs a few gas besides its bytes, and `cat` walks every argument, even
  an empty array.
- **Separators.** `join` renders its pieces, checks the result's weight (saturating) against the bound, which is
  `Limit` before anything is built, and then charges `perUnit(join)` per byte of separator the result will copy.
- **Paths parsed at run time** (a computed `var` path given as text, a `missing` or `missing_some` key) are split on
  `.`: `perUnit(split) × weight(path)` before parsing. A path has at most as many segments as its weight, so this also
  pays for walking them.
- **Deduplicating** (`unique`, `intersect`) neither sorts nor hashes: each value has a prefix-free typed byte key (its
  payload's length, its kind, then the payload: nothing for `null`, one byte for a boolean, a text's characters or a
  byte string's bytes read in place, a number's or collection's canonical encoding), and the keys go into a crit-bit
  (binary radix) set. Inserting or looking up a key of L bytes takes O(L) work whatever the other keys are, so the
  work is linear in the keys' total length, whatever the values. The size charge is therefore per element (building
  and indexing a key) plus per unit of weight (which bounds the keys' bytes), over both arrays for `intersect`.
  The per-element rate grows with the array's size, so each array holds at most 2^22 elements (§2): the length is
  checked after the size charge and the kind checks, before any key is built, and the rates cover an array at that
  bound.
  A collection's encoding is built once, within 32 bytes per unit of its weight (no encoding is longer) and never
  past 2^31 - 9 bytes (the encoding ceiling, `conformance.md` §4): on every backend, a collection whose
  encoding would be longer is a `Limit`, refused from its weight when the weight is over 2^31 - 9. `intersect` keys
  its second array whole, then its first only up to the first element missing from the second. `jlvm_v5.json` pins
  both, past the ceiling.

GasCalibration measures these with the argument `metering`.

**Every charge is taken before the work it pays for.** If a charge would exceed the limit:
- the evaluation stops with `OutOfGas(used + charge, limit)`;
- the gas used is the whole limit;
- no part of the unpaid work is done.

**Charge points:**

| Node | Charges, in order |
|---|---|
| Literal | `literal`. |
| Variable | `varAccess + perPathSegment × segments`. A `$name` counts as one segment, and every segment counts once more per 32 UTF-16 units of its length (it is compared on a hit, and rendered in a warning). A non-empty plain path inside callbacks may consult every enclosing frame, and each compares the first segment with its element (work that grows with the length the keys share), so the first segment's count is added once more per enclosing frame. An enclosing frame whose element is a map is searched for the first segment as `get` searches: the path also pays `(perLevel(get) + perBlock(get) × c) × L`, where `c` is the first segment's count and `L` the sum of `levels` (Map searches) over the enclosing frames whose element is a map, `n` being its entries. Other frames (a scalar or array element, `reduce`'s) compare at most two names, constant work paid by the per-frame charge. `L` is kept as frames are entered, so the charge is O(1) in the frame count. A computed path is evaluated first. Text then pays `perUnit(split) × weight` before it is parsed, and then the access and the segments it gives; an array pays the access and its segments (counted the same way) before they are converted. |
| Array or map expression | `literal + element × n`, then each item. |
| Strict operation | `base(op)`, then each argument, then `perUnit(op) × size(arguments)`, then the operation, with the charges above for `+`, `*`, `min`, `max`, `cat` and `join`. A spread first pays `element` per element of its array (each is an argument), then is charged the same way, on those elements. |
| Lookup | `base(op)`, then each argument, then `perUnit(op) × size(arguments)` plus, for each key, `perUnit(split) × weight(key)` and, per enclosing frame, `perPathSegment` × the segment count of the whole key text, plus the map frames' search charge with that count (as `var` pays for its first segment; the whole text bounds the first segment, and prices the key without parsing it). A key of `""`, in `missing` and in `missing_some`, is the empty path: it reads the element itself, so it keeps the per-frame charge and pays no map search. Then the lookup. |
| `if` | `base(if)`, then for each condition tested `element` and the condition, then the branch taken. |
| `and`, `or`, `default` | `base(op)`, then only the subexpressions actually evaluated. |
| `let` | `base(let) + element × Σ (1 + ⌊len(name)/32⌋)` over the bindings (each binding is an insertion into the scope, and comparing names costs like a path segment), then the bindings and the body. |
| Callback | `base(op)`, then the collection, then `perUnit(op) × elements`, then for each body run: `callbackRun` plus the body. `map` checks each body's value against the result-weight bound before the next run (§4.3). For `some` with a quorum, `min` is evaluated after the collection. For `reduce`, `initial` is evaluated after the collection. |

**The order of an evaluation.** An evaluation checks, charges and reads in this order. Each refusal reports the gas
the charges before it took (§3), and `OutOfGas` the whole limit:
1. the gas limit's range: `Limit`, with no gas used ("The limit's range" below);
2. the host bindings' names (§4.1): `DuplicateBinding`, then `BindingName`, with no gas used;
3. `programByte` per byte of the program as given, then `dataByte` per byte of the data as given, each from its length
   alone, before any byte of either is read: a charge past the limit is `OutOfGas`, whatever the bytes hold;
4. the program read: its text parsed, each literal's exponent charged as the parser reaches it, or its canonical CBOR
   decoded, each non-integer rational charged as the decoder reaches it; then §1's checks of the text or of the
   canonical form. A refusal is `Malformed` or `Limit`;
5. the data read, the same way: a refusal of its text or of its encoding, its depth included, is `Malformed` `Data`;
6. the program compiled (§1, "Compilation"): `Malformed`;
7. the run, each charge before the work it pays for (above);
8. the result's charge ("Inputs and results").

So a program that does not compile uses the charges of steps 3 to 5, and a program or data that does not read the
charges taken before its refusal. The data are read before the program is compiled: of data that do not read and a
program that does not compile, the data's refusal is reported. A compiled program (an SDK's `Compiled`, read once and
evaluated many times) records the bytes and units its read was charged: an evaluation of it takes its bytes' charge in
step 3 and its units' charges at once in step 4, and a compiled program reads without refusal, so its outcome and gas
are those of the same input read again. An input's length, too, need be measured only as far as the gas left pays for
(a host string's UTF-8 length is not stored), so the gas an `OutOfGas` at a byte charge would have needed is
informative, as every `required` is (§3).

**`ecvrf_verify`** runs RFC 9381's try-and-increment hash-to-curve before it checks the proof, and an attacker can
choose `alpha`: one whose first `k` counters fail takes about `2^k` attempts to find, and then serves forever. Its base
is priced for 64 counters, a number no search for `alpha` reaches; honest inputs need about two. Its size charge pays
for hashing `alpha` once: an implementation hashes the prefix `suite || 01 || Y || alpha` once and finishes a copy of
that state for each counter, since hashing `alpha` again per counter would make a ground `alpha` cost its weight 64
times.

**Inputs and results.** Schedule v3 charges for what an evaluation reads and returns: without these charges, three
costs a validating node pays would be unmetered. A canonical form of maximal-width rationals costs the JVM about 7 µs a
byte to decode (a gcd per rational, `canonical-encoding.md` §1), and a 2.1 MB form that evaluates for 10 gas takes
seconds; `7e-9999` costs a fraction of a millisecond to convert; and sharing lets a result of weight under the bound
(§2) encode to 165 MB for about 3,600 gas. Six rates pay for them, each charged before the work it pays for, from a
size known before that work:
- **Input bytes.** `programByte` per byte of the program as given (its text or its canonical CBOR), and `dataByte` per
  byte of the data as given. Text counts its UTF-8 bytes; a host string that can hold a lone surrogate (Scala, Java,
  TypeScript) counts one as WTF-8 does, 3 bytes. A program's bytes are parsed or decoded and then compiled, which
  costs the JVM about four times as much a byte as reading data, so each has its own rate. Charged first, from the
  lengths alone, before any byte is decoded or parsed ("The order of an evaluation").
- **Rationals.** `inputRationalLimbs2` per unit of `(GcdLimbs + L(n) + L(d))^2` for each non-integer rational an
  input holds, where `n` and `d` are the encoded widths in bytes of its numerator and denominator: a bignum's (tag 2
  or 3) byte-string length, or the head argument's width (0, 1, 2, 4 or 8) for a part of major type 0 or 1, as the
  encoding states them. `L(w)` is 0 for `w ≤ 8`, a value below 2^64 held in its head, and `⌈w/8⌉` otherwise, a
  bignum's payload in whole limbs of 8 bytes rounded up: a canonical bignum has at least 9 bytes (a shorter one is
  `BignumInRange`), so `L` is 2 or more for one, and payloads of `8k + 1` to `8k + 8` bytes count `k + 1`. A part in its
  head counts no limbs because `GcdLimbs`' fixed 8 covers their gcd at its slowest: on its 64 units,
  `−(2^64 − 3)/(2^63 + 3)`, whose parts take the JVM's binary gcd 63 iterations (the most for 64-bit parts; a pair
  taking 33 rather than 32 of them on two-int operands times the same), measures at most 4.12 gas a unit (run
  48667793456, whose bignum parts measure at most 4.21), `(2^63 + 1)/2^63` 2.40 and `1/3` 1.23. Charged once the decoder
  has read the rational whole and checked its shape, before its lowest terms are checked and before it is built: its
  shape's refusals (`RationalNotPair`, `RationalNotInteger`, `BignumNotBytes`, `UnexpectedEnd`, `BignumLeadingZero`,
  `BignumInRange`, `RationalTooWide`, `RationalDenominator`) come first, with no rational charge, and
  `RationalNotReduced` after it. A rational in text pays no rational charge: a decimal reduces by its 2s and 5s, a few
  divisions the byte and exponent rates pay for.
- **Exponents.** `literalExponent` per unit of each number literal's exponent magnitude in a program's or the data's
  text (the units the JSON exponent budget counts, `canonical-encoding.md` §3). Charged when the parser reaches the
  literal, after the checks of its form, its digits, its scale and the exponent budget (an `InvalidNumber` of any of
  them comes first, with no exponent charge) and before it is converted, so `IntegerTooWide` and `RationalTooWide`
  come after the charge. An encoding pays no exponent charge.
- **The result.** `resultNode` per node of the result (§2) and `resultByte` per byte of its canonical encoding, after
  the result is computed and before it is returned; a failed evaluation pays neither.
  - The node charge comes first, `resultNode × nodes` from the result's cached node count, in O(1). Over the gas left,
    it is `OutOfGas` with `required` the gas used plus that charge, and the whole limit used; no byte is measured.
  - The length is then checked against `p = ⌊(left − resultNode × nodes) / resultByte⌋`, the bytes the gas left after
    the node charge pays for, and against 2^31 − 9 bytes (the encoding ceiling, `conformance.md` §4), a cap this
    charge applies whatever a host's encoder can write. The work of that check is bounded by the smaller of the two:
    a weight over it is refused from the cached weight, and otherwise the length is measured in work linear in the
    weight (no encoding is shorter than its value's weight), so a shared structure is paid as the encoding it expands
    to. An encoding longer than either is `OutOfGas` with `required` the gas used plus
    `resultNode × nodes + resultByte × (p + 1)`, and the whole limit used.

The input charges are a property of the bytes read: a program read once and evaluated many times pays them with every
evaluation, as a node does that reads the program with each call ("The order of an evaluation", a compiled program).
They count towards the gas used like any other charge; over the limit they are `OutOfGas`, and nothing past the
charge is read.

**Inputs given as values.** A host may give the program as a program it holds (parsed, or compiled from one) and the
data as a value. Each is charged as its canonical CBOR given would be: `programByte` or `dataByte` per byte of its
canonical encoding, and `inputRationalLimbs2` per unit of each non-integer rational in it, at the widths its encoding
states; no exponent charge. An evaluation of values therefore has the outcome and the gas of the same evaluation given
their canonical CBOR. A value's length is measured within the bytes the gas left pays for, so a value built with shared
parts is never walked past them.

**Host bindings are never charged:** they are the node's own context, given as values, not bytes an evaluation reads.

The rates come from the hosted-runner calibration campaign of
2026-12-02, `resultByte` from two of 2026-12-05 and `inputRationalLimbs2` from three of 2026-12-10: each case is the
node's own work on an input or result of that kind (a program parsed or decoded and compiled, data parsed or decoded, a
result measured and encoded), timed against the anchor as Calibration describes, and each rate is the highest process's
gas per unit at the higher backend, rounded up. The JVM is the higher backend for every rate: Rust is about 1.7 to 1.8
times lower for exponents, 1.8 to 3.8 times lower for rationals of bignum parts (more for wider parts) and 1.8 to 10
times for parts held in their heads (least for their slowest gcd), and about 3 to 9 times lower per byte. `programByte`
is 100,000 integer literals parsed and compiled, 207.5 a byte (a map expression decoded, 192.6); `dataByte` a map of
46,656 short keys parsed, 48.8 a byte (decoded data at most 46.3); `inputRationalLimbs2` rationals of consecutive
Jacobsthal numbers decoded (a worst case of the binary gcd, which the JVM and Rust run on parts this close in length),
each at the widest parts of its charge, 4.26 a unit at 72-byte parts (Xeon 6975P-C; run 48648228233, 16 JVM jobs of
three processes). Without that job the highest is 4.23, and each CPU model's highest lies between 4.05 and 4.26; parts
of 64 to 112 bytes all measure 4.20 to 4.26, wider and narrower ones less. Run 48634846174, which timed parts one byte
narrower besides the 32- and 512-byte ones, gives 4.07 counted the same way, and run 48667793456, which adds the slowest
gcd of parts in their heads, 4.21 (80-byte parts, Xeon 6973P-C); `literalExponent` 64 `7e-9999` literals in a program,
5.62 a unit (`7e-9` measures 12.9 a unit, but that is a fixed cost of about 116 gas a literal, which its 4 bytes pay at
`programByte`); `resultByte` 1024 chains of 250 nested arrays, built a level at a time, encoded, 26.2 a byte (Xeon
6975P-C). That figure is the highest of 360 JVM processes on seven CPU models (runs 47580313205 and 47583292770, 120
jobs of three processes), with no model above it. The slowest shape is a deep value whose nodes lie in memory a level at
a time, walked depth first as the encoding's order requires (likely poor cache locality; the runners expose no cache
counters to confirm it): the Xeon models measure about 10 to 26 a byte on it and the EPYC models at most 13.9, and every
other result shape at most 8.2.

`programByte` was measured again on 2026-12-11, once Scala's typed encoders ran as one loop: runs 48731311574 and
48756513555 timed 100,000 integer literals parsed and compiled in 192 JVM processes (64 jobs of three processes on seven
CPU models), and runs 48731309402 and 48756509543 timed the tree before that change the same day (48 jobs). The highest
converged process is 199.8 a byte (EPYC 9V45). The highest of any, 202.2 (EPYC 9V74), did not converge: of its 61
rounds, 34 were accepted, at 174.3, and 3 of the 26 rejected by their probes alone agreed within 5% at 202.2, a minority
mode, which `ratios.py` prices and leaves unconverged; six more jobs on that model measured at most 183.5 and did not
reproduce it. Priced as Calibration describes, from the highest process, the case gives 203. On the tree before, it
measures at most 379.2: on each of the six CPU models both trees drew, the highest converged process is 1.84 to 2.59
times the new tree's and the median of its job medians 2.07 to 2.78 times, and over all models the highest converged
process is 1.90 times. Job medians vary more on the new tree, 122 to 200 (a factor of 1.63) against 290 to 373 (1.28).
`programByte` stays 208, which covers every process measured on the new tree, 2.9% above 202.2. The typed encoder loop
removed the slowdown that walking Scala's generated models on stacks of their own had brought, and against 208, set from
207.5 before that, a rate from these runs, 203, would save 2.4% (3.8% at the highest converged process's 200), within
the spread between VMs.

`dataByte` was measured in the same runs. On the new tree its highest process is 51.21 a byte, converged (EPYC 9V45, a
map of 46,656 short keys parsed), which rounds up to 52; on the tree before, the highest is 50.25 (Xeon 6973P-C, 262,144
empty texts decoded, unconverged) and the highest converged 49.75 (the map of short keys, EPYC 9V45). `dataByte` stays
49, about 4% below the slowest model measured (51.21 is 4.5% above 49): a known undercharge, within the 5% at which a
rate stays ("Changing a rate", rule 1). It also stayed 49 after the re-run of 2026-12-03 (run 47014930836), whose 49.12
rounded up to 50; this undercharge is larger.

Schedule v3 splits the result's former 27 a byte into `resultNode` 25 a node and `resultByte` 2 a byte ("Changing a
rate", rule 5). A result's encoding is never shorter than its weight, nor its weight than its node count (§2), so no
result pays more than at 27 a byte, and a result of one byte a node, the shape that set the rate, pays as before. The
hosted readings of result encoding (runs 47580313205, 47583292770 and 49000598006), at the highest process, as a share
of the split charge:
- 1024 chains of 250 nested arrays (257,025 nodes, 257,027 bytes): built a level at a time, 0.97 on the JVM (0.97 at
  27 a byte) and 0.83 on Rust; given as data, 0.96 on the JVM (6,652,792 gas, run 49000598006; 0.96 at 27 a byte) and
  0.11 on Rust;
- a map of 1024 keys sharing a 1024-character prefix: 0.81 (2,049 nodes, 1,060,587 bytes). It sets the byte rate: the
  encoder reads each pair of neighbouring keys' common prefix to check their order, 1.67 gas a byte at the highest
  process (run 47583292770), so at 26 a node and 1 a byte it would read 1.59;
- a map of 46,656 three-character keys: 0.50;
- every other shape: at most 0.32 on the JVM (60 rationals doubled 10 times; 512 4096-bit integers 0.14, 1 MiB of
  text 0.07, 1 MiB of bytes 0.02), and 0.61 on Rust (a depth-17 tree built a level at a time, shuffled).

Each of these runs predates the encoder's rewrite as one walk (2026-12-12). The first hosted run of schedule v3's code
(run 49695133733, 2026-12-16) confirms the split for every shape with payload: the long-key map 0.64, 1 MiB of text
0.30, and every other such shape at most 0.28 on the JVM. The chains, which pay 50 gas less than they did at 27 a byte,
read higher than before on single VMs of three Xeon models: on the JVM at 4 GiB, 1.10 built a level at a time (Xeon
6975P-C, not converged); at 12 GiB, on one Xeon Platinum 8573C VM, 1.20 built a level at a time and 1.23 given as data,
both converged; on Rust, 1.36 built a level at a time (Xeon Platinum 8370C, not converged). The EPYC models read at most
0.59. On one machine (an Intel Core i7-10875H) the change of code does not account for it. Timed side by side against
the code of run 49000598006, in the pair of each where both readings converged, schedule v3's code read 1.1% above it
for the JVM's chains built a level at a time, 2.0% for its chains given as data and 2.4% for Rust's given as data; the
other pair of each, one of its readings unconverged, read 1.5%, 9.0% and 1.2%, and none of Rust's level-built readings
converged. These are point estimates, and a difference only some models show is not ruled out. In run 49000598006, the
JVM read the chains at most 0.71 on the Xeon Platinum 8573C and 0.96 on the Xeon 6975P-C, and Rust read them 0.83 on the
Xeon Platinum 8370C, on code whose Rust arrays did not yet keep their node count. In this run, on the same code and the
same model, the JVM's other Xeon Platinum 8573C VM read the level-built chains at 0.91 and 0.37. `resultNode` stays 25,
by the exception to "Changing a rate", rule 1, for this case.

<!-- io-charges: generated from IoCharges.V3 by IoChargesGen; do not edit -->

Schedule v3, inputs and results: `programByte` 208, `dataByte` 49, `inputRationalLimbs2` 5, `literalExponent` 6, `resultNode` 25, `resultByte` 2.

<!-- io-charges: end -->

**The table.** Every operation's charges in schedule v3 (the charge points above say when each is taken).

**Campaign prices.** The dedup rates per element (`unique` and `intersect`), `min`'s and
`max`'s per-operand rate and accumulator charge, `map`'s per-element rate and `ed25519_verify_strict`'s base come from
the hosted-runner calibration campaigns of 2026-12-02 (the dedup rates: its 2026-12-03 follow-up at 2^21 to 2^23
integers), at the highest JVM process (the JVM is the higher backend for each), rounded up:
- `unique`: 2^22 permuted integers, the bound (§2): 710.1 an element, the per-element rate at which the highest JVM
  process's gas equals the charge with the base unchanged and the weight rate then in force, 2. The cost per element
  grows with the array's size: the same figure is 368 at 65,536 integers, 550 at 1,048,575 and 621 at 2^21. The
  walk rates are now 20 per node and 4 per unit of weight, priced on trees ("Walks" below); these integers are one
  node and weigh 1 each, so the same rule now gives 688.1, and the rate stays 711 until lowered deliberately
  ("Changing a rate", rule 4);
- `intersect`: two arrays of 2^22 permuted integers, 461.9 an element over both arrays, by the same rule (288 at
  65,536 integers each, 444 at 1,048,575 and 433 at 2^21); at 20 per node and 4 per unit of weight the rule gives
  439.9, and the rate stays 462;
- `min` and `max`: a spread of 10,000 ones, 52.6 gas an operand for `min` and 52.2 for `max`, net of the baseline that
  reads the array (charged 48.0 an operand before, 53.0 now, on the same basis); a 4096-bit rational accumulator of
  `max` against 999 smaller 4096-bit rationals, 1,436 gas a comparison on average. That case's charge net of its
  baseline, the operands' charges included, averages about 3,928 a comparison under `<`'s rates on the accumulator,
  and about 2,115 under 1 per unit of its weight;
- `map`: 4000 literal bodies at 1.06 times their charge under the former 15 an element, in one process (every other
  at most 0.74); the per-element rate also pays the running weight bound;
- `ed25519_verify_strict`: a ground challenge, 20,835 gas.

Frame search keeps `get`'s rates: every frame shape measured at most 0.24 times its charge. The dedup rates cover only
arrays within the bound: at 2^23 integers the
same follow-up measured about 1,770 an element for `unique`, which is why the bound refuses such arrays instead of
pricing them.

**Walks.** `==`, `!=`, `===`, `!==` and `in` compare trees node by node, `unique` and `intersect` encode each
collection element's key, which visits every node too, and `merkle_verify` and the trie verifications stream a claim's
encoding into its commitment's hash. A node's cost depends on where the node lies: a tree a program
builds a level at a time, each parent's children taken from the level below in a shuffled order, walks several times
slower than the same tree laid out in order, likely because it misses the cache at most nodes (the runners expose no
cache counters to confirm it). A node's payload (§2) lies together in memory wherever the node lies: a text's or a
key's bytes, a byte string's bytes, a number's limbs. The charge sees the node count and the weight, not the layout, so
a walk is charged per node and per unit of weight:
- the node rate and the weight rate together pay for a node without payload, at the slowest layout measured;
- the weight rate alone pays for each unit of payload, a floor that the payload's own work stays below.

The two together are priced on values without payload, whose node count is their weight (`EqualityCases`' level-built
trees, the `layout` suite: depths 14 to 16, in order and shuffled; for the proof operations, the `layout-proofs` suite:
one depth-16 tree, committed 192 times), at the highest process of every hosted run of those cases, the JVM being the
higher backend. Schedule v2 charged each sum per unit of weight alone, as given in parentheses, and schedule v3 splits
it ("Changing a rate", rule 5), so these trees pay as they did:
- `==`, `!=`, `===`, `!==`: 11 per node and 1 per unit of weight (schedule v2: 12 per unit of weight, from 1). Two
  depth-16 trees, shuffled, measured at most 11.83 times their charge at 1 per unit of weight (run 49000598006) and
  9.05 (run 49011356928), so 0.99 and 0.75 of the charge at 11 and 1; in order, 4.53 and 3.63 at 1;
- `in`: 17 per node and 1 per unit of weight, plus 1 per element (schedule v2: 18 per unit of weight, from 1). A
  depth-14 needle against 16 shuffled copies differing in their last leaf, 17.54 and 15.54 at 1, so 0.97 and 0.86 at
  17 and 1; in order, 8.63 and 7.43 at 1;
- `unique` and `intersect`: 20 per node and 4 per unit of weight, besides their per-element rates (schedule v2: 24 per
  unit of weight, from 2). Two depth-16 trees, shuffled: `intersect` 11.60 and 8.44 times the charge at 2 per unit of
  weight, so 0.97 and 0.70 at 20 and 4; `unique` 9.62 and 8.92, so 0.80 and 0.74. `unique`'s own readings give 16 per
  node at 4 per unit of weight; it takes `intersect`'s rates, as both key each element by the same encoding. In order,
  at most 4.88 at 2;
- `merkle_verify`: its claim (argument 1, the leaf) at 5 per node and 8 per unit of weight, and its head and proof,
  which are hashes, at 13 per unit of weight (schedule v2: 13 per unit of weight on every argument, from 8). Leaf 2 of
  16, a depth-16 tree, shuffled, 1.58 and 1.25 times the charge at 8 (runs 49142701645 and 49142701786), so 0.97 and
  0.77 at 5 and 8; in order, 1.00 at 8. The RFC 6962 profile's byte leaves pay the same rates. The trie
  verifications commit the same claim within their rates, per unit of weight: at most 0.95 for `trie_verify` (15),
  0.80 for `trie_prefix_verify` and 0.87 for `trie_range_verify` (17). When these rates were set, no row had measured a
  claim with more payload than a four-byte value, so they stay on the weight (schedule v3's run below measures
  `trie_verify`'s).

The weight rates are 1, 1, 4 and 8:
- `==`: 1, the floor for work that grows with its input (Calibration, "Pricing"). Text bytes compared by `==` measured
  at most 0.043 gas a byte on the JVM and 0.025 on Rust (64 brooms of 255 arrays over one 65,535-byte text a side, run
  48983300312, with all of the case's gas counted against its bytes). When this rate was set, rows compared single
  integers of up to 4000 bits and searched byte strings for byte strings, but no row walked byte strings or wide numbers
  inside compared or searched collections (schedule v3's run below measures them).
- `in`: 1, its rate before walks were priced, at which its searches of text in text and bytes in bytes were priced,
  KMP's worst case among them (`GasCases`, Calibration's "Pricing"). Those searches read payload alone.
- `unique` and `intersect`: 4. A key reads a text's or byte string's payload in place, and a number's or a
  collection's through its canonical encoding, and the radix set reads every key byte (Deduplicating). Texts sharing
  1024-character prefixes measured 0.95 of their charge at 2 per unit of weight (the campaign of 2026-12-02), and
  arrays of 256 4096-bit integers 2.08 gas a unit of weight on the JVM, about 2.02 a limb net of their nodes (run
  48983300312; 0.49 of their charge at 20 and 4). An element that is a map with long keys is encoded, which the
  result's long-key map above measures at 1.67 gas a byte, and its encoding is then inserted, at about 2 gas a byte as
  such texts are: up to about 3.5 gas a byte, and no row has measured it. 4 is a conservative choice, made until a row
  of maps with long keys is measured.
- `merkle_verify`: 8, its rate before walks were priced, kept for the claim. The claim's encoding is streamed into
  SHA-256, and when this rate was set no row had measured a claim with more payload than a four-byte leaf (schedule v3's
  run below measures one with payload).

These rates rest on hosted runs of the code before schedule v3. The first hosted run of schedule v3's code (run
49695133733, 2026-12-16) confirms the weight rates. On the JVM at 4 GiB, every payload-heavy case measured at most 0.47
of its charge (`unique` of two arrays of 64 rationals of about 23,200-bit parts; in that run 15 of them had cancelled a
factor of 5, at the same charge); `==` and `in` read byte strings of 65,535 bytes at most 0.24 and arrays of wide
numbers at most 0.05; a text claim of 65,535 bytes measured 0.17 under `merkle_verify` and 0.10 under `trie_verify`;
and maps of short keys at most 0.15. At 12 GiB, texts of 8 characters gathered in a shuffled order measured at most
0.26 (in that run their keys also reached `unique` and `intersect` in a shuffled order). On the level-built trees,
whose charges schedule v3 kept, its JVM processes at 12 GiB read `==` 1.05, `in` 1.13 (against 16 copies), `unique`
0.50, `intersect` 0.89, `merkle_verify` 1.02 and `trie_verify` 1.12, each highest on one AMD EPYC model, and Rust at
most 0.37. No process reading above its charge converged: each interval is wider than ±5% (`==` 8.2%, `trie_verify`
7.6%, `merkle_verify` 41%, and `in` too few accepted rounds for one). By "Changing a rate", rule 1, `in` and
`trie_verify` stay unless a second independent run reads them more than 5% above their charges; `==` and
`merkle_verify` lie within the 5%.

A third run of the `layout` suite at schedule v2's rates, which charge these trees as schedule v3 does (run
49142701786), read at most 0.43 (`==`), 0.71 (`in`), 0.42 (`unique`) and 0.49 (`intersect`) of the charge on the JVM,
and at most 0.37 on Rust.

The JVM processes ran with a 12 GiB heap, not the reference configuration's 4 GiB (at 4 GiB, building those trees
collects inside the baselines). None of the processes behind these rates converged, so their readings are indicative;
the rates cover the highest of them, as "Changing a rate" requires. (In run 49011356928, 1 to 3 JVM processes converged
on four lighter rows, `==` at depth 14 and `in` against one copy, at most 2.30 times the former charge.) Rust is lower:
among run 49011356928's converged processes, at most 2.08 (`==`, at depth 15), 4.72, 2.17 and 2.86 times the former
charges; for `merkle_verify` at 8, at most 0.97 of any process and 0.31 converged. Values without such layouts pay far
more than their work, and a node count charges them as the weight did, since their integers carry no payload: `===` of
two arrays of 8000 integers, which lie in memory in the order a walk visits them, measured at most 0.82 of its charge
at 1 per unit of weight (13,130 gas, run 49000598006, at 12 GiB; `==` 0.70 at 4 GiB, run 48983300312), about 0.07 at
11 and 1.

<!-- gas-table: generated from GasSchedule.V3 by GasTableGen; do not edit -->

Schedule v3. Scalar charges: `literal` 10, `element` 11, `varAccess` 70, `perPathSegment` 4, `callbackRun` 18, `rendering` 2.

| Operation | Base | Per unit | Other rates |
|---|---|---|---|
| `if` | 20 |  |  |
| `and` | 15 |  |  |
| `or` | 15 |  |  |
| `!` | 25 |  |  |
| `!!` | 25 |  |  |
| `default` | 15 |  |  |
| `let` | 30 |  |  |
| `==` | 50 | 11 per `Nodes` | plus 1 per `Weight` |
| `!=` | 50 | 11 per `Nodes` | plus 1 per `Weight` |
| `===` | 50 | 11 per `Nodes` | plus 1 per `Weight` |
| `!==` | 50 | 11 per `Nodes` | plus 1 per `Weight` |
| `<` | 65 | 1 per `Weight` | plus 14 per `RationalWeight` |
| `<=` | 65 | 1 per `Weight` | plus 14 per `RationalWeight` |
| `>` | 65 | 1 per `Weight` | plus 14 per `RationalWeight` |
| `>=` | 65 | 1 per `Weight` | plus 14 per `RationalWeight` |
| `+` | 40 | 4 per `Weight` | plus 7 per `RationalLimbs2`; plus 40 per `Elements` |
| `-` | 40 | 3 per `Weight` | plus 7 per `RationalLimbs2`; plus 60 per `Elements` |
| `*` | 40 | 10 per `Weight` | plus 7 per `RationalLimbs2`; plus 40 per `Elements` |
| `/` | 340 | 2 per `Weight` | plus 9 per `Limbs2` |
| `%` | 340 | 2 per `Weight` | plus 9 per `Limbs2`; plus 8 per `RationalLimbs2` |
| `min` | 30 | 1 per `Weight` | plus 14 per `RationalWeight`; plus 40 per `Elements` |
| `max` | 30 | 1 per `Weight` | plus 14 per `RationalWeight`; plus 40 per `Elements` |
| `abs` | 60 |  | plus 2 per `RationalLimbs2` |
| `round` | 60 | 8 per `Weight` |  |
| `round_half_up` | 140 | 8 per `Weight` |  |
| `floor` | 60 | 8 per `Weight` |  |
| `ceil` | 60 | 8 per `Weight` |  |
| `pow` | 20000 |  |  |
| `map` | 40 | 18 per `Elements` |  |
| `filter` | 40 | 15 per `Elements` |  |
| `reduce` | 40 | 8 per `Elements` |  |
| `all` | 40 | 8 per `Elements` |  |
| `some` | 40 | 8 per `Elements` |  |
| `none` | 40 | 8 per `Elements` |  |
| `find` | 40 | 8 per `Elements` |  |
| `count` | 45 | 2 per `Elements` |  |
| `merge` | 210 | 8 per `Weight` | merging: 12 per level and entry, 2 per level and weight block |
| `in` | 70 | 17 per `Nodes` | plus 1 per `Weight`; plus 1 per `Elements` |
| `intersect` | 50 | 462 per `Elements` | plus 20 per `Nodes`; plus 4 per `Weight` |
| `unique` | 60 | 711 per `Elements` | plus 20 per `Nodes`; plus 4 per `Weight` |
| `slice` | 120 | 7 per `Elements` |  |
| `reverse` | 55 | 12 per `Elements` |  |
| `flatten` | 70 | 7 per `Weight` |  |
| `length` | 45 | 1 per `Weight` |  |
| `cat` | 65 | 1 per `Weight` | plus 4 per `Elements`; plus 14 per `Arguments` |
| `substr` | 75 | 1 per `Weight` |  |
| `lower` | 45 | 1 per `Weight` |  |
| `upper` | 50 | 1 per `Weight` |  |
| `join` | 110 | 1 per `Weight` | plus 14 per `Elements` |
| `split` | 85 | 6 per `Weight` |  |
| `trim` | 75 | 1 per `Weight` |  |
| `startsWith` | 50 | 1 per `Weight` |  |
| `endsWith` | 50 | 1 per `Weight` |  |
| `keys` | 130 | 5 per `Weight` |  |
| `values` | 80 | 7 per `Weight` |  |
| `entries` | 160 | 11 per `Weight` |  |
| `get` | 40 |  | search: 3 per level, 1 per level and key block |
| `has` | 40 |  | search: 3 per level, 1 per level and key block |
| `set` | 60 |  | search: 18 per level, 2 per level and key block |
| `unset` | 60 |  | search: 18 per level, 2 per level and key block |
| `exists` | 60 | 1 per `Elements` |  |
| `missing` | 65 | 20 per `Elements` |  |
| `missing_some` | 80 | 20 per `Elements` |  |
| `typeof` | 60 |  |  |
| `hex` | 45 | 1 per `Weight` |  |
| `unhex` | 80 | 2 per `Weight` |  |
| `hex_to_int` | 80 | 4 per `Weight` |  |
| `bytes_to_int` | 45 | 1 per `Weight` |  |
| `int_to_bytes` | 70 | 2 per `Weight` |  |
| `sha256` | 95 | 1 per `Weight` |  |
| `sha3_256` | 130 | 1 per `Weight` |  |
| `keccak256` | 150 | 1 per `Weight` |  |
| `blake2b256` | 115 | 1 per `Weight` |  |
| `ed25519_verify` | 20000 | 1 per `Weight` |  |
| `ed25519_verify_strict` | 21000 | 1 per `Weight` |  |
| `secp256k1_verify` | 7200 | 1 per `Weight` |  |
| `bip340_verify` | 9000 | 1 per `Weight` |  |
| `ecrecover` | 32500 |  |  |
| `bls_verify` | 290000 | 1 per `Weight` |  |
| `bls_aggregate_verify` | 250000 | 33000 per `Elements` | argument 1: 1 per `Weight` |
| `poseidon` | 1800 | 3900 per `Elements` |  |
| `pmt_verify` | 1000 | 11000 per `Elements` | argument 4: 0 per none |
| `groth16_verify` | 480000 | 1 per `Weight` |  |
| `ecvrf_verify` | 130000 | 1 per `Weight` |  |
| `bn254_add` | 700 |  |  |
| `bn254_mul` | 14500 |  |  |
| `bn254_pairing` | 135000 | 470 per `Weight` |  |
| `schnorr_verify` | 5000 | 450 per `Weight` | argument 1: 1 per `Weight` |
| `sigma_verify` | 5000 | 450 per `Weight` | argument 2: 1 per `Weight` |
| `merkle_verify` | 1000 | 5 per `Weight` | argument 1: 5 per `Nodes`; plus 8 per `Weight` |
| `merkle_consistency_verify` | 500 | 8 per `Weight` |  |
| `trie_verify` | 500 | 15 per `Weight` |  |
| `trie_prefix_verify` | 20000 | 17 per `Weight` |  |
| `trie_range_verify` | 20000 | 17 per `Weight` |  |

<!-- gas-table: end -->

**Drivers.** Three drivers run the same small-step rules:
- **direct (production):** the explicit continuation stack as one pure tail-recursive function of (step, stack,
  meter). Constant host stack;
- **stack machine (reference):** the same stack, run by `tailRecM` over cats-mtl `Stateful` and `Raise`. About 12×
  slower per step: each step passes through `EitherT` and `State`;
- **recursive (reference):** nested computations that mirror the program.

A property test checks that all three agree on value, error, gas and warnings, at random gas limits.

## 8. Deliberate changes from metakit

The parser reads only the surface of §1. Programs written for metakit are ported by rewriting their text into it
(as the conformance vectors and the ottochain corpus in `lang/scala/jlvm/src/test/resources/programs/ottochain` were).

| # | metakit | Change here | Why |
|---|---|---|---|
| 1 | Coercion: `"1" == 1`, arithmetic on strings, booleans and null. | No coercion. | Silent coercion hides bugs. |
| 2 | Unwraps a single array argument for `+`, `*`, `min`, `max`, `merge`, `exists`, depending on its evaluated value. | Spreading is decided by the syntax (§1), for the variadic operations only. `exists` never spreads. `count [array]` and `missing [[keys]]` remain as defined forms. | The value no longer decides the meaning: `{"cat": [[1, 2]]}` is `[1, 2]`, never `"12"`. |
| 3 | Ints and floats are distinct (`1.5 + 0.5` is a float `2`). | One exact number kind. | Exactness, and one equality. |
| 4 | `round` rounds half away from zero. | `round` is half-even; `round_half_up` is explicit, and is what a ported metakit `round` becomes. | Unbiased rounding by default. |
| 5 | `and`, `or` and `default` evaluate everything; `all`, `some` and `none` never stop early. | Lazy, and stop at the first decisive element. | Gas pays only for work done. |
| 6 | Callback scope merges the element into the data; arrays are concatenated. | The element is a frame looked up before the data; arrays are not concatenated; collisions are warned about; `$current`, `$index` and `$accumulator` are unambiguous. | Silent collisions. |
| 7 | `length` and `substr` count UTF-16 code units; `trim` uses Java's notion of whitespace; `lower` and `upper` use the JVM's default locale. | Code points; Unicode `White_Space`; ASCII-only case mapping. | Portability. |
| 8 | Gas is unchecked `Long`, priced after the fact, and absent on failure. | Saturating, charged before the work, sized by weight, reported on failure. | Fairness, and DoS bounds. |
| 9 | `cat` on arrays is an error. | Concatenates when every argument is an array. | Programs use it. |
| 10 | Unbounded numbers and values. | The bounds of §2. | DoS. |
| 11 | Every single-key object naming an operation is code, so `{"count": 3}` as data is impossible. | `{"object": {...}}` builds any map. | The `count` ambiguity. |
| 12 | `var` paths may be computed only as text. | Text, or an array of exact segments. | Keys holding `.` cannot redirect a read. |
| 13 | `+` and `*` of nothing are errors. | 0 and 1. | Spreads over empty collections. |
| 14 | Sigma protocols on BN254 G1 with metakit's own transcript, GF(2^8) per byte for thresholds, and standalone `prove_dlog_verify` / `prove_dhtuple_verify`. | Ergo's construction on secp256k1 (`sigma.md`), cross-checked against Ergo both ways. `schnorr_verify` is a one-leaf `sigma_verify`; the standalone leaf ops are gone, since a one-leaf `sigma_verify` does the same. | Ergo's construction has been in production since 2019, and Ergo's own prover and verifier check ours. Standalone leaves combined with `or` look like rings but hide nothing. |
| 15 | `typeof` names `int`, `float`, `bool`, `map`. | `number`, `boolean`, `object` (§2), with one exact number kind; `bytes` is new. | One number kind; JSON's names. |
| 16 | `keys`, `values` and `entries` with no argument give null; `missing_some` with one argument treats it as the keys. | `Arity` errors. | A call with missing arguments is a mistake, not a query. |
| 17 | `substr` and `slice` indices beyond 64 bits are errors. | Clamped like any other out-of-range index (JavaScript bounds). | One rule for every index. |
| 18 | A map may hold null values (`{"a": null}`, or an invalid `ecvrf_verify`'s `beta: null`). | Null values are dropped from maps (`canonical-encoding.md`, dropNulls): absent and null read the same. | One encoding per value, and fields can be added without changing existing hashes. |
| 19 | A BLS signature of the right length that does not decode is `false`. | A `Crypto` error, as for every other scheme: malformed input is an error, a well-formed invalid proof is `false` (§3). | One rule for every verifier. |
| 20 | An array headed by an operation's name is a call (`["+", 1, 2]`); `let` names are read with plain paths. | A parse error in each case (§1, §4.2). | Text shaped like a call, or a plain read of a bound name, never silently reads data. |
| 21 | `prove_dlog_verify`, `prove_dhtuple_verify`, `mpt_verify`, `mpt_prefix_verify`, `smt_verify`, `noop`. | Not operations; the parse error names the operation to use (§1). | Replaced by `sigma_verify` (§8 #14) and the binary trie (`trie.md`). `noop` did nothing. |
| 22 | Evaluation depth is capped at run time (about 255 evaluated levels; an untaken branch never counts). | The program is bounded before it runs: its canonical form, and its rendered JSON, must fit 256 levels (§1), about 127 nested operations. Every depth violation is `Limit`. | Every program has an identity and an exact rendering; depth is known before any gas is spent. |
| 23 | `pmt_verify [root, leaf, index, siblings]`: the depth is the number of siblings the prover sends, so the root passes as a leaf on the empty path, and an inner node on a shorter one. | `pmt_verify [root, leaf, index, siblings, depth]`: the program states the depth; a path of another length is a `Crypto` error (`DepthMismatch`). A ported program appends its tree's depth, which metakit's builder defaults to 32 (the conformance vectors' tree has 8). | A proof must not choose its own tree. |
