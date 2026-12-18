# dilf4s canonical encoding and tagged hashing (v1)

Status: normative. Every dilf4s implementation (Scala reference, TS, Rust, Go, Java, Python) MUST produce identical bytes for identical values. The conformance vectors in `shared/vectors/canonical_encoding_v3.json` are part of this specification.
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.

## 1. Data model

A canonical value is exactly one of:

| Kind | Domain |
|---|---|
| null | |
| boolean | `true`, `false` |
| integer | an integer at most `MaxIntegerBits` (33219 bits) wide |
| rational | `n/d` with `d ≥ 2`, `gcd(\|n\|, d) = 1`, and `n` and `d` each at most `MaxRationalBits` (33219 bits) wide |
| text | a sequence of Unicode scalar values (no surrogate code points) |
| bytes | a finite byte sequence |
| array | a finite sequence of canonical values |
| map | a finite set of `(text key, canonical value)` entries with unique keys and **no null values** |

The data model has no floating-point numbers, no NaN or infinity, no negative zero, no undefined, and no other tags.

**Absent equals null.** A map never contains a null value. Constructing a map drops entries whose value is null, so adding an optional field whose value is "none" leaves the encoding, and therefore every hash, unchanged. Nulls inside arrays are kept, because position is meaningful there.

**Integers and rationals are one numeric domain.** A number whose value is an integer is always the integer kind. The rational kind only ever holds non-integers.

**Host strings.** Text is Unicode scalar values, and a host's own string type may hold something else. What it can
hold sets the refusal a text value, a map key, a model's text or JSON text given as that string gets:
- A string of UTF-16 units or of code points (Scala, Java and TypeScript; Python's `str`) can hold a lone surrogate.
  It is `UnpairedSurrogate`, with no fields. JSON text holding one unescaped gets the kind its escape would get, at the
  same point of the parser's order (§3), so a repeated member name is `DuplicateKey` first. A later refusal's
  offset then follows a character that is not ASCII, so it is not normative (`conformance.md` §3).
- A Go string is bytes and can hold any sequence of them. One that is not well-formed UTF-8 is `InvalidUtf8`, with the
  `offset` of its first ill-formed byte; that includes a surrogate's three-byte form (`ED A0 80` to `ED BF BF`), which
  UTF-8 excludes. JSON text is checked whole before it is parsed, so an ill-formed byte anywhere in it is
  `InvalidUtf8`, whatever other fault the text has. An escape `\ud800` is still `UnpairedSurrogate` (§3).
- A Rust `&str` is well-formed UTF-8 and holds neither. In Rust a lone surrogate reaches the data model only as a JSON
  escape (`UnpairedSurrogate`), and ill-formed UTF-8 only as CBOR text (`InvalidUtf8`, §2).

No shared vector carries a host's string, so each implementation's own tests pin these refusals.

**Number width.** Every integer, and a rational's numerator and its denominator, has a `bitLength` of at most
33219: **`MaxIntegerBits` = 33219** (`canonical-max-integer-bits` in `shared/schemas/limits.cddl`) and
**`MaxRationalBits` = 33219** (`canonical-max-rational-bits`), two names for one width. `bitLength` is Java's
`BigInteger.bitLength` (`jlvm.md` §2): for `n < 0` it is the bit length of `-n - 1`, so `2^33219 - 1` and `-2^33219` are
33219 bits wide and `2^33219` and `-2^33219 - 1` are 33220. 33219 is the widest bit length whose every integer has at
most 10000 digits (`2^33219 < 10^10000 < 2^33220`), the JSON digit bound (§3): so every integer renders as JSON and
reads back. `8e9999` is an integer and `9e9999` (33220 bits) is not; `10^10000` is not. Every JLVM number (4096 bits)
is far inside the width.

The width bounds work. A rational is valid only in lowest terms, and checking that takes a gcd, superlinear in its
operands: with the bound, decoding a rational costs at most one gcd of operands at most 33219 bits wide, and a rational
that wide takes over 8 KiB to encode, so decoding stays linear in its input; without it a rational of n bytes would cost
O(n²). And without it an integer could be as wide as its encoding allows, and everything that reads one (rendering it,
converting it to a decimal, arithmetic, typed decoding) would do work its producer chose.

The bound is a property of the value model, not only of decoding: **no canonical value holds an integer, or a rational
part, wider than 33219 bits**, so every value that can be built encodes to bytes every decoder accepts, and a value
committed or stored can always be read back. Every producer refuses a wider one, with kind `IntegerTooWide` or
`RationalTooWide` and normative field `limit` = 33219 (`conformance.md` §3). A number is checked after it is reduced
(`2^33220/6` is `2^33219/3`, still too wide; `2^33220/2^33219` is the integer 2; `2^33220/2` is the integer `2^33219`,
too wide):

| Producer | Refusal |
|---|---|
| CBOR decoding (§2) | `IntegerTooWide` for a tag 2 or 3 bignum, `RationalTooWide` for a rational's part, each from its length before it is built and before any gcd |
| building an integer (Scala `CanonicalValue.int` and `Canonical[BigInt]`, Rust `Value::integer` and `Int::new`, TypeScript `Value.int` and `IntValue.of`) | `IntegerTooWide` (Rust `IntegerTooWide`) |
| building a number from a numerator and denominator (Scala `CanonicalValue.number` and `Canonical[Ratio]`, Rust `Value::number`, TypeScript `Value.number`) | `IntegerTooWide` or `RationalTooWide` (Rust `NumberError`, beside `DivisionByZero`) |
| building a rational exactly as given (Rust `Rational::new`, TypeScript `RationalValue.of`) | none: no rational (`None`, `undefined`), as for one not in lowest terms |
| JSON (§3) | `IntegerTooWide` or `RationalTooWide`, once the number is read: within the digit and scale bounds an integer reaches about `10^20000` (`9…9e10000`) and a denominator `10^10000` (`0.0…01` at scale 10000) |
| typed data (codecs for an integer range) | the range first (`TypeMismatch`), then `IntegerTooWide` for a range wider than the bound |
| JLVM arithmetic (`jlvm.md` §2) | never reached: every number an operation reads or produces is within 4096 bits, or it is a `Limit` error |

Integers that fit a primitive type are built without a check, since every one fits (Scala `CInt(Long)`, Rust
`Value::int` and `From` for every primitive integer up to 128 bits). Each SDK's integer and rational types have no
other constructor, so no wider number can be made without one of these refusing it, and in Scala and Rust the compiler
rejects an unchecked integer.

TypeScript's types are checked only at compile time, so its SDK also checks at run time what a caller passes past
them (from JavaScript, or a cast), and refuses an argument of the wrong type with `TypeMismatch`, never a throw or a
value read as another type. Each argument is checked in O(1) before it is read:

- the constructors: `Value.int` and `IntValue.of`, `Value.bool` and `BoolValue.of`, `Value.bytes` and
  `BytesValue.of`, `Value.text` and `TextValue.of`, `Value.number` and `RationalValue.number`, and
  `RationalValue.decimal`, whose scale must be an integer. `Value.array` and `Value.map` check each item or entry in
  the one pass that reads it;
- updating a map: `MapValue.set` (the map it is called on too: one built by calling the constructor is none);
- decoding and parsing: `cbor.decode`, `codec.fromCbor`, `codec.fromJson`, `json.parse` (and its scale bound), and
  each codec's `decode`, `decodeWithin`, `fields` and `selectAlternative`;
- encoding, rendering and committing: `cbor.encode`, `cbor.encodeWithin`, `cbor.encodedLengthWithin`, each codec's
  `encode` and `codec.toCbor` (a hand-made codec that gives what is not a value is refused by its place),
  `json.renderWithin` and `json.renderInto` (its sink too), `valueCommitment`, `valueCommitmentWithin` and
  `hashCommitment` (its algorithm and prefix too);
- helpers: `json.decimal`, `cbor.magnitudeBytes`, `bitLength` and `utf8Length`;
- the hash API (§4): `digest`, `hashParts`, `startHash` and its hash's `update`, `outputSize`, `blockSize`,
  `expansionLimit`, `parseHashAlgorithm`, `digestFromBytes`, `digestFromHex`, `expandMessageXmd` (its output length
  too: a non-number is a `TypeMismatch`, a number out of range `outputLength`), `DomainTag.of`, `TaggedHash.of` and its
  `start`, `hash`, `content` and `contentWithin`, `taggedHash`, `contentHash`, `toHex` and `fromHex`. An algorithm that is not
  a string is a `TypeMismatch`; a string naming none is `UnknownAlgorithm`, as in every SDK.

Where a result has no room for a refusal, the answer is still defined and reads nothing of the argument: `equals` is
false when either side is not a value, `MapValue.get` and `MapValue.has` find nothing for a key that is not text and
`MapValue.delete` gives back the map as it is, `decodeUtf8` gives `undefined` for what is not bytes, and the
diagnostics `inspect`, `describeFailure` and `Preview.of` give fixed placeholders (`<not a canonical value>`,
`<not a decode failure>`, and a preview with the head `<not text>` and a length of 0).

The TypeScript proofs and signing packages (`@kd5ujc/dilf4s-proofs`, `@kd5ujc/dilf4s-signing`) hold every exported
function and method to the same rule: each argument is checked once, in O(1) (an array once per item, read by index),
and one of the wrong type is a `TypeMismatch` in the function's result, beside the function's own error family. A
verification never answers for such an argument: a message that is not bytes is refused, never read as empty, and a
claimed value that is not a canonical value (an object shaped like the null value included) is never a claim of
absence. A key, signature, proof, profile, mode or index must be one the package made (a private brand, stamped only
by a constructor given the package's token, so one built by calling a constructor from JavaScript fails the check)
and, for keys and signatures, of the scheme at hand. Such a built instance keeps none of its arguments (every field
is a fixed default, so it never reports a caller's algorithm or scheme), and each of its methods with room for a
refusal refuses it. A plain object a caller passes (a Merkle or versioned head, a
proof, delta, chunk or snapshot) has each field read once into a copy the package owns. The query of a listing check
(a prefix, or a range's bounds; for a versioned trie, the version asked about or a range's versions, encoded once)
is copied before the claim or the proof is read, so their getters cannot change what is asked. Where a result has no room for a refusal, `equals` is false for anything not of its class. Every caller byte argument is read as
"Caller bytes" below states.

A revoked Proxy (or a Proxy whose target is one, or an object whose prototypes reach one, which a read of a property
the object lacks would meet, or an object with more than 4096 prototypes, `Object.prototype` not counted, whose links past that the guard does not ask:
a chain far past any a program builds by design, and endless when a Proxy's trap makes it so) is refused like any other argument of the wrong type, as a
`TypeMismatch`, in all three packages: every array and object reader first asks `Array.isArray` through core's one
guard, whose catch sees only the engine's refusal of such an object (the call runs no caller code), and an array
reader asks its prototypes too, so an array whose prototypes reach one is refused even when it is empty and no read
would meet it (`isReadableArray`), and a function a
caller passes (an iterator's methods, a version key's, a source of randomness) is checked the same way each time it is
called, since caller code may revoke it meanwhile. For the same reason every read of a caller's object or array after
its first goes through the guard too (a getter or trap an earlier read ran may have revoked it), and what such a read
gives is refused, never kept or taken for an absent field. The guard (`guard.ts`) asks `Array.isArray` and
`ArrayBuffer`'s own brand check through core's one catch, `attempt` (`foreign.ts`), each running no caller code and so
seeing only the engine's refusal, which is the question's answer; `attempt` is the SDK's only catch, and holds nothing
else but the noble calls that refuse only by throwing and the host's randomness. Refusals and boolean verdicts are
frozen results, shared but for a refusal keeping what a foreign call threw (core's `thrownCause`), which is made for
its call.

**Caller bytes.** Every caller byte argument of a public function in core's hash API, proofs and signing passes once
through core's one boundary (`ownCopy` and its forms, in `lang/ts/packages/core/src/bytes.ts`). It is measured by its internal length
through one fixed-length view (never its own `length`, so a subclass is not believed) against its bound: a fixed
field's width, a key's bound, or none for a message or data to hash. Past the bound nothing is copied, and the boundary
refuses nothing: the length flows on to the check that refused such bytes before (a digest's size, a key's mode, a
leaf's weight), at the stage the specs and `refusals_v3.json` pin, so an oversized argument is refused exactly where a
shorter wrong-sized one is. It flows as an `Oversized` value, a type of its own that the compiler keeps apart from
bytes: nothing hashes, compares, encodes or returns one, and only a size check narrows a measured value to bytes. The
boundary refuses only what is not bytes, as a `TypeMismatch`. Within the bound, every input
is snapshotted once: one copy of that view, which only the SDK holds. No implementation may read a caller's mutable
buffer twice. A caller's memory can change at any moment while the SDK runs, whatever it is: another thread writes a
`SharedArrayBuffer`, the host's asynchronous I/O (Node's `crypto.randomFill`, `fs.read`, a stream) writes even this
realm's own unshared `ArrayBuffer` from another thread while JavaScript runs, and caller code the SDK calls (a getter,
a replaced host generator, which a blinded multiplication may ask) can write it too. So past the boundary internals
read only the snapshot, never the caller's object again, and no byte read twice (a signer's nonce and challenge, a
try-and-increment hash's tries, a verifier's decoding and hashing of a key, a decoder's check and its decoding, a trie
walk's branch bit and segment) can differ between the reads: two messages under one nonce would give a signing key
away, and a verdict would be on no single input. The one exception is a reader that reads each byte once, in one pass,
and runs no caller code meanwhile: it reads the caller's memory in place when that memory is stable (this realm's own
`ArrayBuffer`, unshared and not resizable by the engine's brand checks, never by a prototype, so its length cannot
change), and otherwise one copy, so a write meanwhile changes what that one pass reads, never two reads apart. Bytes
rendered as hexadecimal are read so. Data to hash, which has no bound, is read so into private pieces of at most 64 KiB,
and only those pieces reach the hash function: a hash function may read its input more than once (BLAKE2b reads a
block's words again in each round of its compression). The hash function's methods can be a caller's (noble's
prototypes are reachable and writable), so caller code may run before the first piece (while a prefix, such as a tagged
hash's tag, is hashed) and between two pieces: the data's length is taken with the data, before anything is hashed,
and read again from its internal slot before each piece, so data detached meanwhile is refused as a `TypeMismatch` of
its argument, never read past its end or hashed short or as empty (a `Hashing` keeps what it had absorbed before it).
A piece that code detaches is replaced, never written to again. An update that code makes on a `Hashing` while one of
its updates runs has its data copied then (one snapshot) and queued; each queued snapshot is absorbed whole, once, in
the order made, right after that update, whether that one is absorbed or refused. When code throws out of the hash,
its exception propagates as thrown and what is still queued stays queued, absorbed first by the stream's next update
or digest: none is lost, absorbed twice, or interleaved with another's pieces. A test scans the sources of every package, and fails on a planted violation: no
public-facing code reads caller bytes around the boundary, and each in-place reader is on an allowlist, by file, with
what reads it once.

<a id="caller-code"></a>**Caller code.** An exception raised by the caller's own code propagates unchanged, in all three packages: a getter,
a Proxy's trap, a Proxy whose handler is itself revoked or otherwise unusable (the engine throws while running the
caller's handler), an iterator's methods, a version key's functions, a source of randomness. So does the engine's own
`TypeError` when a trap revokes the Proxy's target and then returns: the engine checks the trap's answer against the
target within the same operation (a read, a listing of keys), so the throw is that trap's doing and comes before
anything the SDK could ask. The SDK does not catch
it, so no verdict or value comes back, and an iterator the SDK opened is closed first, as leaving `for...of` early
closes it. What the SDK guarantees is about the data a caller passes: however it is shaped, it never makes the SDK
throw an error of its own, hang, do unbounded work, read caller data twice where the two reads can disagree, or give a
wrong verdict or value. A revoked Proxy is data of the wrong shape (the engine refuses it at the first check, before
any caller code runs), so it is refused as a `TypeMismatch`, as above.

**Immutable models.** The TypeScript models generated from `shared/schemas` (`lang/ts/packages/core/src/generated`) and every codec
core's combinators build (`codec.ts`: `leaf`, `record`, `required`, `optional`, `alternative`, `union`, `vector`,
`textMap`, `defer`, `intEnum`, the literals and the rest) are immutable at run time, as their `readonly` types say. Each
combinator copies the arrays and objects it is given (field lists, alternatives, key names, texts, enumeration cases),
reading each once, into the plan the encoder and decoder walk, which core holds alone and no caller can reach, and
freezes the codec and its `shape` (a second copy of the plan, frozen throughout) before returning it; schema arguments
of the wrong type (a literal, pattern, name, bound or function that is not of its type) make a codec that refuses every
value, both ways, and a part that is not a codec is refused where it is used, never called. Core's classes (the value
classes, `Preview`, `DomainTag`, `TaggedHash` and its internal ones), their prototypes and its exported objects
(`Value`) are frozen too, so no caller can replace a factory or accessor a codec relies on, as is every refusal core
gives more than one caller (a shared `TypeMismatch`, `IntegerTooWide` or `DepthExceeded`), so no caller can change
another's. A generated module exports only such codecs and number or `bigint` constants, so every value it exports is
frozen once the module has loaded, before any importing code runs: no caller, before or after importing them, can change
what a codec accepts or produces for every other caller. Freezing is done once, when a codec is built; encoding and
decoding do no work for it. A deferred reference calls its function once, when first followed, and keeps what it gives
for good (each generated one reads an exported constant, which no importer can reassign). What a combinator is given as
code stays the caller's own (a hand-made leaf's functions, a codec made otherwise, called through its methods), checked
each time it is called as every caller function is above: one revoked since is refused, never called. What such code
gives is checked as a `Result` before anything of it is read, in O(1): an object (not a revoked Proxy) whose `ok`, read
once, is `true` or `false`, then its `value` or `error`, read once (an encode refusal must be a canonical error, its
`TypeMismatch` holding a schema reason, or `TooLarge` with a limit from 0 to the encoding ceiling, the budget's
refusal passed on, and a decode refusal a decode failure, its `reason` a decode reason and its
`path` an array of path segments, read by index). Anything else (`undefined`, a number, `{ ok: "yes" }`) is a `TypeMismatch` when encoding, and a decode failure
when decoding, never a throw; `toCbor`, `fromCbor`, `fromJson` and `decodeWithin` check a hand-made codec they are
given in the same way. A codec built from core's combinators alone, as every generated one is, does none of these
checks. The realm's built-ins
(`Array.prototype` and the like) are outside this guarantee, as for any JavaScript library, and so are the SDK's
dependencies (noble's curves and hashes, which signing and proofs call), whose objects are as mutable as the
built-ins. A test walks the exports of every core module and generated model (no test hook is a mutable export), and
fails on any object or class it reaches that is not frozen.
Scala's and Rust's models are immutable values by construction, so this is the TypeScript SDK's alone and has no
conformance vector.

The signing and proofs packages are held to the same rule. Every class in them (keys, signatures, secrets, messages,
VRF proofs and outputs, KES schemes and keys, extended keys, indices, word lists and mnemonics; Merkle profiles and
proofs, trie hashings, modes, segments, proofs and verified proofs, Poseidon elements and proofs, state keys,
namespaces, versioned tries, verified states, snapshot readers and replicas, and their internal ones), its prototype
and every instance a caller is given are frozen, as are the objects they export or share: the schemes, VRF suites and
their profiles, derivations, version keys, literal tags, the BIP-39 word list, the Poseidon tables and every
refusal or verdict they give more than one caller. Freezing is shallow, so what an instance keeps (a replica's tries and
their nodes, a snapshot reader's accepted chunks and trusted head) is held in runtime-private (`#`) fields, never
TypeScript `private` ones, which JavaScript reads as any other property, and what it hands out (a replica's head and
history, a reader's trusted head and finished snapshot) is a copy. A byte version (`VersionKey.bytes`) is copied as it
is read in, from its internal slots, as roots are (one longer than its key's width is kept as that length alone, never
copied, and refused by it), and again as it is handed out; a caller's own version key's versions are the caller's own
values, which the key checks as it encodes them. The SDK's guarantees hold through each package's `exports` map alone
(`.`, and core's `./internal`, which is for the sibling packages alone): importing a package's file by its path or
`file:` URL, outside that map, is caller code ([Caller code](#caller-code)) and outside the SDK's guarantee, and the
hardening that follows only limits what such code can reach. Every export of a shipped module, entry point or not, is reachable by
a caller importing the file by its URL, so none gives out an instance's own memory: proofs' constructor tokens are
each module's own, and signing's key, signature and secret readers give copies. Signing's keys are built by each
scheme's module, through a token and factories its keys module exports; they copy what they are given, so a key built
from outside that way holds no caller memory, but it has not passed its scheme's decoding. The trie's table of unchecked operations, which the replica and the
versioned trie call, is filled as `trie.ts` loads, then defined whole on the table its other modules import and frozen:
a slot code loaded earlier put there is replaced, or, if it cannot be, the package does not load, so none of its code
runs with one. Bytes cannot be frozen, so no module exports a typed array that holds any: the versioned trie's slots
(`VERSION_SLOT`, `STATE_SLOT`, `HISTORY_SLOT`) are the one byte of each key, as numbers, as Rust's are `u8`s. A test in
each package walks the exports of every module, entry point or not, and an instance of each class, and fails on any
object or class it reaches that is not frozen; another tries every write on a key class's and a proof class's
prototype, and on the tables, in strict and in sloppy code, and checks that no verdict changes.

Caller bytes are read through the typed array's internal slots, so a subclass that overrides `length`, its accessors
or its iterator is not believed. `cbor.decode` copies its input once before it decodes anything, whatever memory holds
it (the decoder reads some bytes twice: a map key's, decoded as text and compared with the next key's), and each
decoded byte string is copied once into its value, which holds no view of the input. Scala's and Rust's types rule these arguments out, so this refusal is the
TypeScript SDK's alone and has no conformance vector.

For other-language implementers, here is the same model in CDDL (RFC 8610). This block is **informative**: it is not
in `shared/schemas`, because tags and recursion are outside the code generator's profile. The prose above, and the
deterministic encoding rules in §2, are normative.

```text
canonical-value = null / bool / int / rational / tstr / bstr
                / [* canonical-value]
                / { * tstr => canonical-value }        ; unique keys, no null values
rational = #6.30([numerator: int, denominator: uint])  ; denominator >= 2, gcd(|n|, d) = 1,
                                                       ; bitLength of each <= 33219 (MaxRationalBits)
                                                       ; every int: bitLength <= 33219 (MaxIntegerBits)
```

## 2. Encoding: deterministic CBOR profile

Values encode with RFC 8949 CBOR under the following rules. Any other encoding of the same value is **invalid**, and decoders MUST reject it.

| Kind | Encoding |
|---|---|
| null | `0xf6` |
| false / true | `0xf4` / `0xf5` |
| integer `0 ≤ n < 2^64` | major type 0, argument `n` |
| integer `-2^64 ≤ n < 0` | major type 1, argument `-1 - n` |
| integer `n ≥ 2^64` | tag 2 followed by a byte string holding the big-endian magnitude of `n` with no leading zero bytes |
| integer `n < -2^64` | tag 3 followed by a byte string holding the big-endian `-1 - n` with no leading zero bytes |
| rational `n/d` | tag 30 followed by a 2-element array `[n, d]`, each encoded as an integer |
| text | major type 3, then the UTF-8 bytes (well-formed, shortest form, no surrogates) |
| bytes | major type 2 |
| array | major type 4, definite length |
| map | major type 5, definite length, keys in **ascending bytewise lexicographic order of their encoded form** (RFC 8949 §4.2.1); no duplicate keys |

Further rules:
- **Arguments** (lengths, integers, tag numbers) use the shortest form: values `< 24` are immediate, then 1, 2, 4 and 8 bytes for `< 2^8`, `< 2^16`, `< 2^32` and `< 2^64`.
- **Not allowed:** indefinite-length items, floats (major type 7 additional information 25/26/27), simple values other than false/true/null, and tags other than 2, 3 and 30.
- **Tags 2 and 3** are only valid when the value is outside the major type 0/1 range.
- **Decoders** MUST reject trailing bytes after the top-level item and MUST enforce a maximum nesting depth. The default limit is 256 and counts arrays and maps, empty ones included: a scalar has depth 0, and an array or map has depth one more than its deepest element (1 when empty).
- **Bignums** (tags 2 and 3) are checked in this order, and the first failure is the refusal: the item the tag wraps
  has a well-formed head (its own refusal, step 1 of the refusal order below: `UnexpectedEnd` when truncated,
  `Unsupported` for a float or a simple value with a one-byte argument, a reserved value or an indefinite length), of a byte
  string (`NonCanonical`), present in full (`UnexpectedEnd`), with no leading zero byte and longer than 8 bytes
  (`NonCanonical`, reasons `bignumLeadingZero` and `bignumInRange`; an empty byte string is a leading zero, refused
  before its length, so `c240` is `bignumLeadingZero`), and at most `MaxIntegerBits` wide (`IntegerTooWide`, §1). The
  width is read from the length alone, before the integer is built: Java's `bitLength` of `m` and of `-1 - m` are both
  `m`'s, so either tag's width is `8 (len - 1)` plus the bit length of the first byte, and a bignum of 4153 bytes is
  within the bound exactly when its first byte is below `0x08`. A rational's part is checked the same way, against
  `MaxRationalBits` (`RationalTooWide`).
- **Rationals** are checked in this order, and the first failure is the refusal: the item tag 30 wraps has a
  well-formed head (its own refusal, as for a bignum) and is a 2-element array (`NonCanonical`); the numerator is a canonical integer (`NonCanonical`) at most `MaxRationalBits` wide
  (`RationalTooWide`, §1); the same for the denominator; the denominator is at least 2
  (`NonCanonical`); and last, `gcd(|n|, d) = 1` (`NonCanonical`). A part's width is checked as soon as it is read, from
  its length before it is built, so a part too wide is refused before the next is read and before any gcd, and a
  decoder runs at most one gcd per rational.
- **Refusal order.** A decoder reads the encoding once, item by item in encoding order (a container's items before
  what follows it), and the refusal is the first fault it meets; the kinds are `CanonicalError`'s
  (`docs/specs/conformance.md` §1). For each item, in order:
  1. its head: the initial byte present (`UnexpectedEnd`); major type 7 with additional information 24 to 31 (a float,
     or a simple value with a one-byte argument) `Unsupported`; additional information 24 to 27 with its argument
     bytes present (`UnexpectedEnd`) and in shortest form (`NonCanonical`); 28 to 30 (reserved) and 31 (indefinite
     length) `Unsupported`;
  2. by its major type: a simple value other than false, true and null `Unsupported`; a byte or text string present in
     full (`UnexpectedEnd`), and text well-formed UTF-8 (`InvalidUtf8`); an array or map whose count fits the bytes
     left at one byte per array element and two per map entry (`UnexpectedEnd`, before anything is allocated), then the depth limit
     (`DepthExceeded`, an empty array or map included); a tag other than 2, 3 and 30 `Unsupported`, and tags 2, 3 and
     30 in the bignum and rational orders above;
  3. in a map, each key once it is read whole: text (`Unsupported`), after the previous key in encoded order
     (`NonCanonical`); then each value once it is read whole: not null (`NonCanonical`).

  After the top-level item, any byte left is `TrailingBytes`. `canonical_encoding_v3.json`'s `cborRejections` pin
  each kind and each pair of faults that an order could otherwise answer differently.
- **Encoding within a limit.** `encodeWithin(v, maxBytes)` is the encoding when it is at most `maxBytes` bytes long,
  and otherwise refuses with `TooLarge` and the limit as applied (`conformance.md` §3, §4): a negative limit is 0, and
  a limit past the encoding ceiling is the ceiling. Nothing past the limit is written first. No encoding is shorter
  than its value's weight (`jlvm.md` §2), so a weight over the limit is refused at once, in O(1); otherwise the work is
  O(min(weight, limit)). `encodedLengthWithin` measures the same length, with the same refusal, without encoding.
- **The encoding ceiling.** No encoding is longer than 2^31 - 9 bytes (`MaxEncodedBytes`,
  `limits.canonical-max-encoded-bytes`; the JVM's largest array, `Int.MaxValue - 8`), in every SDK: `encode` is
  `encodeWithin` at it, and so is every form without a caller's limit (the content hash, §4; a value commitment,
  `merkle.md` §2; a statement's digests, `zk-jlvm.md`), which refuses past it as `TooLarge` with the ceiling as its
  limit, never a digest. `canonical_encoding_v3.json`'s `limits` pin an encoding at its length and one byte under it,
  refused from the weight and refused as measured; a limit past the ceiling (2^40), applied as it; and a value past it,
  built with shared parts (2^31 nulls), refused at the ceiling from its weight, as `encode` refuses it.
- **A typed encoder's weight budget.** A model's typed encoder (the generated codecs and the codecs they are built from)
  charges each node its value keeps against a weight budget as the node is built, before it is allocated, and refuses a
  value heavier than the budget with `TooLarge` and the limit as applied (the budget, at most the encoding ceiling),
  before more than the budget is built: a model that shares its parts (a caller's `any` value held many times, an array
  of a zero-sized element) costs no more than its budget. The weight charged is the value's weight (`jlvm.md` §2), so
  whether a model fits depends on its value alone. The default budget is 2^24 (`limits.max-proof-weight`) in every SDK,
  the budget of Go's zero `Encoding` and of each SDK's encoder without a budget; a caller gives another to Go's
  `EncodingWithin`, Rust's `Codec::encode_within` and `Model::to_value_within`, TypeScript's `encodeWithin` and Scala's
  `Codec.encodeWithin` (Java's entry points, which bind Scala's encoders, take the default or their family's limit), and
  the default as `DEFAULT_ENCODING_WEIGHT` (`DefaultEncodingWeight`, Scala's `Codec.DefaultEncodingWeight`). A budget of
  0 is 0 in every SDK, never the default: every value weighs at least 1, so none fits it. A budget past the encoding
  ceiling is applied as the ceiling, as no value is heavier than its encoding is long, so none heavier encodes (a value
  whose weight saturates is refused under every budget), and TypeScript's and Scala's negative budget is 0. A model's
  CBOR within a byte limit (`ToCBORWithin`, `to_cbor_within`, `toCborWithin`) is encoded within a weight budget of the
  limit, as no encoding is shorter than its weight, a limit of 0 refused first. The charges, in order: an array's own
  node, then its length against the budget left (each element weighs at least 1), and then, past the ceiling's reach
  (its head and a byte for each element longer than the ceiling), `TooLarge` with the ceiling as its limit, before any
  element is built; then each element as it is built, a null by its array (a null at the root, which has no container,
  by the root); a text by its length before its content is checked (its UTF-8, size and pattern), once; a byte string
  after its size bound, before it is copied; a map's own node as it opens, then its count, and each key once its value
  is built, the values in the order below (Scala and TypeScript scan every key for its UTF-8 length before the first
  value, so a map key, unlike any other text, is scanned before it is charged); a record's own node and the keys it
  keeps once its fields are built. The null members a map or record drops are charged with their keys apart, against an
  allowance of the budget or the default, whichever is larger, and refused past it as `TooLarge` with the allowance as
  its limit.
- **A typed encoder's text-keyed map** (CDDL `{ * text => T }`) takes its values one at a time in the canonical order of
  their encoded keys, the order the encoding writes them in and every decoder reads them in: the shorter UTF-8 first,
  then code-point order. It does so whatever order the caller's map keeps or gives them in (Rust's `BTreeMap` keeps
  code-point order, Scala's map UTF-16 order, and a TypeScript `Map` its insertion order). Its own node is charged as it
  opens, and then its count, before any key is measured, ordered or read past that count: a map of more entries than
  ⌊b/2⌋ + ⌊a/2⌋ is `TooLarge` with the budget as its limit, for the budget b left (the budget as applied, less the
  weight kept) and the allowance a left (the budget as applied or the default, whichever is larger, less the weight
  dropped). Each entry weighs at least 2, a kept one against the budget (its value and its key) and a dropped one
  against the allowance (its key and its null), so the count refuses no map that fits, and a map past it would be
  refused at one of its entries: the count changes which refusal, never whether. An earlier map's dropped keys can leave
  the allowance small, so the count can be small too. Then each value is built and its key charged, or the value dropped
  as a null with its key, before the next value is taken. The refusal is the first in that order. Of two values outside
  their schema, the one under the shorter key is refused, and of two keys of one UTF-8 length, the first in code-point
  order. When one value is outside its schema and the budget is passed at another value or key, whichever comes first is
  the refusal. No value after the refusal is built.

  Each key's UTF-8 length is measured before the first value, and the order costs no weight. Where a map does not keep
  this order, taking it costs at most O(n log n) comparisons of n keys before the first value, never more, and the count
  bounds n by the budget and allowance left. Go, Rust and Scala know a map's count before they read it, so theirs is
  checked in O(1). A UTF-16 string (Scala, Java, TypeScript) can hold an unpaired surrogate, and its key is ordered as
  if the surrogate were its own code point of three bytes (WTF-8). The map is still `UnpairedSurrogate` (§1) once its
  values are built, at its close, so a value that comes before the close in this order is refused first. A Go string can
  hold ill-formed UTF-8, ordered by its bytes, and its key is `InvalidUtf8` once its value is built and the key charged,
  in this order.

  A TypeScript map is a caller's iterable, which has no count until it is read. It is read whole, as `for...of` reads
  it, before its first value is built, and its count checked as it is read: the entry past the count is refused,
  `TooLarge` with the budget, before its key and value are read (its iterator result's `value` is read, as `for...of`
  reads it), and the iterator is closed, so an iterable that never ends is refused, not read forever. An entry before it
  that is not a pair of a text key and a value is refused first (`TypeMismatch`), and the iterator closed as `for...of`
  closes it, so every map whose entries are pairs of text keys and values gets every SDK's refusal. A key given twice is
  `DuplicateKey` at the close. At the close, the first repeated key or unpaired surrogate in this order is the refusal.

  `canonical_encoding_v3.json`'s `typedMaps` pin the order and the count. Their `entries` are each SDK's text map of
  integers in 0..0, the caller's entries given in either order, with two refused values, a refused value and the budget
  passed at another value or key, either way round, one UTF-8 length, UTF-8 length against UTF-16 length, and code-point
  order against UTF-16 order. Their `maps` are each SDK's text map of text maps of `any` whose values are null, where an
  earlier map's dropped key of 2^24 − 12 bytes leaves a later map a count of 12 within a budget of 20: 13 entries are
  refused by their count, 12 at the allowance, and 2 spend the allowance exactly.

## 3. JSON mapping

JSON is the human-facing and API format. It converts to the data model as follows.

**Numbers** are read **exactly from their source text** as a terminating decimal and converted to an integer or a rational. For example, `0.1` becomes 1/10, `1.0` becomes the integer 1, `-0` becomes the integer 0, and `9007199254740993` stays exact.
- Implementations MUST NOT route numbers through IEEE-754 doubles.
- A decimal whose effective scale `|fraction digits - exponent|` exceeds 10000 is rejected, to bound memory.
- A number's significand (its integer and fraction digits together, leading zeros aside) and its exponent (leading
  zeros aside) each have at most 10000 digits; a longer one is rejected. Decimal conversion costs more than linear time
  in the digits, so both are counted on the source text before any conversion. The bound equals the scale bound, so
  every decimal of an accepted scale has a form within it (`0.` then 10000 zeros then `2e1` is 2/10^10000).
- A number past the data model's width is refused once it is read (`IntegerTooWide`, `RationalTooWide`, §1), after
  the digit and scale bounds, which bound the work but not the value: `9e9999` and 10000 nines are too wide an
  integer, and `0.` then 9999 zeros then `1` (1/10^10000) too wide a denominator, while `0.` then 9999 zeros then `2`
  (1/(2^9999 5^10000)) is within it; `1e10001` is past the scale bound (`InvalidNumber`).
- **The exponent budget.** An exponent lets a short text stand for a long value: `8e9999` is six characters and a
  10,000-digit integer. A text's numbers together may spend at most 2^24 (`canonical-max-json-exponents`) on their
  exponents. Each number costs its exponent's magnitude, at most 10,001 (one past the scale bound), so `8e9999` and
  `1e-9999` cost 9,999 each and `1.5` costs nothing. The number whose cost takes the total past the budget is refused
  (`InvalidNumber`, bound `Exponents`), before it is converted. Digits written out cost nothing here, whatever the
  text's length: the budget bounds what exponents add, not the text.

**Strings** become text. A string containing unpaired surrogates is rejected.

**Objects** become maps, with null-valued members dropped. Duplicate member names are rejected.

**Arrays** become arrays, and `null`, `true` and `false` map to themselves. The data model's bytes kind has no JSON form, so it only arises from typed data.

**Text, not bytes.** The parser reads text. Whitespace is RFC 8259's four characters only: space, tab, line feed and
carriage return. Anything else between tokens is a syntax error (`JsonSyntax`): a byte-order mark U+FEFF (at the
start too: an SDK that turns bytes into text for the parser must keep a leading U+FEFF, as `TextDecoder` by default
does not), the other Unicode spaces such as U+00A0, and the controls U+000B and U+000C.

**Refusal order.** The parser reads the text once, left to right, and the refusal is the first fault it meets, with
one exception, a member name's surrogates (the last item):

1. syntax (`JsonSyntax`): a character that cannot start or continue a value where it stands, an unterminated string,
   an unescaped U+0000 to U+001F in a string, an unknown or truncated escape, or anything after the top-level value;
2. depth (`DepthExceeded`): a `[` or `{` opened while 256 containers are open, empty or not, is refused at its bracket,
   before anything after it is read (`[` × 256 then `{}` is refused, `[` × 255 then `{}` accepted), as the CBOR
   decoder counts depth (§2);
3. a number, once its text `-? digits (. digits)? ([eE] [+-]? digits)?` is read: malformed (`01`, `1.`, `-`:
   `InvalidNumber`), then its significand's digits, its exponent's digits and its scale (each `InvalidNumber`), then
   the exponent budget (`InvalidNumber`), then its value's width (`IntegerTooWide`, `RationalTooWide`). The budget
   counts the numbers before it in reading order, so a fault after the number that passes it is never reached;
4. a string value's unpaired surrogate (`UnpairedSurrogate`), at its closing quote;
5. a member name repeated in its object (`DuplicateKey`), as soon as the repeat is read, before its `:`. Names are
   compared as the text their escapes decode to, unpaired surrogates included (`"a"` repeats `"a"`);
6. a member name's unpaired surrogate (`UnpairedSurrogate`), only when its object closes: after every value in the
   object and every repeat of a name in it have been read. So a repeated name with an unpaired surrogate is
   `DuplicateKey`, with its preview (`docs/specs/conformance.md` §8), and an object closes before what follows it is
   read: `{"a":{"\udc00":1},"a":2}` is `UnpairedSurrogate`.

So `{"\ud800":1,"\ud800":2}` is `DuplicateKey`, `{"\udc00":01}` `InvalidNumber`, `{"\udc00":1` `JsonSyntax`, and
`{"\udc00":` then 300 nested arrays `DepthExceeded`. `canonical_encoding_v3.json` pins each of them, and each pair of
faults that an order could otherwise answer differently.

Converting back to JSON (for display only) works as follows:
- Output is compact (no whitespace), and object members are written in ascending Unicode code-point order of their names.
- Integers are written as exact decimal digits, always: every integer has at most 10000 digits (§1), so it reads back.
- A rational is written as an exact decimal when it terminates. Otherwise it can't be written as JSON and conversion fails.
- A rational is written only when its decimal is within the bounds above (at most 10000 significant digits, and a scale
  of at most 10000), so that every rendering reads back; otherwise conversion fails. `1/2^10001` (scale 10001) and
  `(2^33219 - 1)/2` (10001 significant digits) can't be written. Writing and reading back never fails, and neither does
  reading and writing back: every number JSON reads is within the width (§1), and a decimal read within the digit and
  scale bounds is written within them.
- A rational's scale is found from its denominator's factors before any digit is produced: the twos are its low zero
  bits, and the power of five is estimated from the bit length and checked by exponentiation, at most four big-number
  divisions and exponentiations whatever the denominator, never one division per factor. A scale past the bound
  (`1/2^33218`, `1/5^14306`) is refused then.
- Bytes can't be written as JSON, and conversion fails.
- **Rendering within a limit.** `renderWithin(v, maxBytes)` is the rendering when it is at most `maxBytes` UTF-8 bytes
  long. It writes once, in order, and refuses at the first fault it meets: a part that would pass the limit is
  `TooLarge` with the limit as applied (a negative limit is 0, and a limit past the rendering ceiling is the ceiling),
  and what JSON cannot write is its `CanonicalError` kind (`NotJsonRepresentable`), so `[1, h'01']` is `TooLarge`
  within 4 bytes and `NotJsonRepresentable` within 5. A rendering is never shorter than its value's weight, so a part
  whose weight is over what is left is refused at once.
- **The rendering ceiling.** No rendering is longer than 2^29 - 24 UTF-8 bytes (`MaxRenderBytes`,
  `limits.canonical-max-render-bytes`), in every SDK: V8's longest string is 2^29 - 24 UTF-16 units, and a rendering
  has no more units than UTF-8 bytes. A `render` without a caller's limit is `renderWithin` at it.
  `canonical_encoding_v3.json`'s `limits` pin a rendering at its length and one byte under it, an escaped text, both
  orders of the first fault, a limit past the ceiling applied as it, and a value past it refused at the ceiling.

## 4. Tagged hashing

```
taggedHash_H(tag, msg) = H( H(utf8(tag)) || H(utf8(tag)) || msg )
contentHash_H(tag, value) = taggedHash_H(tag, encode(value))
```

- `H` is the hash function in use: SHA-256 by default; SHA-512, SHA3-256, SHA3-512, Keccak-256, BLAKE2b-256 and
  BLAKE2b-512 are also defined. Keccak-256 is the pre-standard Keccak padding (as Ethereum uses it), not SHA3-256;
  BLAKE2b-256 is BLAKE2b with a 32-byte output parameter, not a truncated BLAKE2b-512. The conformance vectors give a
  plain digest and tagged hashes for each.
- `tag` is a domain tag matching `^[a-z0-9]+(/[a-z0-9][a-z0-9._-]*)*/v[0-9]+$`, for example `dilf4s/mpt/leaf/v1`.
- `encode(value)` is streamed into the hash as it is written, never built whole, and it is bounded as a built
  encoding is: a content hash past the encoding ceiling is `TooLarge` (§2), before the hash absorbs a byte. Within a
  caller's limit (`contentWithin`), the limit is applied as an encoding's is (§2), and a refused value is never hashed,
  not even in part. `canonical_encoding_v3.json`'s `limits` (encoding `contentHash`) pin it one byte under an
  encoding's length, at it and one over, a limit past the ceiling and a value past it.

Every structure and message type has its own tag, so a digest produced in one context can never be valid in another. The tag ends with a version, so a format change takes a new tag rather than silently changing bytes.

This is the BIP-340 tagged-hash construction, extended from SHA-256 to any `H`.

**Names, digests and hex.** Each SDK takes a hash function by the name above (`SHA-256`, `BLAKE2b-256`, exactly as
written); any other name is refused as `UnknownAlgorithm`. A digest of `H` is exactly `H`'s output size in bytes
(`InvalidLength` otherwise). Hex, as the vectors and the hash API read it, is ASCII digits and `a`-`f` in either case,
two per byte, nothing else (no whitespace, separators or other scripts' digits); a digest's hex may start with `0x`
(lowercase `x`). Hex is refused as `InvalidHex` at the first character that is not a hex digit, or else, for an odd
number of digits, at the text's length; the offset counts any `0x`. A digest's hex with more digits than twice the
output size is `InvalidLength`, refused reading at most one digit past that width (so a non-digit within it is
`InvalidHex` first), before the text is decoded.

**`expand_message_xmd`.** RFC 9380 §5.3.1 over any `H` above, its `s_in_bytes` the input block size (the rate of a
sponge: SHA-256 64, SHA-512 128, SHA3-256 and Keccak-256 136, SHA3-512 72, BLAKE2b 128). A DST over 255 bytes is
first reduced to `H("H2C-OVERSIZE-DST-" || DST)` (§5.3.3). It is refused as `InvalidExpansion`, before anything is
hashed, for an empty DST (`emptyDst`), then for a length outside 1 to `min(255 * output size, 65535)`
(`outputLength`).

Every refusal of this section is a kind of the generated hash family (`shared/schemas/hash-errors.cddl`,
`conformance.md` §6); the vectors pin each, with the outcome of every name, digest hex and expansion row.
