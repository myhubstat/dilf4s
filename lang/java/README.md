# dilf4s-java

A Java API over the dilf4s Scala library: one dependency, `xyz.kd5ujc:dilf4s-java`, for Java 21 and later. Every call
delegates to the Scala reference (`core`, `crypto`, `accumulators`, `jlvm`), so its bytes and its refusals are the
reference's, and the shared vectors in `shared/vectors` hold for it as they do for the Scala, Rust and TypeScript SDKs.

## Shapes

- **No exceptions.** Every fallible call returns a sealed `Result<T, E>`, `Ok` or `Err`, so a `switch` over one is
  exhaustive. The refusals are the reference's error families (`xyz.kd5ujc.dilf4s.error`), one sealed interface per
  family and one record per kind, with the kinds and fields of `shared/schemas/*-errors.cddl`. Each family's `kind()`
  is its own closed `enum Kind`, in the schema's order, so a `switch` over kinds is exhaustive too; `Kind.wire()` is
  the name the schema and the vectors write, for presentation and the wire only.
- **A null argument is a value.** Each family that a call taking a reference returns has its own `TypeMismatch`
  record (`HashError.TypeMismatch`, `MerkleError.TypeMismatch`, ...), holding the schema's `ArgumentType`
  (`SchemaReason.ArgumentType`), as every SDK names an argument not of its host type: the parameter's `HostType` (the
  schema's `host-type`, by the parameter's Java type: `byte[]` is `BYTES`, `String` `TEXT`, a `List` `ARRAY`, a `Map`
  `MAP`, `Optional` `OPTIONAL`, a type of this API its own member) and its position in the method's parameter list,
  from 0 (primitives counted, the receiver not). A call checks each argument for null in O(1), in parameter order,
  then the parts of each argument, and names the first found absent: a null list element by the element's host type
  and its index (`element`), a null component of a record or a null key or value of a map by the argument's own type.
  These calls run the reference's checks on sizes and fixed-width inputs alone (a count, a range, a width, a depth)
  between the two, so they read no element before them: `Merkle.inclusionProof`, `consistencyProof`, `verifyInclusion` and `verifyConsistency`;
  `Poseidon.hash`, `verifyInclusion`, `verifyAbsence`, `treeRoot` and `treeProof`; `VersionedTrie.verifyVersions`;
  `Bip39.wordList`
  (`docs/specs/conformance.md` section 4). `CanonicalError.TypeMismatch` holds a `SchemaReason`, named and shaped as the
  schema's `schema-reason`: the reference's typed refusal (a scale bound outside `0..Json.MAX_SCALE`, a size, a range, a
  pattern), or a null argument (`SchemaReason.ArgumentType`). A null value to render is
  `RenderError.Canonical` holding that `TypeMismatch`; `Value.number` refuses as `NumberError` (`DivisionByZero` for a
  zero denominator).
- **Records** for data, **sealed interfaces** for choices, `Optional` for absence, unmodifiable `List`s and `Map`s.
- **Arrays are copied** at the boundary in both directions: changing an array you passed or got changes nothing.
- **No Scala type** in any public signature (a test scans the API by reflection). The conversions from the reference's
  types live in `xyz.kd5ujc.dilf4s.internal`, which is not API.

`Value` (the canonical data model) is a sealed family of final classes, not records: each holds the reference's value,
so building a value, reading a part or encoding it never copies or walks it, and a value with shared parts costs what
it occupies.

## What is here

| Area | Classes |
|---|---|
| Values | `Value` (builders and accessors), `Cbor` (canonical CBOR), `Json` (the JSON mapping), `Hashing` (the seven hashes, digests, domain tags, tagged and content hashes, `expand_message_xmd`), `ValueCommitment` |
| Signing | `Ed25519` (ZIP-215, RFC 8032 strict, libsodium), `P256`, `Ristretto255`, `Icarus` (Ed25519-BIP32), `Ecrecover`, `Signing` (key pairs, SLIP-10, derivation paths), `Bip39`, `Vrf` (TAI, ELL2, draft-03), `Kes` (dilf4s sum and product, Cardano sum), `Sigma`; on `Backends`: `Secp256k1` (ECDSA, BIP-340, tagged Schnorr, BIP-32) and `Bls` (BLS12-381, aggregation, proofs of possession, EIP-2333) |
| Proofs | `Merkle` (dilf4s and RFC 6962), `Trie`, `VersionedTrie`, `Poseidon`, `Zk` (BN254 and SP1's Groth16) |
| JLVM | `Jlvm`: parse and render the surface, the canonical form and its CBOR, the program id, compile (a program, or a `Jlvm.Input`, text or canonical CBOR, read within a gas limit), the JSON surface of values; on `Backends` (`Backends.load()`): `evaluate` of a program, a compiled program or an `Input` on data or an `Input`, each charged as given (gas schedule 3), with gas and bindings, to an `Outcome` (a value or a refusal with its kind, op and cause, the gas used and the warnings) |

## The native backends

JLVM evaluation, secp256k1 and BLS12-381 run on native libraries (libsecp256k1, blst and gnark, through JNI). Those
calls take a loaded `Backends`, and are pure given it. One call loads it:

```java
Result<Backends, LoadError> backends = Backends.load();
switch (backends) {
  case Result.Ok<Backends, LoadError> ok -> Jlvm.evaluate(ok.value(), program, data, Map.of(), Jlvm.DEFAULT_GAS_LIMIT);
  case Result.Err<Backends, LoadError> err -> System.err.println("no native backends here: " + err.error());
}
```

`Backends.load()` is the one effect this API runs, and Java source is where it runs: the Scala sources hold no
`unsafe*` call. It is safe to call from anywhere, any number of times:

- **The reference's own loads.** The Scala bridge (`internal/Natives.scala`) describes `Secp256k1.load[SyncIO]`,
  `Bls12381.load[SyncIO]` (with its self-check) and `Jlvm.load[SyncIO]`, each `attempt`ed. `Backends.load` runs them,
  in that order, with `unsafeRunSync()`. `SyncIO` needs no runtime and no threads.
- **Nothing crashes the caller.** `attempt` holds a non-fatal failure (an unsupported platform, the self-check) as a
  value: `LoadError.Failed`. A native library that does not link raises a `LinkageError` (`UnsatisfiedLinkError`,
  `ExceptionInInitializerError`), which the effect runtime treats as fatal and rethrows. The one `catch` in the library,
  around that one call, turns it into `LoadError.Unlinked`. Nothing broader is caught: a `VirtualMachineError` is the
  JVM's own. Either refusal names the backend and keeps the throwable whole as its `cause()`; `message()` renders
  both, for presentation only.
- **Once per process.** The outcome, success or refusal, is kept in a lazy holder (the JVM initialises it once,
  thread-safely, on the first call), and every call returns it. A failed native class initialiser cannot be run
  again: a second attempt would throw `NoClassDefFoundError`, so a refusal is never retried.

`EffectScanTest` pins it: `unsafeRunSync` appears once in the Java sources, in `Backends.run`, and never in the Scala
ones, and the only `try`/`catch` is that one, catching `LinkageError`. Every suite that needs the backends runs on
the ones `Backends.load()` returns.

## What is not here, and why

- **Signing with fresh randomness, key generation and the sigma prover**: they draw from `SecureRandom[F]`, and the
  sigma prover has no public pure form. Sign with your own randomness where a scheme takes it (`Ristretto255.sign`,
  `Secp256k1.bip340Sign`, `Secp256k1.taggedSign`).
  **`Ristretto255.sign` should get new randomness for every signature.** Its nonce is hedged: derived from the
  randomness, the signing key and the message (`docs/specs/signing.md` §1.5), so repeating 32 bytes for two different
  messages no longer forces a repeated nonce and does not reveal the key. Fresh bytes can still mitigate some fault and
  side-channel attacks, so draw them from `SecureRandom` on each call.
- **BN254 on gnark**: `Zk` runs on the reference's pure engine (`Bn254Engine.reference`); the native one also loads
  only in an effect (`Bn254Engine.gnark[F]`). The JLVM's BN254 operations run on gnark, inside the loaded evaluator.
- **BIP-39 word lists**: the reference reads its bundled lists in `WordList.load[F]`. Pass the 2048 words to
  `Bip39.wordList`.

## Thread stacks

There is no stack caveat: nothing in the reference recurses once per nesting level or segment of its input, so how
deep an input is does not decide whether a call fits the thread's stack.

- **The JLVM's program readers.** `Jlvm.parse` reads program text on an explicit stack
  (`lang/scala/jlvm/src/main/scala/xyz/kd5ujc/jlvm/Parser.scala:81-128`), and `Jlvm.decode` and `Jlvm.fromCanonical`
  build the program bottom-up on one (`Parser.fromWire`).
- **The domain-tag grammar** (`lang/scala/core/src/main/scala/xyz/kd5ujc/core/hash/TaggedHash.scala:21-39`) is one pass
  over the tag's `/`-separated parts, not a regex, whatever the number of segments.
- **PBKDF2** (`lang/scala/crypto/src/main/scala/xyz/kd5ujc/crypto/keys/Hmac.scala:21-42`) copies each round's sum flat,
  so reading the output does not recurse, at BIP-39's 2048 rounds or Icarus's 4096.

`DeepInputTest` runs the deepest inputs first, in a JVM of their own at the default 1 MB stack. The reference's stack
suites (`ProgramStackSuite`, `DomainTagStackSuite`, `Pbkdf2StackSuite`) read them on a 512 KiB thread.

## Building and installing locally

Nothing is published to a remote repository. To use the jar from a Maven or Gradle project on this machine, publish
the Scala modules it depends on and the Java layer to a local Maven repository:

```
tools/sbt "numerics/publishM2; core/publishM2; storage/publishM2; crypto/publishM2; accumulators/publishM2; jlvm/publishM2; javaApi/publishM2"
```

(`publishLocal` writes the Ivy layout to `~/.ivy2/local` instead, for sbt consumers.) The coordinates are
`xyz.kd5ujc:dilf4s-java:0.1.0-SNAPSHOT` (no Scala suffix); its dependencies carry `_3`.

Two of its transitive dependencies, Hyperledger Besu's `gnark` and `besu-native-common`, are not on Maven Central: the
pinned copies are in this repository's `vendor/maven`. A consumer lists that directory as a repository:

```xml
<repositories>
  <repository>
    <id>dilf4s-vendor</id>
    <url>file:///path/to/dilf4s/vendor/maven</url>
  </repository>
</repositories>
<dependencies>
  <dependency>
    <groupId>xyz.kd5ujc</groupId>
    <artifactId>dilf4s-java</artifactId>
    <version>0.1.0-SNAPSHOT</version>
  </dependency>
</dependencies>
```

## Example

```java
import xyz.kd5ujc.dilf4s.*;

Result<Value, ?> parsed = Json.parse("{\"a\": [1, 2.5, \"x\"]}");
switch (parsed) {
  case Result.Ok<Value, ?> ok -> System.out.println(Cbor.encode(ok.value()));
  case Result.Err<Value, ?> err -> System.out.println("refused: " + err.error());
}
```

## Tests

`tools/sbt javaApi/test` runs the JUnit Jupiter suites (`sbt-jupiter-interface`), each in a fresh JVM of its own at a 1 MB
thread stack, so no suite is warmed by another; `DeepInputTest` runs the deepest inputs first, cold. They read the shared vectors through this API: all of `canonical_encoding_v3.json` but its `typedMaps`, a typed
text-keyed map's rows, which no entry point here takes (each is left out by exact name, its whole outcome asserted);
all of `jlvm_v4.json`
(every case evaluated, with its exact outcome, gas and warnings; the aliases; the decodings); and the signing, VRF,
KES, Merkle, trie, versioned trie, Poseidon and BN254/SP1 files. Of the sigma files they run every row:
`sigma_v1.json`'s and `sigma_dilf4s_v2.json`'s 120 cases each, against the outcome each case's kind implies and against
the 240 `ergoCases` and `dilf4sCases` rows, and `sigma_refusals_v3.json`'s 21 `cases`; the binding has no prover, so
`sigma_dilf4s_v2.json`'s valid proofs are not re-proved (`docs/guides/parity.md`, the sigma files' section). Three
more suites scan the public API by reflection (no foreign type, every family sealed), call every method and record constructor with nulls (no throw),
and check every returned array is a fresh copy.
