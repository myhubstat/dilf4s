package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import java.util.Map;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.error.KesError;
import xyz.kd5ujc.dilf4s.error.KeyError;
import xyz.kd5ujc.dilf4s.error.SigmaError;
import xyz.kd5ujc.dilf4s.error.VrfError;

/**
 * The signing, VRF, KES and sigma vectors through the Java API: every row of every scheme this layer has. The
 * secp256k1 and BLS12-381 rows are counted and left out (their backends load only in an effect, see {@link Signing}).
 */
public class SigningVectorsTest {

  private static Value.Map signing;

  @BeforeAll
  static void load() throws IOException {
    signing = file("signing_v3.json");
  }

  private interface Verify {
    Result<Boolean, CryptoError> apply(byte[] key, byte[] message, byte[] signature);
  }

  private static Verify verifier(Labels.Scheme scheme) {
    final Backends b = V.backends();
    return switch (scheme) {
      case ED25519 -> Ed25519::verify;
      case ED25519_STRICT -> Ed25519::verifyStrict;
      case ED25519_LIBSODIUM -> Ed25519::verifyLibsodium;
      case P256 -> P256::verify;
      case RISTRETTO255 -> Ristretto255::verify;
      case SECP256K1 -> (k, m, s) -> Secp256k1.ecdsaVerify(b, k, m, s);
      case BIP340 -> (k, m, s) -> Secp256k1.bip340Verify(b, k, m, s);
      case TAGGED_SCHNORR -> (k, m, s) -> Secp256k1.taggedVerify(b, k, m, s);
      case BLS_POP -> (k, m, s) -> Bls.verify(b, k, m, s);
    };
  }

  private static Labels.Scheme scheme(Value.Map r) {
    return label(Labels.Scheme.values(), str(r, "scheme"));
  }

  @Test
  void verification() {
    final List<Value.Map> rows = rows(signing, "verification");
    assertEquals(708, rows.size());
    assertAll(rows.stream().map(r -> () -> {
      final String what = str(r, "scheme") + " " + str(r, "name");
      final byte[] k = hexAt(r, "verifyingKey");
      final byte[] m = hexAt(r, "message");
      final byte[] s = hexAt(r, "signature");
      final Result<Boolean, CryptoError> got = verifier(scheme(r)).apply(k, m, s);
      if (scheme(r) == Labels.Scheme.ED25519) {
        // Ed25519-BIP32's keys and signatures are Ed25519's, verified under ZIP-215: each row gives Icarus the same
        assertEquals(got, Icarus.verify(k, m, s), what + " through Icarus.verify");
      }
      final Value result = get(r, "result");
      if (result instanceof Value.Text t) {
        assertEquals(label(Labels.Verdict.values(), t.value()).holds(), ok(got, what), what);
      } else {
        final Value.Map expected = map(result);
        final CryptoError e = err(got, what);
        // the part refused and the whole error, as the row records them
        assertEquals(
          new Refusal(Optional.of(label(Labels.Part.values(), str(expected, "part"))), get(expected, "error")),
          new Refusal(part(scheme(r), e), WireViews.of(e)),
          what
        );
      }
    }));
  }

  /** A BLS call, what it gives, and the whole error the row of its first fault records. */
  private record BlsCase(String what, Result<Boolean, CryptoError> got, Value expected) {}

  /**
   * BLS verification of several keys, and of a proof of possession, refuses a call with several faults for the first
   * in conformance.md section 5's order (signing.md section 1): every key's width and the signature's, then each key's
   * point, then the signature's rules. Each refusal is the whole error a {@code verification} row records for the
   * fault.
   */
  @Test
  void blsSeveralKeysRefuseInSectionFiveOrder() {
    final Map<String, Value.Map> bls = rows(signing, "verification").stream()
      .filter(r -> scheme(r) == Labels.Scheme.BLS_POP)
      .collect(Collectors.toMap(r -> str(r, "name"), r -> r));
    final byte[] vk = hexAt(bls.get("valid"), "verifyingKey");
    final byte[] m = hexAt(bls.get("valid"), "message");
    final byte[] sig = hexAt(bls.get("valid"), "signature");
    final byte[] offCurve = hexAt(bls.get("key-off-curve"), "verifyingKey");
    final byte[] notG1 = hexAt(bls.get("key-not-in-G1"), "verifyingKey");
    final byte[] notG2 = hexAt(bls.get("signature-not-in-G2"), "signature");
    final byte[] shortKey = Arrays.copyOf(vk, 47);
    final byte[] shortSig = Arrays.copyOf(sig, 95);
    final Function<String, Value> error = name -> get(map(get(bls.get(name), "result")), "error");
    final Value sigWidth = error.apply("short-signature");
    final Value keyWidth = error.apply("short-key-short-signature");
    final Value keyGroup = error.apply("key-not-in-G1");
    final Backends b = V.backends();
    final List<BlsCase> cases = List.of(
      new BlsCase("fast: a later short signature, a key off the curve", Bls.fastAggregateVerify(b, List.of(offCurve), m, shortSig), sigWidth),
      new BlsCase("fast: a later short signature, a key not in G1", Bls.fastAggregateVerify(b, List.of(notG1), m, shortSig), sigWidth),
      new BlsCase("fast: a later short key, an earlier key not in G1", Bls.fastAggregateVerify(b, List.of(vk, notG1, shortKey), m, sig), keyWidth),
      new BlsCase("fast: a short key, a short signature", Bls.fastAggregateVerify(b, List.of(vk, shortKey), m, shortSig), keyWidth),
      new BlsCase("fast: a key not in G1, a signature not in G2", Bls.fastAggregateVerify(b, List.of(notG1), m, notG2), keyGroup),
      new BlsCase("aggregate: a later short signature, a key off the curve", Bls.aggregateVerify(b, List.of(Map.entry(offCurve, m)), shortSig), sigWidth),
      new BlsCase(
        "aggregate: a later short key, an earlier key not in G1",
        Bls.aggregateVerify(b, List.of(Map.entry(notG1, m), Map.entry(shortKey, m)), sig),
        keyWidth
      ),
      new BlsCase(
        "aggregate: a short key, a short signature",
        Bls.aggregateVerify(b, List.of(Map.entry(vk, m), Map.entry(shortKey, m)), shortSig),
        keyWidth
      ),
      new BlsCase("aggregate: a key not in G1, a signature not in G2", Bls.aggregateVerify(b, List.of(Map.entry(notG1, m)), notG2), keyGroup),
      new BlsCase("pop: a key not in G1, a short proof", Bls.popVerify(b, notG1, shortSig), sigWidth),
      new BlsCase("pop: a key off the curve, a short proof", Bls.popVerify(b, offCurve, shortSig), sigWidth),
      new BlsCase("pop: a short key, a short proof", Bls.popVerify(b, shortKey, shortSig), keyWidth),
      new BlsCase("pop: a key not in G1, a proof not in G2", Bls.popVerify(b, notG1, notG2), keyGroup)
    );
    assertEquals(13, cases.size());
    assertAll(cases.stream().map(c -> () -> assertEquals(c.expected(), WireViews.of(err(c.got(), c.what())), c.what())));
  }

  /**
   * The P-256 verifying keys of {@code keyDecoding} through {@code P256.checkVerifyingKey}: each is accepted or refused
   * with the row's whole error. A key at {@code x = 0} is accepted under both tags.
   */
  @Test
  void p256VerifyingKeyDecoding() {
    final List<Value.Map> all = rows(signing, "keyDecoding");
    assertEquals(105, all.size());
    final List<Value.Map> rows = all.stream()
      .filter(r -> label(Labels.KeyPart.values(), str(r, "part")) == Labels.KeyPart.VERIFYING_KEY)
      .filter(r -> find(Labels.Scheme.values(), str(r, "scheme")).filter(s -> s == Labels.Scheme.P256).isPresent())
      .toList();
    assertEquals(16, rows.size());
    assertAll(rows.stream().map(r -> () -> assertEquals(
      get(r, "result"),
      decoded(P256.checkVerifyingKey(hexAt(r, "bytes"))),
      str(r, "name")
    )));
  }

  /** What a key decoder gave, as a row records it: {@code "accepted"}, or its whole error. */
  private static Value decoded(Result<byte[], CryptoError> r) {
    return switch (r) {
      case Result.Ok<byte[], CryptoError> o -> textValue(Labels.KeyDecoding.ACCEPTED.wire());
      case Result.Err<byte[], CryptoError> e -> ok(Value.map(Map.of("error", WireViews.of(e.error()))), "refusal");
    };
  }

  /** An address, as an {@code ecrecover} row records it. */
  private static Value address(byte[] a) {
    return ok(Value.map(Map.of("address", textValue(hex(a)))), "address");
  }

  /** A refusal, as a row records it: its whole error. */
  private static Value refusal(CryptoError e) {
    return ok(Value.map(Map.of("error", WireViews.of(e))), "refusal");
  }

  /** What a recovery gave, as an {@code ecrecover} row records it: the address, {@code "noKey"}, or the refusal. */
  private static Value recovered(Result<Optional<byte[]>, CryptoError> r) {
    return switch (r) {
      case Result.Ok<Optional<byte[]>, CryptoError> o ->
        o.value().map(SigningVectorsTest::address).orElseGet(() -> textValue(Labels.Recovered.NO_KEY.wire()));
      case Result.Err<Optional<byte[]>, CryptoError> e -> refusal(e.error());
    };
  }

  /** What a public key's address gave, as a row records it. */
  private static Value addressed(Result<byte[], CryptoError> r) {
    return switch (r) {
      case Result.Ok<byte[], CryptoError> o -> address(o.value());
      case Result.Err<byte[], CryptoError> e -> refusal(e.error());
    };
  }

  /**
   * The {@code ecrecover} rows through {@link Ecrecover}: each recovery gives the row's address, {@code noKey} or its
   * whole error, and each public key its address or its whole error.
   */
  @Test
  void ecrecover() {
    final Value.Map section = map(get(signing, "ecrecover"));
    final List<Value.Map> recoveries = rows(section, "recoveries");
    final List<Value.Map> keys = rows(section, "publicKeys");
    assertAll(
      () -> assertEquals(38, recoveries.size(), "recovery rows"),
      () -> assertEquals(34, keys.size(), "public-key rows")
    );
    assertAll(Stream.concat(
      recoveries.stream().map(r -> (Executable) () -> assertEquals(
        get(r, "result"),
        recovered(Ecrecover.recover(hexAt(r, "digest"), hexAt(r, "signature"))),
        str(r, "name")
      )),
      keys.stream().map(r -> (Executable) () -> assertEquals(
        get(r, "result"),
        addressed(Ecrecover.address(hexAt(r, "publicKey"))),
        str(r, "name")
      ))
    ));
  }

  /**
   * The {@code eip2333} rows through {@link Bls}: EIP-2333's test cases, then a seed shorter than 32 bytes and an index
   * past 32 bits, each refused with its whole error.
   */
  @Test
  void eip2333() {
    final Backends b = V.backends();
    final Value.Map section = map(get(signing, "eip2333"));
    final List<Value.Map> cases = rows(section, "cases");
    final List<Value.Map> masters = rows(section, "masterRefusals");
    final List<Value.Map> children = rows(section, "childRefusals");
    assertAll(
      () -> assertEquals(4, cases.size(), "EIP-2333's test cases"),
      () -> assertEquals(2, masters.size(), "master-key refusals"),
      () -> assertEquals(3, children.size(), "child-key refusals")
    );
    assertAll(Stream.of(
      cases.stream().map(c -> (Executable) () -> {
        final byte[] master = ok(Bls.eip2333Master(b, hexAt(c, "seed")), "master");
        assertEquals(str(c, "masterKey"), hex(master), "master key of " + str(c, "seed"));
        assertEquals(str(c, "childKey"), hex(ok(Bls.eip2333Child(b, master, num(c, "childIndex")), "child")), "child key");
      }),
      masters.stream().map(r -> (Executable) () -> assertEquals(
        get(r, "error"),
        WireViews.of(err(Bls.eip2333Master(b, hexAt(r, "seed")), str(r, "name"))),
        str(r, "name")
      )),
      children.stream().map(r -> (Executable) () -> {
        final CryptoError e = err(Bls.eip2333Child(b, hexAt(r, "parentKey"), num(r, "childIndex")), str(r, "name"));
        assertEquals(get(r, "error"), WireViews.of(e), str(r, "name"));
        // the native refusal also holds the index, which the wire drops
        assertEquals(
          new CryptoError.InvalidKey(new CryptoError.KeyReason.Eip2333Index(num(r, "childIndex"))),
          e,
          str(r, "name") + ", natively"
        );
      })
    ).flatMap(x -> x));
  }

  /**
   * A child of a parent given as bytes checks the caller's arguments by their shape first (conformance.md section 5):
   * the parent's width, then the index, and only then the parent as a key.
   */
  @Test
  void eip2333ChecksTheIndexBeforeTheParentKey() {
    final Backends b = V.backends();
    final long past = 1L << 32;
    final CryptoError index = new CryptoError.InvalidKey(new CryptoError.KeyReason.Eip2333Index(past));
    final CryptoError width = new CryptoError.InvalidEncoding(
      new CryptoError.Subject.SigningKey(CryptoError.Scheme.BLS),
      new CryptoError.EncodingReason.Length(32, 31)
    );
    final CryptoError scalar = new CryptoError.InvalidKey(new CryptoError.KeyReason.ScalarRange(CryptoError.Scheme.BLS));
    assertAll(
      () -> assertEquals(index, err(Bls.eip2333Child(b, new byte[32], past), "a zero parent and an index past 32 bits")),
      () -> assertEquals(width, err(Bls.eip2333Child(b, new byte[31], past), "a short parent and an index past 32 bits")),
      () -> assertEquals(scalar, err(Bls.eip2333Child(b, new byte[32], 0), "a zero parent and index 0"))
    );
  }

  /** A verification refusal: the input it names (none for one that names no input), and its whole error. */
  private record Refusal(Optional<Labels.Part> part, Value error) {}

  /**
   * The input a refusal names: an encoding refusal's subject, read as this scheme's verifying key, message (BIP-340's
   * 32 bytes) or signature (none for another subject); a key refusal's, the verifying key, the only key verification
   * takes. With several faults the refusal is the first in conformance.md section 5's order, so the part is the error's.
   */
  private static Optional<Labels.Part> part(Labels.Scheme scheme, CryptoError e) {
    return switch (e) {
      case CryptoError.InvalidEncoding x -> switch (x.subject()) {
        case CryptoError.Subject.VerifyingKey k ->
          k.scheme() == scheme.scheme() ? Optional.of(Labels.Part.VERIFYING_KEY) : Optional.<Labels.Part>empty();
        case CryptoError.Subject.Signature g ->
          g.scheme() == scheme.scheme() ? Optional.of(Labels.Part.SIGNATURE) : Optional.<Labels.Part>empty();
        case CryptoError.Subject.SigningKey k -> Optional.<Labels.Part>empty();
        case CryptoError.Subject.Input i -> i == CryptoError.Subject.Input.BIP340_MESSAGE && scheme == Labels.Scheme.BIP340
          ? Optional.of(Labels.Part.MESSAGE)
          : Optional.<Labels.Part>empty();
      };
      case CryptoError.InvalidKey x -> Optional.of(Labels.Part.VERIFYING_KEY);
      case CryptoError.BackendFailure x -> Optional.empty();
      case CryptoError.TypeMismatch x -> Optional.empty();
    };
  }

  private record Scheme(Function<byte[], Result<Signing.KeyPair, CryptoError>> fromSeed, BiFunction<byte[], byte[], Result<byte[], CryptoError>> sign) {}

  @Test
  void signing() {
    final byte[] randomness = hexAt(signing, "randomness");
    final Backends b = V.backends();
    final Function<Labels.Scheme, Scheme> schemes = scheme -> switch (scheme) {
      case ED25519 -> new Scheme(Ed25519::fromSeed, Ed25519::sign);
      case P256 -> new Scheme(P256::fromSeed, P256::sign);
      case RISTRETTO255 -> new Scheme(Ristretto255::fromSeed, (k, m) -> Ristretto255.sign(k, m, randomness));
      case SECP256K1 -> new Scheme(x -> Secp256k1.ecdsaFromSeed(b, x), (k, m) -> Secp256k1.ecdsaSign(b, k, m));
      case BIP340 -> new Scheme(x -> Secp256k1.schnorrFromSeed(b, x), (k, m) -> Secp256k1.bip340Sign(b, k, m, randomness));
      case TAGGED_SCHNORR -> new Scheme(x -> Secp256k1.schnorrFromSeed(b, x), (k, m) -> Secp256k1.taggedSign(b, k, m, randomness));
      case BLS_POP -> new Scheme(x -> Bls.fromSeed(b, x), (k, m) -> Bls.sign(b, k, m));
      // the strict and libsodium rules only verify: signing_v3.json signs nothing under them
      case ED25519_STRICT, ED25519_LIBSODIUM -> throw new MisplacedLabel("signing_v3.json's signing rows", scheme);
    };
    final List<Value.Map> rows = rows(signing, "signing");
    assertEquals(7, rows.size());
    assertAll(rows.stream().flatMap(r -> rows(r, "keys").stream().map(k -> (Executable) () -> {
      final Scheme s = schemes.apply(scheme(r));
      final Signing.KeyPair pair = ok(s.fromSeed().apply(hexAt(k, "seed")), str(r, "scheme"));
      same(hexAt(k, "signingKey"), pair.signingKey(), str(r, "scheme") + ": the signing key");
      same(hexAt(k, "verifyingKey"), pair.verifyingKey(), str(r, "scheme") + ": the verifying key");
      assertAll(rows(k, "signatures").stream().map(sig -> () ->
        same(hexAt(sig, "signature"), ok(s.sign().apply(pair.signingKey(), hexAt(sig, "message")), "sign"), str(r, "scheme") + ": a signature")));
    })));
  }

  private static Bip39.WordList english() throws IOException {
    try (InputStream in = Bip39.class.getResourceAsStream("/bip-0039/english.txt")) {
      final List<String> words = Arrays.stream(new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n"))
        .map(w -> Normalizer.normalize(w.trim(), Normalizer.Form.NFKD))
        .filter(w -> !w.isEmpty())
        .toList();
      return ok(Bip39.wordList(Bip39.Language.ENGLISH, words), "english");
    }
  }

  @Test
  void bip39() throws IOException {
    final Bip39.WordList words = english();
    final List<Value.Map> rows = rows(signing, "bip39");
    assertEquals(7, rows.size(), "bip39 rows");
    assertAll(rows.stream().map(r -> () -> {
      final Bip39.Mnemonic m = ok(Bip39.toMnemonic(hexAt(r, "entropy"), words), "mnemonic");
      assertEquals(str(r, "mnemonic"), m.phrase(), "the phrase");
      final Bip39.Decoded d = ok(Bip39.toEntropy(str(r, "mnemonic"), words), "entropy");
      same(hexAt(r, "entropy"), d.entropy(), "the entropy");
      same(hexAt(r, "seed"), ok(Bip39.seed(m, str(r, "passphrase")), "seed"), "the seed");
    }));
  }

  private static Vrf.Suite suite(String wire) {
    return Arrays.stream(Vrf.Suite.values()).filter(x -> x.wire().equals(wire)).findFirst().orElseThrow(() -> new UnknownLabel("VRF suite", wire));
  }

  private static Labels.KeyCheck check(Value.Map r) {
    return label(Labels.KeyCheck.values(), str(r, "check"));
  }

  /**
   * The word-list rows' exact refusals as the binding's records. The reference names no separator for a list refused by
   * its size or code points.
   */
  private static final Map<String, KeyError> WORD_LIST_REFUSALS = Map.of(
    "two-words", new KeyError.InvalidWordList(new KeyError.WordListReason.Count(2), Optional.empty()),
    "unassigned-code-point", new KeyError.InvalidWordList(new KeyError.WordListReason.UnassignedCodePoint(0), Optional.empty())
  );

  /** Every keyRefusals row the binding can call, each with its whole error, and the word-list rows' exact records. */
  @Test
  void keyRefusals() throws IOException {
    final Bip39.WordList words = english();
    final Backends b = V.backends();
    final List<Value.Map> all = rows(signing, "keyRefusals");
    assertEquals(
      Map.of(
        Labels.KeyCheck.BIP39_ENTROPY, 4L, Labels.KeyCheck.BIP39_PHRASE, 8L, Labels.KeyCheck.BIP39_SEED, 2L, Labels.KeyCheck.WORD_LIST, 2L,
        Labels.KeyCheck.SLIP10, 3L, Labels.KeyCheck.BIP32, 2L, Labels.KeyCheck.BIP32_PUBLIC, 1L, Labels.KeyCheck.ICARUS_PUBLIC, 1L
      ),
      all.stream().collect(Collectors.groupingBy(SigningVectorsTest::check, Collectors.counting())),
      "the rows of each check"
    );
    // the binding has no Icarus public-child derivation: the one such row, by name and the whole refusal it records
    assertEquals(
      List.of(Map.entry("hardened", WireViews.of(new KeyError.InvalidDerivation(new KeyError.DerivationReason.PrivateKeyRequired())))),
      all.stream().filter(r -> check(r) == Labels.KeyCheck.ICARUS_PUBLIC).map(r -> Map.entry(str(r, "name"), get(r, "error"))).toList(),
      "the rows left out"
    );
    // the word-list rows are exactly the named refusals, checked before any row runs and looks its refusal up by name
    assertEquals(
      WORD_LIST_REFUSALS.keySet(),
      all.stream().filter(r -> check(r) == Labels.KeyCheck.WORD_LIST).map(r -> str(r, "name")).collect(Collectors.toSet()),
      "the word-list rows"
    );
    assertAll(all.stream().filter(r -> check(r) != Labels.KeyCheck.ICARUS_PUBLIC).map(r -> () -> {
      final Result<?, KeyError> got = switch (check(r)) {
        case BIP39_ENTROPY -> Bip39.toMnemonic(hexAt(r, "entropy"), words);
        case BIP39_PHRASE -> Bip39.toEntropy(str(r, "phrase"), words);
        case BIP39_SEED -> Bip39.toEntropy(str(r, "phrase"), words).flatMap(d -> Bip39.seed(d.mnemonic(), str(r, "passphrase")));
        case WORD_LIST -> Bip39.wordList(Bip39.Language.ENGLISH, items(get(r, "words")).stream().map(V::text).toList());
        case SLIP10 -> Signing.path(str(r, "path")).flatMap(p -> Signing.slip10Ed25519(hexAt(r, "seed"), p));
        case BIP32 -> Signing.path(str(r, "path")).flatMap(p -> Secp256k1.bip32(b, hexAt(r, "seed"), p));
        case BIP32_PUBLIC -> Signing.path(str(r, "path")).flatMap(p -> {
          assertEquals(1, p.size(), str(r, "name") + ": a public child is one step");
          return Secp256k1.bip32PublicChild(b, hexAt(r, "verifyingKey"), hexAt(r, "chainCode"), p.get(0));
        });
        case ICARUS_PUBLIC -> throw new MisplacedLabel("the rows the binding calls", check(r));
      };
      assertEquals(
        Optional.of(get(r, "error")),
        got.failure().map(WireViews::of),
        str(r, "check") + " " + str(r, "name")
      );
      if (check(r) == Labels.KeyCheck.WORD_LIST) {
        assertEquals(Optional.of(WORD_LIST_REFUSALS.get(str(r, "name"))), got.failure(), str(r, "check") + " " + str(r, "name") + ": the refusal");
      }
    }));
    // a lone surrogate, which JSON vectors cannot carry
    final Bip39.Mnemonic m = ok(Bip39.toMnemonic(new byte[16], words), "mnemonic");
    assertEquals(
      Optional.of(new KeyError.InvalidPassphrase(KeyError.PassphraseReason.UNASSIGNED_CODE_POINT)),
      Bip39.seed(m, "dilf4s\ud800").failure(),
      "a lone surrogate"
    );
  }

  /** Icarus's secret, PBKDF2-HMAC-SHA512(passphrase, entropy, 4096, 96), by BouncyCastle's generator (the caller's part). */
  static byte[] icarusSecret(byte[] entropy, String passphrase) {
    final org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator g =
      new org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator(new org.bouncycastle.crypto.digests.SHA512Digest());
    g.init(passphrase.getBytes(StandardCharsets.UTF_8), entropy, 4096);
    return ((org.bouncycastle.crypto.params.KeyParameter) g.generateDerivedParameters(96 * 8)).getKey();
  }

  @Test
  void derivation() {
    final Value.Map slip = map(get(signing, "slip10Ed25519"));
    final Signing.ExtendedKey child = ok(Signing.slip10Ed25519(hexAt(slip, "seed"), ok(Signing.path(str(slip, "path")), "path")), "slip10");
    final Value.Map expected = map(get(slip, "child"));
    same(hexAt(expected, "key"), child.key(), "SLIP-10 child key");
    same(hexAt(expected, "chainCode"), child.chainCode(), "SLIP-10 child chain code");

    final Value.Map icarus = map(get(signing, "ed25519Bip32"));
    final Signing.ExtendedKey root = ok(Icarus.root(icarusSecret(hexAt(icarus, "entropy"), str(icarus, "passphrase"))), "icarus root");
    same(hexAt(map(get(icarus, "root")), "key"), root.key(), "Icarus root key");
    final Signing.ExtendedKey fromEntropy = ok(Icarus.fromEntropy(hexAt(icarus, "entropy"), str(icarus, "passphrase")), "icarus from entropy");
    same(hexAt(map(get(icarus, "root")), "key"), fromEntropy.key(), "Icarus root key from entropy");
    same(hexAt(map(get(icarus, "root")), "chainCode"), fromEntropy.chainCode(), "Icarus root chain code from entropy");
    assertEquals(
      new KeyError.InvalidPassphrase(KeyError.PassphraseReason.LONE_SURROGATE),
      err(Icarus.fromEntropy(hexAt(icarus, "entropy"), "a\ud800b"), "a lone surrogate"),
      "Icarus from entropy refuses a passphrase holding a lone surrogate"
    );
    final Signing.ExtendedKey account = ok(Icarus.derive(root, ok(Signing.path(str(icarus, "accountPath")), "path")), "account");
    same(hexAt(map(get(icarus, "account")), "key"), account.key(), "Icarus account key");
    same(hexAt(icarus, "accountVerifyingKey"), ok(Icarus.publicKey(account.key()), "pk"), "Icarus account verifying key");

    final List<Value.Map> paths = rows(signing, "paths");
    assertEquals(54, paths.size());
    assertAll(paths.stream().map(p -> () -> {
      final Value.Map result = map(get(p, "result"));
      final var parsed = Signing.path(str(p, "path"));
      final Optional<Value> refusal = opt(result, "error");
      if (refusal.isEmpty()) {
        final List<Long> serialized = ok(parsed, str(p, "path")).stream().map(i -> i.hardened() ? i.value() | 0x80000000L : i.value()).toList();
        assertEquals(items(get(result, "indices")).stream().map(i -> big(i).longValueExact()).toList(), serialized, str(p, "path"));
      } else {
        // a refused path's row is its whole InvalidPath
        final KeyError e = err(parsed, str(p, "path"));
        assertEquals(refusal.get(), WireViews.of(e), str(p, "path") + ": " + e);
      }
    }));
  }

  @Test
  void bip32AndBlsPop() {
    final Backends b = V.backends();
    final Value.Map bip32 = map(get(signing, "bip32Secp256k1"));
    final Signing.ExtendedKey child = ok(Secp256k1.bip32(b, hexAt(bip32, "seed"), ok(Signing.path(str(bip32, "path")), "path")), "bip32");
    final Signing.ExtendedKey master = ok(Secp256k1.bip32(b, hexAt(bip32, "seed"), List.of()), "master");
    final Value.Map pub = map(get(bip32, "publicDerivation"));
    final List<Signing.ChildIndex> soft = ok(Signing.path(str(pub, "path")), "public path");
    final Signing.PublicChild derived = soft.stream().reduce(
      new Signing.PublicChild(hexAt(pub, "parentVerifyingKey"), hexAt(pub, "parentChainCode")),
      (parent, i) -> ok(Secp256k1.bip32PublicChild(b, parent.verifyingKey(), parent.chainCode(), i), "public child"),
      (x, y) -> y
    );
    final List<Value.Map> pops = rows(signing, "blsPop");
    assertAll(Stream.concat(
      Stream.of(
        () -> same(hexAt(map(get(bip32, "master")), "key"), master.key(), "the BIP-32 master key"),
        () -> same(hexAt(map(get(bip32, "master")), "chainCode"), master.chainCode(), "the BIP-32 master chain code"),
        () -> same(hexAt(map(get(bip32, "child")), "key"), child.key(), "the BIP-32 child key"),
        () -> same(hexAt(map(get(bip32, "child")), "chainCode"), child.chainCode(), "the BIP-32 child chain code"),
        () -> same(hexAt(bip32, "verifyingKey"), ok(Secp256k1.ecdsaPublicKey(b, child.key()), "pk"), "the child's verifying key"),
        () -> same(hexAt(pub, "verifyingKey"), derived.verifyingKey(), "the public derivation's key"),
        () -> same(hexAt(pub, "chainCode"), derived.chainCode(), "the public derivation's chain code"),
        () -> assertEquals(3, pops.size(), "the PoP rows")
      ),
      pops.stream().map(r -> (Executable) () -> {
        same(hexAt(r, "verifyingKey"), ok(Bls.publicKey(b, hexAt(r, "signingKey")), "pk"), "the BLS verifying key");
        same(hexAt(r, "proof"), ok(Bls.popProve(b, hexAt(r, "signingKey")), "pop"), "the proof of possession");
        assertEquals(true, ok(Bls.popVerify(b, hexAt(r, "verifyingKey"), hexAt(r, "proof")), "pop verify"), "the proof verifies");
      })
    ));
  }

  @Test
  void vrf() throws IOException {
    final Value.Map vrf = file("vrf_v2.json");
    final List<Value.Map> rejections = rows(vrf, "rejections");
    assertAll(Stream.concat(
      rows(vrf, "suites").stream().flatMap(s -> rows(s, "keys").stream().flatMap(k -> rows(k, "proofs").stream().map(p -> (Executable) () -> {
        final Vrf.Suite suite = suite(str(s, "suite"));
        final Signing.KeyPair pair = ok(Vrf.fromSeed(suite, hexAt(k, "seed")), "seed");
        same(hexAt(k, "verifyingKey"), pair.verifyingKey(), "the verifying key");
        final Vrf.Proof proof = ok(Vrf.prove(suite, pair.signingKey(), hexAt(p, "alpha")), "prove");
        same(hexAt(p, "pi"), proof.pi(), "pi");
        same(hexAt(p, "beta"), proof.beta(), "beta");
        same(hexAt(p, "beta"), ok(Vrf.verify(suite, pair.verifyingKey(), hexAt(p, "alpha"), proof.pi()), "verify"), "verified beta");
      }))),
      rejections.stream().map(r -> (Executable) () -> {
        final Result<byte[], VrfError> got = Vrf.verify(suite(str(r, "suite")), hexAt(r, "verifyingKey"), hexAt(r, "alpha"), hexAt(r, "pi"));
        assertEquals(ErrorWire.row(r, "result"), ErrorWire.outcome(got, "valid", ErrorWire::vrf), str(r, "suite") + " " + str(r, "name"));
      })
    ));
    assertEquals(33, rejections.size());
  }

  @Test
  void kes() throws IOException {
    final Value.Map kes = file("kes_v2.json");
    final List<Value.Map> vectors = rows(kes, "vectors");
    assertEquals(4, vectors.size());
    assertAll(vectors.stream().map(v -> () -> {
      final Kes.Construction c = construction(str(v, "construction"), map(get(v, "parameters")));
      final Kes.Key key = ok(Kes.generate(c, hexAt(v, "seed")), "generate");
      same(hexAt(v, "verifyingKey"), key.verifyingKey(), str(v, "construction") + ": the verifying key");
      assertAll(rows(v, "periods").stream().map(p -> () -> {
        final Kes.Key at = ok(Kes.load(c, hexAt(p, "key"), num(p, "period")), "load");
        final byte[] sig = ok(Kes.sign(c, at, hexAt(v, "message")), "sign");
        same(hexAt(p, "signature"), sig, str(v, "construction") + ": the signature at " + num(p, "period"));
        assertEquals(true, ok(Kes.verify(c, key.verifyingKey(), num(p, "period"), hexAt(v, "message"), sig), "verify"), "verifies");
      }));
    }));
    final List<Value.Map> refusals = rows(kes, "refusals");
    assertEquals(
      Map.of(Labels.KesCheck.PARAMETERS, 12L, Labels.KesCheck.GENERATE, 6L, Labels.KesCheck.LOAD, 19L, Labels.KesCheck.EVOLVE, 6L, Labels.KesCheck.VERIFY, 27L),
      refusals.stream().collect(Collectors.groupingBy(r -> label(Labels.KesCheck.values(), str(r, "check")), Collectors.counting())),
      "the refusal rows of each check"
    );
    assertAll(refusals.stream().map(r -> () -> {
      final Kes.Construction c = construction(str(r, "construction"), map(get(r, "parameters")));
      // a call that gives a key or a shape is accepted; a verification is accepted or rejected by its verdict
      final Result<Boolean, KesError> got = switch (label(Labels.KesCheck.values(), str(r, "check"))) {
        case PARAMETERS -> Kes.shape(c).map(x -> true);
        case GENERATE -> Kes.generate(c, hexAt(r, "seed")).map(x -> true);
        case LOAD -> Kes.load(c, hexAt(r, "key"), num(r, "period")).map(x -> true);
        case EVOLVE -> Kes.load(c, hexAt(r, "key"), num(r, "period")).flatMap(k -> Kes.evolve(c, k)).map(x -> true);
        case VERIFY -> Kes.verify(c, hexAt(r, "verifyingKey"), num(r, "period"), hexAt(r, "message"), hexAt(r, "signature"));
      };
      final String what = str(r, "check") + " " + str(r, "name");
      // the whole outcome: a verdict, or the refusal with every field the row pins
      final Object outcome = switch (got) {
        case Result.Ok<Boolean, KesError> o -> o.value() ? "accepted" : "rejected";
        case Result.Err<Boolean, KesError> e -> Map.of("error", ErrorWire.kes(e.error()));
      };
      assertEquals(ErrorWire.row(r, "outcome"), outcome, what);
      // and a period refusal names the construction's periods, from its parameters
      got.failure().ifPresent(e -> {
        if (e instanceof KesError.PeriodOutOfRange x) assertEquals(new KesError.PeriodOutOfRange(num(r, "period"), 0, periods(c)), x, what);
      });
    }));
  }

  /** A construction's periods, from its parameters: 2^height, 2^(superHeight + subHeight) or 2^depth. */
  private static long periods(Kes.Construction c) {
    return switch (c) {
      case Kes.Construction.Sum s -> 1L << s.height();
      case Kes.Construction.Product p -> 1L << (p.superHeight() + p.subHeight());
      case Kes.Construction.CardanoSum k -> 1L << k.depth();
    };
  }

  private static Kes.Construction construction(String name, Value.Map p) {
    return switch (label(Labels.KesConstruction.values(), name)) {
      case SUM -> new Kes.Construction.Sum(ok(Hashing.algorithm(str(p, "hash")), "hash"), (int) num(p, "height"));
      case PRODUCT -> new Kes.Construction.Product(ok(Hashing.algorithm(str(p, "hash")), "hash"), (int) num(p, "superHeight"), (int) num(p, "subHeight"));
      case CARDANO_SUM -> new Kes.Construction.CardanoSum((int) num(p, "depth"));
    };
  }

  @Test
  void sigma() throws IOException {
    final Value.Map refusals = file("sigma_refusals_v3.json");
    final List<Value.Map> rows = rows(refusals, "cases");
    assertEquals(21, rows.size());
    assertAll(rows.stream().map(r -> () -> {
      final Result<Boolean, SigmaError> got = Sigma.verify(cbor(str(r, "proposition")), hexAt(r, "proof"), hexAt(r, "message"));
      final Object actual = switch (got) {
        case Result.Ok<Boolean, SigmaError> o -> o.value() ? "accepted" : "rejected";
        case Result.Err<Boolean, SigmaError> e -> Map.of("error", ErrorWire.sigma(e.error()));
      };
      assertEquals(ErrorWire.row(r, "outcome"), actual, str(r, "name"));
    }));
  }
}
