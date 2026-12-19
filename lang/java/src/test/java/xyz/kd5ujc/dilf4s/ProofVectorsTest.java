package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.Groth16Error;
import xyz.kd5ujc.dilf4s.error.MerkleError;
import xyz.kd5ujc.dilf4s.error.PoseidonMerkleError;
import xyz.kd5ujc.dilf4s.error.StateKeyError;
import xyz.kd5ujc.dilf4s.error.TrieError;
import xyz.kd5ujc.dilf4s.error.VersionedTrieError;
import xyz.kd5ujc.dilf4s.error.ZkError;

/** The proof vectors (Merkle, trie, versioned trie, Poseidon, BN254 and SP1) through the Java API. */
public class ProofVectorsTest {

  private static final Hashing.Algorithm SHA256 = Hashing.Algorithm.SHA_256;

  @Test
  void merkle() throws IOException {
    final Value.Map m = file("merkle_v3.json");
    final List<byte[]> leaves = items(get(m, "leaves")).stream().map(v -> hex(text(v))).toList();
    final List<byte[]> hashes = items(get(m, "leafHashes")).stream().map(v -> hex(text(v))).toList();
    final List<Value.Map> trees = rows(m, "trees");
    assertEquals(9, trees.size());
    assertAll(Stream.of(
      Stream.<Executable>of(() -> assertAll(IntStream.range(0, leaves.size()).mapToObj(i -> () ->
        same(hashes.get(i), ok(Merkle.leafHash(Merkle.Profile.DILF4S, SHA256, leaves.get(i)), "leaf"), "leaf hash " + i)))),
      trees.stream().map(t -> (Executable) () -> {
        final int size = (int) num(t, "size");
        final List<byte[]> dilf4s = hashes.subList(0, size);
        final List<byte[]> rfc = leaves.subList(0, size).stream().map(l -> ok(Merkle.leafHash(Merkle.Profile.RFC6962, SHA256, l), "rfc leaf")).toList();
        final byte[] root = ok(Merkle.root(Merkle.Profile.DILF4S, SHA256, dilf4s), "root");
        final byte[] rfcRoot = ok(Merkle.root(Merkle.Profile.RFC6962, SHA256, rfc), "rfc root");
        same(hexAt(t, "root"), root, "root of " + size);
        same(hexAt(t, "rfc6962Root"), rfcRoot, "RFC 6962 root of " + size);
        assertAll(
          proofs(t, "inclusion", Merkle.Profile.DILF4S, dilf4s, root),
          proofs(t, "rfc6962Inclusion", Merkle.Profile.RFC6962, rfc, rfcRoot),
          consistency(t, "consistency", Merkle.Profile.DILF4S, dilf4s, root),
          consistency(t, "rfc6962Consistency", Merkle.Profile.RFC6962, rfc, rfcRoot)
        );
      }),
      rows(m, "valueCommitments").stream().map(c -> (Executable) () -> {
        final Value v = cbor(str(c, "cbor"));
        same(hexAt(c, "commitment"), ok(ValueCommitment.bytes(v), "commitment"), "commitment of " + str(c, "cbor"));
        same(hexAt(c, "leafHash"), ok(Merkle.valueLeafHash(SHA256, v), "value leaf"), "leaf hash of " + str(c, "cbor"));
      }),
      Stream.<Executable>of(() -> assertEquals(8, rows(m, "commitmentLimits").size(), "commitment limit rows")),
      rows(m, "commitmentLimits").stream().map(c -> (Executable) () -> {
        // the tag byte and a byte string's raw bytes, or any other value's encoding, count against the limit
        final String name = str(c, "name");
        final Value v = built(c, "value");
        final long max = limit(c, "maxBytes");
        final Result<byte[], EncodeError> within = ValueCommitment.bytesWithin(v, max);
        // the outcome decides; the commitment is present exactly when it is accepted
        if (accepted(c)) {
          same(hexAt(c, "commitment"), ok(within, name), name);
        } else {
          assertEquals(get(map(get(c, "outcome")), "encodeError"), ErrorWire.encode(err(within, name)), name);
          assertEquals(Optional.empty(), c.get("commitment"), name + ": no commitment");
        }
        if (max >= Cbor.MAX_ENCODED_BYTES) {
          final Result<byte[], EncodeError> whole = ValueCommitment.bytes(v);
          assertEquals(within instanceof Result.Ok<byte[], EncodeError> limited ? hex(limited.value()) : err(within, name),
            whole instanceof Result.Ok<byte[], EncodeError> unlimited ? hex(unlimited.value()) : err(whole, name), name + ": without a limit");
        }
      }),
      Stream.<Executable>of(() -> assertEquals(13, rows(m, "malformed").size(), "malformed rows")),
      rows(m, "malformed").stream().map(x -> (Executable) () -> {
        final Value v = cbor(str(x, "cbor"));
        final MerkleError refusal = switch (label(Labels.MerkleProof.values(), str(x, "kind"))) {
          case INCLUSION -> err(Merkle.decodeInclusion(SHA256, v), str(x, "name"));
          case CONSISTENCY -> err(Merkle.decodeConsistency(SHA256, v), str(x, "name"));
        };
        assertEquals(ErrorWire.row(x, "error"), ProofErrorWire.merkle(refusal), str(x, "name"));
      })
    ).flatMap(s -> s));
  }

  private static Executable proofs(Value.Map t, String key, Merkle.Profile profile, List<byte[]> hashes, byte[] root) {
    return () -> assertAll(IntStream.range(0, items(get(t, key)).size()).mapToObj(i -> () -> {
      final Merkle.InclusionProof p = ok(Merkle.inclusionProof(profile, SHA256, hashes, i), "inclusion");
      assertEquals(text(items(get(t, key)).get(i)), hex(ok(Cbor.encode(ok(Merkle.encode(SHA256, p), "encode")), "cbor")), key + " " + i);
      assertEquals(p, ok(Merkle.decodeInclusion(SHA256, cbor(text(items(get(t, key)).get(i)))), "decode"), key + " " + i + " reads back");
      assertEquals(true, ok(Merkle.verifyInclusion(profile, SHA256, root, hashes.get(i), p), "verify"), key + " " + i + " verifies");
      if (profile == Merkle.Profile.DILF4S && hashes.size() > 1) {
        assertEquals(false, ok(Merkle.verifyInclusion(profile, SHA256, root, hashes.get((i + 1) % hashes.size()), p), "verify"), key + " " + i + ": another leaf");
      }
    }));
  }

  private static Executable consistency(Value.Map t, String key, Merkle.Profile profile, List<byte[]> hashes, byte[] root) {
    return () -> assertAll(IntStream.range(0, items(get(t, key)).size()).mapToObj(j -> () -> {
      final Merkle.ConsistencyProof p = ok(Merkle.consistencyProof(profile, SHA256, hashes, j), "consistency");
      assertEquals(text(items(get(t, key)).get(j)), hex(ok(Cbor.encode(ok(Merkle.encode(SHA256, p), "encode")), "cbor")), key + " " + j);
      final byte[] old = ok(Merkle.root(profile, SHA256, hashes.subList(0, j)), "old root");
      assertEquals(true, ok(Merkle.verifyConsistency(profile, SHA256, old, root, p), "verify"), key + " from " + j + " verifies");
    }));
  }

  private static Trie.KeyMode mode(Value.Map m) {
    return m.get("fixed").isPresent() ? ok(Trie.fixed((int) num(m, "fixed")), "fixed") : ok(Trie.variable((int) num(m, "variable")), "variable");
  }

  private static List<Trie.Entry> listing(Value v) {
    return items(v).stream().map(V::map).map(e -> new Trie.Entry(hexAt(e, "key"), hexAt(e, "valueHash"))).toList();
  }

  @Test
  void trie() throws IOException {
    final Value.Map t = file("trie_v4.json");
    final Trie.KeyMode any = ok(Trie.fixed(2), "fixed");
    same(hexAt(t, "emptyRoot"), ok(Trie.root(SHA256, any, List.of()), "empty"), "the empty root");
    final List<Value.Map> fixtures = rows(t, "fixtures");
    assertEquals(8, fixtures.size());
    assertEquals(18, rows(t, "malformed").size(), "malformed rows");
    final List<Value.Map> ranges = fixtures.stream().flatMap(f -> rows(map(get(f, "proof")), "rangeListings").stream()).toList();
    assertEquals(
      List.of(21L, 7L),
      List.of((long) ranges.size(), ranges.stream().filter(r -> !(get(r, "result") instanceof Value.Map)).count()),
      "range listings, and those not covered"
    );
    assertAll(Stream.concat(
      fixtures.stream().map(f -> (Executable) () -> {
        final Trie.KeyMode mode = mode(map(get(f, "mode")));
        final List<Map.Entry<byte[], byte[]>> entries = rows(f, "entries").stream().map(e -> Map.entry(hexAt(e, "key"), hexAt(e, "valueHash"))).toList();
        final byte[] root = ok(Trie.root(SHA256, mode, entries), "root");
        same(hexAt(f, "root"), root, str(f, "name") + ": the root");
        final Value.Map proof = map(get(f, "proof"));
        final Trie.Verified verified = ok(Trie.check(SHA256, mode, root, cbor(str(proof, "cbor"))), str(f, "name") + ": the proof");
        assertAll(
          () -> assertAll(rows(proof, "lookups").stream().map(l -> () -> {
            final Trie.Lookup got = ok(verified.lookup(hexAt(l, "key")), "lookup");
            final Value r = get(l, "result");
            final Trie.Lookup expected = r instanceof Value.Map p
              ? new Trie.Lookup.Present(hexAt(p, "present"))
              : switch (label(Labels.LookupText.values(), text(r))) {
                case ABSENT -> new Trie.Lookup.Absent();
                case NOT_COVERED -> new Trie.Lookup.NotCovered();
              };
            assertEquals(expected, got, str(f, "name") + ": lookup " + str(l, "key"));
          })),
          () -> assertAll(rows(proof, "prefixListings").stream().map(p ->
            () -> assertEquals(Optional.of(listing(get(p, "entries"))), ok(verified.prefix(hexAt(p, "prefix")), "prefix"), str(f, "name") + ": prefix " + str(p, "prefix")))),
          () -> assertAll(rows(proof, "rangeListings").stream().map(r -> () -> {
            final Optional<byte[]> until = r.get("until").map(u -> hex(text(u)));
            final Value result = get(r, "result");
            final Optional<List<Trie.Entry>> expected = result instanceof Value.Map e
              ? Optional.of(listing(get(e, "entries")))
              : switch (label(Labels.RangeText.values(), text(result))) {
                case NOT_COVERED -> Optional.empty();
              };
            assertEquals(expected, ok(verified.range(hexAt(r, "from"), until), "range"), str(f, "name") + ": range from " + str(r, "from"));
          }))
        );
      }),
      rows(t, "malformed").stream().map(x -> (Executable) () ->
        assertEquals(
          ErrorWire.row(x, "error"),
          ProofErrorWire.trie(err(Trie.check(SHA256, mode(map(get(x, "mode"))), hexAt(x, "root"), cbor(str(x, "cbor"))), str(x, "name"))),
          str(x, "name")
        ))
    ));
  }

  /**
   * The prover, byte for byte: each fixture's proof of its queries over its entries is the fixture's CBOR, and checks
   * against the fixture's root.
   */
  @Test
  void trieProver() throws IOException {
    final List<Value.Map> fixtures = rows(file("trie_v4.json"), "fixtures");
    final List<String> produced = fixtures.stream().map(f -> {
      final String name = str(f, "name");
      final Trie.KeyMode mode = mode(map(get(f, "mode")));
      final Value.Map proof = map(get(f, "proof"));
      final List<Map.Entry<byte[], byte[]>> entries = rows(f, "entries").stream().map(e -> Map.entry(hexAt(e, "key"), hexAt(e, "valueHash"))).toList();
      final List<byte[]> keys = items(get(proof, "keys")).stream().map(k -> hex(text(k))).toList();
      final List<byte[]> prefixes = items(get(proof, "prefixes")).stream().map(p -> hex(text(p))).toList();
      final List<Map.Entry<byte[], Optional<byte[]>>> ranges = rows(proof, "ranges").stream()
        .map(r -> Map.entry(hexAt(r, "from"), r.get("until").map(u -> hex(text(u)))))
        .toList();
      final Value made = ok(Trie.prove(SHA256, mode, entries, keys, prefixes, ranges), name + ": the produced proof");
      ok(Trie.check(SHA256, mode, hexAt(f, "root"), made), name + ": the produced proof against the fixture's root");
      return hex(ok(Cbor.encode(made), name + ": its CBOR"));
    }).toList();
    assertEquals(fixtures.stream().map(f -> str(map(get(f, "proof")), "cbor")).toList(), produced, "every fixture's proof, produced byte for byte");
    assertEquals(8, produced.size(), "fixtures proved");
  }

  @Test
  void versionedTrie() throws IOException {
    final Value.Map v = file("versioned_trie_v3.json");
    final int width = (int) num(v, "width");
    final byte[] root = hexAt(v, "root");
    final Value.Map head = map(get(v, "head"));
    final List<Value.Map> proofs = rows(v, "proofs");
    assertEquals(10, proofs.size());
    assertAll(Stream.of(
      proofs.stream().map(p -> (Executable) () -> {
        final Value proof = cbor(str(p, "cbor"));
        final String name = str(p, "name");
        final Labels.VtProof kind = label(Labels.VtProof.values(), str(p, "kind"));
        final Executable check = switch (kind) {
          case STATE, HISTORICAL -> () -> {
            final VersionedTrie.State state = kind == Labels.VtProof.STATE
              ? ok(VersionedTrie.verifyState(width, SHA256, root, proof), name)
              : ok(VersionedTrie.verifyHistoricalKey(width, SHA256, root, proof, num(p, "at")), name);
            assertAll(
              () -> assertAll(p.get("claims").map(V::items).orElse(List.of()).stream().map(V::map).map(c -> () ->
                assertEquals(true, ok(state.holds(str(c, "key"), c.get("value").map(x -> cbor(text(x)))), name + " " + str(c, "key")), name + ": " + str(c, "key")))),
              () -> assertAll(p.get("listings").map(V::items).orElse(List.of()).stream().map(V::map).map(l -> () -> {
                final List<String> expected = rows(l, "entries").stream()
                  .map(e -> str(e, "key") + "=" + hex(ok(Trie.valueHash(SHA256, cbor(str(e, "value"))), "value hash"))).toList();
                final List<String> got = ok(state.namespace(str(l, "namespace")), "namespace").stream().map(e -> e.getKey() + "=" + hex(e.getValue())).toList();
                assertEquals(expected, got, name + ": namespace " + str(l, "namespace"));
              }))
            );
          };
          case VERSION -> () -> {
            final Optional<byte[]> got = ok(VersionedTrie.verifyVersion(width, SHA256, root, proof, num(p, "at")), name);
            final Optional<String> expected = map(get(p, "answer")).get("stateRoot").map(V::text);
            assertEquals(expected, got.map(V::hex), name);
          };
          case AS_OF -> () -> {
            final Optional<Map.Entry<Long, byte[]>> got = ok(VersionedTrie.verifyAsOf(width, SHA256, root, proof, num(p, "at")), name);
            final Value.Map answer = map(get(p, "answer"));
            assertEquals(answer.get("version").map(x -> big(x).longValueExact()), got.map(Map.Entry::getKey), name + ": the version");
            assertEquals(answer.get("stateRoot").map(V::text), got.map(e -> hex(e.getValue())), name + ": the state root");
          };
          case HEAD -> () -> {
            final VersionedTrie.Head h = ok(VersionedTrie.verifyHead(width, SHA256, root, proof), name);
            assertEquals(new VersionedTrie.Head(num(head, "version"), hexAt(head, "stateRoot"), hexAt(head, "historyRoot")), h, name);
          };
          case VERSIONS -> () -> {
            final OptionalLong until = p.get("until").map(u -> OptionalLong.of(big(u).longValueExact())).orElse(OptionalLong.empty());
            final List<Map.Entry<Long, byte[]>> claimed = rows(p, "versions").stream().map(c -> Map.entry(num(c, "version"), hexAt(c, "stateRoot"))).toList();
            assertEquals(true, ok(VersionedTrie.verifyVersions(width, SHA256, root, proof, num(p, "at"), until, claimed), name), name);
          };
        };
        check.execute();
      }),
      Stream.<Executable>of(() -> assertEquals(
        List.of(34L, 26L, 8L, 6L, 8L, 5L, 9L, 3L),
        Stream.of("stateKeys", "stateKeyBytes", "namespaces", "versionKeys")
          .flatMap(section -> Stream.of((long) rows(v, section).size(), rows(v, section).stream().filter(r -> !accepted(r)).count()))
          .toList(),
        "the rows of stateKeys, stateKeyBytes, namespaces and versionKeys, and how many of each are refused")),
      rows(v, "stateKeys").stream().map(k -> (Executable) () ->
        assertEquals(ErrorWire.row(k, "outcome"), ErrorWire.outcome(VersionedTrie.stateKey(str(k, "key")), "accepted", ProofErrorWire::stateKey), str(k, "key"))),
      // the binding takes a state key as text: the rows whose bytes are not UTF-8 are left out, by their bytes and the
      // whole outcome each records (NotUtf8, or TooLong for 257 bytes, the length checked first); every other row's
      // bytes are its key's text, exactly
      Stream.<Executable>of(() -> assertEquals(
        List.of(
          Map.entry("ff", ErrorWire.outcome(Result.err(new StateKeyError.NotUtf8()), "accepted", ProofErrorWire::stateKey)),
          Map.entry("eda080", ErrorWire.outcome(Result.err(new StateKeyError.NotUtf8()), "accepted", ProofErrorWire::stateKey)),
          Map.entry("ff".repeat(257), ErrorWire.outcome(Result.err(new StateKeyError.TooLong(256)), "accepted", ProofErrorWire::stateKey))
        ),
        rows(v, "stateKeyBytes").stream().filter(k -> !utf8(hexAt(k, "bytes"))).map(k -> Map.entry(str(k, "bytes"), ErrorWire.row(k, "outcome"))).toList(),
        "the stateKeyBytes rows left out, and the outcome each records")),
      rows(v, "stateKeyBytes").stream().filter(k -> utf8(hexAt(k, "bytes"))).map(k -> (Executable) () ->
        assertEquals(
          ErrorWire.row(k, "outcome"),
          ErrorWire.outcome(VersionedTrie.stateKey(new String(hexAt(k, "bytes"), StandardCharsets.UTF_8)), "accepted", ProofErrorWire::stateKey),
          str(k, "bytes")
        )),
      rows(v, "namespaces").stream().map(n -> (Executable) () ->
        assertEquals(
          ErrorWire.row(n, "outcome"),
          ErrorWire.outcome(VersionedTrie.namespace(str(n, "namespace")), "accepted", ProofErrorWire::stateKey),
          str(n, "namespace")
        )),
      // a key's outcome is its decoding: the version it holds, or the whole refusal of a version past 2^63 - 1
      rows(v, "versionKeys").stream().map(k -> (Executable) () -> {
        final BigInteger version = big(get(k, "version"));
        final Result<Long, VersionedTrieError> decoded = VersionedTrie.version(width, hexAt(k, "key"));
        if (accepted(k)) {
          assertEquals(str(k, "key"), hex(ok(VersionedTrie.versionKey(width, version.longValueExact()), "key")), "the key of " + version);
          assertEquals(version.longValueExact(), ok(decoded, "version"), "the version of " + str(k, "key"));
        } else {
          assertEquals(ErrorWire.row(k, "outcome"), ProofErrorWire.versionedTrie(err(decoded, str(k, "key"))), str(k, "key"));
        }
      }),
      // the binding names a version by a long, and has no replica: of the versionErrors rows it runs the one whose key
      // is a long's, at width 8; the rest are left out, by name and the whole refusal each records (the versions a < b
      // < c of a width, as the reference builds them: versionAt)
      Stream.<Executable>of(() -> assertEquals(
        Stream.of(8, 32, 1024).flatMap(w -> Stream.concat(
          Stream.of(
            Map.entry("replica: version a after c, width " + w, ProofErrorWire.versionedTrie(new VersionedTrieError.VersionNotIncreasing(versionAt(3, w), versionAt(1, w))))
          ),
          w == Long.BYTES ? Stream.empty() : Stream.of(
            Map.entry("historical: version b was never committed, width " + w, ProofErrorWire.versionedTrie(new VersionedTrieError.UnknownVersion(versionAt(2, w)))),
            Map.entry(
              "historical precedence: a version one byte short, against another root: the version first, width " + w,
              ProofErrorWire.versionedTrie(new VersionedTrieError.InvalidVersion(new VersionedTrieError.VersionRefusal.EncodedWidth(w, w - 1)))
            )
          )
        )).toList(),
        rows(v, "versionErrors").stream().filter(r -> !versionErrorRuns(r)).map(r -> Map.entry(str(r, "name"), ErrorWire.row(r, "outcome"))).toList(),
        "the versionErrors rows left out, and the whole refusal each records")),
      rows(v, "versionErrors").stream().filter(ProofVectorsTest::versionErrorRuns).map(r -> (Executable) () -> {
        final long at = new BigInteger(str(r, "at"), 16).longValueExact();
        final VersionedTrieError refusal = err(VersionedTrie.verifyHistoricalKey((int) num(r, "width"), SHA256, hexAt(r, "root"), cbor(str(r, "proof")), at), str(r, "name"));
        assertEquals(ErrorWire.row(r, "outcome"), ProofErrorWire.versionedTrie(refusal), str(r, "name"));
      })
    ).flatMap(s -> s));
  }

  /** Whether a row's {@code outcome} is the literal {@code accepted}: a refusal is a map, and any other text fails. */
  private static boolean accepted(Value.Map row) {
    return switch (get(row, "outcome")) {
      case Value.Text t -> label(Labels.Accepted.values(), text(t)) == Labels.Accepted.ACCEPTED;
      default -> false;
    };
  }

  /** The key of version {@code first} at {@code width} bytes, as the reference builds the rows' versions: {@code first}, then {@code 0x30 + i % 0x4f} at each later byte {@code i}. */
  private static String versionAt(int first, int width) {
    final byte[] key = new byte[width];
    IntStream.range(0, width).forEach(i -> key[i] = (byte) (i == 0 ? first : 0x30 + i % 0x4f));
    return hex(key);
  }

  /** Whether {@code bytes} are UTF-8: they read as text and write back unchanged. */
  private static boolean utf8(byte[] bytes) {
    return Arrays.equals(bytes, new String(bytes, StandardCharsets.UTF_8).getBytes(StandardCharsets.UTF_8));
  }

  /** Whether the binding runs a versionErrors row: a historical check at width 8, whose version key is a long's. */
  private static boolean versionErrorRuns(Value.Map r) {
    return switch (label(Labels.VtVersionCheck.values(), str(r, "check"))) {
      case REPLICA -> false;
      case HISTORICAL -> num(r, "width") == Long.BYTES;
    };
  }

  /** The version key width of {@code refusals_v3.json}'s versioned trie: a version is a long. */
  private static final int REFUSAL_WIDTH = Long.BYTES;

  /** Why the binding runs no call for a case of {@code refusals_v3.json}. */
  private enum Unbound {
    /**
     * It has no call for the check: the versioned trie's value check, chunk and delta decoding, replica and commit, and
     * the boolean consistency of two heads.
     */
    NO_CALL,
    /** It takes a Merkle head's size as a {@code long}: a size past a long's range has no argument to give. */
    SIZE_PAST_LONG,
    /** It answers a Merkle proof that proves something else ({@code InvalidProof}, {@code RootMismatch}) {@code false}. */
    ANSWERED_FALSE,
    /**
     * It decodes a Merkle proof in a call of its own, before the verifier is given the caller's digests: the check reads
     * them first, so a proof that is malformed or out of range comes after a digest of the wrong width.
     */
    DECODED_FIRST
  }

  /** A row's literal outcome {@code accepted}, as a row is read ({@link ErrorWire#row}). */
  private static final Object ACCEPTED = Labels.Accepted.ACCEPTED.wire();

  /** A wire map of keys and values in turn, as a row's map is read ({@link ErrorWire#plainMap}): its keys sorted. */
  private static Map<String, Object> w(Object... keysAndValues) {
    final Map<String, Object> out = new java.util.TreeMap<>();
    IntStream.range(0, keysAndValues.length / 2).forEach(i -> out.put((String) keysAndValues[2 * i], keysAndValues[2 * i + 1]));
    return out;
  }

  /** A case the binding runs no call for: why, and its row's whole outcome and verdict, which the Scala reference replays. */
  private record Excluded(Unbound why, Ran row) {}

  /** The checks the binding has no call for: every case of each is excluded, by name, as {@link Unbound#NO_CALL}. */
  private static final java.util.Set<Labels.RefusalCheck> NO_CALL_CHECKS = java.util.EnumSet.of(
    Labels.RefusalCheck.VT_VALUE,
    Labels.RefusalCheck.VT_CHUNK,
    Labels.RefusalCheck.VT_DELTA,
    Labels.RefusalCheck.VT_REPLICA,
    Labels.RefusalCheck.VT_COMMIT,
    Labels.RefusalCheck.MERKLE_CONSISTENCY_VERIFY
  );

  /** Every case the binding cannot run, by exact name, with why and its row's outcome: every other case runs. */
  private static final Map<String, Excluded> EXCLUDED = Map.ofEntries(
    Map.entry("value: exactly 2^20 bytes, measured (weight 327,680)", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.empty()))),
    Map.entry("value: 2^20 + 1 bytes, measured to the limit (weight 327,681)", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "TooLarge", "limit", 1048576L, "subject", w("key", w("head", "a/1", "length", 3L), "kind", "StateValue"))), Optional.empty()))),
    Map.entry("value: weight 2^21 - 1, refused by weight alone", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "TooLarge", "limit", 1048576L, "subject", w("key", w("head", "a/1", "length", 3L), "kind", "StateValue"))), Optional.empty()))),
    Map.entry("value: a saturated weight (70 doublings)", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "TooLarge", "limit", 1048576L, "subject", w("key", w("head", "a/1", "length", 3L), "kind", "StateValue"))), Optional.empty()))),
    Map.entry("value: 253 levels deep", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.empty()))),
    Map.entry("value: 254 levels deep", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("depth", 254L, "kind", "TooDeep", "limit", 253L, "subject", w("key", w("head", "a/1", "length", 3L), "kind", "StateValue"))), Optional.empty()))),
    Map.entry("chunk: 2^22 zero bytes pass the size check and do not decode", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("cause", w("kind", "TrailingBytes", "offset", 1L), "kind", "Canonical"), "kind", "Value"))), Optional.empty()))),
    Map.entry("chunk: 2^22 + 1 zero bytes, refused by size", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "TooLarge", "limit", 4194304L, "subject", w("kind", "SnapshotChunk"))), Optional.empty()))),
    Map.entry("chunk: a state chunk with a 257-byte key, refused by the key's size", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "state", "length", 5L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", 257L, "kind", "TextLength", "lower", 1L, "upper", 256L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("chunk: a state chunk with a key of an empty segment, refused by the key's pattern", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "state", "length", 5L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", w("head", "a//b", "length", 4L), "kind", "PatternMismatch", "pattern", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*")), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta: weight exactly 2^24 decodes", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.empty()))),
    Map.entry("delta: weight 2^24 + 1, refused before decoding", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 0L, "kind", "Decode", "path", List.of(), "reason", w("kind", "OverWeight", "limit", 16777216L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta: a saturated weight, refused before decoding", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 0L, "kind", "Decode", "path", List.of(), "reason", w("kind", "OverWeight", "limit", 16777216L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta: a key the schema pattern accepts but the grammar refuses (a 65-byte segment)", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("error", w("key", w("head", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "length", 65L), "kind", "SegmentTooLong", "limit", 64L, "segment", 0L), "kind", "Key")), Optional.empty()))),
    Map.entry("delta: a 256-byte key of 128 segments passes the size, and the grammar refuses it", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("error", w("key", w("head", "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/", "length", 256L), "kind", "TooManySegments", "limit", 16L), "kind", "Key")), Optional.empty()))),
    Map.entry("delta: a 257-byte key the pattern accepts, refused by its size", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "upserts", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", 257L, "kind", "TextLength", "lower", 1L, "upper", 256L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta: a removed 257-byte key that breaks the pattern at its end: its size first", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 2L, "kind", "Decode", "path", List.of(w("key", w("head", "removes", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index")), "reason", w("actual", 257L, "kind", "TextLength", "lower", 1L, "upper", 256L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta: an empty key, refused by its size", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "upserts", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", 0L, "kind", "TextLength", "lower", 1L, "upper", 256L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta: a key of an empty segment, refused by its pattern", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "upserts", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", w("head", "a//b", "length", 4L), "kind", "PatternMismatch", "pattern", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*")), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta precedence: a 31-byte parent root, and head version 2^63: the parent first", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("error", w("actual", 31L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", "encoded"))), Optional.empty()))),
    Map.entry("delta precedence: head version 2^63, and an upserted key the grammar refuses: the head first", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "InvalidVersion", "reason", w("bits", 64L, "kind", "EncodedRange", "maximum", 9223372036854775807L))), Optional.empty()))),
    Map.entry("delta precedence: head version 2^63, and a 257-byte upserted key: the key's size first, as shape", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "upserts", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", 257L, "kind", "TextLength", "lower", 1L, "upper", 256L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta precedence: head version 2^63, and an upserted key of an empty segment: the key's pattern first, as shape", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "upserts", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "k", "length", 1L), "kind", "Key")), "reason", w("actual", w("head", "a//b", "length", 4L), "kind", "PatternMismatch", "pattern", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*")), "kind", "Value"))), Optional.empty()))),
    Map.entry("delta precedence: head version 2^63, and upserts that are not an array: the shape first", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 1L, "kind", "Decode", "path", List.of(w("key", w("head", "upserts", "length", 7L), "kind", "Key")), "reason", w("actual", "int", "expected", List.of("array"), "kind", "ExpectedType")), "kind", "Value"))), Optional.empty()))),
    Map.entry("chunk precedence: a history version 2^63 with a state root that is not bytes: the shape first", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "Malformed", "reason", w("cause", w("depth", 3L, "kind", "Decode", "path", List.of(w("key", w("head", "history", "length", 7L), "kind", "Key"), w("index", 0L, "kind", "Index"), w("key", w("head", "s", "length", 1L), "kind", "Key")), "reason", w("actual", "int", "expected", List.of("bytes"), "kind", "ExpectedType")), "kind", "Value"))), Optional.empty()))),
    Map.entry("chunk precedence: a history version 2^63 with a 31-byte state root: v first", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "InvalidVersion", "reason", w("bits", 64L, "kind", "EncodedRange", "maximum", 9223372036854775807L))), Optional.empty()))),
    Map.entry("replica: the first delta", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.empty()))),
    Map.entry("replica: the first delta, then version 1 again", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("head", "0000000000000001", "kind", "VersionNotIncreasing", "next", "0000000000000001")), Optional.empty()))),
    Map.entry("merkle inclusion: against another root", new Excluded(Unbound.ANSWERED_FALSE, new Ran(w("merkle", w("computed", "fd9059f90b02335e997391cf63cc3c4643189a71df05d8becc43f06875365b7d", "expected", "747064cc7b5acbbee230be16fd3faad34883f4c619a283631934a20e29a85970", "kind", "RootMismatch")), Optional.empty()))),
    Map.entry("merkle inclusion: a path one digest short", new Excluded(Unbound.ANSWERED_FALSE, new Ran(w("merkle", w("kind", "InvalidProof", "reason", w("kind", "PathTooShort", "proof", "inclusion"))), Optional.empty()))),
    Map.entry("merkle inclusion: precedence: a path one digest short, against another root: the path first", new Excluded(Unbound.ANSWERED_FALSE, new Ran(w("merkle", w("kind", "InvalidProof", "reason", w("kind", "PathTooShort", "proof", "inclusion"))), Optional.empty()))),
    Map.entry("merkle inclusion: precedence: an index not below the size, and a 31-byte leaf hash: the leaf hash first", new Excluded(Unbound.DECODED_FIRST, new Ran(w("merkle", w("kind", "Encoding", "reason", w("error", w("actual", 31L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", w("kind", "LeafHash")))), Optional.empty()))),
    Map.entry("merkle inclusion: precedence: a proof over the weight cap, against a 33-byte root: the root first", new Excluded(Unbound.DECODED_FIRST, new Ran(w("merkle", w("kind", "Encoding", "reason", w("error", w("actual", 33L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", w("kind", "Root")))), Optional.empty()))),
    Map.entry("merkle consistency: precedence: a 31-byte old root, and sizes 3 to 1: the old root first", new Excluded(Unbound.DECODED_FIRST, new Ran(w("merkle", w("kind", "Encoding", "reason", w("error", w("actual", 31L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", w("kind", "OldRoot")))), Optional.empty()))),
    Map.entry("merkle consistency: precedence: a 33-byte new root, and a saturated weight: the root first", new Excluded(Unbound.DECODED_FIRST, new Ran(w("merkle", w("kind", "Encoding", "reason", w("error", w("actual", 33L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", w("kind", "NewRoot")))), Optional.empty()))),
    // refused HeadSize(Head, false, 64) by the reference; a long holds no such size
    Map.entry("merkle verify: a head size of 2^63", new Excluded(Unbound.SIZE_PAST_LONG, new Ran(w("merkle", w("kind", "Encoding", "reason", w("bits", 64L, "head", "head", "kind", "HeadSize", "negative", false))), Optional.empty()))),
    Map.entry("merkle consistency verify: 1 to 3", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.of(true)))),
    Map.entry("merkle consistency verify: heads of sizes 2 and 3, against a proof from 1: false", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.of(false)))),
    Map.entry("merkle consistency verify: against another new root: false", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.of(false)))),
    Map.entry("merkle consistency verify: a saturated weight", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("cause", w("depth", 0L, "kind", "Decode", "path", List.of(), "reason", w("kind", "OverWeight", "limit", 16777216L)), "kind", "Value"))), Optional.empty()))),
    Map.entry("merkle consistency verify: a new size of -2^64", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("bits", 65L, "head", "newHead", "kind", "HeadSize", "negative", true))), Optional.empty()))),
    Map.entry("merkle consistency verify: an old size of -2^63", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("bits", 64L, "head", "oldHead", "kind", "HeadSize", "negative", true))), Optional.empty()))),
    Map.entry("merkle consistency verify: precedence: an old size of 2^63, and a saturated weight: the head first", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("bits", 64L, "head", "oldHead", "kind", "HeadSize", "negative", false))), Optional.empty()))),
    Map.entry("merkle consistency verify: precedence: an old size of 2^63, and a 33-byte new root: the old head first", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("bits", 64L, "head", "oldHead", "kind", "HeadSize", "negative", false))), Optional.empty()))),
    Map.entry("merkle consistency verify: precedence: a 31-byte old root, and an old size of -1: the root first", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("error", w("actual", 31L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", w("kind", "OldRoot")))), Optional.empty()))),
    Map.entry("merkle consistency verify: precedence: a new size of -1, and a saturated weight: the head first", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("bits", 1L, "head", "newHead", "kind", "HeadSize", "negative", true))), Optional.empty()))),
    Map.entry("merkle consistency verify: precedence: a 31-byte new root, and a saturated weight: the root first", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "Encoding", "reason", w("error", w("actual", 31L, "algorithm", "SHA-256", "expected", 32L, "kind", "InvalidLength"), "kind", "InvalidDigest", "subject", w("kind", "NewRoot")))), Optional.empty()))),
    Map.entry("merkle consistency verify: precedence: a proof from 3 to 1, against heads of 3 and 1: the proof first", new Excluded(Unbound.NO_CALL, new Ran(w("merkle", w("kind", "InvalidSizes", "newSize", 1L, "oldSize", 3L)), Optional.empty()))),
    Map.entry("commit: a batch whose delta weighs exactly 2^24", new Excluded(Unbound.NO_CALL, new Ran(ACCEPTED, Optional.empty()))),
    Map.entry("commit: a batch whose delta would weigh 2^24 + 1, refused before anything is written", new Excluded(Unbound.NO_CALL, new Ran(w("versionedTrie", w("kind", "TooLarge", "limit", 16777216L, "subject", w("kind", "Delta"))), Optional.empty())))
  );

  private static Labels.RefusalCheck refusalCheck(Value.Map c) {
    return label(Labels.RefusalCheck.values(), str(c, "check"));
  }

  private static Optional<Unbound> unbound(Value.Map c) {
    return Optional.ofNullable(EXCLUDED.get(str(c, "name"))).map(Excluded::why);
  }

  /** A verdict other than {@code true}, which no row records: a case answered so fails. */
  private enum Verdict {
    FALSE
  }

  /** A Merkle verification's outcome: {@code true} is {@code accepted}, and a refusal the family's whole error. */
  private static Ran verdict(Result<Boolean, MerkleError> r) {
    return new Ran(r.fold(e -> Map.of("merkle", ProofErrorWire.merkle(e)), held -> held ? Labels.Accepted.ACCEPTED.wire() : Verdict.FALSE), Optional.empty());
  }

  /** A case's result as its row records it: the outcome, and a Boolean check's verdict on an accepted call ({@code holds}). */
  private record Ran(Object outcome, Optional<Boolean> holds) {}

  /** A row's outcome and verdict. */
  private static Ran recorded(Value.Map c) {
    return new Ran(ErrorWire.row(c, "outcome"), opt(c, "holds").map(h -> bool(c, "holds")));
  }

  /** A Boolean check's result: {@code accepted} with its verdict, or the family's whole refusal under its name. */
  private static <E> Ran held(Result<Boolean, E> r, String family, Function<E, Map<String, Object>> wire) {
    return new Ran(r.fold(e -> Map.of(family, wire.apply(e)), x -> Labels.Accepted.ACCEPTED.wire()), r.fold(e -> Optional.empty(), Optional::of));
  }

  /** A trusted root of the default width, which no refusal case's proof decodes against before it is refused. */
  private static final byte[] ANY_ROOT = new byte[32];

  /** A case's outcome as its row writes it: {@code accepted}, or the family's whole refusal under the family's name. */
  private static <T, E> Ran refusal(Result<T, E> r, String family, Function<E, Map<String, Object>> wire) {
    return new Ran(r.fold(e -> Map.of(family, wire.apply(e)), x -> Labels.Accepted.ACCEPTED.wire()), Optional.empty());
  }

  /** A trie lookup as the check answers it: a key the proof does not cover is {@code NotCovered}. */
  private static Result<Trie.Lookup, TrieError> covered(Trie.Lookup lookup) {
    return switch (lookup) {
      case Trie.Lookup.NotCovered n -> Result.err(new TrieError.NotCovered(TrieError.Query.KEY));
      case Trie.Lookup.Present p -> Result.ok(lookup);
      case Trie.Lookup.Absent a -> Result.ok(lookup);
    };
  }

  /** A bound case's outcome, by its check (conformance.md section 6), each argument checked in the check's order. */
  private static Ran refusalOutcome(Labels.RefusalCheck check, Value.Map c) {
    final Value input = built(get(c, "input"));
    return switch (check) {
      case VT_STATE -> refusal(
        VersionedTrie.verifyState(REFUSAL_WIDTH, SHA256, hexAt(c, "root"), input).flatMap(s -> s.lookup(str(c, "stateKey"))),
        "versionedTrie",
        ProofErrorWire::versionedTrie
      );
      case VT_HISTORICAL -> refusal(
        VersionedTrie.verifyHistoricalKey(REFUSAL_WIDTH, SHA256, hexAt(c, "root"), input, num(c, "at")).flatMap(s -> s.lookup(str(c, "stateKey"))),
        "versionedTrie",
        ProofErrorWire::versionedTrie
      );
      case TRIE_LOOKUP -> refusal(
        Trie.check(SHA256, mode(map(get(c, "mode"))), hexAt(c, "root"), input).flatMap(p -> p.lookup(hexAt(c, "key"))).flatMap(ProofVectorsTest::covered),
        "trie",
        ProofErrorWire::trie
      );
      case POSEIDON_PROOF -> refusal(Poseidon.decode(input), "poseidonMerkle", ProofErrorWire::poseidonMerkle);
      // the binding decodes a versioned proof before it binds it to the caller's root, of the default width here
      case VT_PROOF -> refusal(VersionedTrie.verifyState(REFUSAL_WIDTH, SHA256, ANY_ROOT, input), "versionedTrie", ProofErrorWire::versionedTrie);
      case MERKLE_INCLUSION -> verdict(
        Merkle.decodeInclusion(SHA256, input)
          .flatMap(p -> Merkle.verifyInclusion(Merkle.Profile.DILF4S, SHA256, hexAt(c, "root"), hexAt(c, "leafHash"), p))
      );
      case MERKLE_CONSISTENCY -> verdict(
        Merkle.decodeConsistency(SHA256, input)
          .flatMap(p -> Merkle.verifyConsistency(Merkle.Profile.DILF4S, SHA256, hexAt(c, "oldRoot"), hexAt(c, "root"), p))
      );
      case MERKLE_VERIFY -> held(Merkle.verifyLeaf(SHA256, hexAt(c, "root"), num(c, "size"), built(get(c, "claim")), input), "merkle", ProofErrorWire::merkle);
      case TRIE_VERIFY -> held(
        Trie.verify(SHA256, mode(map(get(c, "mode"))), hexAt(c, "root"), hexAt(c, "key"), opt(c, "claim").map(V::built), input),
        "trie",
        ProofErrorWire::trie
      );
      case TRIE_PREFIX_VERIFY -> {
        final List<Map.Entry<byte[], Value>> entries = rows(c, "entries").stream().map(e -> Map.entry(hexAt(e, "key"), built(get(e, "value")))).toList();
        yield held(Trie.verifyPrefix(SHA256, mode(map(get(c, "mode"))), hexAt(c, "root"), hexAt(c, "prefix"), entries, input), "trie", ProofErrorWire::trie);
      }
      case TRIE_RANGE_VERIFY -> {
        final List<Map.Entry<byte[], Value>> entries = rows(c, "entries").stream().map(e -> Map.entry(hexAt(e, "key"), built(get(e, "value")))).toList();
        // no "until" is unbounded above
        final Optional<byte[]> until = opt(c, "until").map(u -> hexAt(c, "until"));
        yield held(Trie.verifyRange(SHA256, mode(map(get(c, "mode"))), hexAt(c, "root"), hexAt(c, "from"), until, entries, input), "trie", ProofErrorWire::trie);
      }
      case VT_VALUE, VT_CHUNK, VT_DELTA, VT_REPLICA, VT_COMMIT, MERKLE_CONSISTENCY_VERIFY -> throw new MisplacedLabel("the refusal cases the binding calls", check);
    };
  }

  /**
   * {@code refusals_v3.json}: every case the binding has a call for gives its row's outcome whole. The cases of a check
   * it has no call for, and the Merkle cases it answers another way ({@link Unbound}, by exact name), are left out and
   * counted; the Scala reference replays each of them whole ({@code RefusalVectors}).
   */
  @Test
  void refusals() throws IOException {
    final List<Value.Map> cases = rows(file("refusals_v3.json"), "cases");
    final List<Value.Map> bound = cases.stream().filter(c -> unbound(c).isEmpty()).toList();
    assertAll(Stream.concat(
      Stream.<Executable>of(
        () -> assertEquals(
          Map.ofEntries(
            Map.entry(Labels.RefusalCheck.VT_VALUE, 6L),
            Map.entry(Labels.RefusalCheck.VT_CHUNK, 6L),
            Map.entry(Labels.RefusalCheck.VT_DELTA, 14L),
            Map.entry(Labels.RefusalCheck.VT_PROOF, 8L),
            Map.entry(Labels.RefusalCheck.VT_STATE, 4L),
            Map.entry(Labels.RefusalCheck.VT_HISTORICAL, 1L),
            Map.entry(Labels.RefusalCheck.VT_REPLICA, 2L),
            Map.entry(Labels.RefusalCheck.VT_COMMIT, 2L),
            Map.entry(Labels.RefusalCheck.MERKLE_INCLUSION, 9L),
            Map.entry(Labels.RefusalCheck.MERKLE_CONSISTENCY, 5L),
            Map.entry(Labels.RefusalCheck.TRIE_LOOKUP, 8L),
            Map.entry(Labels.RefusalCheck.POSEIDON_PROOF, 5L),
            Map.entry(Labels.RefusalCheck.MERKLE_VERIFY, 9L),
            Map.entry(Labels.RefusalCheck.TRIE_VERIFY, 10L),
            Map.entry(Labels.RefusalCheck.TRIE_PREFIX_VERIFY, 5L),
            Map.entry(Labels.RefusalCheck.MERKLE_CONSISTENCY_VERIFY, 12L),
            Map.entry(Labels.RefusalCheck.TRIE_RANGE_VERIFY, 17L)
          ),
          cases.stream().collect(Collectors.groupingBy(ProofVectorsTest::refusalCheck, Collectors.counting())),
          "the cases of each check"
        ),
        () -> assertEquals(
          Map.of(Unbound.NO_CALL, 42L, Unbound.ANSWERED_FALSE, 3L, Unbound.DECODED_FIRST, 4L, Unbound.SIZE_PAST_LONG, 1L),
          cases.stream().flatMap(c -> unbound(c).stream()).collect(Collectors.groupingBy(Function.identity(), Collectors.counting())),
          "the cases left out, by why"
        ),
        () -> assertEquals(
          EXCLUDED.keySet(),
          cases.stream().map(c -> str(c, "name")).filter(EXCLUDED::containsKey).collect(Collectors.toSet()),
          "every case left out names a case"
        ),
        () -> assertEquals(50, cases.size() - bound.size(), "the cases left out"),
        () -> assertEquals(
          cases.stream().filter(c -> NO_CALL_CHECKS.contains(refusalCheck(c))).map(c -> str(c, "name")).collect(Collectors.toSet()),
          EXCLUDED.entrySet().stream().filter(e -> e.getValue().why() == Unbound.NO_CALL).map(Map.Entry::getKey).collect(Collectors.toSet()),
          "every case of a check the binding has no call for is left out as such, and no other"
        ),
        () -> assertEquals(15, cases.stream().filter(c -> opt(c, "holds").isPresent()).count(), "the verdicts the rows record"),
        () -> assertEquals(73, bound.size(), "the cases the binding calls")
      ),
      Stream.concat(
        cases.stream()
          .filter(c -> EXCLUDED.containsKey(str(c, "name")))
          .map(c -> (Executable) () -> assertEquals(EXCLUDED.get(str(c, "name")).row(), recorded(c), str(c, "name") + ": left out, its row's whole outcome and verdict")),
        bound.stream().map(c -> (Executable) () -> assertEquals(recorded(c), refusalOutcome(refusalCheck(c), c), str(c, "name")))
      )
    ));
  }

  @Test
  void poseidon() throws IOException {
    final Value.Map p = file("poseidon_v1.json");
    final Value.Map merkle = map(get(p, "merkle"));
    final int depth = (int) num(merkle, "depth");
    final List<Map.Entry<BigInteger, BigInteger>> leaves = map(get(merkle, "leaves")).entries().entrySet().stream()
      .map(e -> Map.entry(new BigInteger(e.getKey()), new BigInteger(text(e.getValue())))).toList();
    final BigInteger root = new BigInteger(str(merkle, "root"));
    assertAll(Stream.of(
      rows(p, "poseidon").stream().map(r -> (Executable) () -> {
        final List<BigInteger> inputs = items(get(r, "inputs")).stream().map(x -> new BigInteger(text(x))).toList();
        assertEquals(new BigInteger(str(r, "output")), ok(Poseidon.hash(inputs), "hash"), "Poseidon " + inputs);
      }),
      Stream.<Executable>of(() -> assertEquals(root, ok(Poseidon.treeRoot(depth, leaves), "root"), "the tree's root")),
      rows(merkle, "proofs").stream().map(r -> (Executable) () -> {
        final BigInteger position = new BigInteger(str(r, "position"));
        final Poseidon.MerkleProof proof = new Poseidon.MerkleProof(position, items(get(r, "siblings")).stream().map(x -> new BigInteger(text(x))).toList());
        assertEquals(proof, ok(Poseidon.treeProof(depth, leaves, position), "proof"), "the proof of " + position);
        final BigInteger leaf = leaves.stream().filter(e -> e.getKey().equals(position)).map(Map.Entry::getValue).findFirst().orElse(BigInteger.ZERO);
        assertEquals(true, ok(Poseidon.verifyInclusion(leaf, proof, root, depth), "verify"), "the proof of " + position + " verifies");
        // a root, like a leaf, is a field element: one outside the field is refused, never a mismatch
        final PoseidonMerkleError.Kind encoding = PoseidonMerkleError.Kind.ENCODING;
        assertAll(Stream.of(Poseidon.MODULUS, BigInteger.ONE.negate()).flatMap(bad -> Stream.of(
          () -> assertEquals(encoding, err(Poseidon.verifyInclusion(leaf, proof, bad, depth), "a bad root").kind(), "inclusion under root " + bad),
          () -> assertEquals(encoding, err(Poseidon.verifyAbsence(proof, bad, depth), "a bad root").kind(), "absence under root " + bad),
          () -> assertEquals(encoding, err(Poseidon.verifyInclusion(bad, proof, root, depth), "a bad leaf").kind(), "inclusion of leaf " + bad)
        )));
        // the depth is the verifier's: a path of another length is refused, and a depth out of range before it
        final Poseidon.MerkleProof shorter = new Poseidon.MerkleProof(BigInteger.ZERO, proof.siblings().subList(1, depth));
        assertAll(
          () -> assertEquals(new PoseidonMerkleError.DepthMismatch(depth, depth - 1), err(Poseidon.verifyInclusion(leaf, shorter, root, depth), "a shorter path"), "a shorter path"),
          () -> assertEquals(new PoseidonMerkleError.DepthMismatch(depth - 1, depth), err(Poseidon.verifyInclusion(leaf, proof, root, depth - 1), "a longer path"), "a longer path"),
          () -> assertEquals(new PoseidonMerkleError.DepthMismatch(depth, depth - 1), err(Poseidon.verifyAbsence(shorter, root, depth), "a shorter path"), "absence on a shorter path"),
          () -> assertEquals(new PoseidonMerkleError.Depth(false, 0), err(Poseidon.verifyInclusion(leaf, proof, root, 0), "depth 0"), "depth 0"),
          () -> assertEquals(new PoseidonMerkleError.Depth(false, 9), err(Poseidon.verifyAbsence(proof, root, 257), "depth 257"), "depth 257"),
          () -> assertEquals(new PoseidonMerkleError.Depth(true, 1), err(Poseidon.verifyAbsence(proof, root, -1), "depth -1"), "depth -1"),
          () -> assertEquals(new PoseidonMerkleError.Depth(true, 32), err(Poseidon.verifyInclusion(leaf, proof, root, Integer.MIN_VALUE), "the least depth"), "the least depth"),
          () -> assertEquals(new PoseidonMerkleError.Depth(false, 0), err(Poseidon.verifyInclusion(leaf, proof, Poseidon.MODULUS, 0), "depth 0 before the root"), "the depth before the root")
        );
        assertEquals(proof, ok(Poseidon.decode(ok(Poseidon.encode(proof), "encode")), "decode"), "its canonical form reads back");
      }),
      rows(p, "builds").stream().map(b -> (Executable) () -> {
        final List<Map.Entry<BigInteger, BigInteger>> entries = rows(b, "entries").stream()
          .map(e -> Map.entry(new BigInteger(str(e, "position")), new BigInteger(str(e, "leaf")))).toList();
        assertEquals(new BigInteger(str(b, "root")), ok(Poseidon.treeRoot((int) num(b, "depth"), entries), "build"), "a build of depth " + num(b, "depth"));
      })
    ).flatMap(s -> s));
  }

  /** A {@code groth16} row's Groth16 refusal, {@code Malformed}, as a row is read ({@link ErrorWire#row}). */
  private static Map<String, Object> groth16Malformed(Map<String, Object> reason) {
    return w("error", w("kind", "Malformed", "reason", reason));
  }

  /**
   * Every {@code groth16} row of {@code zk_v3.json}, by exact name in file order, with its row's whole outcome: none runs.
   * Each builds a key from its points, which this binding has no call for (it has no raw-key verifier: it verifies SP1's
   * proofs under SP1's key, as the reference's typed key is built). The Rust, TypeScript and Python SDKs and the SP1
   * guest run them.
   */
  private static final List<Map.Entry<String, Object>> GROTH16_UNRUN = List.of(
    Map.entry("SP1's key, the premium proof and its five inputs: verifies", "verified"),
    Map.entry("four inputs", groth16Malformed(w("kind", "InputCount", "expected", 5L, "actual", 4L))),
    Map.entry("six inputs", groth16Malformed(w("kind", "InputCount", "expected", 5L, "actual", 6L))),
    Map.entry("four inputs and A.x equal to p: A's coordinates first", groth16Malformed(w("kind", "NonCanonical", "coordinate", "aX"))),
    Map.entry("four inputs, the first not in Fr: the count first", groth16Malformed(w("kind", "InputCount", "expected", 5L, "actual", 4L))),
    Map.entry("four inputs and B.x.imag equal to p: the count first", groth16Malformed(w("kind", "InputCount", "expected", 5L, "actual", 4L))),
    Map.entry("input 2 not in Fr", w("error", w("kind", "InvalidProof", "reason", w("kind", "InputNotInField", "index", 2L)))),
    Map.entry("inputs 1 and 3 not in Fr: the first by its position", w("error", w("kind", "InvalidProof", "reason", w("kind", "InputNotInField", "index", 1L)))),
    Map.entry("an empty IC", groth16Malformed(w("kind", "EmptyIc"))),
    Map.entry("alpha the identity", groth16Malformed(w("kind", "KeyIdentity", "point", "alpha"))),
    Map.entry("delta the identity", groth16Malformed(w("kind", "KeyIdentity", "point", "delta"))),
    Map.entry("IC_3 the identity", groth16Malformed(w("kind", "KeyIdentity", "point", "ic", "index", 3L))),
    Map.entry("an empty IC and alpha the identity: the IC first", groth16Malformed(w("kind", "EmptyIc"))),
    Map.entry("beta and IC_0 the identity: beta first", groth16Malformed(w("kind", "KeyIdentity", "point", "beta"))),
    Map.entry("an empty IC and alpha 63 bytes: alpha's width first", groth16Malformed(w("kind", "Width", "subject", "alpha", "expected", 64L, "actual", 63L))),
    Map.entry("IC_2 65 bytes and alpha the identity: every width first", groth16Malformed(w("kind", "Width", "subject", "ic", "index", 2L, "expected", 64L, "actual", 65L))),
    Map.entry("delta 127 bytes and IC_1 63 bytes: delta first", groth16Malformed(w("kind", "Width", "subject", "delta", "expected", 128L, "actual", 127L)))
  );

  @Test
  void zk() throws IOException {
    final Value.Map z = file("zk_v3.json");
    assertEquals(
      List.of(21, 24, 22, 31, 17),
      Stream.of("add", "mul", "pairing", "sp1Groth16", "groth16").map(s -> rows(z, s).size()).toList()
    );
    assertEquals(
      GROTH16_UNRUN,
      rows(z, "groth16").stream().map(r -> Map.entry(str(r, "name"), ErrorWire.row(r, "result"))).toList(),
      "the groth16 rows this binding does not run: each by name, with its whole outcome"
    );
    assertAll(Stream.of(
      rows(z, "add").stream().map(r -> (Executable) () -> point(r, Zk.add(hexAt(r, "a"), hexAt(r, "b")))),
      rows(z, "mul").stream().map(r -> (Executable) () -> point(r, Zk.mul(hexAt(r, "point"), hexAt(r, "scalar")))),
      rows(z, "pairing").stream().map(r -> (Executable) () -> {
        final var got = Zk.pairing(rows(r, "pairs").stream().map(x -> Map.entry(hexAt(x, "g1"), hexAt(x, "g2"))).toList());
        final Object actual = switch (got) {
          case Result.Ok<Boolean, xyz.kd5ujc.dilf4s.error.ZkError> o -> Map.of("value", o.value());
          case Result.Err<Boolean, xyz.kd5ujc.dilf4s.error.ZkError> e -> Map.of("error", ErrorWire.zk(e.error()));
        };
        assertEquals(ErrorWire.row(r, "result"), actual, str(r, "name"));
      }),
      rows(z, "sp1Groth16").stream().map(r -> (Executable) () -> {
        final var got = Zk.sp1Verify(hexAt(r, "programVKey"), hexAt(r, "publicValues"), hexAt(r, "proofBytes"));
        assertEquals(ErrorWire.row(r, "result"), ErrorWire.outcome(got, "verified", ErrorWire::groth16), str(r, "name"));
      })
    ).flatMap(s -> s));
  }

  private static void point(Value.Map r, Result<byte[], xyz.kd5ujc.dilf4s.error.ZkError> got) {
    final Object actual = switch (got) {
      case Result.Ok<byte[], xyz.kd5ujc.dilf4s.error.ZkError> o -> Map.of("point", hex(o.value()));
      case Result.Err<byte[], xyz.kd5ujc.dilf4s.error.ZkError> e -> Map.of("error", ErrorWire.zk(e.error()));
    };
    assertEquals(ErrorWire.row(r, "result"), actual, str(r, "name"));
  }
}
