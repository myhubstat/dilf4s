package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.util.AbstractList;
import java.util.AbstractMap;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.SchemaReason;
import xyz.kd5ujc.dilf4s.error.TrieError;

final class TrieErrorTest {
  private static final Hashing.Algorithm SHA256 = Hashing.Algorithm.SHA_256;

  /** A trusted root of {@code actual} bytes, refused by its typed digest subject and the hash's refusal. */
  private static TrieError rootWidth(long actual) {
    return new TrieError.Encoding(new TrieError.EncodingReason.InvalidDigest(new TrieError.DigestSubject.Root(), new HashError.InvalidLength(SHA256, 32, actual)));
  }

  private static Value.Map named(List<Value.Map> rows, String name) {
    final List<Value.Map> found = rows.stream().filter(r -> str(r, "name").equals(name)).toList();
    assertEquals(1, found.size(), name);
    return found.getFirst();
  }

  @Test
  void checkRefusesATrustedRootOfAnotherWidthFirst() throws IOException {
    final Value.Map fixture = named(rows(file("trie_v3.json"), "fixtures"), "fixed-2");
    final Trie.KeyMode mode = ok(Trie.fixed(2), "fixed");
    final String root = str(fixture, "root");
    final Value proof = cbor(str(map(get(fixture, "proof")), "cbor"));
    assertEquals(rootWidth(0), err(Trie.check(SHA256, mode, new byte[0], proof), "an empty root"));
    assertEquals(rootWidth(31), err(Trie.check(SHA256, mode, new byte[31], proof), "a short root"));
    assertEquals(rootWidth(33), err(Trie.check(SHA256, mode, new byte[33], proof), "a long root"));
    assertEquals(new TrieError.RootMismatch("00".repeat(32), root), err(Trie.check(SHA256, mode, new byte[32], proof), "another root"));
  }

  /** A claimed entry that counts the reads of its key. */
  private static final class CountedEntry extends AbstractMap.SimpleImmutableEntry<byte[], Value> {
    private static final long serialVersionUID = 1L;

    private final transient AtomicInteger reads;

    CountedEntry(byte[] key, Value value, AtomicInteger reads) {
      super(key, value);
      this.reads = reads;
    }

    @Override
    public byte[] getKey() {
      reads.incrementAndGet();
      return super.getKey();
    }
  }

  private static List<Integer> counts(List<AtomicInteger> reads) {
    return reads.stream().map(AtomicInteger::get).toList();
  }

  /** The caller's claims as a list that counts each element's fetches, by index. */
  private static final class CountedList extends AbstractList<Map.Entry<byte[], Value>> {
    private final List<Map.Entry<byte[], Value>> entries;
    private final List<AtomicInteger> fetches;

    CountedList(List<Map.Entry<byte[], Value>> entries, List<AtomicInteger> fetches) {
      this.entries = entries;
      this.fetches = fetches;
    }

    @Override
    public Map.Entry<byte[], Value> get(int index) {
      fetches.get(index).incrementAndGet();
      return entries.get(index);
    }

    @Override
    public int size() {
      return entries.size();
    }
  }

  @Test
  void listingsRefuseARootOfAnotherWidthBeforeTheyReadAClaim() {
    final Trie.KeyMode mode = ok(Trie.variable(4), "variable");
    final Value proof = Value.nul();
    final List<AtomicInteger> reads = List.of(new AtomicInteger(), new AtomicInteger(), new AtomicInteger());
    final List<AtomicInteger> fetches = List.of(new AtomicInteger(), new AtomicInteger(), new AtomicInteger());
    final List<Map.Entry<byte[], Value>> entries = new CountedList(List.of(
      new CountedEntry(new byte[] {1}, Value.integer(1), reads.get(0)),
      new CountedEntry(new byte[] {2}, Value.nul(), reads.get(1)),
      new CountedEntry(new byte[] {3}, Value.integer(3), reads.get(2))), fetches);
    assertEquals(rootWidth(31), err(Trie.verifyPrefix(SHA256, mode, new byte[31], new byte[0], entries, proof), "a prefix listing, a short root"));
    assertEquals(rootWidth(33), err(Trie.verifyRange(SHA256, mode, new byte[33], new byte[0], Optional.of(new byte[] {9}), entries, proof), "a range listing, a long root"));
    assertEquals(List.of(0, 0, 0), counts(fetches), "a root of another width is refused before any entry is fetched");
    assertEquals(List.of(0, 0, 0), counts(reads), "or any key read");
    assertEquals(new TrieError.Encoding(new TrieError.EncodingReason.NullEntryValue()),
      err(Trie.verifyRange(SHA256, mode, new byte[32], new byte[0], Optional.empty(), entries, proof), "a range listing, a null second value"));
    assertEquals(List.of(1, 1, 1), counts(fetches), "the list read once, whole, before any claim is checked");
    assertEquals(List.of(1, 1, 1), counts(reads), "each key read once, and checked and copied from that read");
  }

  private static final long MAX_PROOF_WEIGHT = 16777216L;

  /** A bytes value over the proof weight cap: bytes weigh one more than their length. */
  private static Value overCap() {
    return bytesValue(new byte[(int) MAX_PROOF_WEIGHT]);
  }

  @Test
  void theProofsWeightIsCheckedAfterTheClaimsBeforeTheProofDecodes() {
    final Trie.KeyMode mode = ok(Trie.fixed(1), "fixed");
    final byte[] root = new byte[32];
    final Value heavy = overCap();
    final Value one = Value.integer(1);
    final TrieError over = new TrieError.Encoding(new TrieError.EncodingReason.ProofWeight(MAX_PROOF_WEIGHT));
    final TrieError tooLarge = new TrieError.TooLarge(MAX_PROOF_WEIGHT);
    assertEquals(new TrieError.InvalidKey(new TrieError.KeyReason.FixedLength(1, 2)),
      err(Trie.verify(SHA256, mode, root, new byte[] {1, 2}, Optional.of(one), heavy), "a lookup: the key first"));
    assertEquals(tooLarge, err(Trie.verify(SHA256, mode, root, new byte[] {1}, Optional.of(heavy), heavy), "a lookup: then the claim's weight"));
    assertEquals(over, err(Trie.verify(SHA256, mode, root, new byte[] {1}, Optional.of(one), heavy), "a lookup: then the proof's weight"));
    final List<Map.Entry<byte[], Value>> nullFirst = List.of(Map.entry(new byte[] {1}, Value.nul()), Map.entry(new byte[] {1, 2}, one));
    final List<Map.Entry<byte[], Value>> claimsOver = List.of(Map.entry(new byte[] {1}, heavy));
    final TrieError nullEntry = new TrieError.Encoding(new TrieError.EncodingReason.NullEntryValue());
    assertEquals(nullEntry, err(Trie.verifyPrefix(SHA256, mode, root, new byte[0], nullFirst, heavy), "a prefix: a null claim first"));
    assertEquals(nullEntry, err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), nullFirst, heavy), "a range: a null claim first"));
    assertEquals(tooLarge, err(Trie.verifyPrefix(SHA256, mode, root, new byte[0], claimsOver, heavy), "a prefix: the claims' weight first"));
    assertEquals(tooLarge, err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), claimsOver, heavy), "a range: the claims' weight first"));
    final List<AtomicInteger> reads = List.of(new AtomicInteger(), new AtomicInteger());
    final List<AtomicInteger> fetches = List.of(new AtomicInteger(), new AtomicInteger());
    final List<Map.Entry<byte[], Value>> checked = new CountedList(List.of(
      new CountedEntry(new byte[] {1}, one, reads.get(0)),
      new CountedEntry(new byte[] {2}, one, reads.get(1))), fetches);
    assertEquals(over, err(Trie.verifyPrefix(SHA256, mode, root, new byte[0], checked, heavy), "a prefix: then the proof's weight"));
    assertEquals(over, err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), checked, heavy), "a range: then the proof's weight"));
    assertEquals(List.of(2, 2), counts(fetches), "each call fetches each entry once");
    assertEquals(List.of(2, 2), counts(reads), "and reads each key once: its check and its copy share that read");
  }

  /**
   * A claimed entry whose caller reuses one array: {@code getKey} writes the entry's key into it and returns it, and
   * {@code getValue} scribbles over it.
   */
  private static final class Reused implements Map.Entry<byte[], Value> {
    private final byte[] shared;
    private final byte[] key;
    private final Value value;

    Reused(byte[] shared, byte[] key, Value value) {
      this.shared = shared;
      this.key = key;
      this.value = value;
    }

    @Override
    public byte[] getKey() {
      System.arraycopy(key, 0, shared, 0, key.length);
      return shared;
    }

    @Override
    public Value getValue() {
      java.util.Arrays.fill(shared, (byte) 0xff);
      return value;
    }

    @Override
    public Value setValue(Value v) {
      throw new UnsupportedOperationException("a claim is read, never written");
    }
  }

  @Test
  void aListingHoldsEachKeyAsItsEntryReturnedIt() throws IOException {
    final Value.Map c = named(rows(file("refusals_v3.json"), "cases"), "trie range verify: [0x01, unbounded) lists both keys");
    final Trie.KeyMode mode = ok(Trie.fixed(1), "fixed");
    final Value proof = built(get(c, "input"));
    final byte[] root = hexAt(c, "root");
    final List<Map.Entry<byte[], Value>> copied = rows(c, "entries").stream().map(e -> Map.entry(hexAt(e, "key"), built(get(e, "value")))).toList();
    assertEquals(true, ok(Trie.verifyRange(SHA256, mode, root, hexAt(c, "from"), Optional.empty(), copied, proof), "a range, keys of their own"));
    assertEquals(true, ok(Trie.verifyPrefix(SHA256, mode, root, new byte[] {1}, copied.subList(0, 1), proof), "a prefix, keys of their own"));
    final byte[] shared = new byte[1];
    final List<Map.Entry<byte[], Value>> reused = rows(c, "entries").stream()
      .<Map.Entry<byte[], Value>>map(e -> new Reused(shared, hexAt(e, "key"), built(get(e, "value"))))
      .toList();
    assertEquals(true, ok(Trie.verifyRange(SHA256, mode, root, hexAt(c, "from"), Optional.empty(), reused, proof), "a range, one array for every key"));
    assertEquals(true, ok(Trie.verifyPrefix(SHA256, mode, root, new byte[] {1}, reused.subList(0, 1), proof), "a prefix, one array for every key"));
  }

  /** A claimed entry whose {@code getValue} first runs {@code rewrite}, the caller's code changing arrays it passed. */
  private static final class Rewriting implements Map.Entry<byte[], Value> {
    private final byte[] key;
    private final Value value;
    private final Runnable rewrite;

    Rewriting(byte[] key, Value value, Runnable rewrite) {
      this.key = key;
      this.value = value;
      this.rewrite = rewrite;
    }

    @Override
    public byte[] getKey() {
      return key;
    }

    @Override
    public Value getValue() {
      rewrite.run();
      return value;
    }

    @Override
    public Value setValue(Value v) {
      throw new UnsupportedOperationException("a claim is read, never written");
    }
  }

  @Test
  void aListingAnswersTheRootAndQueryItWasGiven() throws IOException {
    final List<Value.Map> cases = rows(file("refusals_v3.json"), "cases");
    final Value.Map c = named(cases, "trie range verify: [0x01, 0x02) lists key 0x01");
    final Trie.KeyMode mode = ok(Trie.fixed(1), "fixed");
    final Value proof = built(get(c, "input"));
    final Map.Entry<byte[], Value> first = Map.entry(hexAt(rows(c, "entries").getFirst(), "key"), built(get(rows(c, "entries").getFirst(), "value")));
    final byte[] rangeRoot = hexAt(c, "root");
    final byte[] until = hexAt(c, "until");
    final Runnable rewriteRange = () -> {
      java.util.Arrays.fill(until, (byte) 1);
      java.util.Arrays.fill(rangeRoot, (byte) 0);
    };
    assertEquals(true, ok(Trie.verifyRange(SHA256, mode, rangeRoot, hexAt(c, "from"), Optional.of(until), List.of(new Rewriting(first.getKey(), first.getValue(), rewriteRange)), proof),
      "a range whose root and until a claim's getter rewrites: [0x01, 0x02) still"));
    final byte[] prefixRoot = hexAt(c, "root");
    final byte[] prefix = new byte[] {1};
    final Runnable rewritePrefix = () -> {
      java.util.Arrays.fill(prefix, (byte) 2);
      java.util.Arrays.fill(prefixRoot, (byte) 0);
    };
    assertEquals(true, ok(Trie.verifyPrefix(SHA256, mode, prefixRoot, prefix, List.of(new Rewriting(first.getKey(), first.getValue(), rewritePrefix)), proof),
      "a prefix whose root and bytes a claim's getter rewrites: 0x01 still"));
    // a query is taken to the mode's longest key plus one byte: a longer one answers as it would whole
    final byte[] root = hexAt(c, "root");
    final Value.Map both = named(cases, "trie range verify: [0x01, unbounded) lists both keys");
    final List<Map.Entry<byte[], Value>> bothEntries = rows(both, "entries").stream().map(e -> Map.entry(hexAt(e, "key"), built(get(e, "value")))).toList();
    final byte[] longUntil = new byte[65];
    longUntil[0] = 2;
    final byte[] longPrefix = new byte[65];
    longPrefix[0] = 1;
    assertEquals(true, ok(Trie.verifyRange(SHA256, mode, root, new byte[] {1}, Optional.of(longUntil), bothEntries, proof), "[0x01, 0x02 00..): both keys"));
    assertEquals(false, ok(Trie.verifyRange(SHA256, mode, root, new byte[] {1}, Optional.of(longUntil), List.of(first), proof), "[0x01, 0x02 00..): not key 0x01 alone"));
    assertEquals(true, ok(Trie.verifyPrefix(SHA256, mode, root, longPrefix, List.of(), proof), "0x01 00..: no key"));
    assertEquals(false, ok(Trie.verifyPrefix(SHA256, mode, root, longPrefix, List.of(first), proof), "0x01 00..: not key 0x01"));
  }

  /** A claimed entry whose key or value the caller returns once, and then as null. */
  private static final class Vanishing implements Map.Entry<byte[], Value> {
    private final byte[] key;
    private final Value value;
    private final boolean keyVanishes;
    private final AtomicInteger reads = new AtomicInteger();

    Vanishing(byte[] key, Value value, boolean keyVanishes) {
      this.key = key;
      this.value = value;
      this.keyVanishes = keyVanishes;
    }

    @Override
    public byte[] getKey() {
      return keyVanishes && reads.getAndIncrement() > 0 ? null : key;
    }

    @Override
    public Value getValue() {
      return !keyVanishes && reads.getAndIncrement() > 0 ? null : value;
    }

    @Override
    public Value setValue(Value v) {
      throw new UnsupportedOperationException("a claim is read, never written");
    }
  }

  /** The caller's claims as a list whose element at {@code vanishing} is there once, then null. */
  private static final class VanishingList extends AbstractList<Map.Entry<byte[], Value>> {
    private final List<Map.Entry<byte[], Value>> entries;
    private final int vanishing;
    private final AtomicInteger fetches = new AtomicInteger();

    VanishingList(List<Map.Entry<byte[], Value>> entries, int vanishing) {
      this.entries = entries;
      this.vanishing = vanishing;
    }

    @Override
    public Map.Entry<byte[], Value> get(int index) {
      return index == vanishing && fetches.getAndIncrement() > 0 ? null : entries.get(index);
    }

    @Override
    public int size() {
      return entries.size();
    }
  }

  @Test
  void aClaimIsReadOnceAndTakenAsItWasRead() throws IOException {
    final Value.Map c = named(rows(file("refusals_v3.json"), "cases"), "trie range verify: [0x01, unbounded) lists both keys");
    final Trie.KeyMode mode = ok(Trie.fixed(1), "fixed");
    final Value proof = built(get(c, "input"));
    final byte[] root = hexAt(c, "root");
    final byte[] from = hexAt(c, "from");
    final List<Value.Map> claims = rows(c, "entries");
    final List<Map.Entry<byte[], Value>> plain = claims.stream().map(e -> Map.entry(hexAt(e, "key"), built(get(e, "value")))).toList();
    // each claim gives its value, or its key, once and null after: it is read once, so the listing verifies
    for (final boolean keyVanishes : new boolean[] {false, true}) {
      final List<Vanishing> range = claims.stream().map(e -> new Vanishing(hexAt(e, "key"), built(get(e, "value")), keyVanishes)).toList();
      final List<Vanishing> prefix = List.of(new Vanishing(hexAt(claims.get(0), "key"), built(get(claims.get(0), "value")), keyVanishes));
      assertEquals(true, ok(Trie.verifyRange(SHA256, mode, root, from, Optional.empty(), List.<Map.Entry<byte[], Value>>copyOf(range), proof), "a range"));
      assertEquals(true, ok(Trie.verifyPrefix(SHA256, mode, root, new byte[] {1}, List.<Map.Entry<byte[], Value>>copyOf(prefix), proof), "a prefix"));
      assertEquals(List.of(1, 1, 1), Stream.concat(range.stream(), prefix.stream()).map(v -> v.reads.get()).toList(), "each claim's part read once");
    }
    // the list's element is there once, and null after: it is fetched once
    final VanishingList rangeList = new VanishingList(plain, 1);
    final VanishingList prefixList = new VanishingList(plain.subList(0, 1), 0);
    assertEquals(true, ok(Trie.verifyRange(SHA256, mode, root, from, Optional.empty(), rangeList, proof), "a range, its second entry fetched once"));
    assertEquals(true, ok(Trie.verifyPrefix(SHA256, mode, root, new byte[] {1}, prefixList, proof), "a prefix, its entry fetched once"));
    assertEquals(List.of(1, 1), List.of(rangeList.fetches.get(), prefixList.fetches.get()), "each element fetched once");
    // a null the caller gives is refused at its index, and a claim the mode refuses once the whole list is read
    final Value one = Value.integer(1);
    final Map.Entry<byte[], Value> first = Map.entry(new byte[] {1}, one);
    final TrieError atRange = new TrieError.TypeMismatch(new SchemaReason.ArgumentType(HostType.KEY_VALUE, 5, OptionalLong.of(1)));
    final TrieError atPrefix = new TrieError.TypeMismatch(new SchemaReason.ArgumentType(HostType.KEY_VALUE, 4, OptionalLong.of(1)));
    assertEquals(atRange, err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), Arrays.asList(first, null), proof), "a range: a null entry"));
    assertEquals(atPrefix, err(Trie.verifyPrefix(SHA256, mode, root, new byte[0], Arrays.asList(first, null), proof), "a prefix: a null entry"));
    final Map.Entry<byte[], Value> nullKey = new AbstractMap.SimpleImmutableEntry<>(null, one);
    assertEquals(new TrieError.TypeMismatch(new SchemaReason.ArgumentType(HostType.KEY_VALUE, 5, OptionalLong.of(2))),
      err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), List.of(first, Map.entry(new byte[] {2}, Value.nul()), nullKey), proof),
        "a range: a null key after a null claim, the list read before any claim is checked"));
    final Vanishing after = new Vanishing(new byte[] {2}, one, false);
    assertEquals(new TrieError.InvalidKey(new TrieError.KeyReason.FixedLength(1, 2)),
      err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), List.of(Map.entry(new byte[] {1, 2}, one), after), proof), "a refused claim"));
    assertEquals(1, after.reads.get(), "the claim after it read too, once: the list is read before any claim is checked");
    // the first claim refused is the answer: the claims after it are read for their nulls, once, and taken no further
    final Vanishing later = new Vanishing(new byte[] {1, 2, 3}, one, false);
    assertEquals(new TrieError.Encoding(new TrieError.EncodingReason.NullEntryValue()),
      err(Trie.verifyRange(SHA256, mode, root, new byte[0], Optional.empty(), List.of(Map.entry(new byte[] {1}, Value.nul()), later), proof), "a null claim first"));
    assertEquals(1, later.reads.get(), "the claim after a refused one read once");
    assertEquals(fixedLength(1, 0), err(Trie.verifyPrefix(SHA256, mode, root, new byte[0], List.of(Map.entry(new byte[0], one)), proof), "a short key, refused by its length"));
  }

  @Test
  void checkRefusesARootOfAnotherWidthBeforeTheProof() throws IOException {
    final List<Value.Map> malformed = rows(file("trie_v3.json"), "malformed");
    final Value.Map undecodable = named(malformed, "trailing-record");
    final Value.Map unstructured = named(malformed, "fixed-leaf-too-short");
    final byte[] wide = new byte[33];
    final Trie.KeyMode variable1 = ok(Trie.variable(1), "variable");
    final Trie.KeyMode fixed2 = ok(Trie.fixed(2), "fixed");
    assertEquals(rootWidth(33),
      err(Trie.check(SHA256, variable1, wide, cbor(str(undecodable, "cbor"))), "an undecodable proof, a wide root"));
    assertEquals(new TrieError.Encoding(new TrieError.EncodingReason.TrailingRecords()),
      err(Trie.check(SHA256, variable1, hexAt(undecodable, "root"), cbor(str(undecodable, "cbor"))), "an undecodable proof, its own root"));
    assertEquals(rootWidth(33),
      err(Trie.check(SHA256, fixed2, wide, cbor(str(unstructured, "cbor"))), "an unstructured proof, a wide root"));
    assertEquals(new TrieError.InvalidProof(new TrieError.ProofReason.LeafEnd(8, new TrieError.KeyMode.Fixed(2))),
      err(Trie.check(SHA256, fixed2, hexAt(unstructured, "root"), cbor(str(unstructured, "cbor"))), "an unstructured proof, its own root"));
  }

  // ---- the prover

  private static TrieError fixedLength(int bytes, long actual) {
    return new TrieError.InvalidKey(new TrieError.KeyReason.FixedLength(bytes, actual));
  }

  /** An entry's value hash of {@code actual} bytes, refused by its entry's index and the hash's refusal. */
  private static TrieError valueHashWidth(int index, long actual) {
    return new TrieError.Encoding(new TrieError.EncodingReason.InvalidDigest(new TrieError.DigestSubject.ValueHash(index), new HashError.InvalidLength(SHA256, 32, actual)));
  }

  private static TrieError mismatch(HostType expected, long position, OptionalLong element) {
    return new TrieError.TypeMismatch(new SchemaReason.ArgumentType(expected, position, element));
  }

  private static <K, V> Map.Entry<K, V> pair(K key, V value) {
    return new AbstractMap.SimpleEntry<>(key, value);
  }

  @Test
  void proveChecksTheValueHashesThenTheEntriesKeysThenTheQueriedKeys() {
    final Trie.KeyMode fixed2 = ok(Trie.fixed(2), "fixed");
    final Trie.KeyMode variable3 = ok(Trie.variable(3), "variable");
    final byte[] h = new byte[32];
    final List<Map.Entry<byte[], byte[]>> good = List.of(Map.entry(new byte[] {0, 1}, h), Map.entry(new byte[] {(byte) 0x80, 1}, h));
    final List<Map.Entry<byte[], byte[]>> badKeys = List.of(Map.entry(new byte[] {0, 1}, h), Map.entry(new byte[] {0, 1, 2}, h), Map.entry(new byte[] {0}, h));
    final List<Map.Entry<byte[], byte[]>> badKeyThenBadHashes =
      List.of(Map.entry(new byte[] {0}, h), Map.entry(new byte[] {0, 1}, new byte[31]), Map.entry(new byte[] {0, 2}, new byte[33]));
    final List<byte[]> badQueries = List.of(new byte[] {0, 1}, new byte[] {1}, new byte[] {1, 2, 3});
    final List<Map.Entry<byte[], Optional<byte[]>>> noRanges = List.of();
    assertAll(
      () -> assertEquals(fixedLength(2, 3), err(Trie.prove(SHA256, fixed2, badKeys, List.of(), List.of(), noRanges), "the first entry key the mode refuses")),
      () -> assertEquals(fixedLength(2, 1), err(Trie.prove(SHA256, fixed2, good, badQueries, List.of(), noRanges), "the first queried key the mode refuses")),
      () -> assertEquals(fixedLength(2, 3), err(Trie.prove(SHA256, fixed2, badKeys, badQueries, List.of(), noRanges), "an entry key before a queried key")),
      () -> assertEquals(valueHashWidth(1, 31), err(Trie.prove(SHA256, fixed2, badKeyThenBadHashes, badQueries, List.of(), noRanges), "every value hash's width before any key")),
      () -> assertEquals(valueHashWidth(0, 0), err(Trie.prove(SHA256, fixed2, List.of(Map.entry(new byte[] {0, 1}, new byte[0])), List.of(), List.of(), noRanges), "an empty value hash")),
      () -> assertEquals(valueHashWidth(1, 31), err(Trie.root(SHA256, fixed2, badKeyThenBadHashes), "the root: every value hash's width before any key")),
      () -> assertEquals(fixedLength(2, 3), err(Trie.root(SHA256, fixed2, badKeys), "the root: the first entry key the mode refuses")),
      () -> assertEquals(new TrieError.InvalidKey(new TrieError.KeyReason.VariableLength(3, 4)),
        err(Trie.prove(SHA256, variable3, List.of(Map.entry(new byte[0], h), Map.entry(new byte[3], h)), List.of(new byte[0], new byte[4], new byte[5]), List.of(), noRanges),
          "a variable mode's first queried key past its longest")),
      () -> assertEquals(new TrieError.InvalidKey(new TrieError.KeyReason.VariableLength(3, 4)),
        err(Trie.prove(SHA256, variable3, List.of(Map.entry(new byte[4], h)), List.of(new byte[5]), List.of(), noRanges), "a variable mode's entry key past its longest, before a queried key")),
      // the empty trie checks its queried keys too; its proof is empty, whatever it is asked, and checks against the empty root
      () -> assertEquals(fixedLength(2, 1), err(Trie.prove(SHA256, fixed2, List.of(), List.of(new byte[] {1}), List.of(), noRanges), "the empty trie's queried key")),
      () -> {
        final Value empty = ok(Trie.prove(SHA256, fixed2, List.of(), List.of(new byte[2]), List.of(new byte[0]), List.of(Map.entry(new byte[0], Optional.empty()))), "the empty trie's proof");
        assertEquals("80", hex(ok(Cbor.encode(empty), "cbor")), "the empty trie's proof is the empty array");
        final Trie.Verified verified = ok(Trie.check(SHA256, fixed2, ok(Trie.root(SHA256, fixed2, List.of()), "the empty root"), empty), "the empty trie's proof checks");
        assertEquals(new Trie.Lookup.Absent(), ok(verified.lookup(new byte[2]), "lookup"), "its key is absent");
      },
      // prefixes and bounds are bit strings, never checked against the mode
      () -> {
        final Value proof = ok(Trie.prove(SHA256, fixed2, good, List.of(), List.of(new byte[5]), List.of(Map.entry(new byte[5], Optional.of(new byte[0])))), "long prefix and bounds");
        ok(Trie.check(SHA256, fixed2, ok(Trie.root(SHA256, fixed2, good), "root"), proof), "it checks");
      }
    );
  }

  @Test
  void aRepeatedKeyKeepsItsLastValueHash() {
    final Trie.KeyMode mode = ok(Trie.fixed(2), "fixed");
    final byte[] first = ok(Trie.valueHash(SHA256, Value.integer(1)), "first");
    final byte[] last = ok(Trie.valueHash(SHA256, Value.integer(2)), "last");
    final byte[] key = {0, 1};
    final byte[] other = {(byte) 0x80, 0};
    final List<Map.Entry<byte[], byte[]>> repeated = List.of(Map.entry(key, first), Map.entry(other, first), Map.entry(key, last));
    final List<Map.Entry<byte[], byte[]>> once = List.of(Map.entry(other, first), Map.entry(key, last));
    final byte[] root = ok(Trie.root(SHA256, mode, once), "root");
    same(root, ok(Trie.root(SHA256, mode, repeated), "repeated"), "the root of a repeated key");
    final Value proof = ok(Trie.prove(SHA256, mode, repeated, List.of(key), List.of(), List.of()), "repeated");
    assertEquals(ok(Trie.prove(SHA256, mode, once, List.of(key), List.of(), List.of()), "once"), proof, "the proof of a repeated key");
    assertEquals(new Trie.Lookup.Present(last), ok(ok(Trie.check(SHA256, mode, root, proof), "check").lookup(key), "lookup"), "its last value hash");
  }

  /** 16,000 keys of 1,024 bytes: listing them all weighs over the proof bound (each leaf over 1,060). */
  @Test
  void proveRefusesAProofOverTheBoundAfterTheQueriedKeys() {
    final Trie.KeyMode mode = ok(Trie.fixed(1024), "fixed");
    final byte[] h = ok(Trie.valueHash(SHA256, Value.integer(1)), "value hash");
    final List<Map.Entry<byte[], byte[]>> entries = IntStream.range(0, 16_000).mapToObj(i -> {
      final byte[] k = new byte[1024];
      k[0] = (byte) (i >>> 8);
      k[1] = (byte) i;
      return Map.entry(k, h);
    }).toList();
    final TrieError tooLarge = new TrieError.TooLarge(MAX_PROOF_WEIGHT);
    final List<Map.Entry<byte[], Optional<byte[]>>> unbounded = List.of(Map.entry(new byte[0], Optional.empty()));
    final byte[] key = entries.get(7).getKey();
    assertEquals(tooLarge, err(Trie.prove(SHA256, mode, entries, List.of(), List.of(new byte[0]), List.of()), "every entry, by the empty prefix"));
    assertEquals(tooLarge, err(Trie.prove(SHA256, mode, entries, List.of(key), List.of(), unbounded), "every entry, by the unbounded range"));
    assertEquals(fixedLength(1024, 0), err(Trie.prove(SHA256, mode, entries, List.of(key, new byte[0]), List.of(new byte[0]), unbounded), "a queried key the mode refuses, before the weight"));
    final Value one = ok(Trie.prove(SHA256, mode, entries, List.of(key), List.of(), List.of()), "one key's proof");
    final Trie.Verified verified = ok(Trie.check(SHA256, mode, ok(Trie.root(SHA256, mode, entries), "root"), one), "one key's proof checks");
    assertEquals(new Trie.Lookup.Present(h), ok(verified.lookup(key), "lookup"), "its key is present");
  }

  @Test
  void proveRefusesANullByItsPositionBeforeAnyOtherCheck() {
    final Trie.KeyMode mode = ok(Trie.fixed(2), "fixed");
    final Map.Entry<byte[], byte[]> entry = Map.entry(new byte[] {0, 1}, new byte[32]);
    // a value hash of another width and a key the mode refuses: refused only past every null check
    final List<Map.Entry<byte[], byte[]>> refused = List.of(Map.entry(new byte[] {0}, new byte[31]));
    final List<byte[]> nullSecond = Arrays.asList(new byte[2], null);
    final List<byte[]> badKey = List.<byte[]>of(new byte[1]);
    final List<Map.Entry<byte[], Optional<byte[]>>> noRanges = List.of();
    final Map.Entry<byte[], Optional<byte[]>> range = Map.entry(new byte[0], Optional.empty());
    final OptionalLong none = OptionalLong.empty();
    assertAll(
      () -> assertEquals(mismatch(HostType.HASH_ALGORITHM, 0, none), err(Trie.prove(null, null, null, null, null, null), "every argument null: the first")),
      () -> assertEquals(mismatch(HostType.KEY_MODE, 1, none), err(Trie.prove(SHA256, null, null, null, null, null), "a null mode")),
      () -> assertEquals(mismatch(HostType.ARRAY, 2, none), err(Trie.prove(SHA256, mode, null, nullSecond, nullSecond, null), "null entries")),
      () -> assertEquals(mismatch(HostType.ARRAY, 3, none), err(Trie.prove(SHA256, mode, refused, null, nullSecond, null), "null keys")),
      () -> assertEquals(mismatch(HostType.ARRAY, 4, none), err(Trie.prove(SHA256, mode, refused, badKey, null, null), "null prefixes")),
      () -> assertEquals(mismatch(HostType.ARRAY, 5, none),
        err(Trie.prove(SHA256, mode, Arrays.asList(entry, null), nullSecond, nullSecond, null), "null ranges, before any null element")),
      () -> assertEquals(mismatch(HostType.KEY_VALUE_HASH, 2, OptionalLong.of(1)),
        err(Trie.prove(SHA256, mode, Arrays.asList(entry, null), nullSecond, nullSecond, Arrays.asList(range, null)), "a null entry, before a null element after it")),
      () -> assertEquals(mismatch(HostType.KEY_VALUE_HASH, 2, OptionalLong.of(0)), err(Trie.prove(SHA256, mode, List.of(pair(null, new byte[32])), List.of(), List.of(), noRanges), "an entry's null key")),
      () -> assertEquals(mismatch(HostType.KEY_VALUE_HASH, 2, OptionalLong.of(0)), err(Trie.prove(SHA256, mode, List.of(pair(new byte[2], null)), List.of(), List.of(), noRanges), "an entry's null value hash")),
      () -> assertEquals(mismatch(HostType.BYTES, 3, OptionalLong.of(1)),
        err(Trie.prove(SHA256, mode, refused, nullSecond, nullSecond, Arrays.asList(range, null)), "a null key, before a value hash and a null prefix")),
      () -> assertEquals(mismatch(HostType.BYTES, 4, OptionalLong.of(1)), err(Trie.prove(SHA256, mode, refused, badKey, nullSecond, Arrays.asList(range, null)), "a null prefix, before a null range")),
      () -> assertEquals(mismatch(HostType.MAP_ENTRY, 5, OptionalLong.of(1)), err(Trie.prove(SHA256, mode, refused, badKey, List.of(), Arrays.asList(range, null)), "a null range")),
      () -> assertEquals(mismatch(HostType.MAP_ENTRY, 5, OptionalLong.of(0)), err(Trie.prove(SHA256, mode, refused, badKey, List.of(), List.of(pair(null, Optional.empty()))), "a range's null lower bound")),
      () -> assertEquals(mismatch(HostType.MAP_ENTRY, 5, OptionalLong.of(0)),
        err(Trie.prove(SHA256, mode, refused, badKey, List.of(), List.of(pair(new byte[0], (Optional<byte[]>) null))), "a range's null upper bound"))
    );
  }

  /** A caller's list that counts each element's fetches, by index, and gives null for an element fetched before. */
  private static final class FetchedOnce<T> extends AbstractList<T> {
    private final List<T> items;
    private final List<AtomicInteger> fetches;

    FetchedOnce(List<T> items) {
      this.items = items;
      this.fetches = items.stream().map(i -> new AtomicInteger()).toList();
    }

    @Override
    public T get(int index) {
      return fetches.get(index).getAndIncrement() == 0 ? items.get(index) : null;
    }

    @Override
    public int size() {
      return items.size();
    }
  }

  /** A caller's entry that counts the reads of its key and of its value, and gives null for one read before. */
  private static final class ReadOnce<K, V> implements Map.Entry<K, V> {
    private final K key;
    private final V value;
    private final AtomicInteger keyReads = new AtomicInteger();
    private final AtomicInteger valueReads = new AtomicInteger();

    ReadOnce(K key, V value) {
      this.key = key;
      this.value = value;
    }

    @Override
    public K getKey() {
      return keyReads.getAndIncrement() == 0 ? key : null;
    }

    @Override
    public V getValue() {
      return valueReads.getAndIncrement() == 0 ? value : null;
    }

    @Override
    public V setValue(V v) {
      throw new UnsupportedOperationException("an entry is read, never written");
    }
  }

  /** The reads of each entry's key and value, in order: [key, value] per entry. */
  private static <K, V> List<List<Integer>> partReads(List<ReadOnce<K, V>> entries) {
    return entries.stream().map(e -> List.of(e.keyReads.get(), e.valueReads.get())).toList();
  }

  /**
   * The prover and the root read each list's elements, and each entry's key and value, exactly once: lists and entries
   * that give null on a second read are proved and rooted as plain ones are, whether the call succeeds or is refused.
   */
  @Test
  void proveAndRootReadEachElementAndEachPartOnce() {
    final Trie.KeyMode mode = ok(Trie.fixed(2), "fixed");
    final byte[] h = ok(Trie.valueHash(SHA256, Value.integer(1)), "value hash");
    final byte[] a = {0, 1};
    final byte[] b = {(byte) 0x80, 1};
    final byte[] from = {0};
    final byte[] until = {(byte) 0x90};
    final List<Map.Entry<byte[], byte[]>> plainEntries = List.of(Map.entry(a, h), Map.entry(b, h));
    final List<byte[]> keys = List.of(a, new byte[] {1, 1});
    final List<byte[]> prefixes = List.of(new byte[] {(byte) 0x80});
    final List<Map.Entry<byte[], Optional<byte[]>>> plainRanges = List.of(Map.entry(from, Optional.of(until)));
    final Value expected = ok(Trie.prove(SHA256, mode, plainEntries, keys, prefixes, plainRanges), "the proof of plain lists");
    final byte[] root = ok(Trie.root(SHA256, mode, plainEntries), "the root of plain entries");

    final List<ReadOnce<byte[], byte[]>> entryParts = List.of(new ReadOnce<>(a, h), new ReadOnce<>(b, h));
    final List<ReadOnce<byte[], Optional<byte[]>>> rangeParts = List.of(new ReadOnce<>(from, Optional.of(until)));
    final FetchedOnce<Map.Entry<byte[], byte[]>> entries = new FetchedOnce<>(List.<Map.Entry<byte[], byte[]>>copyOf(entryParts));
    final FetchedOnce<byte[]> fetchedKeys = new FetchedOnce<>(keys);
    final FetchedOnce<byte[]> fetchedPrefixes = new FetchedOnce<>(prefixes);
    final FetchedOnce<Map.Entry<byte[], Optional<byte[]>>> ranges = new FetchedOnce<>(List.<Map.Entry<byte[], Optional<byte[]>>>copyOf(rangeParts));
    assertEquals(expected, ok(Trie.prove(SHA256, mode, entries, fetchedKeys, fetchedPrefixes, ranges), "the proof of lists read once"), "the proof");
    assertEquals(List.of(List.of(1, 1), List.of(1, 1)), partReads(entryParts), "each entry's key and value read once");
    assertEquals(List.of(List.of(1, 1)), partReads(rangeParts), "each range's bounds read once");
    assertEquals(List.of(List.of(1, 1), List.of(1, 1), List.of(1), List.of(1)),
      List.of(counts(entries.fetches), counts(fetchedKeys.fetches), counts(fetchedPrefixes.fetches), counts(ranges.fetches)),
      "each element of entries, keys, prefixes and ranges fetched once");

    final List<ReadOnce<byte[], byte[]>> rootParts = List.of(new ReadOnce<>(a, h), new ReadOnce<>(b, h));
    final FetchedOnce<Map.Entry<byte[], byte[]>> rootEntries = new FetchedOnce<>(List.<Map.Entry<byte[], byte[]>>copyOf(rootParts));
    same(root, ok(Trie.root(SHA256, mode, rootEntries), "the root of entries read once"), "the root");
    assertEquals(List.of(List.of(1, 1), List.of(1, 1)), partReads(rootParts), "each entry's key and value read once for the root");
    assertEquals(List.of(1, 1), counts(rootEntries.fetches), "each entry fetched once for the root");

    // refused at the last check before the trie is built, a queried key: everything was read, once
    final List<ReadOnce<byte[], byte[]>> refusedParts = List.of(new ReadOnce<>(a, h), new ReadOnce<>(b, h));
    final FetchedOnce<Map.Entry<byte[], byte[]>> refusedEntries = new FetchedOnce<>(List.<Map.Entry<byte[], byte[]>>copyOf(refusedParts));
    final FetchedOnce<byte[]> badKeys = new FetchedOnce<>(List.of(a, new byte[] {1}));
    assertEquals(fixedLength(2, 1), err(Trie.prove(SHA256, mode, refusedEntries, badKeys, List.of(), List.of()), "a queried key the mode refuses"));
    assertEquals(List.of(List.of(1, 1), List.of(1, 1)), partReads(refusedParts), "each entry's key and value read once before the refusal");
    assertEquals(List.of(List.of(1, 1), List.of(1, 1)), List.of(counts(refusedEntries.fetches), counts(badKeys.fetches)), "each element fetched once before the refusal");
  }

  /**
   * The arrays a call is given stay the caller's until it returns: each is checked, then copied, once every list has
   * been read, so an array the caller's own code changes while the lists are read is taken as it stands then. Here one
   * array is both entries' key, rewritten as each entry is fetched: the trie holds its last key alone.
   */
  @Test
  void proveAndRootTakeEachArrayAsItStandsOnceTheListsAreRead() {
    final Trie.KeyMode mode = ok(Trie.fixed(1), "fixed");
    final byte[] h = ok(Trie.valueHash(SHA256, Value.integer(1)), "value hash");
    final List<Map.Entry<byte[], byte[]>> settled = List.of(Map.entry(new byte[] {1}, h));
    final List<byte[]> keys = List.of(new byte[] {0}, new byte[] {1});
    final byte[] root = ok(Trie.root(SHA256, mode, settled), "the root of the last key alone");
    final Value proof = ok(Trie.prove(SHA256, mode, settled, keys, List.of(), List.of()), "the proof of the last key alone");
    same(root, ok(Trie.root(SHA256, mode, rewritten(h)), "the root of one rewritten array"), "the root");
    assertEquals(proof, ok(Trie.prove(SHA256, mode, rewritten(h), keys, List.of(), List.of()), "the proof of one rewritten array"), "the proof");
  }

  /** Two entries whose key is one array, holding 0 when the first is fetched and 1 when the second is. */
  private static List<Map.Entry<byte[], byte[]>> rewritten(byte[] h) {
    final byte[] key = new byte[1];
    return new AbstractList<>() {
      @Override
      public Map.Entry<byte[], byte[]> get(int index) {
        key[0] = (byte) index;
        return Map.entry(key, h);
      }

      @Override
      public int size() {
        return 2;
      }
    };
  }
}
