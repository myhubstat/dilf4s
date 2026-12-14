package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.math.BigInteger;
import java.util.AbstractList;
import java.util.AbstractMap;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.KeyError;
import xyz.kd5ujc.dilf4s.error.MerkleError;
import xyz.kd5ujc.dilf4s.error.PoseidonError;
import xyz.kd5ujc.dilf4s.error.PoseidonMerkleError;
import xyz.kd5ujc.dilf4s.error.SchemaReason;
import xyz.kd5ujc.dilf4s.error.VersionedTrieError;
import xyz.kd5ujc.dilf4s.error.ZkError;

/**
 * A caller's list is read once: each element, and each entry's key and value, are taken from it a single time, and
 * every check and copy reads what was taken. A list whose later reads give something else (null, or an array of
 * another width) is answered as its first read stands, never with an exception.
 */
final class CallerReadTest {

  private static final Hashing.Algorithm SHA256 = Hashing.Algorithm.SHA_256;

  /** A list whose element {@code i} is {@code first.get(i)} on its first read and {@code later.get(i)} after it. */
  private static final class Shifting<T> extends AbstractList<T> {
    private final List<T> first;
    private final List<T> later;
    private final AtomicInteger[] reads;

    Shifting(List<T> first, List<T> later) {
      this.first = first;
      this.later = later;
      this.reads = new AtomicInteger[first.size()];
      Arrays.setAll(reads, i -> new AtomicInteger());
    }

    @Override
    public T get(int i) {
      return reads[i].getAndIncrement() == 0 ? first.get(i) : later.get(i);
    }

    /** How many times element {@code i} has been read. */
    int reads(int i) {
      return reads[i].get();
    }

    @Override
    public int size() {
      return first.size();
    }
  }

  /** An entry whose key and value are the first ones on their first read and null after it. */
  private static final class ShiftingEntry<K, V> implements Map.Entry<K, V> {
    private final K key;
    private final V value;
    private final AtomicInteger keyReads = new AtomicInteger();
    private final AtomicInteger valueReads = new AtomicInteger();

    ShiftingEntry(K key, V value) {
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
    public V setValue(V replaced) {
      throw new UnsupportedOperationException();
    }
  }

  /** A map whose entries are {@code first}'s on its first read and {@code later}'s after it; its size is {@code first}'s. */
  private static final class ShiftingMap<V> extends AbstractMap<String, V> {
    private final Map<String, V> first;
    private final Map<String, V> later;
    private final AtomicInteger reads = new AtomicInteger();

    ShiftingMap(Map<String, V> first, Map<String, V> later) {
      this.first = first;
      this.later = later;
    }

    @Override
    public Set<Map.Entry<String, V>> entrySet() {
      return reads.getAndIncrement() == 0 ? first.entrySet() : later.entrySet();
    }

    @Override
    public int size() {
      return first.size();
    }
  }

  /**
   * A list read only through its iterator, which counts the iterators it opens and the elements they give. Its size,
   * as a list's that does not keep it, is found by reading it, so asking for its size or its emptiness reads it too.
   */
  private static final class Walked<T> extends AbstractList<T> {
    private final List<T> items;
    private final AtomicInteger iterators = new AtomicInteger();
    private final AtomicInteger taken = new AtomicInteger();

    Walked(List<T> items) {
      this.items = items;
    }

    @Override
    public Iterator<T> iterator() {
      iterators.incrementAndGet();
      final Iterator<T> it = items.iterator();
      return new Iterator<>() {
        @Override
        public boolean hasNext() {
          return it.hasNext();
        }

        @Override
        public T next() {
          taken.incrementAndGet();
          return it.next();
        }
      };
    }

    @Override
    public T get(int i) {
      throw new UnsupportedOperationException("read through its iterator");
    }

    @Override
    public int size() {
      int n = 0;
      for (final Iterator<T> i = iterator(); i.hasNext(); i.next()) n++;
      return n;
    }

    /** The iterators opened, then the elements taken. */
    List<Integer> reads() {
      return List.of(iterators.get(), taken.get());
    }
  }

  /** A map whose entries are a {@link Walked} list's, read only through its iterator. */
  private static final class WalkedMap<V> extends AbstractMap<String, V> {
    private final Walked<Map.Entry<String, V>> entries;

    WalkedMap(List<Map.Entry<String, V>> entries) {
      this.entries = new Walked<>(entries);
    }

    @Override
    public Set<Map.Entry<String, V>> entrySet() {
      return new java.util.AbstractSet<>() {
        @Override
        public Iterator<Map.Entry<String, V>> iterator() {
          return entries.iterator();
        }

        @Override
        public int size() {
          return entries.size();
        }
      };
    }

    List<Integer> reads() {
      return entries.reads();
    }
  }

  /** Each entry of {@code entries} as one whose key and value are null after their first read. */
  private static <K, V> List<Map.Entry<K, V>> shiftingEntries(List<Map.Entry<K, V>> entries) {
    return entries.stream().<Map.Entry<K, V>>map(e -> new ShiftingEntry<>(e.getKey(), e.getValue())).toList();
  }

  /** {@code values} with element {@code i} null. */
  private static <T> List<T> holed(List<T> values, int i) {
    final List<T> l = new java.util.ArrayList<>(values);
    l.set(i, null);
    return Collections.unmodifiableList(l);
  }

  /** The refusal of a null element: its host type, its list's position among the parameters, and its index. */
  private static SchemaReason.ArgumentType nullAt(HostType element, int position, long index) {
    return new SchemaReason.ArgumentType(element, position, OptionalLong.of(index));
  }

  /** {@code n} distinct 32-byte leaf hashes. */
  private static List<byte[]> hashes(int n) {
    return IntStream.range(0, n).mapToObj(i -> {
      final byte[] h = new byte[32];
      h[0] = (byte) i;
      return h;
    }).toList();
  }

  /** {@code n} nulls, as a list (which {@code List.of} cannot hold). */
  @SuppressWarnings("unchecked")
  private static <T> List<T> nulls(int n) {
    return Arrays.asList((T[]) new Object[n]);
  }

  @Test
  void aMerkleProducerReadsEachLeafHashOnce() {
    final List<byte[]> leaves = hashes(5);
    for (final Merkle.Profile profile : Merkle.Profile.values()) {
      final byte[] root = V.ok(Merkle.root(profile, SHA256, leaves), "root");
      final Merkle.InclusionProof inclusion = V.ok(Merkle.inclusionProof(profile, SHA256, leaves, 3), "inclusion");
      final Merkle.ConsistencyProof consistency = V.ok(Merkle.consistencyProof(profile, SHA256, leaves, 2), "consistency");
      assertAll(
        () -> assertArrayEquals(root, V.ok(Merkle.root(profile, SHA256, new Shifting<>(leaves, nulls(5))), "root"), "nulls on a second read"),
        () -> assertEquals(inclusion, V.ok(Merkle.inclusionProof(profile, SHA256, new Shifting<>(leaves, nulls(5)), 3), "inclusion"), "an inclusion proof"),
        () -> assertEquals(consistency, V.ok(Merkle.consistencyProof(profile, SHA256, new Shifting<>(leaves, nulls(5)), 2), "consistency"), "a consistency proof"),
        () -> assertArrayEquals(root, V.ok(Merkle.root(profile, SHA256, new Shifting<>(leaves, Arrays.asList(new byte[1], new byte[1], new byte[1], new byte[1], new byte[1]))), "root"), "short hashes on a second read")
      );
    }
  }

  /** The first read decides the refusal too: a short hash first read is refused by its width, whatever a second read gives. */
  @Test
  void aMerkleProducerRefusesWhatItFirstRead() {
    final List<byte[]> leaves = hashes(3);
    final List<byte[]> shortSecond = Arrays.asList(leaves.get(0), new byte[31], leaves.get(2));
    final MerkleError expected = new MerkleError.Encoding(new MerkleError.EncodingReason.InvalidDigest(
      new MerkleError.DigestSubject.LeafHashes(1), new HashError.InvalidLength(Hashing.Algorithm.SHA_256, 32, 31)));
    assertAll(
      () -> assertEquals(expected, V.err(Merkle.root(Merkle.Profile.DILF4S, SHA256, new Shifting<>(shortSecond, leaves)), "root")),
      () -> assertEquals(expected, V.err(Merkle.inclusionProof(Merkle.Profile.DILF4S, SHA256, new Shifting<>(shortSecond, leaves), 0), "inclusion")),
      () -> assertEquals(expected, V.err(Merkle.consistencyProof(Merkle.Profile.DILF4S, SHA256, new Shifting<>(shortSecond, leaves), 1), "consistency"))
    );
  }

  @Test
  void aBlsAggregateReadsEachKeySignatureAndMessageOnce() {
    final Backends b = V.backends();
    final Signing.KeyPair one = V.ok(Bls.fromSeed(b, new byte[32]), "one");
    final byte[] seed = new byte[32];
    seed[0] = 1;
    final Signing.KeyPair two = V.ok(Bls.fromSeed(b, seed), "two");
    final byte[] m1 = {1};
    final byte[] m2 = {2};
    final byte[] s1 = V.ok(Bls.sign(b, one.signingKey(), m1), "s1");
    final byte[] s2 = V.ok(Bls.sign(b, two.signingKey(), m2), "s2");
    final byte[] both = V.ok(Bls.aggregate(b, List.of(s1, s2)), "aggregate");
    final byte[] sameMessage = V.ok(Bls.aggregate(b, List.of(V.ok(Bls.sign(b, one.signingKey(), m1), "one"), V.ok(Bls.sign(b, two.signingKey(), m1), "two"))), "fast");
    final List<Map.Entry<byte[], byte[]>> pairs = List.of(new ShiftingEntry<>(one.verifyingKey(), m1), new ShiftingEntry<>(two.verifyingKey(), m2));
    assertAll(
      () -> assertArrayEquals(both, V.ok(Bls.aggregate(b, new Shifting<>(List.of(s1, s2), nulls(2))), "aggregate"), "signatures read once"),
      () -> assertEquals(true, V.ok(Bls.fastAggregateVerify(b, new Shifting<>(List.of(one.verifyingKey(), two.verifyingKey()), nulls(2)), m1, sameMessage), "fast"), "keys read once"),
      () -> assertEquals(true, V.ok(Bls.aggregateVerify(b, new Shifting<>(pairs, nulls(2)), both), "pairs"), "entries, keys and messages read once")
    );
  }

  /** A key of another width on its first read is refused by that width, whatever a second read gives. */
  @Test
  void aBlsAggregateRefusesWhatItFirstRead() {
    final Backends b = V.backends();
    final byte[] key = V.ok(Bls.fromSeed(b, new byte[32]), "key").verifyingKey();
    final CryptoError width = V.err(Bls.fastAggregateVerify(b, List.of(new byte[47]), new byte[0], new byte[96]), "a short key");
    assertAll(
      () -> assertEquals(width, V.err(Bls.fastAggregateVerify(b, new Shifting<>(List.of(new byte[47]), List.of(key)), new byte[0], new byte[96]), "fast")),
      () -> assertEquals(width, V.err(Bls.aggregateVerify(b, List.of(new ShiftingEntry<>(new byte[47], new byte[0])), new byte[96]), "pairs"))
    );
  }

  private static final List<Signing.ChildIndex> PATH = List.of(new Signing.ChildIndex(44, true), new Signing.ChildIndex(1, true), new Signing.ChildIndex(0, true));

  private static List<String> words() {
    return IntStream.range(0, 2048).mapToObj(i -> "w" + i).toList();
  }

  /** A key derivation reads each index of its path once, and a word list each word: a second read giving nulls is never taken. */
  @Test
  void aKeyCallReadsEachIndexAndWordOnce() {
    final Backends b = V.backends();
    final byte[] seed = new byte[32];
    final Signing.ExtendedKey icarus = V.ok(Icarus.root(new byte[96]), "icarus root");
    final byte[] entropy = new byte[16];
    final Bip39.Mnemonic mnemonic = V.ok(Bip39.toMnemonic(entropy, V.ok(Bip39.wordList(Bip39.Language.ENGLISH, words()), "words")), "mnemonic");
    assertAll(
      () -> assertEquals(V.ok(Signing.slip10Ed25519(seed, PATH), "slip10"), V.ok(Signing.slip10Ed25519(seed, new Shifting<>(PATH, nulls(3))), "slip10"), "SLIP-10"),
      () -> assertEquals(V.ok(Secp256k1.bip32(b, seed, PATH), "bip32"), V.ok(Secp256k1.bip32(b, seed, new Shifting<>(PATH, nulls(3))), "bip32"), "BIP-32"),
      () -> assertEquals(V.ok(Icarus.derive(icarus, PATH), "icarus"), V.ok(Icarus.derive(icarus, new Shifting<>(PATH, nulls(3))), "icarus"), "Icarus"),
      () -> assertEquals(mnemonic, V.ok(Bip39.toMnemonic(entropy, V.ok(Bip39.wordList(Bip39.Language.ENGLISH, new Shifting<>(words(), nulls(2048))), "words")), "mnemonic"), "BIP-39")
    );
  }

  /** A null first read is refused at its index, whatever a second read gives, and nothing past it is read. */
  @Test
  void aKeyCallRefusesWhatItFirstRead() {
    final Backends b = V.backends();
    final byte[] seed = new byte[32];
    final Signing.ExtendedKey icarus = V.ok(Icarus.root(new byte[96]), "icarus root");
    final Shifting<Signing.ChildIndex> slip10 = new Shifting<>(holed(PATH, 1), PATH);
    final Shifting<Signing.ChildIndex> bip32 = new Shifting<>(holed(PATH, 1), PATH);
    final Shifting<Signing.ChildIndex> icarusPath = new Shifting<>(holed(PATH, 1), PATH);
    final Shifting<String> words = new Shifting<>(holed(words(), 1), words());
    assertAll(
      () -> assertEquals(new KeyError.TypeMismatch(nullAt(HostType.CHILD_INDEX, 1, 1)), V.err(Signing.slip10Ed25519(seed, slip10), "slip10")),
      () -> assertEquals(new KeyError.TypeMismatch(nullAt(HostType.CHILD_INDEX, 2, 1)), V.err(Secp256k1.bip32(b, seed, bip32), "bip32")),
      () -> assertEquals(new KeyError.TypeMismatch(nullAt(HostType.CHILD_INDEX, 1, 1)), V.err(Icarus.derive(icarus, icarusPath), "icarus")),
      () -> assertEquals(new KeyError.TypeMismatch(nullAt(HostType.TEXT, 1, 1)), V.err(Bip39.wordList(Bip39.Language.ENGLISH, words), "words")),
      () -> assertEquals(List.of(1, 1, 0), List.of(slip10.reads(0), slip10.reads(1), slip10.reads(2)), "SLIP-10's path read to its null"),
      () -> assertEquals(List.of(1, 1, 0), List.of(bip32.reads(0), bip32.reads(1), bip32.reads(2)), "BIP-32's path read to its null"),
      () -> assertEquals(List.of(1, 1, 0), List.of(icarusPath.reads(0), icarusPath.reads(1), icarusPath.reads(2)), "Icarus's path read to its null"),
      () -> assertEquals(List.of(1, 1, 0), List.of(words.reads(0), words.reads(1), words.reads(2)), "the words read to the null")
    );
  }

  private static final List<BigInteger> INPUTS = List.of(BigInteger.ONE, BigInteger.TWO, BigInteger.TEN);
  private static final List<Map.Entry<BigInteger, BigInteger>> LEAVES =
    List.of(Map.entry(BigInteger.ZERO, BigInteger.ONE), Map.entry(BigInteger.TWO, BigInteger.TWO), Map.entry(BigInteger.valueOf(5), BigInteger.TEN));

  @Test
  void aPoseidonCallReadsEachInputAndEntryOnce() {
    final BigInteger root = V.ok(Poseidon.treeRoot(4, LEAVES), "root");
    final Poseidon.MerkleProof proof = V.ok(Poseidon.treeProof(4, LEAVES, BigInteger.TWO), "proof");
    assertAll(
      () -> assertEquals(V.ok(Poseidon.hash(INPUTS), "hash"), V.ok(Poseidon.hash(new Shifting<>(INPUTS, nulls(3))), "hash"), "inputs read once"),
      () -> assertEquals(root, V.ok(Poseidon.treeRoot(4, new Shifting<>(LEAVES, nulls(3))), "root"), "entries read once"),
      () -> assertEquals(root, V.ok(Poseidon.treeRoot(4, shiftingEntries(LEAVES)), "root"), "positions and leaves read once"),
      () -> assertEquals(proof, V.ok(Poseidon.treeProof(4, new Shifting<>(LEAVES, nulls(3)), BigInteger.TWO), "proof"), "a proof's entries read once"),
      () -> assertEquals(proof, V.ok(Poseidon.treeProof(4, shiftingEntries(LEAVES), BigInteger.TWO), "proof"), "a proof's positions and leaves read once")
    );
  }

  @Test
  void aPoseidonCallRefusesWhatItFirstRead() {
    final Shifting<BigInteger> inputs = new Shifting<>(holed(INPUTS, 1), INPUTS);
    final Shifting<Map.Entry<BigInteger, BigInteger>> entries = new Shifting<>(holed(LEAVES, 1), LEAVES);
    final PoseidonMerkleError entry = new PoseidonMerkleError.TypeMismatch(nullAt(HostType.POSITIONED_LEAF, 1, 1));
    assertAll(
      () -> assertEquals(new PoseidonError.TypeMismatch(nullAt(HostType.INTEGER, 0, 1)), V.err(Poseidon.hash(inputs), "hash")),
      () -> assertEquals(List.of(1, 1, 0), List.of(inputs.reads(0), inputs.reads(1), inputs.reads(2)), "the inputs read to the null"),
      () -> assertEquals(entry, V.err(Poseidon.treeRoot(4, entries), "root")),
      () -> assertEquals(List.of(1, 1, 0), List.of(entries.reads(0), entries.reads(1), entries.reads(2)), "the entries read to the null"),
      () -> assertEquals(entry, V.err(Poseidon.treeProof(4, new Shifting<>(holed(LEAVES, 1), LEAVES), BigInteger.TWO), "proof")),
      () -> assertEquals(entry, V.err(Poseidon.treeRoot(4, List.of(LEAVES.get(0), new AbstractMap.SimpleImmutableEntry<>(BigInteger.ONE, null), LEAVES.get(2))), "a null leaf"))
    );
  }

  /** The `versions` row of the versioned trie's vectors, its claims as the caller gives them. */
  private record VersionsRow(int width, byte[] root, Value proof, long from, OptionalLong until, List<Map.Entry<Long, byte[]>> claimed) {
    static VersionsRow load() throws IOException {
      final Value.Map v = V.file("versioned_trie_v3.json");
      final Value.Map p = V.rows(v, "proofs").stream()
        .filter(r -> V.label(Labels.VtProof.values(), V.str(r, "kind")) == Labels.VtProof.VERSIONS && !V.rows(r, "versions").isEmpty())
        .findFirst().orElseThrow();
      final OptionalLong until = V.opt(p, "until").map(u -> OptionalLong.of(V.big(u).longValueExact())).orElse(OptionalLong.empty());
      final List<Map.Entry<Long, byte[]>> claimed = V.rows(p, "versions").stream().map(c -> Map.entry(V.num(c, "version"), V.hexAt(c, "stateRoot"))).toList();
      return new VersionsRow((int) V.num(v, "width"), V.hexAt(v, "root"), V.cbor(V.str(p, "cbor")), V.num(p, "at"), until, claimed);
    }

    Result<Boolean, VersionedTrieError> verify(List<Map.Entry<Long, byte[]>> claims) {
      return VersionedTrie.verifyVersions(width, Hashing.Algorithm.SHA_256, root, proof, from, until, claims);
    }
  }

  @Test
  void aVersionsVerifierReadsEachClaimOnce() throws IOException {
    final VersionsRow row = VersionsRow.load();
    final int n = row.claimed().size();
    final Shifting<Map.Entry<Long, byte[]>> holed = new Shifting<>(holed(row.claimed(), 0), row.claimed());
    assertAll(
      () -> assertEquals(true, V.ok(row.verify(row.claimed()), "claims"), "the claims as given"),
      () -> assertEquals(true, V.ok(row.verify(new Shifting<>(row.claimed(), nulls(n))), "claims"), "claims read once"),
      () -> assertEquals(true, V.ok(row.verify(shiftingEntries(row.claimed())), "claims"), "versions and roots read once"),
      () -> assertEquals(new VersionedTrieError.TypeMismatch(nullAt(HostType.VERSION_ROOT, 6, 0)), V.err(row.verify(holed), "a null claim")),
      () -> assertEquals(0, n > 1 ? holed.reads(1) : 0, "nothing past the null read")
    );
  }

  @Test
  void aPairingReadsEachPairOnce() {
    // the identities of G1 and G2: their pairing is one
    final List<Map.Entry<byte[], byte[]>> pairs = List.of(Map.entry(new byte[64], new byte[128]), Map.entry(new byte[64], new byte[128]));
    final Shifting<Map.Entry<byte[], byte[]>> holed = new Shifting<>(holed(pairs, 0), pairs);
    assertAll(
      () -> assertEquals(true, V.ok(Zk.pairing(pairs), "pairing"), "the pairs as given"),
      () -> assertEquals(true, V.ok(Zk.pairing(new Shifting<>(pairs, nulls(2))), "pairing"), "pairs read once"),
      () -> assertEquals(true, V.ok(Zk.pairing(shiftingEntries(pairs)), "pairing"), "points read once"),
      () -> assertEquals(new ZkError.TypeMismatch(nullAt(HostType.POINT_PAIR, 0, 0)), V.err(Zk.pairing(holed), "a null pair")),
      () -> assertEquals(0, holed.reads(1), "nothing past the null read")
    );
  }

  @Test
  void aValueBuilderReadsEachItemAndEntryOnce() {
    final List<Value> items = List.of(Value.integer(1), Value.nul(), Value.integer(2));
    final Map<String, Value> entries = Map.of("a", Value.integer(1), "b", Value.integer(2));
    final Map<String, Value> nullB = new java.util.HashMap<>(Map.of("a", Value.integer(1)));
    nullB.put("b", null);
    final Shifting<Value> holed = new Shifting<>(holed(items, 1), items);
    assertAll(
      () -> assertEquals(V.ok(Value.array(items), "array"), V.ok(Value.array(new Shifting<>(items, nulls(3))), "array"), "items read once"),
      () -> assertEquals(V.ok(Value.map(entries), "map"), V.ok(Value.map(new ShiftingMap<>(entries, nullB)), "map"), "entries read once"),
      () -> assertEquals(new CanonicalError.TypeMismatch(nullAt(HostType.VALUE, 0, 1)), V.err(Value.array(holed), "a null item")),
      () -> assertEquals(List.of(1, 1, 0), List.of(holed.reads(0), holed.reads(1), holed.reads(2)), "the items read to the null"),
      () -> assertEquals(new CanonicalError.TypeMismatch(new SchemaReason.ArgumentType(HostType.MAP, 0, OptionalLong.empty())),
        V.err(Value.map(new ShiftingMap<>(nullB, entries)), "a null value"))
    );
  }

  /**
   * A list or map is read through one iterator, each element taken once, its size and emptiness never asked for: a
   * list whose size is found by reading it is read once all the same, and to its null alone.
   */
  @Test
  void aCallerListIsReadThroughOneIteratorAlone() {
    final List<Value> items = List.of(Value.integer(1), Value.integer(2));
    final Walked<Value> whole = new Walked<>(items);
    final Walked<Value> holed = new Walked<>(holed(items, 0));
    final Walked<Signing.ChildIndex> path = new Walked<>(PATH);
    final List<Map.Entry<String, Value>> entries = List.of(Map.entry("a", Value.integer(1)), Map.entry("b", Value.integer(2)));
    final WalkedMap<Value> map = new WalkedMap<>(entries);
    final WalkedMap<Value> holedMap = new WalkedMap<>(holed(entries, 0));
    assertAll(
      () -> assertEquals(V.ok(Value.array(items), "array"), V.ok(Value.array(whole), "array"), "the items"),
      () -> assertEquals(List.of(1, 2), whole.reads(), "one iterator, each item taken once"),
      () -> assertEquals(new CanonicalError.TypeMismatch(nullAt(HostType.VALUE, 0, 0)), V.err(Value.array(holed), "a null item")),
      () -> assertEquals(List.of(1, 1), holed.reads(), "one iterator, to the null"),
      () -> assertEquals(V.ok(Signing.slip10Ed25519(new byte[32], PATH), "slip10"), V.ok(Signing.slip10Ed25519(new byte[32], path), "slip10"), "a path"),
      () -> assertEquals(List.of(1, 3), path.reads(), "one iterator, each index taken once"),
      () -> assertEquals(V.ok(Value.map(Map.of("a", Value.integer(1), "b", Value.integer(2))), "map"), V.ok(Value.map(map), "map"), "the entries"),
      () -> assertEquals(List.of(1, 2), map.reads(), "one iterator of the entries, each taken once"),
      () -> assertEquals(new CanonicalError.TypeMismatch(new SchemaReason.ArgumentType(HostType.MAP, 0, OptionalLong.empty())),
        V.err(Value.map(holedMap), "a null entry")),
      () -> assertEquals(List.of(1, 1), holedMap.reads(), "one iterator of the entries, to the null")
    );
  }

  /**
   * An entry point with a count refusal asks the list's size once, first, for that refusal alone (O(1) for the JDK's
   * lists; this list's size walks it), then reads it through one iterator, so the size's refusal takes no element.
   */
  @Test
  void aCountRefusalAsksTheSizeOnceAndReadsThroughOneIterator() {
    final Walked<BigInteger> inputs = new Walked<>(holed(INPUTS, 0));
    final Walked<BigInteger> five = new Walked<>(Collections.nCopies(Poseidon.MAX_INPUTS + 1, BigInteger.ONE));
    final Walked<String> words = new Walked<>(holed(words(), 0));
    final Walked<String> two = new Walked<>(List.of("a", "b"));
    final Walked<byte[]> inclusion = new Walked<>(holed(hashes(3), 0));
    final Walked<byte[]> consistency = new Walked<>(holed(hashes(3), 0));
    final Walked<byte[]> past = new Walked<>(hashes(3));
    final MerkleError nullLeaf = new MerkleError.TypeMismatch(nullAt(HostType.BYTES, 2, 0));
    assertAll(
      () -> assertEquals(new PoseidonError.TypeMismatch(nullAt(HostType.INTEGER, 0, 0)), V.err(Poseidon.hash(inputs), "hash")),
      () -> assertEquals(List.of(2, 4), inputs.reads(), "the size's walk, then one iterator, to the null"),
      () -> assertEquals(new PoseidonError.InputCount(Poseidon.MAX_INPUTS + 1, Poseidon.MAX_INPUTS), V.err(Poseidon.hash(five), "too many")),
      () -> assertEquals(List.of(1, Poseidon.MAX_INPUTS + 1), five.reads(), "the size's walk alone"),
      () -> assertEquals(new KeyError.TypeMismatch(nullAt(HostType.TEXT, 1, 0)), V.err(Bip39.wordList(Bip39.Language.ENGLISH, words), "words")),
      () -> assertEquals(List.of(2, 2049), words.reads(), "the size's walk, then one iterator, to the null"),
      () -> assertEquals(new KeyError.InvalidWordList(new KeyError.WordListReason.Count(2), java.util.Optional.empty()),
        V.err(Bip39.wordList(Bip39.Language.ENGLISH, two), "two words")),
      () -> assertEquals(List.of(1, 2), two.reads(), "the size's walk alone"),
      () -> assertEquals(nullLeaf, V.err(Merkle.inclusionProof(Merkle.Profile.DILF4S, SHA256, inclusion, 1), "inclusion")),
      () -> assertEquals(List.of(2, 4), inclusion.reads(), "the size's walk, then one iterator, to the null"),
      () -> assertEquals(nullLeaf, V.err(Merkle.consistencyProof(Merkle.Profile.DILF4S, SHA256, consistency, 1), "consistency")),
      () -> assertEquals(List.of(2, 4), consistency.reads(), "the size's walk, then one iterator, to the null"),
      () -> assertEquals(new MerkleError.IndexOutOfRange(BigInteger.valueOf(3), BigInteger.valueOf(3)),
        V.err(Merkle.inclusionProof(Merkle.Profile.DILF4S, SHA256, past, 3), "index 3 of 3")),
      () -> assertEquals(List.of(1, 3), past.reads(), "the size's walk alone")
    );
  }

  @Test
  void anEvaluationReadsEachBindingOnce() {
    final Backends b = V.backends();
    final Jlvm.Program program = V.ok(Jlvm.parse("{\"var\":\"$x\"}"), "program");
    final Jlvm.Compiled compiled = V.ok(Jlvm.compile(program), "compiled");
    final Value data = Value.nul();
    final Map<String, Value> env = Map.of("x", Value.integer(7));
    final Map<String, Value> nullX = Collections.singletonMap("x", null);
    final Jlvm.Outcome outcome = V.ok(Jlvm.evaluate(b, program, data, env, Jlvm.DEFAULT_GAS_LIMIT), "evaluate");
    final JlvmError refused = new JlvmError.TypeMismatch(new SchemaReason.ArgumentType(HostType.MAP, 3, OptionalLong.empty()));
    assertAll(
      () -> assertEquals(Result.<Value, JlvmError>ok(Value.integer(7)), outcome.result(), "the binding's value"),
      () -> assertEquals(outcome, V.ok(Jlvm.evaluate(b, program, data, new ShiftingMap<>(env, nullX), Jlvm.DEFAULT_GAS_LIMIT), "evaluate"), "bindings read once"),
      () -> assertEquals(outcome, V.ok(Jlvm.evaluate(b, compiled, data, new ShiftingMap<>(env, nullX), Jlvm.DEFAULT_GAS_LIMIT), "compiled"), "a compiled program's bindings read once"),
      () -> assertEquals(refused, V.err(Jlvm.evaluate(b, program, data, new ShiftingMap<>(nullX, env), Jlvm.DEFAULT_GAS_LIMIT), "a null binding")),
      () -> assertEquals(refused, V.err(Jlvm.evaluate(b, compiled, data, new ShiftingMap<>(nullX, env), Jlvm.DEFAULT_GAS_LIMIT), "a compiled program's null binding"))
    );
  }
}
