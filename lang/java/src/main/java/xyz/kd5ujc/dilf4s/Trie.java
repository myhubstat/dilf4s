package xyz.kd5ujc.dilf4s;

import static xyz.kd5ujc.dilf4s.error.HostType.*;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.TrieError;
import xyz.kd5ujc.dilf4s.internal.Proofs;

/**
 * Binary Patricia tries ({@code docs/specs/trie.md}) under dilf4s's tagged hashing: roots, value hashes, proofs, and
 * the verifiers of the JLVM's {@code trie_verify}, {@code trie_prefix_verify} and {@code trie_range_verify}. A proof of
 * another trie is {@code false}; a malformed one, or a claim heavier than the proof bound, a {@link TrieError}.
 */
public final class Trie {
  private Trie() {}

  /** How keys are read: exactly {@code n} bytes, or up to {@code max} bytes. Valid by construction. */
  public static final class KeyMode {
    private final xyz.kd5ujc.accumulators.trie.KeyMode scala;

    private KeyMode(xyz.kd5ujc.accumulators.trie.KeyMode scala) {
      this.scala = scala;
    }

    /**
     * Whether keys are of one length.
     *
     * @return true for a fixed mode
     */
    public boolean fixed() {
      return Proofs.isFixed(scala);
    }

    /**
     * The fixed length, or the longest variable key, in bytes.
     *
     * @return the bytes
     */
    public int bytes() {
      return Proofs.modeBytes(scala);
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof KeyMode m && m.fixed() == fixed() && m.bytes() == bytes();
    }

    @Override
    public int hashCode() {
      return bytes() * 2 + (fixed() ? 1 : 0);
    }

    @Override
    public String toString() {
      return Proofs.describe(scala);
    }
  }

  /**
   * Keys of exactly {@code bytes} bytes.
   *
   * @param bytes the length
   * @return the mode, or the refusal of a length outside the bound
   */
  public static Result<KeyMode, TrieError> fixed(int bytes) {
    return Proofs.fixed(bytes).map(KeyMode::new);
  }

  /**
   * Keys of up to {@code maxBytes} bytes, whose branches may hold values.
   *
   * @param maxBytes the longest key
   * @return the mode, or the refusal of a length outside the bound
   */
  public static Result<KeyMode, TrieError> variable(int maxBytes) {
    return Proofs.variable(maxBytes).map(KeyMode::new);
  }

  /**
   * A value's hash in a trie: the tagged hash of its commitment ({@link ValueCommitment}).
   *
   * @param algorithm the hash
   * @param value the value
   * @return the hash, or {@code TooLarge}
   */
  public static Result<byte[], EncodeError> valueHash(Hashing.Algorithm algorithm, Value value) {
    return Args.of(0, HASH_ALGORITHM, algorithm).and(1, VALUE, value)
      .then(Wrap::nullEncode, () -> Proofs.trieValue(algorithm, Wrap.scala(value)));
  }

  /**
   * The root of the trie holding {@code entries}, each a key and its value's hash; a repeated key keeps its last
   * value's hash. The list and each entry's parts are read once, and the arrays are checked and copied as
   * {@link #prove} checks and copies them.
   *
   * @param algorithm the hash
   * @param mode the key mode
   * @param entries keys and value hashes
   * @return the root, or the refusal
   */
  public static Result<byte[], TrieError> root(Hashing.Algorithm algorithm, KeyMode mode, List<Map.Entry<byte[], byte[]>> entries) {
    // the bridge reads each entry once, refusing a null one (or one holding a null) as KEY_VALUE_HASH by its index
    return Args.of(0, HASH_ALGORITHM, algorithm).and(1, KEY_MODE, mode).and(2, ARRAY, entries)
      .then(TrieError.TypeMismatch::new, () -> Proofs.trieRoot(algorithm, mode.scala, entries));
  }

  /**
   * The proof of {@code keys}, {@code prefixes} and {@code ranges} in the trie holding {@code entries} (as
   * {@link #root} takes them), as its canonical value: {@link #check} verifies it against that trie's root, and its
   * {@link Verified} answers each key's lookup and each prefix's and range's listing. A range is a lower bound
   * (inclusive) and an upper bound (exclusive), or empty for none, as {@link Verified#range} takes them. Keys are
   * checked against the mode; prefixes and bounds are bit strings of any length, never checked. The empty trie's proof
   * is empty, whatever it is asked. Each list, and each entry's parts, are read once, in parameter order, and
   * everything read is checked before any of it is copied or hashed. The arrays stay the caller's until the call
   * returns: they are checked and copied once every list is read, so an array the caller's own code changes while the
   * lists are read (a list's or an entry's getter) is taken as it stands then. The refusals, first found first: a null
   * argument, then a null element (or a null in one) of {@code entries}, {@code keys}, {@code prefixes},
   * {@code ranges}, in that order ({@code TypeMismatch}); a value hash of another width than the digest's
   * ({@code Encoding}, naming {@code ValueHash} of its entry's index); an entry's key the mode does not accept
   * ({@code InvalidKey}); a key in {@code keys} it does not accept ({@code InvalidKey}); and a proof heavier than the
   * proof bound, which no verifier would decode ({@code TooLarge}). Each list is refused at its first fault.
   *
   * @param algorithm the hash
   * @param mode the key mode
   * @param entries keys and value hashes; a repeated key keeps its last value's hash
   * @param keys the keys whose presence or absence to prove
   * @param prefixes the prefixes whose entries to list
   * @param ranges the ranges whose entries to list: each a lower bound and an upper bound, or empty for none
   * @return the proof's canonical value, or the refusal
   */
  public static Result<Value, TrieError> prove(
    Hashing.Algorithm algorithm,
    KeyMode mode,
    List<Map.Entry<byte[], byte[]>> entries,
    List<byte[]> keys,
    List<byte[]> prefixes,
    List<Map.Entry<byte[], Optional<byte[]>>> ranges
  ) {
    // the bridge reads each list once, in this order, refusing a null element (or one holding a null) by its index
    return Args.of(0, HASH_ALGORITHM, algorithm)
      .and(1, KEY_MODE, mode)
      .and(2, ARRAY, entries)
      .and(3, ARRAY, keys)
      .and(4, ARRAY, prefixes)
      .and(5, ARRAY, ranges)
      .then(TrieError.TypeMismatch::new, () -> Proofs.trieProve(algorithm, mode.scala, entries, keys, prefixes, ranges).map(Wrap::of));
  }

  /** What a verified proof says of one key. */
  public sealed interface Lookup permits Lookup.Present, Lookup.Absent, Lookup.NotCovered {

    /**
     * The key holds a value with this hash. The array is copied in and out.
     *
     * @param valueHash the value's hash
     */
    record Present(byte[] valueHash) implements Lookup {
      public Present {
        valueHash = Bytes.copy(valueHash);
      }

      @Override
      public byte[] valueHash() {
        return Bytes.copy(valueHash);
      }

      @Override
      public boolean equals(Object other) {
        return other instanceof Present p && java.util.Arrays.equals(p.valueHash, valueHash);
      }

      @Override
      public int hashCode() {
        return java.util.Arrays.hashCode(valueHash);
      }

      @Override
      public String toString() {
        return "Present(" + Bytes.hex(valueHash) + ")";
      }
    }

    /** The key is absent. */
    record Absent() implements Lookup {}

    /** The proof does not reach the key: neither presence nor absence is established. */
    record NotCovered() implements Lookup {}
  }

  /**
   * A key and its value's hash, as a listing returns them. The arrays are copied in and out.
   *
   * @param key the key
   * @param valueHash the value's hash
   */
  public record Entry(byte[] key, byte[] valueHash) {
    public Entry {
      key = Bytes.copy(key);
      valueHash = Bytes.copy(valueHash);
    }

    @Override
    public byte[] key() {
      return Bytes.copy(key);
    }

    @Override
    public byte[] valueHash() {
      return Bytes.copy(valueHash);
    }

    @Override
    public boolean equals(Object other) {
      return other instanceof Entry e && java.util.Arrays.equals(e.key, key) && java.util.Arrays.equals(e.valueHash, valueHash);
    }

    @Override
    public int hashCode() {
      return java.util.Arrays.hashCode(key);
    }

    @Override
    public String toString() {
      return "Entry(" + Bytes.hex(key) + ", " + Bytes.hex(valueHash) + ")";
    }
  }

  /** A proof whose root has been recomputed and checked: what it says of the keys it covers. */
  public static final class Verified {
    private final Proofs.VerifiedTrie scala;

    private Verified(Proofs.VerifiedTrie scala) {
      this.scala = scala;
    }

    /**
     * What the proof says of {@code key}.
     *
     * @param key the key
     * @return the lookup, or the refusal of a key the mode does not accept
     */
    public Result<Lookup, TrieError> lookup(byte[] key) {
      return Args.of(0, BYTES, key)
        .then(TrieError.TypeMismatch::new, () -> scala.lookup(key));
    }

    /**
     * Every key under {@code prefix} and its value's hash, in key order, if the proof covers the whole subtree; empty
     * if any part of it is not covered.
     *
     * @param prefix the prefix
     * @return the listing, empty when not covered, or {@code TypeMismatch} for a null prefix
     */
    public Result<Optional<List<Entry>>, TrieError> prefix(byte[] prefix) {
      return Args.of(0, BYTES, prefix)
        .then(TrieError.TypeMismatch::new, () -> Result.ok(scala.prefix(prefix).map(List::copyOf)));
    }

    /**
     * Every key in {@code [from, until)} and its value's hash, if no uncovered part meets the range; empty otherwise.
     *
     * @param from the lower bound
     * @param until the upper bound, or empty
     * @return the listing, empty when not covered, or {@code TypeMismatch} for a null argument
     */
    public Result<Optional<List<Entry>>, TrieError> range(byte[] from, Optional<byte[]> until) {
      return Args.of(0, BYTES, from).and(1, OPTIONAL, until)
        .then(TrieError.TypeMismatch::new, () -> Result.ok(scala.range(from, until.map(byte[]::clone)).map(List::copyOf)));
    }
  }

  /**
   * The proof decoded and its root recomputed under {@code mode}, enforcing the branch invariant and the key bound: a
   * proof of another root is {@code RootMismatch}. The root is checked first: one of another width than the digest's is
   * {@code Encoding}, naming the root, before the proof is decoded.
   *
   * @param algorithm the hash
   * @param mode the key mode
   * @param root the root
   * @param proof the proof's canonical value
   * @return the verified proof, or the refusal
   */
  public static Result<Verified, TrieError> check(Hashing.Algorithm algorithm, KeyMode mode, byte[] root, Value proof) {
    return Args.of(0, HASH_ALGORITHM, algorithm).and(1, KEY_MODE, mode).and(2, BYTES, root).and(3, VALUE, proof)
      .then(TrieError.TypeMismatch::new, () -> Proofs.trieCheck(algorithm, mode.scala, root, Wrap.scala(proof)).map(Verified::new));
  }

  /**
   * {@code trie_verify}: whether {@code key} holds {@code claim} (or, empty, is absent) in the trie of {@code root}.
   *
   * @param algorithm the hash
   * @param mode the key mode
   * @param root the root
   * @param key the key
   * @param claim the claimed value, or empty for absence (a null value claims absence too)
   * @param proof the proof's canonical value
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, TrieError> verify(Hashing.Algorithm algorithm, KeyMode mode, byte[] root, byte[] key, Optional<Value> claim, Value proof) {
    return Args.of(0, HASH_ALGORITHM, algorithm)
      .and(1, KEY_MODE, mode)
      .and(2, BYTES, root)
      .and(3, BYTES, key)
      .and(4, OPTIONAL, claim)
      .and(5, VALUE, proof)
      .then(TrieError.TypeMismatch::new, () -> Proofs.trieVerify(algorithm, mode.scala, root, key, claim.map(Wrap::scala), Wrap.scala(proof)));
  }

  /**
   * {@code trie_prefix_verify}: whether {@code entries}, in key order, are exactly the trie's entries under {@code
   * prefix}.
   *
   * @param algorithm the hash
   * @param mode the key mode
   * @param root the root
   * @param prefix the prefix
   * @param entries the claimed keys and values
   * @param proof the proof's canonical value
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, TrieError> verifyPrefix(
    Hashing.Algorithm algorithm,
    KeyMode mode,
    byte[] root,
    byte[] prefix,
    List<Map.Entry<byte[], Value>> entries,
    Value proof
  ) {
    return Args.of(0, HASH_ALGORITHM, algorithm)
      .and(1, KEY_MODE, mode)
      .and(2, BYTES, root)
      .and(3, BYTES, prefix)
      .and(4, ARRAY, entries)
      .and(5, VALUE, proof)
      .then(TrieError.TypeMismatch::new, () -> Proofs.triePrefixQuery(algorithm, mode.scala, root, prefix))
      .flatMap(query -> Proofs.triePrefixVerify(algorithm, mode.scala, query, 4, entries, Wrap::scala, Wrap.scala(proof)));
  }

  /**
   * {@code trie_range_verify}: whether {@code entries}, in key order, are exactly the trie's entries from {@code from}
   * (inclusive) to {@code until} (exclusive; empty for no bound).
   *
   * @param algorithm the hash
   * @param mode the key mode
   * @param root the root
   * @param from the lower bound
   * @param until the upper bound, or empty
   * @param entries the claimed keys and values
   * @param proof the proof's canonical value
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, TrieError> verifyRange(
    Hashing.Algorithm algorithm,
    KeyMode mode,
    byte[] root,
    byte[] from,
    Optional<byte[]> until,
    List<Map.Entry<byte[], Value>> entries,
    Value proof
  ) {
    return Args.of(0, HASH_ALGORITHM, algorithm)
      .and(1, KEY_MODE, mode)
      .and(2, BYTES, root)
      .and(3, BYTES, from)
      .and(4, OPTIONAL, until)
      .and(5, ARRAY, entries)
      .and(6, VALUE, proof)
      .then(TrieError.TypeMismatch::new, () -> Proofs.trieRangeQuery(algorithm, mode.scala, root, from, until))
      .flatMap(query -> Proofs.trieRangeVerify(algorithm, mode.scala, query, 5, entries, Wrap::scala, Wrap.scala(proof)));
  }
}
