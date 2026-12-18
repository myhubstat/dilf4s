package xyz.kd5ujc.dilf4s;

import static xyz.kd5ujc.dilf4s.error.HostType.*;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import xyz.kd5ujc.dilf4s.error.PoseidonError;
import xyz.kd5ujc.dilf4s.error.PoseidonMerkleError;
import xyz.kd5ujc.dilf4s.internal.Proofs;

/**
 * Poseidon over BN254's scalar field, circomlib's parameters ({@code docs/specs/zk.md} section 3), and its sparse Merkle
 * tree (section 4). Field elements are {@code BigInteger}s in {@code [0, r)}: anything else is {@code NonCanonical}.
 */
public final class Poseidon {
  private Poseidon() {}

  /** The field modulus {@code r}. */
  public static final BigInteger MODULUS = Proofs.FrModulus();

  /** The most inputs {@link #hash} takes. */
  public static final int MAX_INPUTS = Proofs.PoseidonMaxInputs();

  /** The deepest tree. */
  public static final int MAX_DEPTH = Proofs.PoseidonMaxDepth();

  /**
   * A Merkle proof: the leaf's position and the siblings, leaf to root. Checked where it is used.
   *
   * @param position the position
   * @param siblings the siblings, each in the field
   */
  public record MerkleProof(BigInteger position, List<BigInteger> siblings) {
    public MerkleProof {
      siblings = Bytes.listCopy(siblings);
    }
  }

  /** Whether a proof (checked present before) holds a null part. */
  private static boolean holdsNull(MerkleProof p) {
    return p.position() == null || p.siblings() == null || p.siblings().stream().anyMatch(Objects::isNull);
  }

  /**
   * {@code value}, if it is a field element.
   *
   * @param value the integer
   * @return the element, or {@code NonCanonical}
   */
  public static Result<BigInteger, PoseidonError> element(BigInteger value) {
    return Args.of(0, INTEGER, value)
      .then(PoseidonError.TypeMismatch::new, () -> Proofs.frCheck(value));
  }

  /**
   * {@code value mod r}.
   *
   * @param value the integer
   * @return the element, or {@code TypeMismatch} for null
   */
  public static Result<BigInteger, PoseidonError> reduce(BigInteger value) {
    return Args.of(0, INTEGER, value)
      .then(PoseidonError.TypeMismatch::new, () -> Result.ok(Proofs.frReduce(value)));
  }

  /**
   * The hash of 1 to {@link #MAX_INPUTS} elements.
   *
   * @param inputs the elements
   * @return the hash, or the refusal
   */
  public static Result<BigInteger, PoseidonError> hash(List<BigInteger> inputs) {
    return Args.of(0, ARRAY, inputs)
      .then(PoseidonError.TypeMismatch::new, () -> Proofs.poseidonArityFits(inputs.size()))
      // the list read once, by the bridge: each input as it is taken, then each in the field
      .flatMap(fits -> Proofs.poseidonHash(inputs));
  }

  /**
   * The two-to-one compression: the hash of {@code [left, right]}.
   *
   * @param left an element
   * @param right an element
   * @return the hash, or the refusal
   */
  public static Result<BigInteger, PoseidonError> compress(BigInteger left, BigInteger right) {
    return Args.of(0, INTEGER, left).and(1, INTEGER, right)
      .then(PoseidonError.TypeMismatch::new, () -> Proofs.poseidonCompress(left, right));
  }

  /**
   * {@code proof}, if its position fits its depth and its siblings are elements.
   *
   * @param proof the proof
   * @return the proof, or the refusal
   */
  public static Result<MerkleProof, PoseidonMerkleError> check(MerkleProof proof) {
    return Args.of(0, POSEIDON_MERKLE_PROOF, proof).parts(0, POSEIDON_MERKLE_PROOF, () -> holdsNull(proof))
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonProofCheck(proof));
  }

  /**
   * The root {@code proof} gives {@code leaf}.
   *
   * @param leaf the leaf
   * @param proof the proof
   * @return the root, or the refusal
   */
  public static Result<BigInteger, PoseidonMerkleError> computeRoot(BigInteger leaf, MerkleProof proof) {
    return Args.of(0, INTEGER, leaf).and(1, POSEIDON_MERKLE_PROOF, proof).parts(1, POSEIDON_MERKLE_PROOF, () -> holdsNull(proof))
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonComputeRoot(leaf, proof));
  }

  /**
   * Whether {@code proof} places {@code leaf} under {@code root} in a tree of {@code depth}, the verifier's own depth:
   * a path's length is the prover's choice, and a shorter one would authenticate an inner node as a leaf. After the
   * null checks ({@code TypeMismatch}), a depth outside {@code 1..MAX_DEPTH} is {@code Depth}, then a proof of any other
   * number of siblings {@code DepthMismatch}, before any element is read. The leaf, the siblings and the root are field
   * elements: any outside the field is {@code Encoding}, never a mismatch.
   *
   * @param leaf the leaf
   * @param proof the proof
   * @param root the root
   * @param depth the tree's depth, which the verifier knows independently of the proof
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, PoseidonMerkleError> verifyInclusion(BigInteger leaf, MerkleProof proof, BigInteger root, int depth) {
    return Args.of(0, INTEGER, leaf).and(1, POSEIDON_MERKLE_PROOF, proof).and(2, INTEGER, root).parts(1, POSEIDON_MERKLE_PROOF, () -> proof.position() == null || proof.siblings() == null)
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonDepthFits(depth, proof.siblings().size()))
      .flatMap(fits -> Args.present().parts(1, POSEIDON_MERKLE_PROOF, () -> proof.siblings().stream().anyMatch(Objects::isNull))
        .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonVerifyInclusion(leaf, proof, root, depth)));
  }

  /**
   * Whether {@code proof} shows its position empty (a zero leaf) under {@code root} in a tree of {@code depth}, refused
   * as {@link #verifyInclusion} refuses.
   *
   * @param proof the proof
   * @param root the root
   * @param depth the tree's depth, which the verifier knows independently of the proof
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, PoseidonMerkleError> verifyAbsence(MerkleProof proof, BigInteger root, int depth) {
    return Args.of(0, POSEIDON_MERKLE_PROOF, proof).and(1, INTEGER, root).parts(0, POSEIDON_MERKLE_PROOF, () -> proof.position() == null || proof.siblings() == null)
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonDepthFits(depth, proof.siblings().size()))
      .flatMap(fits -> Args.present().parts(0, POSEIDON_MERKLE_PROOF, () -> proof.siblings().stream().anyMatch(Objects::isNull))
        .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonVerifyAbsence(proof, root, depth)));
  }

  /**
   * The roots of the empty subtrees, level 0 (a zero leaf) to {@code depth}.
   *
   * @param depth the depth
   * @return the roots, or {@code Depth} outside {@code 1..MAX_DEPTH}
   */
  public static Result<List<BigInteger>, PoseidonMerkleError> zeroHashes(int depth) {
    return Proofs.poseidonZeroHashes(depth).map(List::copyOf);
  }

  /**
   * The root of the tree of {@code depth} with {@code entries} (position and leaf) set, in order: a later entry at a
   * position replaces an earlier one, and a later 0 empties it ({@code docs/specs/zk.md} §4). Every position is checked
   * against {@code 2^depth} before any entry is hashed.
   *
   * @param depth the depth
   * @param entries positions and leaves
   * @return the root, or the refusal
   */
  public static Result<BigInteger, PoseidonMerkleError> treeRoot(int depth, List<Map.Entry<BigInteger, BigInteger>> entries) {
    return Args.of(1, ARRAY, entries)
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonTreeDepthFits(depth))
      // the list read once, by the bridge: each entry, its position and its leaf as they are taken, then each leaf
      .flatMap(fits -> Proofs.poseidonTreeRoot(depth, entries));
  }

  /**
   * The proof of {@code position} in the tree of {@code depth} with {@code entries} set.
   *
   * @param depth the depth
   * @param entries positions and leaves
   * @param position the position
   * @return the proof, or the refusal
   */
  public static Result<MerkleProof, PoseidonMerkleError> treeProof(int depth, List<Map.Entry<BigInteger, BigInteger>> entries, BigInteger position) {
    return Args.of(1, ARRAY, entries).and(2, INTEGER, position)
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonTreePositionFits(depth, position))
      // the list read once, by the bridge, as treeRoot reads it
      .flatMap(fits -> Proofs.poseidonTreeProof(depth, entries, position));
  }

  /**
   * A proof's canonical form ({@code shared/schemas/poseidon.cddl}).
   *
   * @param proof the proof
   * @return the value, or the refusal
   */
  public static Result<Value, PoseidonMerkleError> encode(MerkleProof proof) {
    return Args.of(0, POSEIDON_MERKLE_PROOF, proof).parts(0, POSEIDON_MERKLE_PROOF, () -> holdsNull(proof))
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonToValue(proof).map(Wrap::of));
  }

  /**
   * A proof from its canonical form.
   *
   * @param value the value
   * @return the proof, or the refusal
   */
  public static Result<MerkleProof, PoseidonMerkleError> decode(Value value) {
    return Args.of(0, VALUE, value)
      .then(PoseidonMerkleError.TypeMismatch::new, () -> Proofs.poseidonFromValue(Wrap.scala(value)));
  }
}
