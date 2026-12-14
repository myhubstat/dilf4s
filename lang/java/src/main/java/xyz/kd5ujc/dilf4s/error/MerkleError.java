package xyz.kd5ujc.dilf4s.error;

/** A Merkle refusal ({@code docs/specs/merkle.md}), or a null argument ({@link TypeMismatch}). */
public sealed interface MerkleError
  permits
    MerkleError.IndexOutOfRange,
    MerkleError.InvalidSizes,
    MerkleError.InvalidProof,
    MerkleError.RootMismatch,
    MerkleError.Encoding,
    MerkleError.TooLarge,
    MerkleError.TypeMismatch {

  /**
   * The kind.
   *
   * @return the kind, whose {@link Kind#wire()} is the name the schema and the vectors give it
   */
  Kind kind();

  /** {@code IndexOutOfRange}. */
  record IndexOutOfRange(java.math.BigInteger index, java.math.BigInteger size) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.INDEX_OUT_OF_RANGE;
    }
  }

  /** {@code InvalidSizes}. */
  record InvalidSizes(java.math.BigInteger oldSize, java.math.BigInteger newSize) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.INVALID_SIZES;
    }
  }

  /** {@code InvalidProof}: a path of the wrong length for its sizes, or an empty-tree case that does not hold. */
  record InvalidProof(ProofReason reason) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.INVALID_PROOF;
    }

    /**
     * The refusal, for presentation.
     *
     * @return the message
     */
    public String message() {
      return reason.message();
    }
  }

  /** {@code RootMismatch}: the trusted root and the proof's, as the hex of their digests. */
  record RootMismatch(String expected, String computed) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.ROOT_MISMATCH;
    }
  }

  /** {@code Encoding}: a proof, digest or head that does not decode, by its typed reason. */
  record Encoding(EncodingReason reason) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.ENCODING;
    }

    /**
     * The refusal, for presentation.
     *
     * @return the message
     */
    public String message() {
      return reason.message();
    }
  }

  /** {@code TooLarge}. */
  record TooLarge(long limit) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.TOO_LARGE;
    }
  }

  /**
   * {@code TypeMismatch}: a null argument, or a null element or component of one: the schema's {@code ArgumentType}
   * (its wire form is {@code canonical-error}'s {@code TypeMismatch} holding it, as each SDK refuses an argument not
   * of its host type).
   *
   * @param reason the argument's host type and position, and the null element's index
   */
  record TypeMismatch(SchemaReason.ArgumentType reason) implements MerkleError {
    @Override
    public Kind kind() {
      return Kind.TYPE_MISMATCH;
    }
  }

  /** Which proof a path belongs to. */
  enum ProofForm {
    /** An inclusion proof. */
    INCLUSION("the tree size"),
    /** A consistency proof. */
    CONSISTENCY("the sizes");

    private final String label;

    ProofForm(String label) {
      this.label = label;
    }

    /**
     * What its path's length is checked against, for presentation.
     *
     * @return the label
     */
    public String label() {
      return label;
    }
  }

  /** A path of the wrong length for its sizes, or an empty-tree case that does not hold (RFC 9162 section 2.1). */
  sealed interface ProofReason
    permits ProofReason.PathTooShort, ProofReason.PathTooLong, ProofReason.EmptyOldTree, ProofReason.EqualSizes, ProofReason.EmptyPath {

    /**
     * The refusal, for presentation.
     *
     * @return the message
     */
    String message();

    /** A path too short for its proof's sizes. */
    record PathTooShort(ProofForm proof) implements ProofReason {
      @Override
      public String message() {
        return "path is too short for " + proof.label();
      }
    }

    /** A path too long for its proof's sizes. */
    record PathTooLong(ProofForm proof) implements ProofReason {
      @Override
      public String message() {
        return "path is too long for " + proof.label();
      }
    }

    /** A consistency proof from size 0 with a path, or an old root other than the empty tree's. */
    record EmptyOldTree() implements ProofReason {
      @Override
      public String message() {
        return "size 0 needs an empty proof and the empty root";
      }
    }

    /** A consistency proof between equal sizes with a path, or with different roots. */
    record EqualSizes() implements ProofReason {
      @Override
      public String message() {
        return "equal sizes need an empty proof and equal roots";
      }
    }

    /** A consistency proof between different sizes with no path. */
    record EmptyPath() implements ProofReason {
      @Override
      public String message() {
        return "empty consistency path";
      }
    }
  }

  /** Which digest did not decode. */
  sealed interface DigestSubject
    permits DigestSubject.Path, DigestSubject.LeafHashes, DigestSubject.LeafHash, DigestSubject.Root, DigestSubject.OldRoot, DigestSubject.NewRoot {

    /**
     * Its name, for presentation.
     *
     * @return the label
     */
    String label();

    /** A proof path's element, by its index. */
    record Path(int index) implements DigestSubject {
      @Override
      public String label() {
        return "path element " + index;
      }
    }

    /** A caller's leaf hash, by its index in the list of leaves. */
    record LeafHashes(int index) implements DigestSubject {
      @Override
      public String label() {
        return "leaf hash " + index;
      }
    }

    /** The leaf hash an inclusion is checked for. */
    record LeafHash() implements DigestSubject {
      @Override
      public String label() {
        return "leaf hash";
      }
    }

    /** A trusted root; a tree head's root is its call's root. */
    record Root() implements DigestSubject {
      @Override
      public String label() {
        return "root";
      }
    }

    /** A consistency proof's trusted old root. */
    record OldRoot() implements DigestSubject {
      @Override
      public String label() {
        return "old root";
      }
    }

    /** A consistency proof's trusted new root. */
    record NewRoot() implements DigestSubject {
      @Override
      public String label() {
        return "new root";
      }
    }
  }

  /** A tree head a call is given. */
  enum Head {
    /** An inclusion's head. */
    HEAD("head"),
    /** A consistency proof's old head. */
    OLD_HEAD("oldHead"),
    /** A consistency proof's new head. */
    NEW_HEAD("newHead");

    private final String wire;

    Head(String wire) {
      this.wire = wire;
    }

    /**
     * Its name as the schema writes it: for presentation and the wire, never to branch on.
     *
     * @return the wire name
     */
    public String wire() {
      return wire;
    }
  }

  /** A proof or head whose encoding does not decode. */
  sealed interface EncodingReason
    permits EncodingReason.Canonical, EncodingReason.Decode, EncodingReason.InvalidDigest, EncodingReason.ProofWeight, EncodingReason.HeadSize {

    /**
     * The refusal, for presentation.
     *
     * @return the message
     */
    String message();

    /** A proof the codec cannot encode, with the codec's refusal. */
    record Canonical(CanonicalError cause) implements EncodingReason {
      @Override
      public String message() {
        return "the proof does not encode: " + cause;
      }
    }

    /** A proof the codec cannot decode, with the decoder's refusal. */
    record Decode(DecodeFailure cause) implements EncodingReason {
      @Override
      public String message() {
        return cause.message();
      }
    }

    /** A digest of the wrong length for the hash, with the hash's refusal. */
    record InvalidDigest(DigestSubject subject, HashError cause) implements EncodingReason {
      @Override
      public String message() {
        return subject.label() + ": " + cause;
      }
    }

    /** A proof heavier than {@code limit}, refused before it is decoded. */
    record ProofWeight(long limit) implements EncodingReason {
      @Override
      public String message() {
        return "the input weighs over " + limit;
      }
    }

    /**
     * A tree head whose size is outside the tree-index range (0 to 2^63 - 1): not a tree size, named by its sign and the
     * bit length of its magnitude, never by its digits.
     */
    record HeadSize(Head head, boolean negative, long bits) implements EncodingReason {
      @Override
      public String message() {
        return head.wire() + ".size of " + bits + " bits is not a tree size";
      }
    }
  }

  /** The kinds of {@code MerkleError}, in the order the schema lists them. */
  enum Kind {
    /** {@code IndexOutOfRange}. */
    INDEX_OUT_OF_RANGE("IndexOutOfRange"),
    /** {@code InvalidSizes}. */
    INVALID_SIZES("InvalidSizes"),
    /** {@code InvalidProof}. */
    INVALID_PROOF("InvalidProof"),
    /** {@code RootMismatch}. */
    ROOT_MISMATCH("RootMismatch"),
    /** {@code Encoding}. */
    ENCODING("Encoding"),
    /** {@code TooLarge}. */
    TOO_LARGE("TooLarge"),
    /** {@code TypeMismatch}: a null argument ({@link SchemaReason.ArgumentType}). */
    TYPE_MISMATCH("TypeMismatch");

    private final String wire;

    Kind(String wire) {
      this.wire = wire;
    }

    /**
     * The kind's name as the schema and the vectors write it: for presentation and the wire, never to branch on.
     *
     * @return the wire name
     */
    public String wire() {
      return wire;
    }
  }
}
