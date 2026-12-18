package xyz.kd5ujc.dilf4s.error;

/**
 * A VRF refusal ({@code docs/specs/vrf.md} section 3), or a null argument ({@link TypeMismatch}). Each case holds the
 * schema's typed reason ({@code shared/schemas/crypto-errors.cddl}); a decoder's failure while hashing to the curve is
 * retained as its cause.
 */
public sealed interface VrfError
  permits
    VrfError.Malformed,
    VrfError.InvalidPublicKey,
    VrfError.SmallOrderPublicKey,
    VrfError.InvalidGamma,
    VrfError.NonCanonicalScalar,
    VrfError.ChallengeMismatch,
    VrfError.KeyMismatch,
    VrfError.HashToCurveFailed,
    VrfError.ZeroNonce,
    VrfError.TypeMismatch {

  /**
   * The kind.
   *
   * @return the kind, whose {@link Kind#wire()} is the name the schema and the vectors give it
   */
  Kind kind();

  /**
   * {@code Malformed}: a key, proof or seed of the wrong length.
   *
   * @param subject what the length belongs to
   * @param expected the suite's length for it, in bytes
   * @param actual the input's length, in bytes
   */
  record Malformed(Subject subject, long expected, long actual) implements VrfError {
    @Override
    public Kind kind() {
      return Kind.MALFORMED;
    }
  }

  /** {@code InvalidPublicKey}. */
  record InvalidPublicKey() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.INVALID_PUBLIC_KEY;
    }
  }

  /** {@code SmallOrderPublicKey}. */
  record SmallOrderPublicKey() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.SMALL_ORDER_PUBLIC_KEY;
    }
  }

  /** {@code InvalidGamma}. */
  record InvalidGamma() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.INVALID_GAMMA;
    }
  }

  /** {@code NonCanonicalScalar}. */
  record NonCanonicalScalar() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.NON_CANONICAL_SCALAR;
    }
  }

  /** {@code ChallengeMismatch}. */
  record ChallengeMismatch() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.CHALLENGE_MISMATCH;
    }
  }

  /** {@code KeyMismatch}. */
  record KeyMismatch() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.KEY_MISMATCH;
    }
  }

  /**
   * {@code HashToCurveFailed}: hashing to the curve found no point.
   *
   * @param reason which step found none
   */
  record HashToCurveFailed(HashToCurveReason reason) implements VrfError {
    @Override
    public Kind kind() {
      return Kind.HASH_TO_CURVE_FAILED;
    }
  }

  /**
   * {@code ZeroNonce}: proving refused a nonce of zero, whose proof would give the secret scalar away. No input is
   * known to reach it.
   */
  record ZeroNonce() implements VrfError {
    @Override
    public Kind kind() {
      return Kind.ZERO_NONCE;
    }
  }

  /**
   * {@code TypeMismatch}: a null argument, or a null element or component of one: the schema's {@code ArgumentType}
   * (its wire form is {@code canonical-error}'s {@code TypeMismatch} holding it, as each SDK refuses an argument not
   * of its host type).
   *
   * @param reason the argument's host type and position, and the null element's index
   */
  record TypeMismatch(SchemaReason.ArgumentType reason) implements VrfError {
    @Override
    public Kind kind() {
      return Kind.TYPE_MISMATCH;
    }
  }

  /** What a {@code Malformed} refusal's length belongs to (the schema's {@code vrf-subject}). */
  enum Subject {
    /** A signing key. */
    SIGNING_KEY("signingKey"),
    /** A public key. */
    PUBLIC_KEY("publicKey"),
    /** A proof. */
    PROOF("proof"),
    /** The seed of a key pair. */
    SEED("seed");

    private final String wire;

    Subject(String wire) {
      this.wire = wire;
    }

    /**
     * The subject as the schema writes it: for presentation and the wire, never to branch on.
     *
     * @return the wire text
     */
    public String wire() {
      return wire;
    }
  }

  /** Why hashing to the curve found no point (the schema's {@code vrf-hash-to-curve-reason}). */
  sealed interface HashToCurveReason
    permits HashToCurveReason.CountersExhausted, HashToCurveReason.Elligator2NoPoint, HashToCurveReason.PointDecode {

    /** TAI: no counter in 0..255 gave a curve point. */
    record CountersExhausted() implements HashToCurveReason {}

    /** Elligator 2 produced no point. */
    record Elligator2NoPoint() implements HashToCurveReason {}

    /**
     * The hashed point's encoding did not decode for proving.
     *
     * @param cause the decoder's failure, retained
     */
    record PointDecode(Throwable cause) implements HashToCurveReason {}
  }

  /** The kinds of {@code VrfError}, in the order the schema lists them. */
  enum Kind {
    /** {@code Malformed}. */
    MALFORMED("Malformed"),
    /** {@code InvalidPublicKey}. */
    INVALID_PUBLIC_KEY("InvalidPublicKey"),
    /** {@code SmallOrderPublicKey}. */
    SMALL_ORDER_PUBLIC_KEY("SmallOrderPublicKey"),
    /** {@code InvalidGamma}. */
    INVALID_GAMMA("InvalidGamma"),
    /** {@code NonCanonicalScalar}. */
    NON_CANONICAL_SCALAR("NonCanonicalScalar"),
    /** {@code ChallengeMismatch}. */
    CHALLENGE_MISMATCH("ChallengeMismatch"),
    /** {@code KeyMismatch}. */
    KEY_MISMATCH("KeyMismatch"),
    /** {@code HashToCurveFailed}. */
    HASH_TO_CURVE_FAILED("HashToCurveFailed"),
    /** {@code ZeroNonce}. */
    ZERO_NONCE("ZeroNonce"),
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
