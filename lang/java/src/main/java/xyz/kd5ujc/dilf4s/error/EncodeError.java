package xyz.kd5ujc.dilf4s.error;

/**
 * Why a value was not encoded, hashed or committed ({@code encode-error} of {@code shared/schemas/codec-errors.cddl}): its
 * encoding passes the limit, or an argument was null.
 */
public sealed interface EncodeError permits EncodeError.TooLarge, EncodeError.TypeMismatch {

  /**
   * The kind.
   *
   * @return the kind, whose {@link Kind#wire()} is the name the vectors give it
   */
  Kind kind();

  /**
   * {@code TooLarge}: an encoding longer than a byte limit, by the limit as applied, never how far past it the output
   * would go ({@code docs/specs/conformance.md} section 3).
   *
   * @param limit the limit, in bytes: at most the encoding ceiling, 2^31 - 9, which a larger limit is applied as
   */
  record TooLarge(int limit) implements EncodeError {
    @Override
    public Kind kind() {
      return Kind.TOO_LARGE;
    }
  }

  /**
   * {@code TypeMismatch}: a null argument ({@code encode-error} of {@code shared/schemas/codec-errors.cddl}).
   *
   * @param reason which argument was null ({@link SchemaReason.ArgumentType})
   */
  record TypeMismatch(SchemaReason reason) implements EncodeError {
    @Override
    public Kind kind() {
      return Kind.TYPE_MISMATCH;
    }
  }

  /** The kinds of {@code EncodeError}. */
  enum Kind {
    /** {@code TooLarge}. */
    TOO_LARGE("TooLarge"),
    /** {@code TypeMismatch}: a null argument. */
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
