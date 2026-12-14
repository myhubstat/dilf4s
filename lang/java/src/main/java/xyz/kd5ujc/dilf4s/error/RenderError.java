package xyz.kd5ujc.dilf4s.error;

/**
 * Why a value was not rendered as JSON: JSON cannot represent it (bytes, a rational with no terminating decimal, a number
 * past the bounds the parser accepts; a null argument is {@link CanonicalError.TypeMismatch} here), or its JSON passes
 * the limit.
 */
public sealed interface RenderError permits RenderError.Canonical, RenderError.TooLarge {

  /**
   * The kind.
   *
   * @return the kind, whose {@link Kind#wire()} is the name the vectors give it
   */
  Kind kind();

  /**
   * What JSON cannot hold.
   *
   * @param error the refusal
   */
  record Canonical(CanonicalError error) implements RenderError {
    @Override
    public Kind kind() {
      return Kind.CANONICAL;
    }
  }

  /**
   * {@code TooLarge}: JSON longer than a byte limit, by the limit as applied, never how far past it the output would
   * go ({@code docs/specs/conformance.md} section 3).
   *
   * @param limit the limit, in bytes: at most the rendering ceiling, 2^29 - 24, which a larger limit is applied as
   */
  record TooLarge(int limit) implements RenderError {
    @Override
    public Kind kind() {
      return Kind.TOO_LARGE;
    }
  }

  /** The kinds of {@code RenderError}. */
  enum Kind {
    /** {@code Canonical}. */
    CANONICAL("Canonical"),
    /** {@code TooLarge}. */
    TOO_LARGE("TooLarge");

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
