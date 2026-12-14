package xyz.kd5ujc.dilf4s.error;

/**
 * Why a value or an argument does not fit its type ({@link CanonicalError.TypeMismatch}): {@code schema-reason} of
 * {@code shared/schemas/codec-errors.cddl}, its cases named and shaped as the schema's. The reference's refusals of a
 * value outside its schema are the schema's cases (sizes and bounds, a pattern, a JSON decoder's refusal projected to
 * bounded typed details: {@code docs/specs/conformance.md} section 8); a null argument is {@link ArgumentType}, the
 * schema's host case, by its parameter's host type and position. It holds caller text only as a {@link Preview}.
 */
public sealed interface SchemaReason
  permits
    SchemaReason.ScaleBound,
    SchemaReason.JsonDecoderRefusal,
    SchemaReason.IntegerRange,
    SchemaReason.ByteLength,
    SchemaReason.TextLength,
    SchemaReason.ArrayLength,
    SchemaReason.PatternMismatch,
    SchemaReason.Misuse,
    SchemaReason.ArgumentType {

  /**
   * A scale bound outside {@code 0..maximum}.
   *
   * @param actual the bound given
   * @param maximum the largest bound accepted
   */
  record ScaleBound(int actual, int maximum) implements SchemaReason {}

  /**
   * A JSON decoder refused the value.
   *
   * @param reason why, by its typed details
   * @param path where, from the root
   */
  record JsonDecoderRefusal(JsonDecoderReason reason, JsonDecoderPath path) implements SchemaReason {}

  /**
   * An integer outside its schema's range, by its sign and bit length ({@code docs/specs/conformance.md} section 8),
   * never its digits.
   *
   * @param negative whether the integer is negative
   * @param bits the integer's magnitude's bit length
   * @param lower the range's lower end, if it has one
   * @param upper the range's upper end, if it has one
   */
  record IntegerRange(boolean negative, long bits, java.util.Optional<IntegerBound> lower, java.util.Optional<IntegerBound> upper)
    implements SchemaReason {}

  /**
   * A byte string outside its schema's size.
   *
   * @param actual its length in bytes
   * @param lower the least length accepted
   * @param upper the greatest length accepted, if there is one
   */
  record ByteLength(long actual, int lower, java.util.OptionalInt upper) implements SchemaReason {}

  /**
   * Text outside its schema's size.
   *
   * @param actual its length in UTF-8 bytes
   * @param lower the least length accepted
   * @param upper the greatest length accepted, if there is one
   */
  record TextLength(long actual, int lower, java.util.OptionalInt upper) implements SchemaReason {}

  /**
   * An array outside its schema's size.
   *
   * @param actual its number of elements
   * @param lower the fewest accepted
   * @param upper the most accepted, if there is a most
   */
  record ArrayLength(long actual, int lower, java.util.OptionalInt upper) implements SchemaReason {}

  /**
   * Text that does not match its schema's pattern.
   *
   * @param pattern the pattern
   * @param actual the text, previewed
   */
  record PatternMismatch(ProfilePattern pattern, Preview actual) implements SchemaReason {}

  /**
   * The codec itself misused, never the value's fault: a size bound below 0, refused before the value is read.
   *
   * @param misuse how
   */
  record Misuse(DecodeReason.CodecMisuse misuse) implements SchemaReason {}

  /**
   * A null argument, or a null element or component of one: the schema's {@code ArgumentType}, as every SDK names an
   * argument not of its host type. A null list element names the element's type and its index; a null component of a
   * record, or a null key or value of a map, names the argument's own type and no element.
   *
   * @param expected the parameter's host type, or a list element's
   * @param position the parameter's position in the method's parameter list, from 0 (a receiver is not counted)
   * @param element the index of the null element of a list argument, from 0, when the list itself is present
   */
  record ArgumentType(HostType expected, long position, java.util.OptionalLong element) implements SchemaReason {}

  /** Why a JSON decoder refused a value: its texts only as previews, and the value only by its kind. */
  sealed interface JsonDecoderReason permits JsonDecoderReason.WrongType, JsonDecoderReason.MissingField, JsonDecoderReason.Custom {

    /**
     * The decoder expected another type than the value's kind.
     *
     * @param expected the decoder's own name for the type it expected, previewed
     * @param actual the kind of the value it was given
     */
    record WrongType(Preview expected, JsonKind actual) implements JsonDecoderReason {}

    /** A required object member was absent: the path names it. */
    record MissingField() implements JsonDecoderReason {}

    /**
     * The decoder's own reason.
     *
     * @param reason the reason, previewed
     */
    record Custom(Preview reason) implements JsonDecoderReason {}
  }

  /** A JSON value's kind: how a decoder's refusal names the value it was given, never by the value. */
  enum JsonKind {
    /** {@code null}. */
    NULL,
    /** A boolean. */
    BOOLEAN,
    /** A number. */
    NUMBER,
    /** A string. */
    STRING,
    /** An array. */
    ARRAY,
    /** An object. */
    OBJECT
  }

  /** Where a JSON decoder refused, from the root ({@code json-decoder-path}). */
  sealed interface JsonDecoderPath permits JsonDecoderPath.Unnamed, JsonDecoderPath.Path {

    /** The decoder's history names no path from the root. */
    record Unnamed() implements JsonDecoderPath {}

    /**
     * A path from the root: its first segments, and the whole path's depth.
     *
     * @param segments the first segments, at most 16
     * @param depth the whole path's number of segments
     */
    record Path(java.util.List<PathSegment> segments, long depth) implements JsonDecoderPath {
      /** The segments as given, copied unmodifiable (null kept as null: a record's constructor never throws). */
      public Path {
        segments = segments == null ? null : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(segments));
      }
    }
  }

  /** An end of a schema's integer range: exactly from -2^128 to 2^128 - 1, and an end past that by its sign and bit length. */
  sealed interface IntegerBound permits IntegerBound.Exact, IntegerBound.Wide {

    /**
     * An end held exactly.
     *
     * @param value the end
     */
    record Exact(java.math.BigInteger value) implements IntegerBound {}

    /**
     * An end past {@code -2^128..2^128 - 1}.
     *
     * @param negative whether it is negative
     * @param bits its magnitude's bit length
     */
    record Wide(boolean negative, long bits) implements IntegerBound {}
  }
}
