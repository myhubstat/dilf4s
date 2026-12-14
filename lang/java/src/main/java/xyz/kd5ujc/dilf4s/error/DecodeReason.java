package xyz.kd5ujc.dilf4s.error;

import java.util.stream.Collectors;

/**
 * Why a decoder refused a canonical value as its model's shape ({@code shared/schemas/codec-errors.cddl}'s
 * {@code decode-reason}): sizes and bit lengths, never the value's digits, and caller text only as a {@link Preview}.
 */
public sealed interface DecodeReason
  permits
    DecodeReason.ExpectedType,
    DecodeReason.IntegerRange,
    DecodeReason.ByteLength,
    DecodeReason.TextLength,
    DecodeReason.ArrayLength,
    DecodeReason.MissingKey,
    DecodeReason.UnknownKeys,
    DecodeReason.IntegerLiteral,
    DecodeReason.TextLiteral,
    DecodeReason.PatternMismatch,
    DecodeReason.UnknownTextAlternative,
    DecodeReason.NoMapAlternative,
    DecodeReason.UnknownEnumInteger,
    DecodeReason.InvalidPreview,
    DecodeReason.Canonical,
    DecodeReason.Misuse {

  /**
   * The refusal, for presentation.
   *
   * @return the message
   */
  String message();

  /**
   * A value of another kind than the schema's.
   *
   * @param expected the kinds that would fit there
   * @param actual the value's kind
   */
  record ExpectedType(java.util.List<ValueKind> expected, ValueKind actual) implements DecodeReason {
    /** The kinds as given, copied unmodifiable (null kept as null: a record's constructor never throws). */
    public ExpectedType {
      expected = expected == null ? null : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(expected));
    }

    @Override
    public String message() {
      return "expected " + expected.stream().map(ValueKind::label).collect(Collectors.joining(" or ")) + ", got " + actual.label();
    }
  }

  /**
   * An integer outside the schema's range, by its sign and bit length ({@code docs/specs/conformance.md} section 8),
   * never its digits.
   *
   * @param negative whether it is negative
   * @param bits its magnitude's bit length
   * @param lower the range's lower end, if it has one
   * @param upper the range's upper end, if it has one
   */
  record IntegerRange(boolean negative, int bits, java.util.Optional<SchemaReason.IntegerBound> lower, java.util.Optional<SchemaReason.IntegerBound> upper)
    implements DecodeReason {
    @Override
    public String message() {
      return Diagnostics.integer(negative, bits) + " outside " + lower.map(Diagnostics::brief).orElse("") + ".." + upper.map(Diagnostics::brief).orElse("");
    }
  }

  /**
   * A byte string outside the schema's size.
   *
   * @param actual its length in bytes
   * @param lower the least length accepted
   * @param upper the greatest length accepted, if there is one
   */
  record ByteLength(long actual, int lower, java.util.OptionalInt upper) implements DecodeReason {
    @Override
    public String message() {
      return "byte string of " + actual + " bytes, expected " + lower + ".." + (upper.isPresent() ? String.valueOf(upper.getAsInt()) : "");
    }
  }

  /**
   * Text outside the schema's size.
   *
   * @param actual its length in UTF-8 bytes
   * @param lower the least length accepted
   * @param upper the greatest length accepted, if there is one
   */
  record TextLength(long actual, int lower, java.util.OptionalInt upper) implements DecodeReason {
    @Override
    public String message() {
      return "text of " + actual + " UTF-8 bytes, expected " + lower + ".." + (upper.isPresent() ? String.valueOf(upper.getAsInt()) : "");
    }
  }

  /**
   * An array outside the schema's size.
   *
   * @param actual its number of elements
   * @param lower the fewest accepted
   * @param upper the most accepted, if there is a most
   */
  record ArrayLength(int actual, int lower, java.util.OptionalInt upper) implements DecodeReason {
    @Override
    public String message() {
      return "array of " + actual + " elements, expected " + lower + ".." + (upper.isPresent() ? String.valueOf(upper.getAsInt()) : "");
    }
  }

  /**
   * A required key that is absent.
   *
   * @param key the key, previewed
   */
  record MissingKey(Preview key) implements DecodeReason {
    @Override
    public String message() {
      return "missing required key " + Diagnostics.quoted(key);
    }
  }

  /**
   * Keys the schema does not name: counted, and the first in canonical order previewed.
   *
   * @param count how many
   * @param first the first, previewed
   */
  record UnknownKeys(int count, Preview first) implements DecodeReason {
    @Override
    public String message() {
      return count + " unknown " + (count == 1 ? "key" : "keys") + ", the first " + Diagnostics.quoted(first);
    }
  }

  /**
   * An integer other than the schema's literal, by its sign and bit length ({@code docs/specs/conformance.md} section
   * 8).
   *
   * @param expected the literal
   * @param negative whether the integer is negative
   * @param actualBits the integer's magnitude's bit length
   */
  record IntegerLiteral(int expected, boolean negative, int actualBits) implements DecodeReason {
    @Override
    public String message() {
      return "expected " + expected + ", got " + Diagnostics.integer(negative, actualBits);
    }
  }

  /**
   * Text other than the schema's literal.
   *
   * @param expected the literal, previewed
   * @param actual the text, previewed
   */
  record TextLiteral(Preview expected, Preview actual) implements DecodeReason {
    @Override
    public String message() {
      return "expected " + Diagnostics.quoted(expected) + ", got " + Diagnostics.quoted(actual);
    }
  }

  /**
   * Text that does not match the schema's pattern.
   *
   * @param pattern the profile's pattern
   * @param actual the text, previewed
   */
  record PatternMismatch(ProfilePattern pattern, Preview actual) implements DecodeReason {
    @Override
    public String message() {
      return Diagnostics.quoted(actual) + " does not match " + pattern.wire();
    }
  }

  /**
   * Text that is none of a choice's alternatives.
   *
   * @param actual the text, previewed
   */
  record UnknownTextAlternative(Preview actual) implements DecodeReason {
    @Override
    public String message() {
      return Diagnostics.quoted(actual) + " is not an alternative";
    }
  }

  /**
   * A map that fits none of a choice's alternatives.
   *
   * @param keys its number of keys
   */
  record NoMapAlternative(int keys) implements DecodeReason {
    @Override
    public String message() {
      return "no alternative fits a map of " + keys + " keys";
    }
  }

  /**
   * An integer that is none of an enumeration's values, by its sign and bit length ({@code docs/specs/conformance.md}
   * section 8).
   *
   * @param enumName the enumeration's name, previewed
   * @param negative whether the integer is negative
   * @param actualBits the integer's magnitude's bit length
   */
  record UnknownEnumInteger(Preview enumName, boolean negative, int actualBits) implements DecodeReason {
    @Override
    public String message() {
      return Diagnostics.integer(negative, actualBits) + " is not a " + Diagnostics.brief(enumName);
    }
  }

  /**
   * A decoded {@code {"head", "length"}} pair that no text previews as ({@code docs/specs/conformance.md} section 8).
   *
   * @param refusal why
   */
  record InvalidPreview(PreviewRefusal refusal) implements DecodeReason {
    @Override
    public String message() {
      return "not a preview: " + refusal.wire();
    }
  }

  /**
   * Not a canonical encoding, or not JSON text the data model holds.
   *
   * @param cause the codec's refusal
   */
  record Canonical(CanonicalError cause) implements DecodeReason {
    @Override
    public String message() {
      return String.valueOf(cause);
    }
  }

  /**
   * The codec itself misused, never an input's fault.
   *
   * @param misuse how
   */
  record Misuse(CodecMisuse misuse) implements DecodeReason {
    @Override
    public String message() {
      return "the codec misused: " + misuse.wire();
    }
  }

  /** A canonical value's kind: how a refusal names the value it was given, never by the value. */
  enum ValueKind {
    /** {@code null}. */
    NULL("null"),
    /** A boolean. */
    BOOL("bool"),
    /** An integer. */
    INT("int"),
    /** A rational. */
    RATIONAL("rational"),
    /** Text. */
    TEXT("text"),
    /** A byte string. */
    BYTES("bytes"),
    /** An array. */
    ARRAY("array"),
    /** A map. */
    MAP("map");

    private final String label;

    ValueKind(String label) {
      this.label = label;
    }

    /**
     * Its name as the schema writes it, for presentation.
     *
     * @return the label
     */
    public String label() {
      return label;
    }
  }

  /** Why a decoded preview is none: checked in this order. */
  enum PreviewRefusal {
    /** A head of more than 32 code points. */
    HEAD_TOO_LONG("headTooLong"),
    /** A length below the head's UTF-8 length. */
    LENGTH_BELOW_HEAD("lengthBelowHead"),
    /** A head of fewer than 32 code points whose length says the text was longer. */
    HEAD_NOT_FULL("headNotFull");

    private final String wire;

    PreviewRefusal(String wire) {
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

  /** A codec used against its own contract ({@code codec-misuse}): never an input's fault. */
  enum CodecMisuse {
    /** A schema's functions that are not functions. */
    SCHEMA_FUNCTIONS("schemaFunctions"),
    /** A schema's integer bounds that are not integers. */
    SCHEMA_INTEGER_BOUNDS("schemaIntegerBounds"),
    /** A schema's size bounds that are not sizes. */
    SCHEMA_SIZE_BOUNDS("schemaSizeBounds"),
    /** A schema's pattern that is not one. */
    SCHEMA_PATTERN("schemaPattern"),
    /** A schema's text literal that is not text. */
    SCHEMA_TEXT_LITERAL("schemaTextLiteral"),
    /** A schema's integer literal that is not an integer. */
    SCHEMA_INTEGER_LITERAL("schemaIntegerLiteral"),
    /** A schema's name that is not text. */
    SCHEMA_NAME("schemaName"),
    /** A family or an enumeration of no cases, or cases that are not of their type. */
    SCHEMA_CASES("schemaCases"),
    /** A record's fields that are not of their type. */
    SCHEMA_FIELDS("schemaFields"),
    /** A choice of no alternatives, or names that are not of their type. */
    SCHEMA_NAMES("schemaNames"),
    /** A hand-made codec's function since revoked. */
    REVOKED_FUNCTION("revokedFunction"),
    /** A decoded argument that is not a canonical value. */
    NOT_A_VALUE("notAValue"),
    /** A weight budget that is not an integer. */
    WEIGHT_BUDGET("weightBudget"),
    /** A hand-made codec giving what is not a result. */
    NOT_A_RESULT("notAResult"),
    /** A codec that is not one. */
    NOT_A_CODEC("notACodec"),
    /** A codec referring to itself without reading a container. */
    CIRCULAR_CODEC("circularCodec"),
    /** A codec without a decoder. */
    NO_DECODER("noDecoder"),
    /** A codec without an encoder. */
    NO_ENCODER("noEncoder"),
    /** A hand-made encoder giving what is not a canonical value. */
    ENCODED_NOT_A_VALUE("encodedNotAValue");

    private final String wire;

    CodecMisuse(String wire) {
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
}
