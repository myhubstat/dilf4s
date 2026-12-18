package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.RenderError;
import xyz.kd5ujc.dilf4s.error.SchemaReason;

/** {@code shared/vectors/canonical_encoding_v3.json}, every section, through the Java API. */
public class CanonicalVectorsTest {

  private static Value.Map vectors;
  private static Hashing.Algorithm contentAlgorithm;
  private static Hashing.DomainTag contentTag;

  @BeforeAll
  static void load() throws IOException {
    vectors = file("canonical_encoding_v3.json");
    contentAlgorithm = ok(Hashing.algorithm(str(vectors, "contentHashAlgorithm")), "the content hash algorithm");
    contentTag = ok(Hashing.domainTag(str(vectors, "contentHashTag")), "the content hash tag");
  }

  private static void check(String section, int expected, Function<Value.Map, Executable> row) {
    final List<Value.Map> rows = rows(vectors, section);
    assertEquals(expected, rows.size(), section + " rows");
    assertAll(section, rows.stream().map(row));
  }

  private static String contentHash(Value v) {
    return ok(Hashing.contentHash(contentAlgorithm, contentTag, v), "content hash").hex();
  }

  /**
   * A Java string is UTF-16, so it can hold a lone surrogate (canonical-encoding.md section 1): a text value or map key
   * holding one is {@code UnpairedSurrogate}, and JSON text holding one unescaped is refused as its escape is, in the
   * parser's order (a repeated name first, a member name's surrogate when its object closes).
   */
  @Test
  void aHostStringsLoneSurrogate() {
    final Value a = ok(Value.text("a"), "a");
    final List<String> raw = List.of("\"\ud800\"", "{\"\udc00\":1}", "{\"\ud800\":1,\"\ud800\":2}", "{\"a\":{\"\udc00\":1},\"a\":2}");
    final List<String> escaped = raw.stream().map(t -> t.replace("\ud800", "\\ud800").replace("\udc00", "\\udc00")).toList();
    assertAll(
      () -> assertEquals(new CanonicalError.UnpairedSurrogate(), err(Value.text("\udc00"), "a text value")),
      () -> assertEquals(new CanonicalError.UnpairedSurrogate(), err(Value.map(java.util.Map.of("\ud800", a)), "a map key")),
      () -> {
        final Value.Map m = ok(Value.map(java.util.Map.of("a", a)), "a map");
        assertEquals(new CanonicalError.UnpairedSurrogate(), err(m.with("\udfff", a), "a key added"));
        assertEquals(new CanonicalError.UnpairedSurrogate(), err(m.without("\udfff"), "a key removed"));
      },
      () -> assertEquals(escaped.stream().map(Json::parse).toList(), raw.stream().map(Json::parse).toList(), "as escaped"),
      () -> assertEquals(
        List.of(
          new CanonicalError.UnpairedSurrogate(),
          new CanonicalError.UnpairedSurrogate(),
          // the repeated name's preview: the lone surrogate as U+FFFD, the name's 3 bytes, as its UTF-8 would be
          new CanonicalError.DuplicateKey(new Preview("\ufffd", 3, false)),
          new CanonicalError.UnpairedSurrogate()
        ),
        raw.stream().map(t -> err(Json.parse(t), t)).toList(),
        "the first fault of each"
      )
    );
  }

  @Test
  void json() {
    check("json", 138, r -> () -> {
      final String text = str(r, "json");
      final Result<Value, CanonicalError> parsed = Json.parse(text);
      if (r.get("error").isPresent()) {
        assertEquals(get(r, "error"), ErrorWire.canonical(err(parsed, text)), "the refusal of " + text);
      } else {
        final Value v = ok(parsed, text);
        assertEquals(str(r, "cbor"), hex(ok(Cbor.encode(v), text)), "the CBOR of " + text);
        assertEquals(str(r, "contentHash"), contentHash(v), "the content hash of " + text);
        assertEquals(v, cbor(str(r, "cbor")), "the CBOR of " + text + " reads back");
        assertEquals(str(r, "render"), ok(Json.render(v), text), "the rendering of " + text);
        assertNodes(v, cbor(str(r, "cbor")), text);
      }
    });
  }

  /**
   * The node count's definition, walked through the public API: 1 a scalar, 2 a rational, 1 and its items an array, 1
   * and, for each key, 1 and its value a map. The vectors' values are far from saturating it.
   */
  private static long referenceNodes(Value v) {
    return switch (v) {
      case Value.Null n -> 1L;
      case Value.Bool b -> 1L;
      case Value.Int i -> 1L;
      case Value.Rational q -> 2L;
      case Value.Text t -> 1L;
      case Value.Bytes b -> 1L;
      case Value.Array a -> 1L + a.items().stream().mapToLong(CanonicalVectorsTest::referenceNodes).sum();
      case Value.Map m -> 1L + m.entries().values().stream().mapToLong(x -> 1L + referenceNodes(x)).sum();
    };
  }

  /** A value's node count is the definition's, at most its weight, and the same read back from its CBOR. */
  private static void assertNodes(Value v, Value decoded, String name) {
    assertEquals(referenceNodes(v), v.nodes(), "the node count of " + name);
    assertTrue(v.nodes() <= v.weight(), "the node count of " + name + " is at most its weight");
    assertEquals(v.nodes(), decoded.nodes(), "the node count of " + name + " read back");
  }

  private static Labels.LimitEncoding encoding(Value.Map r) {
    return label(Labels.LimitEncoding.values(), str(r, "encoding"));
  }

  /** The word {@code limits} rows write for an accepted value. */
  private enum Accepted implements Wire {
    ACCEPTED("accepted");

    private final String wire;

    Accepted(String wire) {
      this.wire = wire;
    }

    @Override
    public String wire() {
      return wire;
    }
  }

  @Test
  void model() {
    check("model", 11, r -> () -> {
      final Value v = cbor(str(r, "cbor"));
      assertEquals(str(r, "cbor"), hex(ok(Cbor.encode(v), "encode")), str(r, "value"));
      assertEquals(str(r, "contentHash"), contentHash(v), str(r, "value"));
      assertNodes(v, cbor(hex(ok(Cbor.encode(v), "encode"))), str(r, "value"));
    });
  }

  @Test
  void renderRejections() {
    check("renderRejections", 3, r -> () -> {
      final RenderError e = err(Json.render(cbor(str(r, "cbor"))), "render");
      assertEquals(get(r, "error"), ErrorWire.render(e), "the refusal of " + str(r, "cbor"));
    });
  }

  @Test
  void limits() {
    final java.util.Map<Labels.LimitEncoding, Long> byEncoding = rows(vectors, "limits").stream()
      .collect(java.util.stream.Collectors.groupingBy(CanonicalVectorsTest::encoding, () -> new java.util.EnumMap<>(Labels.LimitEncoding.class), java.util.stream.Collectors.counting()));
    assertEquals(java.util.Map.of(Labels.LimitEncoding.CBOR, 11L, Labels.LimitEncoding.JSON, 12L, Labels.LimitEncoding.CONTENT_HASH, 5L), byEncoding, "rows by encoding");
    check("limits", 28, r -> () -> {
      final String name = str(r, "name");
      final Value v = built(r, "value");
      final long max = limit(r, "maxBytes");
      // a limit past the ceiling is the ceiling: the form without a limit gives the same outcome and output
      final boolean past = max >= Cbor.MAX_ENCODED_BYTES;
      final Value outcome = get(r, "outcome");
      final boolean accepted = outcome instanceof Value.Text t && label(Accepted.values(), t.value()) == Accepted.ACCEPTED;
      switch (encoding(r)) {
        case CBOR -> {
          final Result<byte[], EncodeError> within = Cbor.encodeWithin(v, max);
          final Result<Long, EncodeError> measured = Cbor.encodedLengthWithin(v, max);
          if (accepted) {
            assertEquals(str(r, "output"), hex(ok(within, name)), name);
            assertEquals(str(r, "output").length() / 2L, ok(measured, name), name + ": measured length");
          } else {
            final EncodeError refused = err(within, name);
            assertEquals(get(map(outcome), "encodeError"), ErrorWire.encode(refused), name);
            assertEquals(refused, err(measured, name), name + ": measured refusal");
            assertEquals(Optional.empty(), r.get("output"), name + ": no output");
          }
          if (past) assertEquals(outcomeOf(within), outcomeOf(Cbor.encode(v)), name + ": without a limit");
        }
        case CONTENT_HASH -> {
          final Result<Hashing.Digest, EncodeError> within = Hashing.contentHashWithin(contentAlgorithm, contentTag, v, max);
          if (accepted) {
            assertEquals(str(r, "output"), ok(within, name).hex(), name);
          } else {
            assertEquals(get(map(outcome), "encodeError"), ErrorWire.encode(err(within, name)), name);
            assertEquals(Optional.empty(), r.get("output"), name + ": no output");
          }
          if (past) assertEquals(outcomeOf(within), outcomeOf(Hashing.contentHash(contentAlgorithm, contentTag, v)), name + ": without a limit");
        }
        case JSON -> {
          final Result<String, RenderError> within = Json.renderWithin(v, max);
          if (accepted) {
            assertEquals(str(r, "output"), ok(within, name), name);
          } else {
            assertEquals(get(map(outcome), "renderError"), ErrorWire.render(err(within, name)), name);
            assertEquals(Optional.empty(), r.get("output"), name + ": no output");
          }
          // past the rendering ceiling, the form without a limit gives the same rendering or refusal
          if (max >= Json.MAX_RENDER_BYTES) assertEquals(within, Json.render(v), name + ": without a limit");
        }
      }
    });
  }

  /** A value outside 0..0, by its bit length: the typed encoder's refusal of it. */
  private static Value outside(long bits) {
    final Optional<SchemaReason.IntegerBound> zero = Optional.of(new SchemaReason.IntegerBound.Exact(java.math.BigInteger.ZERO));
    return ErrorWire.canonical(new CanonicalError.TypeMismatch(new SchemaReason.IntegerRange(false, bits, zero, zero)));
  }

  /** A row's recorded outcome and output, as compared: the outcome's refusal or "accepted", and the output if any. */
  private record Recorded(Value outcome, Optional<Value> output) {}

  private static Recorded refusedAs(String member, Value refusal) {
    return new Recorded(ok(Value.map(java.util.Map.of(member, refusal)), "a refusal's row"), Optional.empty());
  }

  /**
   * {@code typedMaps}: a typed encoder's text-keyed map of integers in 0..0, or of maps of nulls (canonical-encoding.md
   * section 2). The binding has no call for a typed codec a caller chooses, only each family's own models, so every row
   * is left out, by exact name, with its whole recorded outcome and output; the Scala reference it binds runs them all.
   */
  @Test
  void typedMapsAreLeftOutWithTheirWholeOutcome() {
    final Recorded tooLarge1 = refusedAs("encodeError", ErrorWire.encode(new EncodeError.TooLarge(1)));
    final Recorded tooLarge3 = refusedAs("encodeError", ErrorWire.encode(new EncodeError.TooLarge(3)));
    final Recorded tooLarge7 = refusedAs("encodeError", ErrorWire.encode(new EncodeError.TooLarge(7)));
    final Recorded tooLarge20 = refusedAs("encodeError", ErrorWire.encode(new EncodeError.TooLarge(20)));
    final java.util.Map<String, Recorded> excluded = java.util.Map.ofEntries(
      java.util.Map.entry("two values refused: the shorter key's, though code-point order puts it last", refusedAs("error", outside(3))),
      java.util.Map.entry("two values refused, the shorter key given first: the shorter key's", refusedAs("error", outside(3))),
      java.util.Map.entry("two values refused under keys of one UTF-8 length: the first in code-point order", refusedAs("error", outside(3))),
      java.util.Map.entry("a key's UTF-8 length, not its UTF-16 length: 3 bytes before 4", refusedAs("error", outside(1))),
      java.util.Map.entry("code-point order, not UTF-16 order: U+E000 before U+10000", refusedAs("error", outside(1))),
      java.util.Map.entry("the budget passed at the shorter key's value, before the longer key's refused value", tooLarge1),
      java.util.Map.entry("the budget passed at the shorter key, before the longer key's refused value", tooLarge3),
      java.util.Map.entry("the longer key's refused value, once the shorter key fits", refusedAs("error", outside(1))),
      java.util.Map.entry("the shorter key's refused value, before the budget passed at the longer key", refusedAs("error", outside(3))),
      java.util.Map.entry(
        "every value within it, at its weight: accepted, the keys in the encoded order",
        new Recorded(textValue(Labels.Accepted.ACCEPTED.wire()), Optional.of(textValue("a2617a0062616100")))
      ),
      java.util.Map.entry("every value within it, one under its weight: the longer key passes the budget", tooLarge7),
      java.util.Map.entry("a map past the entries its budget and allowance left can hold: refused by its count, the budget", tooLarge20),
      java.util.Map.entry(
        "a map within the entries its budget and allowance left can hold: the allowance passed at its third dropped key",
        refusedAs("encodeError", ErrorWire.encode(new EncodeError.TooLarge(1 << 24)))
      ),
      java.util.Map.entry(
        "nulls that spend the allowance exactly: accepted, each dropped",
        new Recorded(textValue(Labels.Accepted.ACCEPTED.wire()), Optional.of(textValue("a26161a06162a0")))
      )
    );
    final List<Value.Map> rows = rows(vectors, "typedMaps");
    assertAll(
      () -> assertEquals(14, rows.size(), "typedMaps rows, every one left out"),
      () -> assertEquals(excluded.keySet(), rows.stream().map(r -> str(r, "name")).collect(java.util.stream.Collectors.toSet()), "the rows left out, by name")
    );
    assertAll(
      "typedMaps",
      rows.stream().map(r -> () -> assertEquals(excluded.get(str(r, "name")), new Recorded(get(r, "outcome"), r.get("output")), str(r, "name") + ": left out, its whole outcome and output"))
    );
  }

  /** An outcome as compared: an accepted encoding or digest as hex, or the refusal itself. */
  private static Object outcomeOf(Result<?, EncodeError> r) {
    return switch (r) {
      case Result.Ok<?, EncodeError> o -> switch (o.value()) {
        case byte[] b -> hex(b);
        case Hashing.Digest d -> d.hex();
        default -> fail("no outcome for " + o.value());
      };
      case Result.Err<?, EncodeError> e -> e.error();
    };
  }

  @Test
  void cborRejections() {
    check("cborRejections", 87, r -> () -> {
      final CanonicalError e = err(Cbor.decode(hex(str(r, "cbor"))), str(r, "cbor"));
      assertEquals(get(r, "error"), ErrorWire.canonical(e), "the refusal of " + str(r, "cbor"));
    });
  }

  @Test
  void hashing() {
    check("digests", 21, r -> () -> {
      final Hashing.Algorithm a = ok(Hashing.algorithm(str(r, "algorithm")), "algorithm");
      assertEquals(str(r, "digest"), ok(Hashing.digest(a, hexAt(r, "message")), "digest").hex(), str(r, "algorithm"));
    });
    check("taggedHash", 21, r -> () -> {
      final Hashing.Algorithm a = ok(Hashing.algorithm(str(r, "algorithm")), "algorithm");
      final Hashing.DomainTag tag = ok(Hashing.domainTag(str(r, "tag")), "tag");
      assertEquals(str(r, "digest"), ok(Hashing.taggedHash(a, tag, hexAt(r, "message")), "tagged").hex(), str(r, "algorithm"));
    });
  }

  @Test
  void names() {
    check("domainTags", 18, r -> () -> {
      final Result<Hashing.DomainTag, HashError> tag = Hashing.domainTag(str(r, "tag"));
      assertEquals(outcome(str(r, "outcome"), "accepted", HASH_KINDS), outcome(tag, HashError::kind), str(r, "tag"));
    });
    check("algorithms", 21, r -> () -> {
      final Result<Hashing.Algorithm, HashError> a = Hashing.algorithm(str(r, "name"));
      assertEquals(outcome(str(r, "outcome"), "accepted", HASH_KINDS), outcome(a, HashError::kind), str(r, "name"));
      a.success().ifPresent(x -> assertEquals(str(r, "name"), x.wire()));
    });
    check("digestHex", 38, r -> () -> {
      final Hashing.Algorithm a = ok(Hashing.algorithm(str(r, "algorithm")), "algorithm");
      final Result<Hashing.Digest, HashError> d = Hashing.digestFromHex(a, str(r, "hex"));
      final Outcome<HashError.Kind> outcome = outcome(str(r, "outcome"), "accepted", HASH_KINDS);
      if (outcome instanceof Outcome.Success<HashError.Kind>) {
        assertEquals(str(r, "hex").replaceFirst("^0x", "").toLowerCase(java.util.Locale.ROOT), ok(d, "hex").hex(), str(r, "hex"));
      } else {
        final HashError e = err(d, str(r, "hex"));
        assertEquals(outcome, outcome(d, HashError::kind), str(r, "hex"));
        r.get("offset").ifPresent(o -> assertEquals(big(o).longValueExact(), ((HashError.InvalidHex) e).offset(), "the offset"));
      }
    });
  }

  @Test
  void expansions() {
    check("expansions", 26, r -> () -> {
      final Hashing.Algorithm a = ok(Hashing.algorithm(str(r, "algorithm")), "algorithm");
      final Result<byte[], HashError> x = Hashing.expandMessageXmd(a, hexAt(r, "message"), hexAt(r, "dst"), num(r, "length"));
      final Outcome<HashError.Kind> outcome = outcome(str(r, "outcome"), "accepted", HASH_KINDS);
      if (outcome instanceof Outcome.Success<HashError.Kind>) {
        assertEquals(str(r, "output"), hex(ok(x, "expansion")), "expansion");
      } else {
        final HashError e = err(x, "expansion");
        assertEquals(outcome, outcome(x, HashError::kind), "refusal");
        assertTrue(e instanceof HashError.InvalidExpansion, "an invalid expansion: " + e);
        assertEquals(kind(EXPANSION_REFUSALS, str(r, "refusal")), ((HashError.InvalidExpansion) e).refusal(), "the reason");
      }
    });
  }
}
