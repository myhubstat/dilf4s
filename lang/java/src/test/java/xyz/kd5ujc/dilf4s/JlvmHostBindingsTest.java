package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.math.BigInteger;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import org.junit.jupiter.api.Test;
import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.SchemaReason;

/**
 * The host bindings are read as given and never merged (jlvm.md section 4.1): before an evaluation compiles or runs,
 * with no gas used, a limit outside the range is {@code Limit}, then a name given twice is {@code DuplicateBinding},
 * then a name that is not text is {@code BindingName}, the first such name in code-point order; through both entry
 * points. The bindings are read once, after the limit.
 */
public class JlvmHostBindingsTest {

  private static final Value DATA = ok(Jlvm.parseValue("null"), "data");
  private static final Jlvm.Program READ_A = ok(Jlvm.parse("{\"var\": \"$a\"}"), "a program");
  // compiles to Malformed(BindingName("a.b")): a let name with '.'
  private static final Jlvm.Program UNCOMPILABLE = ok(Jlvm.parse("{\"let\": [[[\"a.b\", 1]], 1]}"), "a program");
  private static final JlvmError DUPLICATE = new JlvmError.Malformed(new JlvmError.MalformedReason.DuplicateBinding());

  private static Value integer(long n) {
    return ok(Value.integer(BigInteger.valueOf(n)), "an integer");
  }

  private static JlvmError notText(Preview name) {
    return new JlvmError.Malformed(new JlvmError.MalformedReason.BindingName(name));
  }

  /** The program, then the same program compiled first when it compiles. */
  private static List<Jlvm.Outcome> both(Jlvm.Program p, Map<String, ? extends Value> env, long limit) {
    final Jlvm.Outcome direct = ok(Jlvm.evaluate(backends(), p, DATA, env, limit), "evaluate");
    return Jlvm.compile(p).failure().isPresent()
      ? List.of(direct)
      : List.of(direct, ok(Jlvm.evaluate(backends(), ok(Jlvm.compile(p), "compile"), DATA, env, limit), "evaluate compiled"));
  }

  private static void refused(String what, JlvmError expected, List<Jlvm.Outcome> outcomes) {
    for (final Jlvm.Outcome o : outcomes) {
      assertAll(
        () -> assertEquals(Optional.of(expected), o.result().failure(), what + ": the refusal"),
        () -> assertEquals(0L, o.gasUsed(), what + ": no gas used"),
        () -> assertEquals(List.of(), o.warnings(), what + ": no warnings")
      );
    }
  }

  @Test
  void aNameGivenTwiceIsDuplicateBindingNeverMerged() {
    final Map<String, Value> twice = new IdentityHashMap<>();
    twice.put(String.valueOf(new char[] {'a'}), integer(1));
    twice.put(String.valueOf(new char[] {'a'}), integer(2));
    final Map<String, Value> withNotText = new IdentityHashMap<>(twice);
    withNotText.put("\ud800", Value.nul());
    assertEquals(2, twice.size(), "two keys");
    refused("a name twice", DUPLICATE, both(READ_A, twice, Jlvm.DEFAULT_GAS_LIMIT));
    refused("before the program is compiled", DUPLICATE, both(UNCOMPILABLE, twice, Jlvm.DEFAULT_GAS_LIMIT));
    refused("before a name that is not text", DUPLICATE, both(READ_A, withNotText, Jlvm.DEFAULT_GAS_LIMIT));
    refused("the limit first", new JlvmError.Limit(new JlvmError.LimitReason.NegativeGas()), both(READ_A, twice, -1L));
  }

  @Test
  void aNameThatIsNotTextIsBindingNameTheFirstInCodePointOrder() {
    // U+FF00 orders before U+1F600 by code point, after it by UTF-16 code unit (0xD83D)
    final String bmp = "＀\ud800";
    final String astral = "😀\ud800";
    final Preview bmpPreview = new Preview("＀�", 6, false);
    final Map<String, Value> two = new LinkedHashMap<>();
    two.put("a", integer(1));
    two.put(astral, Value.nul());
    two.put(bmp, Value.nul());
    final Map<String, Value> reversed = new LinkedHashMap<>();
    reversed.put(bmp, Value.nul());
    reversed.put(astral, Value.nul());
    reversed.put("a", integer(1));
    final Map<String, Value> three = new LinkedHashMap<>(two);
    three.put("\udc00", Value.nul());
    assertAll(
      () -> refused("one name", notText(new Preview("�", 3, false)), both(READ_A, Map.of("\ud800", Value.nul()), Jlvm.DEFAULT_GAS_LIMIT)),
      () -> refused("of two", notText(bmpPreview), both(READ_A, two, Jlvm.DEFAULT_GAS_LIMIT)),
      () -> refused("in any map order", notText(bmpPreview), both(READ_A, reversed, Jlvm.DEFAULT_GAS_LIMIT)),
      () -> refused("of three", notText(new Preview("�", 3, false)), both(READ_A, three, Jlvm.DEFAULT_GAS_LIMIT)),
      () -> refused("before compiling", notText(bmpPreview), both(UNCOMPILABLE, two, Jlvm.DEFAULT_GAS_LIMIT)),
      () -> refused(
        "the limit first",
        new JlvmError.Limit(new JlvmError.LimitReason.GasRange(54, Jlvm.MAX_GAS_LIMIT)),
        both(READ_A, two, Jlvm.MAX_GAS_LIMIT + 1)
      )
    );
  }

  /** A map of one binding, {@code a}, whose entry gives {@code first} on its first read and null after, counting reads. */
  private static Map<String, Value> fickle(int[] reads, Value first) {
    final Map.Entry<String, Value> entry = new Map.Entry<>() {
      @Override
      public String getKey() {
        return "a";
      }

      @Override
      public Value getValue() {
        return reads[0]++ == 0 ? first : null;
      }

      @Override
      public Value setValue(Value v) {
        throw new UnsupportedOperationException();
      }
    };
    return new AbstractMap<>() {
      @Override
      public Set<Map.Entry<String, Value>> entrySet() {
        return Set.of(entry);
      }
    };
  }

  @Test
  void theBindingsAreReadOnceAfterTheLimit() {
    final int[] read = {0};
    final Jlvm.Outcome o = ok(Jlvm.evaluate(backends(), READ_A, DATA, fickle(read, integer(7)), Jlvm.DEFAULT_GAS_LIMIT), "evaluate");
    final int[] compiledRead = {0};
    final Jlvm.Compiled compiled = ok(Jlvm.compile(READ_A), "compile");
    final Jlvm.Outcome c = ok(Jlvm.evaluate(backends(), compiled, DATA, fickle(compiledRead, integer(7)), Jlvm.DEFAULT_GAS_LIMIT), "evaluate compiled");
    final int[] nullRead = {0};
    final int[] limitRead = {0};
    final JlvmError nullBinding = new JlvmError.TypeMismatch(new SchemaReason.ArgumentType(HostType.MAP, 3, OptionalLong.empty()));
    assertAll(
      () -> assertEquals("7", ok(Jlvm.renderValue(ok(o.result(), "the value")), "its rendering"), "the value read"),
      () -> assertEquals(1, read[0], "the value read once"),
      () -> assertEquals("7", ok(Jlvm.renderValue(ok(c.result(), "the value")), "its rendering"), "compiled, the value read"),
      () -> assertEquals(1, compiledRead[0], "compiled, the value read once"),
      () -> assertEquals(
        Optional.of(nullBinding),
        Jlvm.evaluate(backends(), READ_A, DATA, fickle(nullRead, null), Jlvm.DEFAULT_GAS_LIMIT).failure(),
        "a value null on its one read"
      ),
      () -> assertEquals(1, nullRead[0], "a null value read once"),
      () -> refused("the limit", new JlvmError.Limit(new JlvmError.LimitReason.NegativeGas()), both(READ_A, fickle(limitRead, null), -1L)),
      () -> assertEquals(0, limitRead[0], "no binding read past a refused limit")
    );
  }

  @Test
  void namesGivenOnceEvaluateAndAProgramThatDoesNotCompileIsRefusedAfterThem() {
    final Jlvm.Outcome o = ok(Jlvm.evaluate(backends(), READ_A, DATA, Map.of("a", integer(7), "b", Value.nul()), Jlvm.DEFAULT_GAS_LIMIT), "evaluate");
    assertEquals("7", ok(Jlvm.renderValue(ok(o.result(), "the value")), "its rendering"), "the binding read");
    // refused after the inputs' charges (jlvm.md section 7): 208 per byte of the program's canonical encoding, 49 for
    // the null data's one byte
    final long inputs = 208L * ok(Jlvm.encode(UNCOMPILABLE), "encode").length + 49L;
    final Jlvm.Outcome refusal = ok(Jlvm.evaluate(backends(), UNCOMPILABLE, DATA, Map.of("a", integer(7)), Jlvm.DEFAULT_GAS_LIMIT), "evaluate");
    assertAll(
      () -> assertEquals(Optional.of(notText(new Preview("a.b", 3, false))), refusal.result().failure(), "a let name with '.': the refusal"),
      () -> assertEquals(inputs, refusal.gasUsed(), "a let name with '.': the inputs' charges"),
      () -> assertEquals(List.of(), refusal.warnings(), "a let name with '.': no warnings")
    );
  }

  @Test
  void aNullNameOrEntryIsTheMapsTypeMismatchWithNoValueReadForANullName() {
    final JlvmError nullBinding = new JlvmError.TypeMismatch(new SchemaReason.ArgumentType(HostType.MAP, 3, OptionalLong.empty()));
    final Jlvm.Compiled compiled = ok(Jlvm.compile(READ_A), "compile");
    final int[] valueReads = {0};
    final Map<String, Value> nullName = entries(nullNamed(valueReads));
    final Map<String, Value> nullEntry = entries(null);
    assertAll(
      () -> assertEquals(Optional.of(nullBinding), Jlvm.evaluate(backends(), READ_A, DATA, nullName, Jlvm.DEFAULT_GAS_LIMIT).failure(), "a null name"),
      () -> assertEquals(Optional.of(nullBinding), Jlvm.evaluate(backends(), compiled, DATA, nullName, Jlvm.DEFAULT_GAS_LIMIT).failure(), "compiled, a null name"),
      () -> assertEquals(0, valueReads[0], "no value read for a null name"),
      () -> assertEquals(Optional.of(nullBinding), Jlvm.evaluate(backends(), READ_A, DATA, nullEntry, Jlvm.DEFAULT_GAS_LIMIT).failure(), "a null entry"),
      () -> assertEquals(Optional.of(nullBinding), Jlvm.evaluate(backends(), compiled, DATA, nullEntry, Jlvm.DEFAULT_GAS_LIMIT).failure(), "compiled, a null entry")
    );
  }

  /** An entry whose name is null and whose value, 7, counts its reads. */
  private static Map.Entry<String, Value> nullNamed(int[] valueReads) {
    return new Map.Entry<>() {
      @Override
      public String getKey() {
        return null;
      }

      @Override
      public Value getValue() {
        valueReads[0]++;
        return integer(7);
      }

      @Override
      public Value setValue(Value v) {
        throw new UnsupportedOperationException();
      }
    };
  }

  /** A map whose entry set holds the one {@code entry} given, which may be null. */
  private static Map<String, Value> entries(Map.Entry<String, Value> entry) {
    return new AbstractMap<>() {
      @Override
      public Set<Map.Entry<String, Value>> entrySet() {
        return new AbstractSet<>() {
          @Override
          public Iterator<Map.Entry<String, Value>> iterator() {
            return Collections.singletonList(entry).iterator();
          }

          @Override
          public int size() {
            return 1;
          }
        };
      }
    };
  }
}
