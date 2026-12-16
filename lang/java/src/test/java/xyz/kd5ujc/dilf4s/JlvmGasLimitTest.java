package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static xyz.kd5ujc.dilf4s.V.*;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.JsonSyntaxReason;

/**
 * A gas limit is 0 to {@link Jlvm#MAX_GAS_LIMIT}: at the maximum a program is metered as under any other limit, and one
 * short of its cost runs out; below 0 or above the maximum it is {@code Limit} with no gas used, through both entry
 * points. The reference keeps the limit as given, so a negative one is never read as 0. A program read as given
 * ({@link Jlvm#compile(Jlvm.Input, long)}) is metered as an evaluation's read of it is, within its limit.
 */
public class JlvmGasLimitTest {

  private static final Value DATA = ok(Jlvm.parseValue("null"), "data");
  private static final Jlvm.Program SUM = ok(Jlvm.parse("{\"+\":[1,2]}"), "a program");

  /** The program, then the same program compiled first. */
  private static List<Jlvm.Outcome> both(long limit) {
    return List.of(
      ok(Jlvm.evaluate(backends(), SUM, DATA, Map.of(), limit), "evaluate"),
      ok(Jlvm.evaluate(backends(), ok(Jlvm.compile(SUM), "compile"), DATA, Map.of(), limit), "evaluate compiled")
    );
  }

  /**
   * The program's cost: 148 for its operations; 208 per byte of its 36-byte canonical encoding and 49 for the null
   * data's one byte, before it runs; 25 for the result's one node and 2 for its one byte (jlvm.md section 7).
   */
  private static final long COST = 148L + 208L * 36L + 49L + 25L + 2L;

  @Test
  void theMaximumIsMeteredLikeAnyLimit() {
    assertEquals(9007199254740991L, Jlvm.MAX_GAS_LIMIT, "2^53 - 1");
    assertEquals(36, ok(Jlvm.encode(SUM), "encode").length, "the program's canonical encoding");
    for (final Jlvm.Outcome o : both(Jlvm.MAX_GAS_LIMIT)) {
      assertEquals(COST, o.gasUsed(), "the gas used at the maximum");
      assertEquals("3", ok(Jlvm.renderValue(ok(o.result(), "the value at the maximum")), "its rendering"), "the value at the maximum");
    }
    for (final Jlvm.Outcome o : both(COST - 1)) {
      // the result's charge is the last
      assertEquals(Optional.of(new JlvmError.OutOfGas(COST, COST - 1)), o.result().failure(), "one short of the cost");
      assertEquals(COST - 1, o.gasUsed(), "out of gas uses the whole limit");
    }
  }

  @Test
  void aProgramReadAsGivenIsMeteredWithinItsLimit() {
    final String text = "{\"+\":[1,2]}";
    final Jlvm.Input given = ok(Jlvm.Input.text(text), "text");
    final Jlvm.Compiled compiled = ok(Jlvm.compile(given, Jlvm.DEFAULT_GAS_LIMIT), "read");
    assertEquals(SUM, compiled.program(), "the program read");
    // each evaluation charges the text's 11 bytes again, at the program's rate, in place of its encoding's
    final Jlvm.Outcome o = ok(Jlvm.evaluate(backends(), compiled, DATA, Map.of(), Jlvm.DEFAULT_GAS_LIMIT), "evaluate");
    assertEquals(148L + 208L * text.length() + 49L + 25L + 2L, o.gasUsed(), "the text's charges again");
    // the encoding reads as the same program, charged as its bytes
    final Jlvm.Compiled encoded = ok(Jlvm.compile(ok(Jlvm.Input.cbor(ok(Jlvm.encode(SUM), "encode")), "cbor"), Jlvm.DEFAULT_GAS_LIMIT), "read the encoding");
    assertEquals(COST, ok(Jlvm.evaluate(backends(), encoded, DATA, Map.of(), Jlvm.DEFAULT_GAS_LIMIT), "evaluate").gasUsed(), "the encoding's charges again");
    // nothing read past what the limit pays for: the first byte's charge, refused
    assertEquals(Optional.of(new Jlvm.Refused(new JlvmError.OutOfGas(208L, 1L), 1L)), Jlvm.compile(given, 1L).failure(), "a limit short of one byte");
    // text that is not JSON is refused after its bytes' charges
    final Jlvm.Refused open = new Jlvm.Refused(
      new JlvmError.Malformed(new JlvmError.MalformedReason.Canonical(new CanonicalError.JsonSyntax(1L, JsonSyntaxReason.EXPECTED_MEMBER_NAME))),
      208L
    );
    assertEquals(Optional.of(open), Jlvm.compile(ok(Jlvm.Input.text("{"), "text"), Jlvm.DEFAULT_GAS_LIMIT).failure(), "text that is not JSON");
    assertEquals(
      Optional.of(new Jlvm.Refused(new JlvmError.Limit(new JlvmError.LimitReason.NegativeGas()), 0L)),
      Jlvm.compile(given, -1L).failure(),
      "a limit below 0, with no gas used"
    );
  }

  /** jlvm.md section 7's rates: per byte of a program's text, and of the data's. */
  private static final long PROGRAM_BYTE = 208L;
  private static final long DATA_BYTE = 49L;

  private static Jlvm.Outcome ran(String program, String data, long limit) {
    return ok(Jlvm.evaluate(backends(), ok(Jlvm.Input.text(program), "program"), ok(Jlvm.Input.text(data), "data"), Map.of(), limit), "evaluate");
  }

  @Test
  void aLoneSurrogateInATextIsChargedAsWtf8CountsItBeforeTheTextIsRead() {
    // each text's WTF-8 length, by hand: `["` 2, the surrogate 3, `"]` 2 is 7; `"` 1, 3, `x"` 2 is 6;
    // `{"cat":["a","` 13, 3, `"]}` 3 is 19; `null` and `true` 4
    final JlvmError program = new JlvmError.Malformed(new JlvmError.MalformedReason.Canonical(new CanonicalError.UnpairedSurrogate()));
    final JlvmError data = new JlvmError.Malformed(new JlvmError.MalformedReason.Data(new CanonicalError.UnpairedSurrogate()));
    final long lone = PROGRAM_BYTE * 6 + DATA_BYTE * 4;
    final Jlvm.Outcome low = ran("\"\udc00x\"", "null", lone);
    assertEquals(Optional.of(program), low.result().failure(), "a low surrogate, refused as the program is read");
    assertEquals(lone, low.gasUsed(), "a low surrogate's charge");
    final record Row(String program, String data, long at, JlvmError refusal) {}
    for (final Row r : List.of(
      new Row("[\"\ud800\"]", "null", PROGRAM_BYTE * 7 + DATA_BYTE * 4, program),
      new Row("{\"cat\":[\"a\",\"\ud800\"]}", "null", PROGRAM_BYTE * 19 + DATA_BYTE * 4, program),
      new Row("true", "[\"\ud800\"]", PROGRAM_BYTE * 4 + DATA_BYTE * 7, data)
    )) {
      final Jlvm.Outcome at = ran(r.program(), r.data(), r.at());
      assertEquals(Optional.of(r.refusal()), at.result().failure(), r.program() + " on " + r.data() + ": refused as it is read");
      assertEquals(r.at(), at.gasUsed(), r.program() + " on " + r.data() + ": the byte charges");
      final Jlvm.Outcome short1 = ran(r.program(), r.data(), r.at() - 1);
      assertEquals(Optional.of(new JlvmError.OutOfGas(r.at(), r.at() - 1)), short1.result().failure(), r.program() + " on " + r.data() + ": one short");
      assertEquals(r.at() - 1, short1.gasUsed(), r.program() + " on " + r.data() + ": out of gas uses the whole limit");
    }
    final Jlvm.Input surrogate = ok(Jlvm.Input.text("[\"\ud800\"]"), "text");
    final long compiled = PROGRAM_BYTE * 7;
    assertEquals(Optional.of(new Jlvm.Refused(program, compiled)), Jlvm.compile(surrogate, compiled).failure(), "compiled at its charge");
    assertEquals(
      Optional.of(new Jlvm.Refused(new JlvmError.OutOfGas(compiled, compiled - 1), compiled - 1)),
      Jlvm.compile(surrogate, compiled - 1).failure(),
      "compiled one short"
    );
  }

  @Test
  void aLimitOutsideTheRangeIsLimit() {
    for (final long limit : new long[] {-1L, Long.MIN_VALUE, Jlvm.MAX_GAS_LIMIT + 1, Long.MAX_VALUE}) {
      for (final Jlvm.Outcome o : both(limit)) {
        assertInstanceOf(JlvmError.Limit.class, o.result().failure().orElseThrow(), limit + ": the refusal");
        assertEquals(0L, o.gasUsed(), limit + ": no gas used");
      }
    }
  }
}
