package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static xyz.kd5ujc.dilf4s.V.*;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.Preview;

/**
 * The deepest inputs, first, in a JVM of their own (lang/scala/build.sbt forks each suite) at the default 1 MB thread
 * stack: so the reference's readers run cold, at their deepest, and return a typed result, none of them recursing per
 * level or segment of its input (lang/java/README.md, "Thread stacks").
 */
public class DeepInputTest {

  private static String nested(int depth) {
    return "[".repeat(depth) + "0" + "]".repeat(depth);
  }

  @Test
  void theDeepestInputsReturnTypedResults() {
    // the first call in this JVM: the surface reader at the canonical depth bound, refused by the program's own bound
    final JlvmError surface = err(Jlvm.parse(nested(Value.MAX_DEPTH)), "a program at the surface bound");
    final JlvmError past = err(Jlvm.parse(nested(Value.MAX_DEPTH + 1)), "a program past the surface bound");
    final Jlvm.Program deepest = ok(Jlvm.parse(nested(126)), "the deepest program");
    final byte[] encoded = ok(Jlvm.encode(deepest), "its encoding");
    assertAll(
      () -> assertInstanceOf(JlvmError.Limit.class, surface, "a program nested to the surface bound is Limit"),
      () -> assertInstanceOf(JlvmError.Limit.class, past, "past the surface bound too"),
      () -> assertEquals(deepest, ok(Jlvm.decode(encoded), "decode"), "the deepest program decodes"),
      () -> assertEquals(deepest, ok(Jlvm.fromCanonical(ok(Jlvm.toCanonical(deepest), "canonical")), "fromCanonical"), "and reads from its form"),
      () -> assertEquals(Value.MAX_DEPTH, ok(Jlvm.parseValue(nested(Value.MAX_DEPTH)), "data").depth(), "data at the bound"),
      () -> assertEquals(new CanonicalError.DepthExceeded(Value.MAX_DEPTH), err(Json.parse(nested(Value.MAX_DEPTH + 1)), "JSON"), "JSON past the bound"),
      () -> assertEquals(
        new CanonicalError.DepthExceeded(Value.MAX_DEPTH),
        err(Cbor.decode(hex("81".repeat(Value.MAX_DEPTH + 1) + "00")), "CBOR"),
        "CBOR past the bound"
      ),
      () -> assertEquals(Value.MAX_DEPTH + 1L, (long) ok(Cbor.encode(ok(Json.parse(nested(Value.MAX_DEPTH)), "json")), "cbor").length, "the deepest value encodes"),
      () -> assertEquals(new CanonicalError.DepthExceeded(Value.MAX_DEPTH), err(Json.parse(nested(100_000)), "very deep JSON"), "JSON nested 100,000 deep: refused by depth"),
      () -> assertInstanceOf(JlvmError.Limit.class, err(Jlvm.parse(nested(100_000)), "a very deep program"), "a program nested 100,000 deep: Limit"),
      // the domain-tag grammar is one pass over the segments: cold at 1 MB, whatever their number (README, "Thread stacks")
      () -> assertEquals("a" + "/a".repeat(1_000) + "/v1", ok(Hashing.domainTag("a" + "/a".repeat(1_000) + "/v1"), "a long tag").value(), "a tag of 1,000 segments"),
      () -> assertEquals(
        new HashError.InvalidDomainTag(new Preview("a" + "/a".repeat(15) + "/", 2_004L, true)),
        err(Hashing.domainTag("a" + "/a".repeat(1_000) + "/x1"), "a long bad tag"),
        "a bad tag of 1,000 segments, previewed"
      )
    );
  }
}
