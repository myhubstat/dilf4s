package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.IntStream;

/** Reading the shared vectors through the Java API itself: the files are parsed by {@link Json}. */
final class V {
  private V() {}

  static Value.Map file(String name) throws IOException {
    final Path path = Path.of(System.getProperty("dilf4s.vectors"), name);
    return map(ok(Json.parse(Files.readString(path)), name));
  }

  /** The backends as production loads them ({@link Backends#load}): every suite that needs them runs on these. */
  static Backends backends() {
    return ok(Backends.load(), "the native backends");
  }

  /** A result that was not the one a test expected: it keeps the typed result, which its message only renders. */
  static final class UnexpectedResult extends AssertionError {
    private static final long serialVersionUID = 1L;

    final transient Result<?, ?> result;

    UnexpectedResult(String what, Result<?, ?> result) {
      super(what + ": " + result);
      this.result = result;
    }
  }

  static <T, E> T ok(Result<T, E> r, String what) {
    return switch (r) {
      case Result.Ok<T, E> o -> o.value();
      case Result.Err<T, E> e -> throw new UnexpectedResult(what + ": expected a success", r);
    };
  }

  static <T, E> E err(Result<T, E> r, String what) {
    return switch (r) {
      case Result.Ok<T, E> o -> throw new UnexpectedResult(what + ": expected a refusal", r);
      case Result.Err<T, E> e -> e.error();
    };
  }

  /** A label of the shared vectors that its typed reading does not know: what it was read as, and the label itself. */
  static final class UnknownLabel extends AssertionError {
    private static final long serialVersionUID = 1L;

    final String label;

    UnknownLabel(String what, String label) {
      super("no " + what + " is labelled " + label);
      this.label = label;
    }
  }

  /** A known label in a section of the shared vectors that never carries it: the section, and the typed label. */
  static final class MisplacedLabel extends AssertionError {
    private static final long serialVersionUID = 1L;

    final Enum<?> label;

    MisplacedLabel(String section, Enum<?> label) {
      super(section + " carries no " + label);
      this.label = label;
    }
  }

  /** A label naming one constant of a Java enum of labels: its wire name as the vectors write it. */
  interface Wire {
    String wire();
  }

  /** A label read into the enum of labels whose constants are {@code values}; one it lacks fails the test. */
  static <L extends Enum<L> & Wire> L label(L[] values, String label) {
    return find(values, label).orElseThrow(() -> new UnknownLabel(values.getClass().getComponentType().getSimpleName(), label));
  }

  /** The constant of {@code values} a label names, if one does. */
  static <L extends Enum<L> & Wire> Optional<L> find(L[] values, String label) {
    return java.util.Arrays.stream(values).filter(l -> l.wire().equals(label)).findFirst();
  }

  /** A kind label read into its generated kind enum ({@code fromWire}); one the enum lacks fails the test. */
  static <K> K kind(Function<String, scala.Option<K>> fromWire, String label) {
    final scala.Option<K> k = fromWire.apply(label);
    if (k.isEmpty()) {
      throw new UnknownLabel("kind", label);
    }
    return k.get();
  }

  /** A row's outcome, typed: a success, or a refusal of a kind. */
  sealed interface Outcome<K> permits Outcome.Success, Outcome.Refused {
    record Success<K>() implements Outcome<K> {}

    record Refused<K>(K kind) implements Outcome<K> {}
  }

  /** A vector's outcome label: the word {@code success} names a success; any other label is a refusal's kind. */
  static <K extends Enum<K>> Outcome<K> outcome(String label, String success, Kinds<K> kinds) {
    return label.equals(success) ? new Outcome.Success<>() : new Outcome.Refused<>(kind(kinds, label));
  }

  /** What a call gave, typed as an {@link Outcome}: a success, or its refusal's kind. */
  static <T, E, K> Outcome<K> outcome(Result<T, E> r, Function<E, K> kindOf) {
    return switch (r) {
      case Result.Ok<T, E> o -> new Outcome.Success<>();
      case Result.Err<T, E> e -> new Outcome.Refused<>(kindOf.apply(e.error()));
    };
  }

  /**
   * A family's kind enum, read from the vectors' labels by each kind's wire name.
   *
   * @param values the enum's constants
   * @param wire each constant's wire name
   */
  record Kinds<K extends Enum<K>>(K[] values, Function<K, String> wire) {

    /** The kinds of a family's schema: its enum less the binding's own kind, which no shared vector writes. */
    static <K extends Enum<K>> Kinds<K> schema(K[] all, Function<K, String> wire, K bindingOnly) {
      return new Kinds<>(java.util.Arrays.stream(all).filter(k -> k != bindingOnly).toArray(n -> java.util.Arrays.copyOf(all, n)), wire);
    }
  }

  /** The kind a label names, read into its family's enum; one the family lacks fails the test. */
  static <K extends Enum<K>> K kind(Kinds<K> kinds, String label) {
    return java.util.Arrays.stream(kinds.values())
      .filter(k -> kinds.wire().apply(k).equals(label))
      .findFirst()
      .orElseThrow(() -> new UnknownLabel(kinds.values().getClass().getComponentType().getName(), label));
  }

  static final Kinds<xyz.kd5ujc.dilf4s.error.CanonicalError.Kind> CANONICAL_KINDS =
    new Kinds<>(xyz.kd5ujc.dilf4s.error.CanonicalError.Kind.values(), xyz.kd5ujc.dilf4s.error.CanonicalError.Kind::wire);
  static final Kinds<xyz.kd5ujc.dilf4s.error.StateKeyError.Kind> STATE_KEY_KINDS =
    Kinds.schema(xyz.kd5ujc.dilf4s.error.StateKeyError.Kind.values(), xyz.kd5ujc.dilf4s.error.StateKeyError.Kind::wire, xyz.kd5ujc.dilf4s.error.StateKeyError.Kind.TYPE_MISMATCH);
  static final Kinds<xyz.kd5ujc.dilf4s.error.HashError.Kind> HASH_KINDS =
    Kinds.schema(xyz.kd5ujc.dilf4s.error.HashError.Kind.values(), xyz.kd5ujc.dilf4s.error.HashError.Kind::wire, xyz.kd5ujc.dilf4s.error.HashError.Kind.TYPE_MISMATCH);
  static final Kinds<xyz.kd5ujc.dilf4s.error.KeyError.Kind> KEY_KINDS =
    Kinds.schema(xyz.kd5ujc.dilf4s.error.KeyError.Kind.values(), xyz.kd5ujc.dilf4s.error.KeyError.Kind::wire, xyz.kd5ujc.dilf4s.error.KeyError.Kind.TYPE_MISMATCH);
  static final Kinds<xyz.kd5ujc.dilf4s.error.KesError.Kind> KES_KINDS =
    Kinds.schema(xyz.kd5ujc.dilf4s.error.KesError.Kind.values(), xyz.kd5ujc.dilf4s.error.KesError.Kind::wire, xyz.kd5ujc.dilf4s.error.KesError.Kind.TYPE_MISMATCH);
  static final Kinds<xyz.kd5ujc.dilf4s.error.SigmaError.Kind> SIGMA_KINDS =
    Kinds.schema(xyz.kd5ujc.dilf4s.error.SigmaError.Kind.values(), xyz.kd5ujc.dilf4s.error.SigmaError.Kind::wire, xyz.kd5ujc.dilf4s.error.SigmaError.Kind.TYPE_MISMATCH);
  static final Kinds<xyz.kd5ujc.dilf4s.error.VersionedTrieError.Kind> VERSIONED_TRIE_KINDS =
    Kinds.schema(xyz.kd5ujc.dilf4s.error.VersionedTrieError.Kind.values(), xyz.kd5ujc.dilf4s.error.VersionedTrieError.Kind::wire, xyz.kd5ujc.dilf4s.error.VersionedTrieError.Kind.TYPE_MISMATCH);
  static final Kinds<xyz.kd5ujc.dilf4s.error.ExpansionRefusal> EXPANSION_REFUSALS =
    new Kinds<>(xyz.kd5ujc.dilf4s.error.ExpansionRefusal.values(), xyz.kd5ujc.dilf4s.error.ExpansionRefusal::wire);

  static Value.Map map(Value v) {
    return v instanceof Value.Map m ? m : fail("expected a map, got " + v);
  }

  static Value.Array arr(Value v) {
    return v instanceof Value.Array a ? a : fail("expected an array, got " + v);
  }

  static Value get(Value.Map m, String key) {
    return m.get(key).orElseGet(() -> fail("no " + key + " in " + m));
  }

  static Optional<Value> opt(Value.Map m, String key) {
    return m.get(key);
  }

  static String str(Value.Map m, String key) {
    return text(get(m, key));
  }

  static String text(Value v) {
    return v instanceof Value.Text t ? t.value() : fail("expected text, got " + v);
  }

  static BigInteger big(Value v) {
    return v instanceof Value.Int i ? i.value() : fail("expected an integer, got " + v);
  }

  static long num(Value.Map m, String key) {
    return big(get(m, key)).longValueExact();
  }

  /** A byte limit (a uint): one past a long is past the ceiling, so it is saturated, never wrapped or refused. */
  static long limit(Value.Map m, String key) {
    return big(get(m, key)).min(BigInteger.valueOf(Long.MAX_VALUE)).longValueExact();
  }

  static boolean bool(Value.Map m, String key) {
    return get(m, key) instanceof Value.Bool b ? b.value() : fail("expected a boolean at " + key);
  }

  static byte[] hex(String s) {
    return HexFormat.of().parseHex(s.startsWith("0x") ? s.substring(2) : s);
  }

  static byte[] hexAt(Value.Map m, String key) {
    return hex(str(m, key));
  }

  static String hex(byte[] b) {
    return HexFormat.of().formatHex(b);
  }

  static List<Value.Map> rows(Value.Map m, String key) {
    return arr(get(m, key)).items().stream().map(V::map).toList();
  }

  static List<Value> items(Value v) {
    return arr(v).items();
  }

  static Value cbor(String hex) {
    return ok(Cbor.decode(hex(hex)), "CBOR " + hex);
  }

  static Value textValue(String s) {
    return ok(Value.text(s), "text");
  }

  static Value bytesValue(byte[] b) {
    return ok(Value.bytes(b), "bytes");
  }

  static void same(byte[] expected, byte[] actual, String what) {
    assertEquals(hex(expected), hex(actual), what);
  }

  // ---- built values (shared/schemas/refusal-vectors.cddl, built-value): a leaf, then steps that wrap it in a
  // template (each "$" is the value so far, shared) or make an array of copies of it

  private static final Value HOLE = textValue("$");

  static Value built(Value recipe) {
    return built(map(recipe), "leaf");
  }

  /** The value a row holds as a leaf at {@code leafKey} and optional {@code steps}, built with shared parts. */
  static Value built(Value.Map r, String leafKey) {
    final Value leaf = cbor(str(r, leafKey));
    final List<Value.Map> steps = opt(r, "steps").map(V::items).orElse(List.of()).stream().map(V::map).toList();
    return steps.stream().reduce(leaf, (v, step) -> step(v, step), (a, b) -> b);
  }

  private static Value step(Value v, Value.Map step) {
    return step.get("copies").isPresent()
      ? ok(Value.array(IntStream.range(0, (int) num(step, "copies")).mapToObj(i -> v).toList()), "copies")
      : IntStream.range(0, (int) num(step, "times")).boxed().reduce(v, (x, i) -> fill(cbor(str(step, "template")), x), (a, b) -> b);
  }

  private static Value fill(Value template, Value v) {
    return switch (template) {
      case Value.Text t when t.equals(HOLE) -> v;
      case Value.Array a -> ok(Value.array(a.items().stream().map(x -> fill(x, v)).toList()), "a template's array");
      case Value.Map m -> ok(
        Value.map(m.entries().entrySet().stream().collect(java.util.stream.Collectors.toMap(
          e -> e.getKey(), e -> fill(e.getValue(), v), (a, b) -> a, () -> new java.util.LinkedHashMap<String, Value>()))),
        "a template's map"
      );
      default -> template;
    };
  }
}
