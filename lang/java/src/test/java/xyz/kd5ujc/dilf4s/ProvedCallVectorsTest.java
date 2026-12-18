package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.math.BigInteger;
import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.ProvedCall.Field;
import xyz.kd5ujc.dilf4s.ProvedCall.Mismatch;
import xyz.kd5ujc.dilf4s.ProvedCall.NoStatement;
import xyz.kd5ujc.dilf4s.ProvedCall.Outcome;
import xyz.kd5ujc.dilf4s.ProvedCall.Refusal;
import xyz.kd5ujc.dilf4s.ProvedCall.Statement;
import xyz.kd5ujc.dilf4s.ProvedCall.Undecodable;
import xyz.kd5ujc.dilf4s.ProvedCall.Unencodable;
import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.DecodeFailure;
import xyz.kd5ujc.dilf4s.error.DecodeReason;
import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.SchemaReason;

/**
 * {@code shared/vectors/zk_jlvm_v4.json} (docs/specs/zk-jlvm.md) through the Java API, as the reference's
 * {@code ZkJlvmVectorsSuite} runs it: each call's statement is the file's, {@link ProvedCall#checkStatement} accepts
 * each call's public values and refuses each field changed, naming it, in its order, and a call the guest cannot read,
 * or public values that are not a statement, are refused with their typed case.
 */
public class ProvedCallVectorsTest {

  private static Value.Map vectors;

  @BeforeAll
  static void load() throws IOException {
    vectors = file("zk_jlvm_v4.json");
  }

  private static final List<String> CALLS = List.of(
    "contract multisig_wallet: 2 of 3 owners sign",
    "contract multisig_wallet: an unrecoverable signature is an error",
    "contract erc721: mint with too little gas",
    "contract threshold_treasury: 2 of 3 sign",
    "contract vesting: release at 1333",
    "metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)",
    "metakit JsonLogicSpec: division by zero should throw error for integer division",
    "dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes",
    "dilf4s gas limit: 2^53 is Limit, with no gas used",
    "dilf4s input charges: a program that does not compile uses its input charges"
  );

  /** The order {@code checkStatement} compares the fields in: those the call alone gives, the cheapest first, then its run's. */
  private static final List<Field> CHECK_ORDER = List.of(
    Field.LANGUAGE, Field.SCHEDULE, Field.GAS_LIMIT, Field.PROGRAM, Field.INPUT, Field.BINDINGS, Field.GAS_USED, Field.OUTCOME
  );

  /** A row's call, read from its texts. */
  private record Call(String name, Jlvm.Program program, Value data, Map<String, Value> env, BigInteger gasLimit) {
    Result<Statement, NoStatement> statement() {
      return ProvedCall.statement(backends(), program, data, env, gasLimit);
    }

    Result<Statement, Refusal> check(byte[] publicValues) {
      return ProvedCall.checkStatement(backends(), program, data, env, gasLimit, publicValues);
    }

    Call withGasLimit(BigInteger limit) {
      return new Call(name, program, data, env, limit);
    }

    Call withEnv(Map<String, Value> bindings) {
      return new Call(name, program, data, bindings, gasLimit);
    }
  }

  private static Call call(Value.Map r) {
    final Map<String, Value> env = opt(r, "env")
      .map(e -> map(e).entries().entrySet().stream()
        .collect(Collectors.toMap(Map.Entry::getKey, x -> ok(Jlvm.parseValue(text(x.getValue())), x.getKey()))))
      .orElse(Map.of());
    final String name = str(r, "name");
    return new Call(name, ok(Jlvm.parse(str(r, "program")), name), ok(Jlvm.parseValue(str(r, "data")), name), env, big(get(r, "gasLimit")));
  }

  private static List<Value.Map> calls() {
    return rows(vectors, "calls");
  }

  /** A cause's kind as the schema writes it, for the comparison with the file's. */
  private static String kindWire(ProvedCall.Cause c) {
    return switch (c) {
      case ProvedCall.Cause.Signing x -> x.kind().wire();
      case ProvedCall.Cause.Sigma x -> x.kind().wire();
      case ProvedCall.Cause.Zk x -> x.kind().wire();
      case ProvedCall.Cause.Groth16 x -> x.kind().wire();
      case ProvedCall.Cause.Vrf x -> x.kind().wire();
      case ProvedCall.Cause.Hash x -> x.kind().wire();
      case ProvedCall.Cause.Merkle x -> x.kind().wire();
      case ProvedCall.Cause.Trie x -> x.kind().wire();
      case ProvedCall.Cause.Poseidon x -> x.kind().wire();
      case ProvedCall.Cause.PoseidonMerkle x -> x.kind().wire();
    };
  }

  /** The outcome as the file writes it: {@code {result}} in hex, or {@code {error, op?, cause?}} by wire name. */
  private static Value outcomeView(Outcome o) {
    final Function<String, Value> t = s -> ok(Value.text(s), s);
    final Map<String, Value> fields = switch (o) {
      case Outcome.Returned r -> Map.of("result", t.apply(r.result().hex()));
      case Outcome.Failed f -> {
        final java.util.HashMap<String, Value> m = new java.util.HashMap<>();
        m.put("error", t.apply(f.error().wire()));
        f.op().ifPresent(op -> m.put("op", t.apply(op.wire())));
        f.cause().ifPresent(c -> {
          final String family = c.family().wire();
          m.put("cause", ok(Value.map(Map.of(Character.toLowerCase(family.charAt(0)) + family.substring(1), t.apply(kindWire(c)))), "cause"));
        });
        yield m;
      }
    };
    return ok(Value.map(fields), "outcome");
  }

  @Test
  void eachStatementIsItsCallsAndThePublicValuesDecodeToIt() {
    assertEquals(CALLS, calls().stream().map(r -> str(r, "name")).toList());
    assertAll(calls().stream().map(r -> () -> {
      final Call c = call(r);
      final Statement s = ok(c.statement(), c.name());
      final Value.Map file = map(get(r, "statement"));
      assertAll(
        () -> assertEquals(big(get(file, "language")), s.language(), c.name() + ": language"),
        () -> assertEquals(big(get(file, "schedule")), s.schedule(), c.name() + ": schedule"),
        () -> assertEquals(str(file, "program"), s.program().hex(), c.name() + ": program"),
        () -> assertEquals(str(file, "input"), s.input().hex(), c.name() + ": input"),
        () -> assertEquals(str(file, "bindings"), s.bindings().hex(), c.name() + ": bindings"),
        () -> assertEquals(big(get(file, "gasLimit")), s.gasLimit(), c.name() + ": gasLimit"),
        () -> assertEquals(big(get(file, "gasUsed")), s.gasUsed(), c.name() + ": gasUsed"),
        () -> assertEquals(get(file, "outcome"), outcomeView(s.outcome()), c.name() + ": outcome"),
        () -> assertEquals(s, ok(ProvedCall.decodeStatement(hexAt(r, "publicValues")), c.name()), c.name() + ": the public values decode to it")
      );
    }));
  }

  private static Value integer(BigInteger v) {
    return ok(Value.integer(v), "integer");
  }

  private static Value flipped(Value bytes) {
    final byte[] b = ((Value.Bytes) bytes).bytes();
    b[0] ^= 1;
    return ok(Value.bytes(b), "bytes");
  }

  /** {@code field} of the public values changed: an integer's low bit flipped, a digest's first byte's, an outcome made another. */
  private static Value.Map mutated(Value.Map pv, Field field) {
    final Value changed = switch (field) {
      case LANGUAGE, SCHEDULE, GAS_LIMIT, GAS_USED -> integer(((Value.Int) get(pv, field.wire())).value().flipBit(0));
      case PROGRAM, INPUT, BINDINGS -> flipped(get(pv, field.wire()));
      case OUTCOME -> {
        final Value.Map o = map(get(pv, "outcome"));
        final Value result = o.get("result").map(ProvedCallVectorsTest::flipped).orElseGet(() -> ok(Value.bytes(new byte[32]), "zeros"));
        yield ok(Value.map(Map.of("result", result)), "outcome");
      }
    };
    return ok(pv.with(field.wire(), changed), field.wire());
  }

  private static byte[] encoded(Value.Map pv) {
    return ok(Cbor.encode(pv), "encode");
  }

  /** The mismatch at {@code field} of a call whose statement is {@code s}, of public values that decode to {@code c}. */
  private static Mismatch mismatch(Statement s, Statement c, Field field) {
    return switch (field) {
      case LANGUAGE -> new Mismatch.Language(s.language(), c.language());
      case SCHEDULE -> new Mismatch.Schedule(s.schedule(), c.schedule());
      case PROGRAM -> new Mismatch.Program(s.program(), c.program());
      case INPUT -> new Mismatch.Input(s.input(), c.input());
      case BINDINGS -> new Mismatch.Bindings(s.bindings(), c.bindings());
      case GAS_LIMIT -> new Mismatch.GasLimit(s.gasLimit(), c.gasLimit());
      case GAS_USED -> new Mismatch.GasUsed(s.gasUsed(), c.gasUsed());
      case OUTCOME -> new Mismatch.Outcome(s.outcome(), c.outcome());
    };
  }

  @Test
  void checkStatementAcceptsEachCallsPublicValuesAndRefusesEachFieldChanged() {
    final List<Field> fields = List.of(Field.values());
    assertEquals(8, fields.size());
    final List<Runnable> checks = calls().stream().flatMap(r -> {
      final Call c = call(r);
      final byte[] pv = hexAt(r, "publicValues");
      final Statement s = ok(ProvedCall.decodeStatement(pv), c.name());
      final Value.Map value = map(ok(Cbor.decode(pv), c.name()));
      final Runnable accepted = () -> assertEquals(s, ok(c.check(pv), c.name()), c.name() + ": accepted");
      return java.util.stream.Stream.concat(java.util.stream.Stream.of(accepted), fields.stream().map(f -> (Runnable) () -> {
        final byte[] changed = encoded(mutated(value, f));
        final Statement committed = ok(ProvedCall.decodeStatement(changed), c.name() + ": " + f.wire());
        assertEquals(new Refusal.Mismatch(mismatch(s, committed, f)), err(c.check(changed), c.name()), c.name() + ": " + f.wire() + " changed");
      }));
    }).toList();
    // 10 calls, each accepted, then each with its 8 fields changed in turn: 80 refused
    assertEquals(10 + 80, checks.size());
    assertAll(checks.stream().map(r -> r::run));
  }

  @Test
  void checkStatementRefusesTheFirstFieldInItsOrderThatDiffers() {
    assertEquals(List.of(Field.values()).stream().sorted().toList(), CHECK_ORDER.stream().sorted().toList());
    assertAll(calls().stream().flatMap(r -> {
      final Call c = call(r);
      final byte[] pv = hexAt(r, "publicValues");
      final Statement s = ok(ProvedCall.decodeStatement(pv), c.name());
      final Value.Map value = map(ok(Cbor.decode(pv), c.name()));
      return IntStream.range(0, CHECK_ORDER.size()).mapToObj(k -> () -> {
        Value.Map changed = value;
        for (Field f : CHECK_ORDER.subList(k, CHECK_ORDER.size())) changed = mutated(changed, f);
        final byte[] bytes = encoded(changed);
        final Statement committed = ok(ProvedCall.decodeStatement(bytes), c.name());
        final Field first = CHECK_ORDER.get(k);
        assertEquals(new Refusal.Mismatch(mismatch(s, committed, first)), err(c.check(bytes), c.name()), c.name() + ": from " + first.wire() + " on");
      });
    }));
  }

  @Test
  void aCallTheGuestCannotReadOrPublicValuesThatAreNotAStatementAreRefused() {
    final Value.Map first = calls().get(0);
    final Call c = call(first);
    final byte[] pv = hexAt(first, "publicValues");
    final BigInteger over = ProvedCall.MAX_GAS_LIMIT.add(BigInteger.ONE);
    // the gas limit, a caller's 64-bit unsigned integer, before the public values are read
    // named by its sign and its magnitude's bit length, never its digits
    assertEquals(new NoStatement.GasLimit(true, 1), err(c.withGasLimit(BigInteger.ONE.negate()).statement(), "-1"));
    assertEquals(new NoStatement.GasLimit(false, 65), err(c.withGasLimit(over).statement(), "2^64"));
    assertEquals(new NoStatement.GasLimit(false, 4097), err(c.withGasLimit(BigInteger.ONE.shiftLeft(4096)).statement(), "2^4096"));
    assertEquals(new Refusal.NoStatement(new NoStatement.GasLimit(false, 65)), err(c.withGasLimit(over).check(new byte[] {(byte) 0xff}), "2^64"));
    // 2^64 - 1 is a limit: the guest reads it, and it is Limit, with no gas used, whatever the program
    final Statement limited = ok(c.withGasLimit(ProvedCall.MAX_GAS_LIMIT).statement(), "2^64 - 1");
    assertEquals(new Outcome.Failed(JlvmError.Kind.LIMIT, Optional.empty(), Optional.empty()), limited.outcome());
    assertEquals(BigInteger.ZERO, limited.gasUsed());
    final Value.Map limitedValue = ok(
      ok(
        map(ok(Cbor.decode(pv), "pv")).with("gasLimit", integer(ProvedCall.MAX_GAS_LIMIT)),
        "gasLimit"
      ).with("gasUsed", integer(BigInteger.ZERO)),
      "gasUsed"
    );
    final Value.Map limitedPv = ok(limitedValue.with("outcome", ok(Value.map(Map.of("error", ok(Value.text("Limit"), "Limit"))), "outcome")), "outcome");
    assertEquals(limited, ok(c.withGasLimit(ProvedCall.MAX_GAS_LIMIT).check(encoded(limitedPv)), "its public values"));
    // a binding name that is not text: no CBOR encodes it
    final String surrogate = "\ud800";
    assertEquals(
      // previewed as its lossy UTF-8: U+FFFD, three bytes
      new NoStatement.BindingName(new Preview("\ufffd", 3, false), new Unencodable.NotCanonical(new CanonicalError.UnpairedSurrogate())),
      err(c.withEnv(Map.of(surrogate, Value.nul())).statement(), "a lone surrogate")
    );
    // of two names that are not text, the first in code-point order, a lone surrogate its own code point
    final Map<String, Value> twoSurrogates = new HashMap<>(c.env());
    twoSurrogates.put(surrogate, Value.nul());
    twoSurrogates.put("\ue000" + surrogate, Value.nul());
    assertEquals(
      new NoStatement.BindingName(new Preview("\ufffd", 3, false), new Unencodable.NotCanonical(new CanonicalError.UnpairedSurrogate())),
      err(c.withEnv(twoSurrogates).statement(), "two names that are not text")
    );
    // a value whose commitment passes the ceiling, refused where its digest is computed
    final Value heavy = IntStream.range(0, 40).boxed().<Value>reduce(Value.nul(), (v, i) -> ok(Value.array(List.of(v, v)), "doubled"), (a, b) -> a);
    final EncodeError.TooLarge ceiling = new EncodeError.TooLarge((int) Cbor.MAX_ENCODED_BYTES);
    final Call heavyData = new Call(c.name(), c.program(), heavy, c.env(), c.gasLimit());
    assertEquals(new NoStatement.Input(ceiling), err(heavyData.statement(), "heavy data"));
    assertEquals(new Refusal.NoStatement(new NoStatement.Input(ceiling)), err(heavyData.check(pv), "heavy data, checked"));
    final Map<String, Value> heavyBinding = new HashMap<>(c.env());
    heavyBinding.put("x", heavy);
    assertEquals(new NoStatement.BindingValue(new Preview("x", 1, false), ceiling), err(c.withEnv(heavyBinding).statement(), "a heavy binding"));
    final byte[] trailing = java.util.Arrays.copyOf(pv, pv.length + 1);
    assertEquals(new Refusal.PublicValues(new Undecodable.Cbor(new CanonicalError.TrailingBytes(pv.length))), err(c.check(trailing), "a trailing byte"));
    assertEquals(
      new Refusal.PublicValues(new Undecodable.Statement(new DecodeFailure(List.of(), new DecodeReason.ExpectedType(List.of(DecodeReason.ValueKind.MAP), DecodeReason.ValueKind.NULL)))),
      err(c.check(new byte[] {(byte) 0xf6}), "null")
    );
  }

  @Test
  void eachArgumentIsCheckedForNullThenTheGasLimitThenTheBindingsEntries() {
    final Call c = call(calls().get(0));
    final Map<String, Value> nullValue = new HashMap<>();
    nullValue.put("x", null);
    final BigInteger over = ProvedCall.MAX_GAS_LIMIT.add(BigInteger.ONE);
    final SchemaReason.ArgumentType gasNull = new SchemaReason.ArgumentType(HostType.INTEGER, 4, OptionalLong.empty());
    final SchemaReason.ArgumentType mapNull = new SchemaReason.ArgumentType(HostType.MAP, 3, OptionalLong.empty());
    assertAll(
      () -> assertEquals(new NoStatement.TypeMismatch(gasNull), err(ProvedCall.statement(backends(), c.program(), c.data(), nullValue, null), "null gas limit")),
      () -> assertEquals(
        new Refusal.TypeMismatch(gasNull),
        err(ProvedCall.checkStatement(backends(), c.program(), c.data(), nullValue, null, new byte[0]), "null gas limit, checked")
      ),
      () -> assertEquals(new NoStatement.GasLimit(false, 65), err(ProvedCall.statement(backends(), c.program(), c.data(), nullValue, over), "gas before entries")),
      () -> assertEquals(new NoStatement.TypeMismatch(mapNull), err(ProvedCall.statement(backends(), c.program(), c.data(), nullValue, c.gasLimit()), "a null value"))
    );
  }

  /** An entry whose name and value are the first ones on their first read and null after it. */
  private record OnceEntry(String name, Value value, AtomicInteger nameReads, AtomicInteger valueReads) implements Map.Entry<String, Value> {
    OnceEntry(String name, Value value) {
      this(name, value, new AtomicInteger(), new AtomicInteger());
    }

    @Override
    public String getKey() {
      return nameReads.getAndIncrement() == 0 ? name : null;
    }

    @Override
    public Value getValue() {
      return valueReads.getAndIncrement() == 0 ? value : null;
    }

    @Override
    public Value setValue(Value replaced) {
      throw new UnsupportedOperationException();
    }
  }

  /** A map whose entries are {@code first}'s, each a {@link OnceEntry}, on its first read, and one null entry after it. */
  private static final class OnceMap extends AbstractMap<String, Value> {
    private final Map<String, Value> first;
    private final AtomicInteger reads = new AtomicInteger();

    OnceMap(Map<String, Value> first) {
      this.first = first;
    }

    @Override
    public Set<Map.Entry<String, Value>> entrySet() {
      return reads.getAndIncrement() == 0
        ? first.entrySet().stream().<Map.Entry<String, Value>>map(e -> new OnceEntry(e.getKey(), e.getValue())).collect(Collectors.toCollection(LinkedHashSet::new))
        : Collections.singleton(null);
    }
  }

  @Test
  void theBindingsAreReadOnceAndAnsweredAsThatReadStands() {
    final Value.Map row = calls().get(2);
    final Call c = call(row);
    final Statement expected = ok(c.statement(), "the call's statement");
    assertAll(
      () -> assertEquals(1, c.env().size(), "a call with a binding"),
      () -> assertEquals(expected, ok(c.withEnv(new OnceMap(c.env())).statement(), "statement"), "statement"),
      () -> assertEquals(expected, ok(c.withEnv(new OnceMap(c.env())).check(hexAt(row, "publicValues")), "checked"), "checked")
    );
  }

  /**
   * A map of {@code n} entries, the first with a null name, that counts each entry its entry set's iterator gives and
   * each value read. Its size is counted by iterating, so a read of it counts too.
   */
  private static final class Counted extends AbstractMap<String, Value> {
    private final int n;
    private final AtomicInteger entries = new AtomicInteger();
    private final AtomicInteger values = new AtomicInteger();

    Counted(int n) {
      this.n = n;
    }

    private Map.Entry<String, Value> entry(int i) {
      return new Map.Entry<>() {
        @Override
        public String getKey() {
          return i == 0 ? null : "x" + i;
        }

        @Override
        public Value getValue() {
          values.incrementAndGet();
          return Value.nul();
        }

        @Override
        public Value setValue(Value replaced) {
          throw new UnsupportedOperationException();
        }
      };
    }

    @Override
    public Set<Map.Entry<String, Value>> entrySet() {
      return new AbstractSet<>() {
        @Override
        public Iterator<Map.Entry<String, Value>> iterator() {
          final AtomicInteger at = new AtomicInteger();
          return new Iterator<>() {
            @Override
            public boolean hasNext() {
              return at.get() < n;
            }

            @Override
            public Map.Entry<String, Value> next() {
              entries.incrementAndGet();
              return entry(at.getAndIncrement());
            }
          };
        }

        @Override
        public int size() {
          int size = 0;
          for (final Iterator<Map.Entry<String, Value>> all = iterator(); all.hasNext(); all.next()) {
            size++;
          }
          return size;
        }
      };
    }
  }

  @Test
  void theBindingsAreReadUpToTheFirstEntryHoldingANullAndNoValueOfANullName() {
    final Call c = call(calls().get(0));
    final SchemaReason.ArgumentType mapNull = new SchemaReason.ArgumentType(HostType.MAP, 3, OptionalLong.empty());
    final Counted stated = new Counted(100);
    final Counted checked = new Counted(100);
    assertAll(
      () -> assertEquals(new NoStatement.TypeMismatch(mapNull), err(c.withEnv(stated).statement(), "statement")),
      () -> assertEquals(1, stated.entries.get(), "statement: entries taken"),
      () -> assertEquals(0, stated.values.get(), "statement: values read"),
      () -> assertEquals(new Refusal.TypeMismatch(mapNull), err(c.withEnv(checked).check(new byte[0]), "checked")),
      () -> assertEquals(1, checked.entries.get(), "checked: entries taken"),
      () -> assertEquals(0, checked.values.get(), "checked: values read")
    );
  }

  @Test
  void aNameTheBindingsGiveTwiceIsRefused() {
    final Value.Map first = calls().get(0);
    final Call c = call(first);
    final Map<String, Value> twice = new IdentityHashMap<>();
    twice.put(String.valueOf(new char[] {'x'}), Value.nul());
    twice.put(String.valueOf(new char[] {'x'}), Value.nul());
    final NoStatement duplicate = new NoStatement.DuplicateBinding(new Preview("x", 1, false));
    assertAll(
      () -> assertEquals(2, twice.size(), "two keys"),
      () -> assertEquals(duplicate, err(c.withEnv(twice).statement(), "statement")),
      () -> assertEquals(new Refusal.NoStatement(duplicate), err(c.withEnv(twice).check(hexAt(first, "publicValues")), "checked"))
    );
  }

  @Test
  void publicValuesWhoseOutcomeIsNoErrorsRecordAreRefused() {
    final Value.Map first = calls().get(0);
    final Call c = call(first);
    final Value.Map pv = map(ok(Cbor.decode(hexAt(first, "publicValues")), "pv"));
    final Value type = ok(Value.text("Type"), "Type");
    final Value limit = ok(Value.text("Limit"), "Limit");
    final Value var = ok(Value.text("var"), "var");
    final Value hash = ok(Value.map(Map.of("hash", ok(Value.text("InvalidLength"), "InvalidLength"))), "cause");
    final Optional<ProvedCall.Cause> invalidLength = Optional.of(new ProvedCall.Cause.Hash(HashError.Kind.INVALID_LENGTH));
    final List<Map.Entry<Map<String, Value>, Outcome.Failed>> impossible = List.of(
      Map.entry(Map.of("error", type), new Outcome.Failed(JlvmError.Kind.TYPE, Optional.empty(), Optional.empty())),
      Map.entry(Map.of("error", limit, "op", var), new Outcome.Failed(JlvmError.Kind.LIMIT, Optional.of(new JlvmError.Site.Var()), Optional.empty())),
      Map.entry(
        Map.of("error", ok(Value.text("Arity"), "Arity"), "op", var, "cause", hash),
        new Outcome.Failed(JlvmError.Kind.ARITY, Optional.of(new JlvmError.Site.Var()), invalidLength)
      ),
      Map.entry(Map.of("error", ok(Value.text("OutOfGas"), "OutOfGas"), "cause", hash), new Outcome.Failed(JlvmError.Kind.OUT_OF_GAS, Optional.empty(), invalidLength))
    );
    assertAll(impossible.stream().map(r -> () -> {
      final byte[] bytes = encoded(ok(pv.with("outcome", ok(Value.map(r.getKey()), "outcome")), "outcome"));
      assertEquals(new Undecodable.ErrorRecord(r.getValue()), err(ProvedCall.decodeStatement(bytes), "decoded"));
      assertEquals(new Refusal.PublicValues(new Undecodable.ErrorRecord(r.getValue())), err(c.check(bytes), "checked"));
    }));
  }
}
