package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.Groth16Error;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.KesError;
import xyz.kd5ujc.dilf4s.error.KeyError;
import xyz.kd5ujc.dilf4s.error.MerkleError;
import xyz.kd5ujc.dilf4s.error.NumberError;
import xyz.kd5ujc.dilf4s.error.PoseidonError;
import xyz.kd5ujc.dilf4s.error.PoseidonMerkleError;
import xyz.kd5ujc.dilf4s.error.RenderError;
import xyz.kd5ujc.dilf4s.error.SchemaReason;
import xyz.kd5ujc.dilf4s.error.SigmaError;
import xyz.kd5ujc.dilf4s.error.StateKeyError;
import xyz.kd5ujc.dilf4s.error.TrieError;
import xyz.kd5ujc.dilf4s.error.VersionedTrieError;
import xyz.kd5ujc.dilf4s.error.VrfError;
import xyz.kd5ujc.dilf4s.error.ZkError;

/**
 * No call throws, and a null is refused by its place: every public static method of the API, and every public method
 * of a sample of each kind of object it returns, is called once for each reference parameter, with that argument null,
 * the ones before it present and the ones after it null (zero for a primitive). It returns; a fallible one returns its
 * family's {@code TypeMismatch} holding the schema's {@code ArgumentType}: that parameter's host type (by its Java type,
 * {@link #HOST_TYPES}) and its position (primitives counted, a receiver not), since a call checks its arguments in
 * order.
 */
public class NeverThrowsTest {

  private static Object zero(Class<?> t) {
    if (t == boolean.class) return false;
    if (t == long.class) return 0L;
    if (t == int.class) return 0;
    if (t == byte.class) return (byte) 0;
    return null;
  }

  private static final Hashing.Algorithm SHA256 = Hashing.Algorithm.SHA_256;

  /** A present argument of each reference type the API takes before another: never null, and holding no null. */
  private static Map<Class<?>, Object> present() {
    final Kes.Construction kes = new Kes.Construction.CardanoSum(1);
    final Jlvm.Program program = V.ok(Jlvm.parse("1"), "program");
    final Bip39.WordList words = V.ok(Bip39.wordList(Bip39.Language.ENGLISH, IntStream.range(0, 2048).mapToObj(i -> "w" + i).toList()), "words");
    return Map.ofEntries(
      Map.entry(byte[].class, new byte[0]),
      Map.entry(String.class, ""),
      Map.entry(BigInteger.class, BigInteger.ONE),
      Map.entry(Value.class, Value.nul()),
      Map.entry(List.class, List.of()),
      Map.entry(Map.class, Map.of()),
      Map.entry(Optional.class, Optional.empty()),
      Map.entry(OptionalLong.class, OptionalLong.empty()),
      Map.entry(Backends.class, V.backends()),
      Map.entry(Hashing.Algorithm.class, SHA256),
      Map.entry(Hashing.DomainTag.class, V.ok(Hashing.domainTag("a/v1"), "tag")),
      Map.entry(Merkle.Profile.class, Merkle.Profile.DILF4S),
      Map.entry(Merkle.InclusionProof.class, new Merkle.InclusionProof(0, 1, List.of())),
      Map.entry(Merkle.ConsistencyProof.class, new Merkle.ConsistencyProof(1, 1, List.of())),
      Map.entry(Trie.KeyMode.class, V.ok(Trie.fixed(2), "mode")),
      Map.entry(Kes.Construction.class, kes),
      Map.entry(Kes.Key.class, new Kes.Key(new byte[0], 0, new byte[0])),
      Map.entry(Jlvm.Program.class, program),
      Map.entry(Jlvm.Compiled.class, V.ok(Jlvm.compile(program), "compiled")),
      Map.entry(Jlvm.Input.class, V.ok(Jlvm.Input.text("1"), "an input")),
      Map.entry(Bip39.Language.class, Bip39.Language.ENGLISH),
      Map.entry(Bip39.WordList.class, words),
      Map.entry(Bip39.Mnemonic.class, V.ok(Bip39.toMnemonic(new byte[16], words), "mnemonic")),
      Map.entry(Signing.ExtendedKey.class, new Signing.ExtendedKey(new byte[0], new byte[0])),
      Map.entry(Signing.ChildIndex.class, new Signing.ChildIndex(0, false)),
      Map.entry(Vrf.Suite.class, Vrf.Suite.TAI),
      Map.entry(Poseidon.MerkleProof.class, new Poseidon.MerkleProof(BigInteger.ZERO, List.of()))
    );
  }

  /** Each family's refusal of a null argument: the record a call of that family returns for one. */
  private static Map.Entry<Class<?>, Function<SchemaReason.ArgumentType, Object>> refusal(Class<?> family, Function<SchemaReason.ArgumentType, Object> f) {
    return Map.entry(family, f);
  }

  private static final Map<Class<?>, Function<SchemaReason.ArgumentType, Object>> NULL_REFUSAL = Map.ofEntries(
    refusal(CanonicalError.class, CanonicalError.TypeMismatch::new),
    refusal(RenderError.class, a -> new RenderError.Canonical(new CanonicalError.TypeMismatch(a))),
    refusal(EncodeError.class, EncodeError.TypeMismatch::new),
    refusal(NumberError.class, NumberError.TypeMismatch::new),
    refusal(HashError.class, HashError.TypeMismatch::new),
    refusal(CryptoError.class, CryptoError.TypeMismatch::new),
    refusal(KeyError.class, KeyError.TypeMismatch::new),
    refusal(VrfError.class, VrfError.TypeMismatch::new),
    refusal(KesError.class, KesError.TypeMismatch::new),
    refusal(SigmaError.class, SigmaError.TypeMismatch::new),
    refusal(ZkError.class, ZkError.TypeMismatch::new),
    refusal(Groth16Error.class, Groth16Error.TypeMismatch::new),
    refusal(MerkleError.class, MerkleError.TypeMismatch::new),
    refusal(PoseidonError.class, PoseidonError.TypeMismatch::new),
    refusal(PoseidonMerkleError.class, PoseidonMerkleError.TypeMismatch::new),
    refusal(TrieError.class, TrieError.TypeMismatch::new),
    refusal(StateKeyError.class, StateKeyError.TypeMismatch::new),
    refusal(VersionedTrieError.class, VersionedTrieError.TypeMismatch::new),
    refusal(JlvmError.class, JlvmError.TypeMismatch::new),
    refusal(Jlvm.Refused.class, a -> new Jlvm.Refused(new JlvmError.TypeMismatch(a), 0L)),
    refusal(ProvedCall.NoStatement.class, ProvedCall.NoStatement.TypeMismatch::new),
    refusal(ProvedCall.Undecodable.class, ProvedCall.Undecodable.TypeMismatch::new),
    refusal(ProvedCall.Refusal.class, ProvedCall.Refusal.TypeMismatch::new)
  );

  /** The host type of each Java type a parameter of the API has: the schema's member the binding names it by. */
  private static final Map<Class<?>, HostType> HOST_TYPES = Map.ofEntries(
    Map.entry(byte[].class, HostType.BYTES),
    Map.entry(String.class, HostType.TEXT),
    Map.entry(BigInteger.class, HostType.INTEGER),
    Map.entry(Value.class, HostType.VALUE),
    Map.entry(List.class, HostType.ARRAY),
    Map.entry(Map.class, HostType.MAP),
    Map.entry(Optional.class, HostType.OPTIONAL),
    Map.entry(OptionalLong.class, HostType.OPTIONAL),
    Map.entry(Backends.class, HostType.BACKENDS),
    Map.entry(Hashing.Algorithm.class, HostType.HASH_ALGORITHM),
    Map.entry(Hashing.DomainTag.class, HostType.DOMAIN_TAG),
    Map.entry(Merkle.Profile.class, HostType.MERKLE_HASHING),
    Map.entry(Merkle.InclusionProof.class, HostType.INCLUSION_PROOF),
    Map.entry(Merkle.ConsistencyProof.class, HostType.CONSISTENCY_PROOF),
    Map.entry(Trie.KeyMode.class, HostType.KEY_MODE),
    Map.entry(Kes.Construction.class, HostType.KES_CONSTRUCTION),
    Map.entry(Kes.Key.class, HostType.KES_KEY),
    Map.entry(Jlvm.Program.class, HostType.PROGRAM),
    Map.entry(Jlvm.Compiled.class, HostType.COMPILED_PROGRAM),
    Map.entry(Jlvm.Input.class, HostType.INPUT),
    Map.entry(Bip39.Language.class, HostType.WORD_LIST_LANGUAGE),
    Map.entry(Bip39.WordList.class, HostType.WORD_LIST),
    Map.entry(Bip39.Mnemonic.class, HostType.MNEMONIC),
    Map.entry(Signing.ExtendedKey.class, HostType.EXTENDED_KEY),
    Map.entry(Signing.ChildIndex.class, HostType.CHILD_INDEX),
    Map.entry(Vrf.Suite.class, HostType.VRF_SUITE),
    Map.entry(Poseidon.MerkleProof.class, HostType.POSEIDON_MERKLE_PROOF)
  );

  /** A parameter's null as the schema's {@code ArgumentType}: its type's host type and its position, no element. */
  private static SchemaReason.ArgumentType argumentType(Method m, int position) {
    final Class<?> type = m.getParameterTypes()[position];
    final HostType expected = Optional.ofNullable(HOST_TYPES.get(type)).orElseThrow(() -> new MissingHostType(type, m));
    return new SchemaReason.ArgumentType(expected, position, OptionalLong.empty());
  }

  /** A parameter type {@link #HOST_TYPES} does not name. */
  private static final class MissingHostType extends AssertionError {
    private static final long serialVersionUID = 1L;

    MissingHostType(Class<?> type, Method m) {
      super("no host type for " + type.getName() + ", a parameter of " + m.toGenericString());
    }
  }

  /** A method's refusal family: the {@code E} of the {@code Result<T, E>} it returns, if it returns one. */
  private static Optional<Class<?>> family(Method m) {
    return m.getGenericReturnType() instanceof ParameterizedType p && p.getRawType() == Result.class && p.getActualTypeArguments()[1] instanceof Class<?> e
      ? Optional.of(e)
      : Optional.empty();
  }

  /** A call with the reference argument at {@code position} null: what it threw or returned, and what it should refuse. */
  private record Called(String method, int position, Optional<Throwable> thrown, Object returned, Optional<Object> refusal) {}

  private static Called call(Map<Class<?>, Object> present, Method m, Object target, int position) {
    final Class<?>[] types = m.getParameterTypes();
    final Object[] args = IntStream.range(0, types.length)
      .mapToObj(j -> j < position && !types[j].isPrimitive() ? Optional.ofNullable(present.get(types[j])).orElseThrow(() -> new MissingSample(types[j], m)) : zero(types[j]))
      .toArray();
    final Optional<Object> refusal = position < types.length
      ? family(m).map(f -> Optional.ofNullable(NULL_REFUSAL.get(f)).orElseThrow(() -> new MissingFamily(f, m)).apply(argumentType(m, position)))
      : Optional.empty();
    try {
      return new Called(m.toGenericString(), position, Optional.empty(), m.invoke(target, args), refusal);
    } catch (InvocationTargetException e) {
      return new Called(m.toGenericString(), position, Optional.of(e.getCause()), null, refusal);
    } catch (IllegalAccessException e) {
      return new Called(m.toGenericString(), position, Optional.of(e), null, refusal);
    }
  }

  /** A reference type taken before another reference argument with no present sample here. */
  private static final class MissingSample extends AssertionError {
    private static final long serialVersionUID = 1L;

    MissingSample(Class<?> type, Method m) {
      super("no present " + type.getName() + " for " + m.toGenericString());
    }
  }

  /** A refusal family no entry of {@link #NULL_REFUSAL} covers. */
  private static final class MissingFamily extends AssertionError {
    private static final long serialVersionUID = 1L;

    MissingFamily(Class<?> family, Method m) {
      super("no null refusal for " + family.getName() + ", which " + m.toGenericString() + " returns");
    }
  }

  /** One call per reference parameter, that argument null; a method with none is called once, with zeros. */
  private static Stream<Called> calls(Map<Class<?>, Object> present, Method m, Object target) {
    final int[] references = IntStream.range(0, m.getParameterCount()).filter(i -> !m.getParameterTypes()[i].isPrimitive()).toArray();
    return references.length == 0
      ? Stream.of(call(present, m, target, m.getParameterCount()))
      : Arrays.stream(references).mapToObj(i -> call(present, m, target, i));
  }

  private static Stream<Method> methods(Class<?> c, boolean statics) {
    return Arrays.stream(c.getDeclaredMethods())
      .filter(m -> Modifier.isPublic(m.getModifiers()) && !m.isSynthetic() && Modifier.isStatic(m.getModifiers()) == statics)
      // the combinators run the caller's functions, which must not be null (Result's documentation)
      .filter(m -> !(c == Result.class && List.of("map", "flatMap", "mapErr", "fold").contains(m.getName())))
      // a result holds what it is given, null too (Result.ok(null) is the caller's)
      .filter(m -> !(c == Result.class && List.of("ok", "err").contains(m.getName())))
      // the platform's members of every enum (Enum.valueOf's contract), not this API's calls
      .filter(m -> !(c.isEnum() && m.getName().equals("valueOf")));
  }

  /** Each failing call kept whole: what it threw, or anything but its null's refusal. */
  private static void check(List<Called> calls) {
    assertTrue(calls.size() > 0, "methods were called");
    assertEquals(List.of(), calls.stream().filter(c -> c.thrown().isPresent()).toList(), "calls that threw");
    // a fallible call with a null returns exactly Err of its family's refusal of that parameter: not Ok, not a null
    // result, not Err(null), not another refusal
    final List<String> misnamed = calls.stream()
      .filter(c -> c.refusal().isPresent() && !Objects.equals(new Result.Err<>(c.refusal().get()), c.returned()))
      .map(c -> c.method() + " #" + c.position() + ": expected " + new Result.Err<>(c.refusal().get()) + ", got " + c.returned())
      .toList();
    assertEquals(List.of(), misnamed, "a null is its family's TypeMismatch, naming its parameter's host type and position");
  }

  @Test
  void staticMethodsWithNulls() throws Exception {
    final Map<Class<?>, Object> present = present();
    final List<Method> methods = Api.publicClasses().stream().flatMap(c -> methods(c, true)).toList();
    final List<Called> calls = methods.stream().flatMap(m -> calls(present, m, null)).toList();
    assertAll(
      () -> assertEquals(STATIC_METHODS, methods.size(), "public static methods"),
      () -> assertEquals(STATIC_NULLS, calls.stream().filter(c -> c.refusal().isPresent()).count(), "fallible calls with a null"),
      () -> check(calls)
    );
  }

  /** Every refusal family of the API is one {@link #NULL_REFUSAL} covers, and each it covers is one a call returns. */
  @Test
  void everyFamilyRefusesANullArgument() throws Exception {
    final Set<Class<?>> returned = Stream.concat(
      Api.publicClasses().stream().flatMap(c -> methods(c, true)),
      samples().stream().flatMap(s -> Stream.concat(methods(s.getClass(), false), Arrays.stream(s.getClass().getInterfaces()).flatMap(i -> methods(i, false))))
    )
      .filter(m -> Arrays.stream(m.getParameterTypes()).anyMatch(t -> !t.isPrimitive()))
      .flatMap(m -> family(m).stream())
      .collect(Collectors.toSet());
    assertEquals(NULL_REFUSAL.keySet(), returned, "the refusal families of calls that take a reference");
  }

  /** A record constructor that failed on nulls, kept whole: the exception it threw, or the reflective call's own. */
  private record Constructed(Constructor<?> constructor, Throwable thrown) {}

  @Test
  void recordConstructorsWithNulls() throws Exception {
    final List<Constructed> threw = Api.publicClasses().stream()
      .filter(Class::isRecord)
      .flatMap(c -> Arrays.stream(c.getDeclaredConstructors()).filter(k -> Modifier.isPublic(k.getModifiers())).flatMap(k -> {
        final Object[] args = Arrays.stream(k.getParameterTypes()).map(NeverThrowsTest::zero).toArray();
        try {
          k.newInstance(args);
          return Stream.<Constructed>empty();
        } catch (InvocationTargetException e) {
          return Stream.of(new Constructed(k, e.getCause()));
        } catch (ReflectiveOperationException e) {
          return Stream.of(new Constructed(k, e));
        }
      }))
      .toList();
    assertEquals(List.of(), threw, "record constructors that threw on nulls");
  }

  /** A sample of every class of the API with instance methods of its own (records aside: their accessors take nothing). */
  private static List<Object> samples() throws java.io.IOException {
    final Value.Map map = V.ok(Value.map(java.util.Map.of("a", Value.integer(1))), "map");
    final Value.Map trie = V.file("trie_v3.json");
    final Value.Map fixture = V.rows(trie, "fixtures").get(0);
    final Trie.KeyMode mode = V.ok(Trie.fixed(2), "mode");
    final Value.Map versioned = V.file("versioned_trie_v3.json");
    final Bip39.WordList words = V.ok(Bip39.wordList(Bip39.Language.ENGLISH, java.util.stream.IntStream.range(0, 2048).mapToObj(i -> "w" + i).toList()), "words");
    final Jlvm.Program program = V.ok(Jlvm.parse("{\"+\": [1, 2]}"), "program");
    return List.of(
      Value.nul(), Value.bool(true), Value.integer(7), V.ok(Value.number(java.math.BigInteger.ONE, java.math.BigInteger.TWO), "1/2"),
      V.textValue("t"), V.bytesValue(new byte[] {1}), V.ok(Value.array(List.of(Value.nul())), "array"), map,
      V.ok(Hashing.digest(Hashing.Algorithm.SHA_256, new byte[0]), "digest"),
      V.ok(Hashing.domainTag("a/v1"), "tag"),
      mode,
      V.ok(Trie.check(Hashing.Algorithm.SHA_256, mode, V.hexAt(fixture, "root"), V.cbor(V.str(V.map(V.get(fixture, "proof")), "cbor"))), "a trie proof"),
      V.ok(VersionedTrie.verifyState((int) V.num(versioned, "width"), Hashing.Algorithm.SHA_256, V.hexAt(versioned, "root"),
        V.cbor(V.str(V.rows(versioned, "proofs").get(0), "cbor"))), "a state proof"),
      words,
      V.ok(Bip39.toMnemonic(new byte[16], words), "mnemonic"),
      program,
      V.ok(Jlvm.compile(program), "compiled"),
      Result.ok(1), Result.err("e")
    );
  }

  private static boolean ownInstanceMethods(Class<?> c) {
    return Arrays.stream(c.getDeclaredMethods())
      .anyMatch(m -> Modifier.isPublic(m.getModifiers()) && !Modifier.isStatic(m.getModifiers()) && !m.isSynthetic()
        && !List.of("equals", "hashCode", "toString").contains(m.getName()));
  }

  @Test
  void everyClassWithMethodsHasASample() throws Exception {
    final java.util.Set<Class<?>> sampled = samples().stream().map(Object::getClass).collect(java.util.stream.Collectors.toSet());
    final List<String> missing = Api.publicClasses().stream()
      .filter(c -> !c.isInterface() && !c.isRecord() && !c.isEnum() && ownInstanceMethods(c))
      .filter(c -> !sampled.contains(c))
      .map(Class::getName)
      .toList();
    assertEquals(List.of(), missing, "classes whose instance methods no sample calls");
  }

  @Test
  void instanceMethodsWithNulls() throws Exception {
    final Map<Class<?>, Object> present = present();
    final List<Called> calls = samples().stream()
      .flatMap(s -> Stream.concat(methods(s.getClass(), false), Arrays.stream(s.getClass().getInterfaces()).flatMap(i -> methods(i, false)))
        .filter(m -> !List.of("equals", "hashCode", "toString").contains(m.getName()))
        .flatMap(m -> calls(present, m, s)))
      .toList();
    assertAll(
      () -> assertEquals(INSTANCE_CALLS, calls.size(), "instance calls"),
      () -> assertEquals(INSTANCE_NULLS, calls.stream().filter(c -> c.refusal().isPresent()).count(), "fallible instance calls with a null"),
      () -> check(calls)
    );
  }

  // the exact sizes of the scan: a method added to the API, or a parameter, changes them
  private static final int STATIC_METHODS = 250;
  private static final long STATIC_NULLS = 363;
  private static final int INSTANCE_CALLS = 77;
  private static final long INSTANCE_NULLS = 13;
}
