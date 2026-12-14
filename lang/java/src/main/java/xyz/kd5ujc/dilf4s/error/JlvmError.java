package xyz.kd5ujc.dilf4s.error;

/**
 * Every way a JLVM parse or evaluation fails ({@code docs/specs/jlvm.md} section 3), or a null argument
 * ({@link TypeMismatch}). Each kind holds the schema's typed reason ({@code shared/schemas/jlvm-errors.cddl}); a
 * {@code Crypto} refusal of an operation's library retains that library's typed refusal as its cause.
 */
public sealed interface JlvmError
  permits
    JlvmError.Malformed,
    JlvmError.Type,
    JlvmError.Arity,
    JlvmError.Arithmetic,
    JlvmError.Domain,
    JlvmError.Crypto,
    JlvmError.Limit,
    JlvmError.OutOfGas,
    JlvmError.TypeMismatch {

  /**
   * The kind.
   *
   * @return the kind, whose {@link Kind#wire()} is the name the schema and the vectors give it
   */
  Kind kind();

  /**
   * {@code Malformed}: a program that is not one, in text, in the canonical form, or at evaluation.
   *
   * @param reason why
   */
  record Malformed(MalformedReason reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.MALFORMED;
    }
  }

  /**
   * {@code Type}: a value of the wrong kind.
   *
   * @param op the operation, or the {@code var} read of a computed path
   * @param reason why
   */
  record Type(Site op, TypeReason reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.TYPE;
    }
  }

  /**
   * {@code Arity}: an operation given the wrong number of arguments.
   *
   * @param op the operation
   * @param expected the counts it takes
   * @param actual the count it was given
   */
  record Arity(Site op, ArgumentCount expected, long actual) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.ARITY;
    }
  }

  /**
   * {@code Arithmetic}: a division by zero, an exponent out of range, or a decimal that does not terminate.
   *
   * @param op the operation
   * @param reason why
   */
  record Arithmetic(Site op, ArithmeticReason reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.ARITHMETIC;
    }
  }

  /**
   * {@code Domain}: a value of the right kind outside the operation's domain.
   *
   * @param op the operation, or the {@code var} read of a computed path
   * @param reason why
   */
  record Domain(Site op, DomainReason reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.DOMAIN;
    }
  }

  /**
   * {@code Crypto}: an operation's cryptographic library refused its input, or its input is of the wrong width or shape.
   *
   * @param op the operation
   * @param reason why: a library's refusal holds its typed cause
   */
  record Crypto(Site op, CryptoReason reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.CRYPTO;
    }

    /**
     * The library's refusal, present exactly when the reason is {@link CryptoReason.Refused}.
     *
     * @return the cause
     */
    public java.util.Optional<CryptoCause> cause() {
      return reason instanceof CryptoReason.Refused r ? java.util.Optional.ofNullable(r.cause()) : java.util.Optional.empty();
    }
  }

  /**
   * {@code Limit}: a bound of the evaluator exceeded.
   *
   * @param reason which bound
   */
  record Limit(LimitReason reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.LIMIT;
    }
  }

  /**
   * {@code OutOfGas}: the gas limit is spent. The gas required is informative: the schema holds the limit alone.
   *
   * @param required the gas the step would have used in all
   * @param available the limit
   */
  record OutOfGas(long required, long available) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.OUT_OF_GAS;
    }
  }

  /**
   * {@code TypeMismatch}: a null argument, or a null element or component of one: the schema's {@code ArgumentType}
   * (its wire form is {@code canonical-error}'s {@code TypeMismatch} holding it, as each SDK refuses an argument not
   * of its host type).
   *
   * @param reason the argument's host type and position, and the null element's index
   */
  record TypeMismatch(SchemaReason.ArgumentType reason) implements JlvmError {
    @Override
    public Kind kind() {
      return Kind.TYPE_MISMATCH;
    }
  }

  /** The kinds of {@code JlvmError}, in the order the schema lists them. */
  enum Kind {
    /** {@code Malformed}. */
    MALFORMED("Malformed"),
    /** {@code Type}. */
    TYPE("Type"),
    /** {@code Arity}. */
    ARITY("Arity"),
    /** {@code Arithmetic}. */
    ARITHMETIC("Arithmetic"),
    /** {@code Domain}. */
    DOMAIN("Domain"),
    /** {@code Crypto}. */
    CRYPTO("Crypto"),
    /** {@code Limit}. */
    LIMIT("Limit"),
    /** {@code OutOfGas}. */
    OUT_OF_GAS("OutOfGas"),
    /** {@code TypeMismatch}: a null argument ({@link SchemaReason.ArgumentType}). */
    TYPE_MISMATCH("TypeMismatch");

    private final String wire;

    Kind(String wire) {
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

  /** Where an error arose: an operation, or the {@code var} read of a computed path (the schema's {@code jlvm-site}). */
  sealed interface Site permits Op, Site.Var {
    /**
     * Its name as the schema writes it: for presentation and the wire, never to branch on.
     *
     * @return the wire name
     */
    String wire();

    /** The {@code var} read of a computed path. */
    record Var() implements Site {
      @Override
      public String wire() {
        return "var";
      }
    }
  }

  /** A JLVM operation, in the order of {@code shared/schemas/jlvm.cddl}'s {@code jlvm-op}. */
  enum Op implements Site {
    /** The first branch whose condition is truthy, else the last argument (or null): lazy. */
    IF("if"),
    /** The first falsy value, else the last: lazy. */
    AND("and"),
    /** The first truthy value, else the last: lazy. */
    OR("or"),
    /** Negated truthiness. */
    NOT("!"),
    /** Truthiness. */
    TRUTHY("!!"),
    /** The first truthy value, else null: lazy. */
    DEFAULT("default"),
    /** Binds names to values for its body. */
    LET("let"),
    /** Structural equality. */
    EQ("=="),
    /** Structural inequality. */
    NE("!="),
    /** Structural equality (the same as `==`: there is no coercion). */
    STRICT_EQ("==="),
    /** Structural inequality (the same as `!=`). */
    STRICT_NE("!=="),
    /** Less than. */
    LT("<"),
    /** Less than or equal. */
    LE("<="),
    /** Greater than. */
    GT(">"),
    /** Greater than or equal. */
    GE(">="),
    /** Exact sum; of no arguments, 0. Variadic. */
    ADD("+"),
    /** Negation (one argument) or difference (two). */
    SUB("-"),
    /** Exact product; of no arguments, 1. Variadic. */
    MUL("*"),
    /** Exact division; by zero, an Arithmetic error. */
    DIV("/"),
    /** Truncating remainder, with the sign of the dividend. */
    MOD("%"),
    /** Exact minimum of at least one argument. Variadic. */
    MIN("min"),
    /** Exact maximum of at least one argument. Variadic. */
    MAX("max"),
    /** Absolute value. */
    ABS("abs"),
    /** Rounds half to even. */
    ROUND("round"),
    /** Rounds half away from zero. */
    ROUND_HALF_UP("round_half_up"),
    /** Floor. */
    FLOOR("floor"),
    /** Ceiling. */
    CEIL("ceil"),
    /** Integer exponent in -999..999, its result size checked before it is computed. */
    POW("pow"),
    /** Each element through a callback. */
    MAP("map"),
    /** The elements a callback keeps. */
    FILTER("filter"),
    /** Folds the elements through a callback. */
    REDUCE("reduce"),
    /** Whether a callback holds for every element: stops early. */
    ALL("all"),
    /** Whether a callback holds for some element: stops early. */
    SOME("some"),
    /** Whether a callback holds for no element: stops early. */
    NONE("none"),
    /** The first element a callback holds for. */
    FIND("find"),
    /** An array's length, or with a callback, how many elements it holds for. */
    COUNT("count"),
    /** Objects merged left to right; otherwise arrays concatenated and other values appended. Variadic. */
    MERGE("merge"),
    /** Substring, byte substring or array membership. */
    IN("in"),
    /** Whether every element of the first array is in the second. */
    INTERSECT("intersect"),
    /** First occurrences, in order. */
    UNIQUE("unique"),
    /** A slice, with JavaScript bounds. */
    SLICE("slice"),
    /** The array reversed. */
    REVERSE("reverse"),
    /** Flattens one level. */
    FLATTEN("flatten"),
    /** Code points, elements, bytes or entries. */
    LENGTH("length"),
    /** Concatenated text, arrays or bytes. Variadic. */
    CAT("cat"),
    /** A substring, in code points. */
    SUBSTR("substr"),
    /** ASCII lower case. */
    LOWER("lower"),
    /** ASCII upper case. */
    UPPER("upper"),
    /** The pieces joined by a separator. */
    JOIN("join"),
    /** Every piece between separators. */
    SPLIT("split"),
    /** Without leading and trailing Unicode White_Space. */
    TRIM("trim"),
    /** A prefix test. */
    STARTS_WITH("startsWith"),
    /** A suffix test. */
    ENDS_WITH("endsWith"),
    /** An object's keys, in code-point order. */
    KEYS("keys"),
    /** An object's values, in key order. */
    VALUES("values"),
    /** An object's entries, in key order. */
    ENTRIES("entries"),
    /** The value at a key, else null or a default. */
    GET("get"),
    /** Whether a key is present. */
    HAS("has"),
    /** The object with a key set (null removes it). */
    SET("set"),
    /** The object without a key. */
    UNSET("unset"),
    /** Whether no argument is null. */
    EXISTS("exists"),
    /** The data paths that are absent. */
    MISSING("missing"),
    /** The absent data paths, when fewer than a minimum are present. */
    MISSING_SOME("missing_some"),
    /** The value's type name. */
    TYPE_OF("typeof"),
    /** Bytes as `0x` text. */
    HEX("hex"),
    /** Bytes, or `0x` lowercase hex text, as bytes. */
    UNHEX("unhex"),
    /** Hex read as an unsigned big-endian integer. */
    HEX_TO_INT("hex_to_int"),
    /** Bytes read as an unsigned big-endian integer. */
    BYTES_TO_INT("bytes_to_int"),
    /** An unsigned integer as big-endian bytes, minimal or padded to a width. */
    INT_TO_BYTES("int_to_bytes"),
    /** SHA-256. */
    SHA256("sha256"),
    /** SHA3-256. */
    SHA3_256("sha3_256"),
    /** Ethereum's Keccak-256. */
    KECCAK256("keccak256"),
    /** BLAKE2b-256. */
    BLAKE2B256("blake2b256"),
    /** Ed25519 under ZIP-215 rules. */
    ED25519_VERIFY("ed25519_verify"),
    /** Ed25519 under strict rules: canonical A and R, neither of small order. */
    ED25519_VERIFY_STRICT("ed25519_verify_strict"),
    /** ECDSA on secp256k1 over SHA-256, low-S. */
    SECP256K1_VERIFY("secp256k1_verify"),
    /** BIP-340 Schnorr. */
    BIP340_VERIFY("bip340_verify"),
    /** Ethereum's signer recovery, to a 20-byte address. */
    ECRECOVER("ecrecover"),
    /** BLS12-381, minimal-pubkey-size, proof-of-possession ciphersuite. */
    BLS_VERIFY("bls_verify"),
    /** BLS fast aggregate verification: one message, every key. */
    BLS_AGGREGATE_VERIFY("bls_aggregate_verify"),
    /** Poseidon over BN254 of 1 to 4 field elements. */
    POSEIDON("poseidon"),
    /** A Poseidon Merkle proof. */
    PMT_VERIFY("pmt_verify"),
    /** An SP1 Groth16 proof. */
    GROTH16_VERIFY("groth16_verify"),
    /** ECVRF (RFC 9381, Edwards25519 TAI). */
    ECVRF_VERIFY("ecvrf_verify"),
    /** BN254 G1 addition. */
    BN254_ADD("bn254_add"),
    /** BN254 G1 scalar multiplication. */
    BN254_MUL("bn254_mul"),
    /** A BN254 pairing check. */
    BN254_PAIRING("bn254_pairing"),
    /** A one-leaf sigma_verify of a dlog proposition (Ergo's P2PK signature). */
    SCHNORR_VERIFY("schnorr_verify"),
    /** A sigma proof of a proposition, Ergo-compatible. */
    SIGMA_VERIFY("sigma_verify"),
    /** A Merkle inclusion proof. */
    MERKLE_VERIFY("merkle_verify"),
    /** A Merkle consistency proof. */
    MERKLE_CONSISTENCY_VERIFY("merkle_consistency_verify"),
    /** A trie lookup proof. */
    TRIE_VERIFY("trie_verify"),
    /** A trie prefix listing proof. */
    TRIE_PREFIX_VERIFY("trie_prefix_verify"),
    /** A trie range listing proof. */
    TRIE_RANGE_VERIFY("trie_range_verify");

    private final String wire;

    Op(String wire) {
      this.wire = wire;
    }

    /**
     * Its name as the schema writes it: for presentation and the wire, never to branch on.
     *
     * @return the wire name
     */
    @Override
    public String wire() {
      return wire;
    }
  }

  /** The argument counts an operation takes (the schema's {@code jlvm-argument-count}). */
  sealed interface ArgumentCount permits ArgumentCount.Exactly, ArgumentCount.Between, ArgumentCount.AtLeast {
    /**
     * Exactly this many.
     *
     * @param count the count
     */
    record Exactly(long count) implements ArgumentCount {}

    /**
     * From one count to another, both included.
     *
     * @param min the least
     * @param max the most
     */
    record Between(long min, long max) implements ArgumentCount {}

    /**
     * This many or more.
     *
     * @param min the least
     */
    record AtLeast(long min) implements ArgumentCount {}
  }

  /** The form an operation was evaluated in (the schema's {@code jlvm-operation-form}). */
  enum OperationForm {
    /** Over evaluated arguments. */
    STRICT("strict"),
    /** A data lookup over unevaluated arguments. */
    LOOKUP("lookup");

    private final String wire;

    OperationForm(String wire) {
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

  /** An operation the JLVM no longer has (the schema's {@code jlvm-removed-op}). */
  enum RemovedOp {
    /** {@code prove_dlog_verify}: a one-leaf {@code sigma_verify} replaces it. */
    PROVE_DLOG_VERIFY("prove_dlog_verify"),
    /** {@code prove_dhtuple_verify}: a one-leaf {@code sigma_verify} replaces it. */
    PROVE_DHTUPLE_VERIFY("prove_dhtuple_verify"),
    /** {@code mpt_verify}: {@code trie_verify} replaces it. */
    MPT_VERIFY("mpt_verify"),
    /** {@code mpt_prefix_verify}: {@code trie_prefix_verify} replaces it. */
    MPT_PREFIX_VERIFY("mpt_prefix_verify"),
    /** {@code smt_verify}: {@code trie_verify} replaces it. */
    SMT_VERIFY("smt_verify"),
    /** {@code noop}: it did nothing. */
    NOOP("noop");

    private final String wire;

    RemovedOp(String wire) {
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

  /** The call an array literal is headed by (the schema's {@code jlvm-call-name}). */
  sealed interface CallName permits CallName.Operation, CallName.Variable, CallName.Removed {
    /**
     * An operation's name.
     *
     * @param op the operation
     * @param name the name as written
     */
    record Operation(Op op, Preview name) implements CallName {}

    /** The name {@code var}. */
    record Variable() implements CallName {}

    /**
     * A removed operation's name.
     *
     * @param op the operation
     */
    record Removed(RemovedOp op) implements CallName {}
  }

  /** Why a {@code var} path is none (the schema's {@code jlvm-path-refusal}). */
  sealed interface PathRefusal permits PathRefusal.EmptyPathSegment, PathRefusal.EmptyBindingName {
    /**
     * A path with an empty segment.
     *
     * @param path the path
     */
    record EmptyPathSegment(Preview path) implements PathRefusal {}

    /**
     * A path headed by {@code $} with no binding name.
     *
     * @param path the path
     */
    record EmptyBindingName(Preview path) implements PathRefusal {}
  }

  /** Why a program is malformed (the schema's {@code jlvm-malformed-reason}). */
  sealed interface MalformedReason permits MalformedReason.Canonical, MalformedReason.Data, MalformedReason.Render, MalformedReason.Decode, MalformedReason.NotJson, MalformedReason.HexTextSurface, MalformedReason.MissingSubexpression, MalformedReason.ObjectShape, MalformedReason.VarPathShape, MalformedReason.VarArguments, MalformedReason.UnquotedDefault, MalformedReason.VarPath, MalformedReason.UnspellablePath, MalformedReason.NullDefault, MalformedReason.SpreadUnsupported, MalformedReason.SpreadArgumentList, MalformedReason.SpreadKind, MalformedReason.BindingShadow, MalformedReason.ObjectKey, MalformedReason.FormArguments, MalformedReason.BindingName, MalformedReason.BindingShape, MalformedReason.BindingsShape, MalformedReason.DuplicateBinding, MalformedReason.UnboundBinding, MalformedReason.UnsupportedOperation, MalformedReason.ArrayCall, MalformedReason.RemovedOperation, MalformedReason.UnknownOperation {
    /**
     * The program text or a binding is not canonical JSON.
     *
     * @param cause the codec's refusal
     */
    record Canonical(CanonicalError cause) implements MalformedReason {}

    /**
     * The strict JSON parser refused the data's text, or the CBOR decoder its encoding, a depth past the bound too
     * ({@code docs/specs/jlvm.md} section 7, "Inputs and results").
     *
     * @param cause the codec's refusal
     */
    record Data(CanonicalError cause) implements MalformedReason {}

    /**
     * The program has no JSON surface.
     *
     * @param cause the renderer's refusal
     */
    record Render(RenderError cause) implements MalformedReason {}

    /**
     * The canonical form is not a program.
     *
     * @param failure the decoder's refusal, with its whole path
     */
    record Decode(DecodeFailure failure) implements MalformedReason {}

    /** A value that is not JSON. */
    record NotJson() implements MalformedReason {}

    /** Bytes with no hex text surface. */
    record HexTextSurface() implements MalformedReason {}

    /** An evaluator fault: a node with no subexpression where one is needed. Never an input's fault. */
    record MissingSubexpression() implements MalformedReason {}

    /** An {@code object} form that is not one map. */
    record ObjectShape() implements MalformedReason {}

    /** A {@code var} path that is neither text nor a computed expression. */
    record VarPathShape() implements MalformedReason {}

    /** A {@code var} with more than a path and a default. */
    record VarArguments() implements MalformedReason {}

    /** A {@code var} default that is an unquoted expression. */
    record UnquotedDefault() implements MalformedReason {}

    /**
     * A {@code var} path that is none.
     *
     * @param refusal why
     */
    record VarPath(PathRefusal refusal) implements MalformedReason {}

    /**
     * A path the surface cannot spell.
     *
     * @param path the path
     */
    record UnspellablePath(Preview path) implements MalformedReason {}

    /** A {@code var} default of null. */
    record NullDefault() implements MalformedReason {}

    /**
     * A spread into an operation that takes none.
     *
     * @param op the operation
     */
    record SpreadUnsupported(Op op) implements MalformedReason {}

    /**
     * A spread that is not an operation's only argument.
     *
     * @param op the operation
     */
    record SpreadArgumentList(Op op) implements MalformedReason {}

    /**
     * A literal spread that is not an array.
     *
     * @param op the operation
     * @param actual the kind given
     */
    record SpreadKind(Op op, DecodeReason.ValueKind actual) implements MalformedReason {}

    /**
     * A path that a binding shadows.
     *
     * @param path the path
     * @param name the binding
     */
    record BindingShadow(Preview path, Preview name) implements MalformedReason {}

    /**
     * An {@code object} key that is not canonical text.
     *
     * @param cause the codec's refusal
     */
    record ObjectKey(CanonicalError cause) implements MalformedReason {}

    /**
     * A form given the wrong number of arguments.
     *
     * @param op the form
     * @param expected the counts it takes
     * @param actual the count given
     */
    record FormArguments(Op op, ArgumentCount expected, long actual) implements MalformedReason {}

    /**
     * A binding name that is not one.
     *
     * @param name the name
     */
    record BindingName(Preview name) implements MalformedReason {}

    /** A binding that is not {@code [name, expression]}. */
    record BindingShape() implements MalformedReason {}

    /** Bindings that are not an array of bindings. */
    record BindingsShape() implements MalformedReason {}

    /** A name bound twice in one {@code let}. */
    record DuplicateBinding() implements MalformedReason {}

    /**
     * A binding read with no binding of its name.
     *
     * @param name the name
     */
    record UnboundBinding(Preview name) implements MalformedReason {}

    /**
     * An evaluator fault: an operation its form cannot evaluate. Never an input's fault.
     *
     * @param op the operation
     * @param form the form
     */
    record UnsupportedOperation(Op op, OperationForm form) implements MalformedReason {}

    /**
     * An array literal headed by a call's name.
     *
     * @param call the call
     */
    record ArrayCall(CallName call) implements MalformedReason {}

    /**
     * An operation the JLVM no longer has.
     *
     * @param op the operation
     */
    record RemovedOperation(RemovedOp op) implements MalformedReason {}

    /**
     * A map with one key that names no operation.
     *
     * @param name the name
     */
    record UnknownOperation(Preview name) implements MalformedReason {}
  }

  /** The argument, or part of one, an error is about (the schema's {@code jlvm-role}). */
  sealed interface Role permits Role.Argument, Role.Key, Role.Keys, Role.Mode, Role.Entries, Role.Prefix, Role.From, Role.Until, Role.Root, Role.Leaf, Role.Rfc6962Leaf, Role.HeadRoot, Role.Index, Role.Siblings, Role.Depth, Role.Vkey, Role.PublicValues, Role.Proof, Role.PublicKey, Role.Alpha, Role.A, Role.B, Role.Point, Role.Scalar, Role.Sum, Role.Pairing, Role.Input, Role.Sibling, Role.Pair, Role.PairG1, Role.PairG2, Role.Path, Role.Segment, Role.Spread {
    /** An argument. */
    record Argument() implements Role {}

    /** A key. */
    record Key() implements Role {}

    /** Keys. */
    record Keys() implements Role {}

    /** A trie's key mode. */
    record Mode() implements Role {}

    /** Entries. */
    record Entries() implements Role {}

    /** A prefix. */
    record Prefix() implements Role {}

    /** A range's start. */
    record From() implements Role {}

    /** A range's end. */
    record Until() implements Role {}

    /** A root. */
    record Root() implements Role {}

    /** A leaf. */
    record Leaf() implements Role {}

    /** An RFC 6962 leaf. */
    record Rfc6962Leaf() implements Role {}

    /**
     * A tree head's root.
     *
     * @param head which
     */
    record HeadRoot(TreeHead head) implements Role {}

    /** An index. */
    record Index() implements Role {}

    /** Siblings. */
    record Siblings() implements Role {}

    /** A depth. */
    record Depth() implements Role {}

    /** A verifying key. */
    record Vkey() implements Role {}

    /** Public values. */
    record PublicValues() implements Role {}

    /** A proof. */
    record Proof() implements Role {}

    /** A public key. */
    record PublicKey() implements Role {}

    /** A VRF input. */
    record Alpha() implements Role {}

    /** A first point. */
    record A() implements Role {}

    /** A second point. */
    record B() implements Role {}

    /** A point. */
    record Point() implements Role {}

    /** A scalar. */
    record Scalar() implements Role {}

    /** A sum. */
    record Sum() implements Role {}

    /** A pairing. */
    record Pairing() implements Role {}

    /**
     * A public input.
     *
     * @param index its index
     */
    record Input(long index) implements Role {}

    /**
     * A sibling.
     *
     * @param index its index
     */
    record Sibling(long index) implements Role {}

    /**
     * A pairing's pair.
     *
     * @param index its index
     */
    record Pair(long index) implements Role {}

    /**
     * A pair's G1 point.
     *
     * @param index its index
     */
    record PairG1(long index) implements Role {}

    /**
     * A pair's G2 point.
     *
     * @param index its index
     */
    record PairG2(long index) implements Role {}

    /** A computed path. */
    record Path() implements Role {}

    /** A path segment. */
    record Segment() implements Role {}

    /** A spread argument. */
    record Spread() implements Role {}
  }

  /** A tree head an operation reads (the schema's {@code jlvm-tree-head}). */
  enum TreeHead {
    /** The head. */
    HEAD("head"),
    /** The old head. */
    OLD_HEAD("oldHead"),
    /** The new head. */
    NEW_HEAD("newHead");

    private final String wire;

    TreeHead(String wire) {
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

  /** Why a value is of the wrong kind (the schema's {@code jlvm-type-reason}). */
  sealed interface TypeReason permits TypeReason.Expected, TypeReason.Ordering, TypeReason.Length, TypeReason.TextRendering, TypeReason.Membership, TypeReason.ResultText, TypeReason.Entry {
    /**
     * A kind other than those expected.
     *
     * @param expected the kinds expected, in order
     * @param actual the kind given
     * @param role what the value is
     */
    record Expected(java.util.List<DecodeReason.ValueKind> expected, DecodeReason.ValueKind actual, Role role) implements TypeReason {
      /** The kinds as given, copied unmodifiable (null kept as null: a record's constructor never throws). */
      public Expected {
        expected = expected == null ? null : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(expected));
      }
    }

    /**
     * Two values that do not compare.
     *
     * @param left the left kind
     * @param right the right kind
     */
    record Ordering(DecodeReason.ValueKind left, DecodeReason.ValueKind right) implements TypeReason {}

    /**
     * A value with no length.
     *
     * @param actual its kind
     */
    record Length(DecodeReason.ValueKind actual) implements TypeReason {}

    /**
     * A value with no text rendering.
     *
     * @param actual its kind
     */
    record TextRendering(DecodeReason.ValueKind actual) implements TypeReason {}

    /**
     * A needle and haystack that do not compare.
     *
     * @param needle the needle's kind
     * @param haystack the haystack's kind
     */
    record Membership(DecodeReason.ValueKind needle, DecodeReason.ValueKind haystack) implements TypeReason {}

    /**
     * A result whose text is not canonical.
     *
     * @param cause the codec's refusal
     */
    record ResultText(CanonicalError cause) implements TypeReason {}

    /** An entry that is not {@code [key, value]}. */
    record Entry() implements TypeReason {}
  }

  /** Why arithmetic failed (the schema's {@code jlvm-arithmetic-reason}). */
  sealed interface ArithmeticReason permits ArithmeticReason.DivisionByZero, ArithmeticReason.ExponentRange, ArithmeticReason.NonTerminatingDecimal {
    /** A division by zero. */
    record DivisionByZero() implements ArithmeticReason {}

    /**
     * An exponent out of range.
     *
     * @param limit the largest exponent
     */
    record ExponentRange(long limit) implements ArithmeticReason {}

    /**
     * A quotient with no terminating decimal, by its sign and its operands' widths ({@code docs/specs/conformance.md}
     * section 8).
     *
     * @param negative whether it is negative
     * @param numeratorBits the numerator's magnitude's bit length
     * @param denominatorBits the denominator's bit length
     */
    record NonTerminatingDecimal(boolean negative, long numeratorBits, long denominatorBits) implements ArithmeticReason {}
  }

  /** Why a value is outside an operation's domain (the schema's {@code jlvm-domain-reason}). */
  sealed interface DomainReason permits DomainReason.EmptySeparator, DomainReason.InvalidHex, DomainReason.NegativeInteger, DomainReason.PathSegmentWidth, DomainReason.MerkleProfile, DomainReason.TrieModeShape, DomainReason.TrieMode, DomainReason.IntegerWidth, DomainReason.IntegerDoesNotFit, DomainReason.ComputedPath {
    /** An empty separator. */
    record EmptySeparator() implements DomainReason {}

    /** Text that is not hex. */
    record InvalidHex() implements DomainReason {}

    /** A negative integer. */
    record NegativeInteger() implements DomainReason {}

    /** An integer path segment wider than 64 bits. */
    record PathSegmentWidth() implements DomainReason {}

    /** A Merkle profile that is none. */
    record MerkleProfile() implements DomainReason {}

    /** A trie key mode that is not of its shape. */
    record TrieModeShape() implements DomainReason {}

    /**
     * A trie key mode the trie refuses.
     *
     * @param reason the trie's refusal
     */
    record TrieMode(TrieError.KeyReason reason) implements DomainReason {}

    /**
     * An integer width that is none.
     *
     * @param max the widest
     */
    record IntegerWidth(long max) implements DomainReason {}

    /**
     * An integer that does not fit its width.
     *
     * @param width the width
     */
    record IntegerDoesNotFit(long width) implements DomainReason {}

    /**
     * A computed path that is none.
     *
     * @param refusal why
     */
    record ComputedPath(PathRefusal refusal) implements DomainReason {}
  }

  /** Why a cryptographic operation refused its input (the schema's {@code jlvm-crypto-reason}). */
  sealed interface CryptoReason permits CryptoReason.Refused, CryptoReason.Unavailable, CryptoReason.NoRecoveredKey, CryptoReason.ByteWidth, CryptoReason.PairCount, CryptoReason.PairWidth, CryptoReason.TreeSize, CryptoReason.TreeHead {
    /**
     * The library refused the input.
     *
     * @param role the input refused
     * @param cause the library's typed refusal
     */
    record Refused(Role role, CryptoCause cause) implements CryptoReason {}

    /** An evaluator fault: the operation's library is not loaded. Never an input's fault. */
    record Unavailable() implements CryptoReason {}

    /** No key recovers from the signature. */
    record NoRecoveredKey() implements CryptoReason {}

    /**
     * Bytes of the wrong width.
     *
     * @param role the input
     * @param expected its width, in bytes
     * @param actual the width given
     */
    record ByteWidth(Role role, long expected, long actual) implements CryptoReason {}

    /**
     * Too many pairing pairs.
     *
     * @param max the most
     * @param actual the count given
     */
    record PairCount(long max, long actual) implements CryptoReason {}

    /**
     * A pair of the wrong width.
     *
     * @param index the pair
     * @param actual its width, in bytes
     */
    record PairWidth(long index, long actual) implements CryptoReason {}

    /**
     * A tree head whose size is not a size.
     *
     * @param head which head
     */
    record TreeSize(JlvmError.TreeHead head) implements CryptoReason {}

    /**
     * A tree head that is not {@code {root, size}}.
     *
     * @param head which head
     */
    record TreeHead(JlvmError.TreeHead head) implements CryptoReason {}
  }

  /** What built a value (the schema's {@code jlvm-construct}). */
  sealed interface Construct permits Construct.Operation, Construct.ArrayLiteral, Construct.ObjectLiteral {
    /**
     * An operation.
     *
     * @param op the operation
     */
    record Operation(Op op) implements Construct {}

    /** An array literal. */
    record ArrayLiteral() implements Construct {}

    /** An object literal. */
    record ObjectLiteral() implements Construct {}
  }

  /** Which bound of the evaluator was exceeded (the schema's {@code jlvm-limit-reason}). */
  sealed interface LimitReason permits LimitReason.NumberBits, LimitReason.ValueWeight, LimitReason.Canonical, LimitReason.ValueEncoding, LimitReason.DedupElements, LimitReason.NegativeGas, LimitReason.GasRange, LimitReason.SurfaceDepth, LimitReason.ProgramSize, LimitReason.ProgramDepth, LimitReason.CanonicalDepth, LimitReason.CanonicalWeight, LimitReason.ProgramEncoding {
    /**
     * A number wider than an operation takes or gives.
     *
     * @param op the operation
     * @param max the widest, in bits
     */
    record NumberBits(Op op, long max) implements LimitReason {}

    /**
     * A value heavier than the bound.
     *
     * @param construct what built it
     * @param max the bound
     */
    record ValueWeight(Construct construct, long max) implements LimitReason {}

    /**
     * A value with no canonical form.
     *
     * @param construct what built it
     * @param cause the codec's refusal
     */
    record Canonical(Construct construct, CanonicalError cause) implements LimitReason {}

    /**
     * A value whose encoding is longer than the bound.
     *
     * @param op the operation
     * @param max the bound, in bytes
     */
    record ValueEncoding(Op op, long max) implements LimitReason {}

    /**
     * An array past the elements {@code unique} reads, or {@code intersect} reads in each of its arrays.
     *
     * @param op the operation
     * @param max the bound, in elements
     */
    record DedupElements(Op op, long max) implements LimitReason {}

    /** A negative gas limit. */
    record NegativeGas() implements LimitReason {}

    /**
     * A gas limit past the largest, named by its bit length.
     *
     * @param bits its bit length
     * @param max the largest
     */
    record GasRange(long bits, long max) implements LimitReason {}

    /**
     * A program text nested deeper than the bound.
     *
     * @param actual its depth
     * @param max the bound
     */
    record SurfaceDepth(long actual, long max) implements LimitReason {}

    /**
     * A program with more nodes than the bound.
     *
     * @param max the bound
     */
    record ProgramSize(long max) implements LimitReason {}

    /**
     * A program nested deeper than the bound.
     *
     * @param max the bound
     */
    record ProgramDepth(long max) implements LimitReason {}

    /**
     * A canonical form nested deeper than the bound.
     *
     * @param max the bound
     */
    record CanonicalDepth(long max) implements LimitReason {}

    /**
     * A canonical form heavier than the bound.
     *
     * @param max the bound
     */
    record CanonicalWeight(long max) implements LimitReason {}

    /**
     * A program whose encoding is longer than the bound.
     *
     * @param max the bound, in bytes
     */
    record ProgramEncoding(long max) implements LimitReason {}
  }
}
