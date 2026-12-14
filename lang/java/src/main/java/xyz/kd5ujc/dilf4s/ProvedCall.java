package xyz.kd5ujc.dilf4s;

import static xyz.kd5ujc.dilf4s.error.HostType.*;

import java.math.BigInteger;
import java.util.Map;
import java.util.Optional;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.CryptoCause;
import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.error.DecodeFailure;
import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.Groth16Error;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.MerkleError;
import xyz.kd5ujc.dilf4s.error.PoseidonError;
import xyz.kd5ujc.dilf4s.error.PoseidonMerkleError;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.SchemaReason;
import xyz.kd5ujc.dilf4s.error.SigmaError;
import xyz.kd5ujc.dilf4s.error.TrieError;
import xyz.kd5ujc.dilf4s.error.VrfError;
import xyz.kd5ujc.dilf4s.error.ZkError;
import xyz.kd5ujc.dilf4s.internal.Proved;

/**
 * A proved JLVM call ({@code docs/specs/zk-jlvm.md}): the statement the SP1 guest commits for it (section 2), and the
 * check of a proof's public values against the call (section 3). Verifying a proved call is Groth16 verification of the
 * proof under the guest's key ({@link Zk}, or the JLVM's {@code groth16_verify}), then {@link #checkStatement}.
 */
public final class ProvedCall {
  private ProvedCall() {}

  /** {@code dilf4s/zk/jlvm/input/v1}, the tag of the data's digest. */
  public static final String INPUT_TAG = Proved.InputTag();

  /** {@code dilf4s/zk/jlvm/binding/v1}, the tag of each binding's digest. */
  public static final String BINDING_TAG = Proved.BindingTag();

  /** {@code dilf4s/zk/jlvm/bindings/v1}, the tag of the bindings' digest. */
  public static final String BINDINGS_TAG = Proved.BindingsTag();

  /** {@code dilf4s/zk/jlvm/result/v1}, the tag of a result's digest. */
  public static final String RESULT_TAG = Proved.ResultTag();

  /** 2^64 - 1, the largest gas limit the guest reads: a proved call's is from 0 to it. */
  public static final BigInteger MAX_GAS_LIMIT = Proved.MaxGasLimit();

  /**
   * A {@code zk-jlvm-statement}: what the guest commits for a call, as its public values' canonical CBOR.
   *
   * @param language the JLVM language version the call ran under
   * @param schedule the gas schedule version it ran under
   * @param program the program's id
   * @param input the data's digest
   * @param bindings the bindings' digest
   * @param gasLimit the call's gas limit
   * @param gasUsed the gas it used
   * @param outcome its result's digest, or its error's record
   */
  public record Statement(
    BigInteger language,
    BigInteger schedule,
    Hashing.Digest program,
    Hashing.Digest input,
    Hashing.Digest bindings,
    BigInteger gasLimit,
    BigInteger gasUsed,
    Outcome outcome
  ) {}

  /** A {@code zk-jlvm-outcome}: the result's digest, or the error's record. */
  public sealed interface Outcome permits Outcome.Returned, Outcome.Failed {

    /**
     * The call returned a value.
     *
     * @param result the value's digest
     */
    record Returned(Hashing.Digest result) implements Outcome {}

    /**
     * The call failed: its error's kind, the site it names and the family and kind of its crypto cause, never a reason.
     *
     * @param error the error's kind
     * @param op the site, if the error names one
     * @param cause the crypto cause, if it has one
     */
    record Failed(JlvmError.Kind error, Optional<JlvmError.Site> op, Optional<Cause> cause) implements Outcome {}
  }

  /** A {@code zk-jlvm-cause}: a crypto cause's family and kind. */
  public sealed interface Cause permits Cause.Signing, Cause.Sigma, Cause.Zk, Cause.Groth16, Cause.Vrf, Cause.Hash, Cause.Merkle, Cause.Trie, Cause.Poseidon, Cause.PoseidonMerkle {
    /**
     * The family.
     *
     * @return the cause's family
     */
    CryptoCause.Kind family();

    /**
     * A {@code signing} cause.
     *
     * @param kind the {@link CryptoError} kind
     */
    record Signing(CryptoError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.SIGNING;
      }
    }

    /**
     * A {@code sigma} cause.
     *
     * @param kind the {@link SigmaError} kind
     */
    record Sigma(SigmaError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.SIGMA;
      }
    }

    /**
     * A {@code zk} cause.
     *
     * @param kind the {@link ZkError} kind
     */
    record Zk(ZkError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.ZK;
      }
    }

    /**
     * A {@code groth16} cause.
     *
     * @param kind the {@link Groth16Error} kind
     */
    record Groth16(Groth16Error.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.GROTH16;
      }
    }

    /**
     * A {@code vrf} cause.
     *
     * @param kind the {@link VrfError} kind
     */
    record Vrf(VrfError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.VRF;
      }
    }

    /**
     * A {@code hash} cause.
     *
     * @param kind the {@link HashError} kind
     */
    record Hash(HashError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.HASH;
      }
    }

    /**
     * A {@code merkle} cause.
     *
     * @param kind the {@link MerkleError} kind
     */
    record Merkle(MerkleError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.MERKLE;
      }
    }

    /**
     * A {@code trie} cause.
     *
     * @param kind the {@link TrieError} kind
     */
    record Trie(TrieError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.TRIE;
      }
    }

    /**
     * A {@code poseidon} cause.
     *
     * @param kind the {@link PoseidonError} kind
     */
    record Poseidon(PoseidonError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.POSEIDON;
      }
    }

    /**
     * A {@code poseidonMerkle} cause.
     *
     * @param kind the {@link PoseidonMerkleError} kind
     */
    record PoseidonMerkle(PoseidonMerkleError.Kind kind) implements Cause {
      @Override
      public CryptoCause.Kind family() {
        return CryptoCause.Kind.POSEIDON_MERKLE;
      }
    }
  }

  /** Why a binding name, or a decoded statement, has no canonical encoding. */
  public sealed interface Unencodable permits Unencodable.NotCanonical, Unencodable.TooLarge {

    /**
     * It is not a canonical value: a name that is not text.
     *
     * @param cause why
     */
    record NotCanonical(CanonicalError cause) implements Unencodable {}

    /**
     * Its encoding is past the encoder's ceiling.
     *
     * @param cause the ceiling
     */
    record TooLarge(EncodeError.TooLarge cause) implements Unencodable {}
  }

  /** Why a call has no statement: the guest cannot read it. Checked in this order. */
  public sealed interface NoStatement
    permits NoStatement.TypeMismatch,
      NoStatement.GasLimit,
      NoStatement.DuplicateBinding,
      NoStatement.Program,
      NoStatement.Input,
      NoStatement.BindingName,
      NoStatement.BindingValue,
      NoStatement.Result {

    /**
     * A null argument.
     *
     * @param reason its position and type
     */
    record TypeMismatch(SchemaReason.ArgumentType reason) implements NoStatement {}

    /**
     * The gas limit is not a 64-bit unsigned integer, named by its sign and its magnitude's bit length, never its digits.
     *
     * @param negative whether it is negative
     * @param bits the bit length of its magnitude
     */
    record GasLimit(boolean negative, int bits) implements NoStatement {}

    /**
     * The bindings name a binding twice: two keys the map holds as distinct (an {@code IdentityHashMap}'s, say) are the
     * same text. A call names each binding once, and the guest refuses one that does not.
     *
     * @param name the name, previewed: the first found again in the map's own iteration order
     */
    record DuplicateBinding(Preview name) implements NoStatement {}

    /**
     * The program has no canonical encoding, so no id.
     *
     * @param cause why
     */
    record Program(JlvmError cause) implements NoStatement {}

    /**
     * The data's commitment is past the encoder's ceiling.
     *
     * @param cause the ceiling
     */
    record Input(EncodeError.TooLarge cause) implements NoStatement {}

    /**
     * A binding's name has no canonical encoding.
     *
     * @param name the name, previewed
     * @param cause why
     */
    record BindingName(Preview name, Unencodable cause) implements NoStatement {}

    /**
     * A binding's value's commitment is past the encoder's ceiling.
     *
     * @param name the binding's name, previewed
     * @param cause the ceiling
     */
    record BindingValue(Preview name, EncodeError.TooLarge cause) implements NoStatement {}

    /**
     * The result's commitment is past the encoder's ceiling.
     *
     * @param cause the ceiling
     */
    record Result(EncodeError.TooLarge cause) implements NoStatement {}
  }

  /** Why public values are not a statement. */
  public sealed interface Undecodable
    permits Undecodable.TypeMismatch,
      Undecodable.Cbor,
      Undecodable.Statement,
      Undecodable.Encode,
      Undecodable.NotCanonical,
      Undecodable.ErrorRecord {

    /**
     * A null argument.
     *
     * @param reason its position and type
     */
    record TypeMismatch(SchemaReason.ArgumentType reason) implements Undecodable {}

    /**
     * They are not canonical CBOR.
     *
     * @param cause why
     */
    record Cbor(CanonicalError cause) implements Undecodable {}

    /**
     * They are not a {@code zk-jlvm-statement}.
     *
     * @param cause where and why
     */
    record Statement(DecodeFailure cause) implements Undecodable {}

    /**
     * The decoded statement cannot be encoded again.
     *
     * @param cause why
     */
    record Encode(Unencodable cause) implements Undecodable {}

    /** They are not the decoded statement's canonical encoding. */
    record NotCanonical() implements Undecodable {}

    /**
     * Their outcome is no error's record: {@code op} is present exactly for the kinds {@code Type}, {@code Arity},
     * {@code Arithmetic}, {@code Domain} and {@code Crypto}, and {@code cause} for {@code Crypto} alone.
     *
     * @param record the record
     */
    record ErrorRecord(Outcome.Failed record) implements Undecodable {}
  }

  /** A statement's fields, in the schema's order. */
  public enum Field {
    /** {@code language}. */
    LANGUAGE("language"),
    /** {@code schedule}. */
    SCHEDULE("schedule"),
    /** {@code program}. */
    PROGRAM("program"),
    /** {@code input}. */
    INPUT("input"),
    /** {@code bindings}. */
    BINDINGS("bindings"),
    /** {@code gasLimit}. */
    GAS_LIMIT("gasLimit"),
    /** {@code gasUsed}. */
    GAS_USED("gasUsed"),
    /** {@code outcome}. */
    OUTCOME("outcome");

    private final String wire;

    Field(String wire) {
      this.wire = wire;
    }

    /**
     * The field's name as the schema writes it: for presentation and the wire, never to branch on.
     *
     * @return the wire name
     */
    public String wire() {
      return wire;
    }
  }

  /** A field of the public values that differs from the call's: the field, the call's value and the committed one. */
  public sealed interface Mismatch
    permits Mismatch.Language,
      Mismatch.Schedule,
      Mismatch.Program,
      Mismatch.Input,
      Mismatch.Bindings,
      Mismatch.GasLimit,
      Mismatch.GasUsed,
      Mismatch.Outcome {
    /**
     * The field.
     *
     * @return the field that differs
     */
    Field field();

    /**
     * {@code language} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record Language(BigInteger expected, BigInteger committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.LANGUAGE;
      }
    }

    /**
     * {@code schedule} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record Schedule(BigInteger expected, BigInteger committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.SCHEDULE;
      }
    }

    /**
     * {@code program} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record Program(Hashing.Digest expected, Hashing.Digest committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.PROGRAM;
      }
    }

    /**
     * {@code input} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record Input(Hashing.Digest expected, Hashing.Digest committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.INPUT;
      }
    }

    /**
     * {@code bindings} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record Bindings(Hashing.Digest expected, Hashing.Digest committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.BINDINGS;
      }
    }

    /**
     * {@code gasLimit} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record GasLimit(BigInteger expected, BigInteger committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.GAS_LIMIT;
      }
    }

    /**
     * {@code gasUsed} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record GasUsed(BigInteger expected, BigInteger committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.GAS_USED;
      }
    }

    /**
     * {@code outcome} differs.
     *
     * @param expected the call's
     * @param committed the public values'
     */
    record Outcome(ProvedCall.Outcome expected, ProvedCall.Outcome committed) implements Mismatch {
      @Override
      public Field field() {
        return Field.OUTCOME;
      }
    }
  }

  /** Why public values are not a call's statement. */
  public sealed interface Refusal permits Refusal.TypeMismatch, Refusal.PublicValues, Refusal.NoStatement, Refusal.Mismatch {

    /**
     * A null argument.
     *
     * @param reason its position and type
     */
    record TypeMismatch(SchemaReason.ArgumentType reason) implements Refusal {}

    /**
     * They are not a statement.
     *
     * @param cause why
     */
    record PublicValues(Undecodable cause) implements Refusal {}

    /**
     * The call has no statement.
     *
     * @param cause why
     */
    record NoStatement(ProvedCall.NoStatement cause) implements Refusal {}

    /**
     * A field differs.
     *
     * @param mismatch the first, in the check's order
     */
    record Mismatch(ProvedCall.Mismatch mismatch) implements Refusal {}
  }

  private static Hashing.Digest digest(byte[] owned) {
    return Hashing.digestOf(Hashing.Algorithm.SHA_256, owned);
  }

  /**
   * The statement of a call: its program's id, its data's and bindings' digests, its gas limit, and its run's gas used
   * and outcome, under schedule 2. Evaluation runs on {@code backends}. Each argument is checked for null first, in
   * O(1) and in parameter order, then the gas limit's range, then the bindings, read once: each entry for null, then
   * their names for one given twice, before a value is converted or anything is encoded or hashed. Each entry, and its
   * name and value, is taken from the map a single time, so a map whose later reads differ is answered as its first
   * read stands.
   *
   * @param backends the evaluator's backends
   * @param program the program
   * @param data the data
   * @param env the host bindings
   * @param gasLimit the gas limit, from 0 to {@link #MAX_GAS_LIMIT}
   * @return the statement, or why the guest cannot read the call
   */
  public static Result<Statement, NoStatement> statement(
    Backends backends,
    Jlvm.Program program,
    Value data,
    Map<String, ? extends Value> env,
    BigInteger gasLimit
  ) {
    return Args.of(0, BACKENDS, backends).and(1, PROGRAM, program).and(2, VALUE, data).and(3, MAP, env).and(4, INTEGER, gasLimit)
      .then(
        NoStatement.TypeMismatch::new,
        () -> Proved.gasLimit(gasLimit).<Result<Statement, NoStatement>>map(Result::err).orElseGet(
          () -> Proved.statement(backends.jlvm, Jlvm.scala(program), Wrap.scala(data), env, Wrap::scala, gasLimit, ProvedCall::digest)
        )
      );
  }

  /**
   * Public values decoded as a statement: the canonical CBOR of exactly one {@code zk-jlvm-statement}.
   *
   * @param publicValues a proof's public values
   * @return the statement, or why they are not one
   */
  public static Result<Statement, Undecodable> decodeStatement(byte[] publicValues) {
    return Args.of(0, BYTES, publicValues).then(Undecodable.TypeMismatch::new, () -> Proved.decodeStatement(publicValues, ProvedCall::digest));
  }

  /**
   * Checks that a proof's public values are a call's statement, after Groth16 verification has accepted the proof of
   * them under the guest's key. Each argument is checked for null first, in O(1) and in parameter order, then the gas
   * limit's range, then the bindings, read once (each entry, and its name and value, taken a single time): each entry
   * for null, then their names for one given twice; then the public values are decoded;
   * then {@code language},
   * {@code schedule}, {@code gasLimit}, {@code program}, {@code input} and {@code bindings} are compared, before the
   * call runs; then {@code gasUsed} and {@code outcome}. The first that differs is refused.
   *
   * @param backends the evaluator's backends
   * @param program the program
   * @param data the data
   * @param env the host bindings
   * @param gasLimit the gas limit
   * @param publicValues the proof's public values
   * @return the statement, or the first refusal
   */
  public static Result<Statement, Refusal> checkStatement(
    Backends backends,
    Jlvm.Program program,
    Value data,
    Map<String, ? extends Value> env,
    BigInteger gasLimit,
    byte[] publicValues
  ) {
    return Args.of(0, BACKENDS, backends)
      .and(1, PROGRAM, program)
      .and(2, VALUE, data)
      .and(3, MAP, env)
      .and(4, INTEGER, gasLimit)
      .and(5, BYTES, publicValues)
      .then(
        Refusal.TypeMismatch::new,
        () -> Proved.gasLimit(gasLimit).<Result<Statement, Refusal>>map(n -> Result.err(new Refusal.NoStatement(n))).orElseGet(
          () -> Proved.checkStatement(
            backends.jlvm, Jlvm.scala(program), Wrap.scala(data), env, Wrap::scala, gasLimit, publicValues, ProvedCall::digest
          )
        )
      );
  }
}
