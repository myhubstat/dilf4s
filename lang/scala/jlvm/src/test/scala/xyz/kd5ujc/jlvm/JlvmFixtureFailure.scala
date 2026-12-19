package xyz.kd5ujc.jlvm

import xyz.kd5ujc.core.canonical.{CanonicalError, Cbor, DecodeFailure}
import xyz.kd5ujc.crypto.sigma.SigmaError

/**
 * Hex in a committed fixture, read strictly: an even count of lowercase digits, nothing else (scodec's `fromHex` also
 * reads a lone digit, whitespace, separators and upper case, which a fixture must not hold).
 */
object FixtureHex {
  def digits(t: String): Option[scodec.bits.ByteVector] =
    Option
      .when(t.length % 2 == 0 && t.forall(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))(scodec.bits.ByteVector.fromHex(t))
      .flatten
}

/** zk_jlvm_v5.json's byte fields. */
enum ZkJlvmField {
  case ProgramVKey, PublicValues, ProofBytes
}

/** A test fixture's own shape that the suite cannot use, by what it is. */
enum FixtureShape {

  /** A metakit case's row, by index, naming in `field` something that is not one of its set. */
  case UnknownName(row: Int, field: MetakitField, wire: xyz.kd5ujc.core.canonical.Preview)

  /** zk_jlvm_v5.json's byte field, of a call by index (none for the file's own), that is not hex. */
  case ZkJlvmHex(call: Option[Int], field: ZkJlvmField)

  /**
   * zk_jlvm_v5.json's fixed-width byte field, of a call by index (none for the file's own), that its generated
   * sized-pattern codec refuses (zk-jlvm-vectors.cddl): a text that is not one, or the codec's typed refusal, its length
   * before its digits.
   */
  case ZkJlvmSchema(call: Option[Int], field: ZkJlvmField, refusal: CanonicalError | DecodeFailure)

  /** A call's byte field, by index, that is empty where the tests mutate it. */
  case ZkJlvmEmpty(call: Int, field: ZkJlvmField)

  /** The metakit zk cases are not on the test classpath. */
  case MissingMetakitCases

  /** No metakit zk vector of this operation verifies. */
  case NoValidVector(op: Op)

  /** A metakit call of `op` with other than `expected` arguments. */
  case Arguments(op: Op, expected: Int, actual: Int)

  /** A metakit call's argument, by position, that is not the `0x`-hex text, integer or array its operation takes. */
  case HexArgument(op: Op, index: Int)
  case IntegerArgument(op: Op, index: Int)
  case ArrayArgument(op: Op, index: Int)

  /** A metakit call's argument, by position, that is empty where the fixture needs an element of it. */
  case EmptyArgument(op: Op, index: Int)
}

/**
 * A fixture the tests build that the code under test refuses: the typed refusal is retained as it is, never rendered to
 * text and parsed back. It fails the test that built the fixture.
 */
final case class JlvmFixtureFailure(error: JlvmFixtureFailure.Refusal) extends RuntimeException {
  override def getMessage: String = error.toString
}

object JlvmFixtureFailure {
  type Refusal = JlvmError | CanonicalError | DecodeFailure | Cbor.TooLarge | SigmaError | FixtureShape | ProvedCall.NoStatement |
    ProvedCall.Undecodable

  /** The fixture's value, or the test fails with its typed refusal. */
  def value[E <: Refusal, A](e: Either[E, A]): A = e.left.map(JlvmFixtureFailure(_)).toTry.get
}
