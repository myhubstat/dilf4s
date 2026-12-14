package xyz.kd5ujc.dilf4s.internal

import xyz.kd5ujc.accumulators.trie.TrieError
import xyz.kd5ujc.core.canonical.{CanonicalError, DecodeFailure, DecodeReason, Preview, ValueKind}
import xyz.kd5ujc.crypto.sigma.{Secp256k1Group, SigmaError}
import xyz.kd5ujc.dilf4s.error.{
  CanonicalError => JCanonical,
  CryptoCause => JCause,
  DecodeFailure => JDecodeFailure,
  DecodeReason => JDecodeReason,
  JlvmError => JError,
  PathSegment => JPathSegment,
  Preview => JPreview,
  SigmaError => JSigma,
  TrieError => JTrie
}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.jlvm.{CryptoCause, JlvmError, JlvmErrorKind, Op, Site, TreeHead}
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.jlvm.JlvmOp
import xyz.kd5ujc.models.jlvm_errors.{JlvmOperationForm, JlvmRemovedOp, JlvmTreeHead}

import weaver.FunSuite

object JlvmErrorAdapterSuite extends FunSuite {
  private val ab = Preview.of("a..b")
  private val jab = new JPreview("a..b", 4, false)

  test("every native JLVM kind becomes its Java record with the same site and typed reason") {
    val cases: Vector[(JlvmError, JError)] = Vector(
      JlvmError.Malformed(MalformedReason.NotJson) -> new JError.Malformed(new JError.MalformedReason.NotJson()),
      JlvmError.Type(Op.Add, TypeReason.Expected(Vector(ValueKind.Int, ValueKind.Rational), ValueKind.Text, Role.Input(2))) ->
      new JError.Type(
        JError.Op.ADD,
        new JError.TypeReason.Expected(
          java.util.List.of(JDecodeReason.ValueKind.INT, JDecodeReason.ValueKind.RATIONAL),
          JDecodeReason.ValueKind.TEXT,
          new JError.Role.Input(2)
        )
      ),
      JlvmError.Arity(Op.Sub, ArgumentCount.Between(1, 2), 0) ->
      new JError.Arity(JError.Op.SUB, new JError.ArgumentCount.Between(1, 2), 0),
      JlvmError.Arithmetic(Op.Div, ArithmeticReason.NonTerminatingDecimal(true, 3, 5)) ->
      new JError.Arithmetic(JError.Op.DIV, new JError.ArithmeticReason.NonTerminatingDecimal(true, 3, 5)),
      JlvmError.Domain(Site.Var, DomainReason.ComputedPath(PathRefusal.EmptyPathSegment(ab))) ->
      new JError.Domain(new JError.Site.Var(), new JError.DomainReason.ComputedPath(new JError.PathRefusal.EmptyPathSegment(jab))),
      JlvmError.Crypto(Op.MerkleConsistencyVerify, CryptoReason.TreeSize(TreeHead.OldHead)) ->
      new JError.Crypto(JError.Op.MERKLE_CONSISTENCY_VERIFY, new JError.CryptoReason.TreeSize(JError.TreeHead.OLD_HEAD)),
      JlvmError.Limit(LimitReason.GasRange(1L << 60, (1L << 53) - 1)) ->
      new JError.Limit(new JError.LimitReason.GasRange(61, (1L << 53) - 1)),
      JlvmError.OutOfGas(2, 1) -> new JError.OutOfGas(2, 1)
    )
    expect
      .same(JlvmErrorKind.values.toVector, cases.map(_._1.kind))
      .and(expect.same(cases.map(_._2), cases.map(c => Errors.jlvmError(c._1))))
      .and(expect.same(JError.Kind.values.toVector.filterNot(_ == JError.Kind.TYPE_MISMATCH), cases.map(_._2.kind)))
  }

  test("reasons that retain a codec or trie refusal keep it typed, the decode path whole") {
    val path = List.tabulate(20)(i => PathSegment.Index(i.toLong))
    val failure = DecodeFailure(path, DecodeReason.MissingKey(Preview.of("jlvm")))
    expect
      .same(
        new JError.Malformed(
          new JError.MalformedReason.Decode(
            new JDecodeFailure(
              java.util.List.of[JPathSegment](path.map(s => new JPathSegment.Index(s.index))*),
              new JDecodeReason.MissingKey(new JPreview("jlvm", 4, false))
            )
          )
        ),
        Errors.jlvmError(JlvmError.Malformed(MalformedReason.Decode(failure)))
      )
      .and(
        expect.same(
          new JError.Malformed(new JError.MalformedReason.Canonical(new JCanonical.IntegerTooWide(33219))),
          Errors.jlvmError(JlvmError.Malformed(MalformedReason.Canonical(CanonicalError.IntegerTooWide(33219))))
        )
      )
      .and(
        expect.same(
          new JError.Malformed(new JError.MalformedReason.Data(new JCanonical.IntegerTooWide(33219))),
          Errors.jlvmError(JlvmError.Malformed(MalformedReason.Data(CanonicalError.IntegerTooWide(33219))))
        )
      )
      .and(
        expect.same(
          new JError.Domain(JError.Op.TRIE_VERIFY, new JError.DomainReason.TrieMode(new JTrie.KeyReason.FixedWidth(0, 1024))),
          Errors.jlvmError(JlvmError.Domain(Op.TrieVerify, DomainReason.TrieMode(TrieError.KeyReason.FixedWidth(0, 1024))))
        )
      )
      .and(
        expect.same(
          new JError.Malformed(new JError.MalformedReason.ArrayCall(new JError.CallName.Removed(JError.RemovedOp.MPT_VERIFY))),
          Errors.jlvmError(JlvmError.Malformed(MalformedReason.ArrayCall(CallName.Removed(RemovedOp.Mpt))))
        )
      )
  }

  test("a retained Sigma point cause keeps its exact role and typed reason at the Java boundary") {
    val refusal = SigmaError.InvalidPoint(SigmaError.PointRole.H, Secp256k1Group.DecodeError.Width(33, 32))
    val javaRefusal = new JSigma.InvalidPoint(JSigma.PointRole.H, new JSigma.GroupDecodeReason.Width(33, 32))
    val error = JlvmError.Crypto(Op.SigmaVerify, CryptoReason.Refused(CryptoCause.Sigma(refusal), Role.Proof))
    val bound =
      new JError.Crypto(JError.Op.SIGMA_VERIFY, new JError.CryptoReason.Refused(new JError.Role.Proof(), new JCause.Sigma(javaRefusal)))
    expect
      .same(javaRefusal, Errors.sigmaError(refusal))
      .and(expect.same(bound, Errors.jlvmError(error)))
      .and(expect.same(java.util.Optional.of[JCause](new JCause.Sigma(javaRefusal)), bound.cause()))
      .and(
        expect.same(
          java.util.Optional.empty[JCause](),
          new JError.Crypto(JError.Op.SIGMA_VERIFY, new JError.CryptoReason.NoRecoveredKey()).cause()
        )
      )
  }

  test("the binding's closed name sets are the schema's, in its order") {
    expect
      .same(JlvmOp.values.toVector.map(_.wire), JError.Op.values.toVector.map(_.wire))
      .and(expect.same(JlvmOp.values.toVector.map(o => Errors.jlvmOp(o).wire), JlvmOp.values.toVector.map(_.wire)))
      .and(expect.same(JlvmTreeHead.values.toVector.map(_.wire), JError.TreeHead.values.toVector.map(_.wire)))
      .and(expect.same(JlvmRemovedOp.values.toVector.map(_.wire), JError.RemovedOp.values.toVector.map(_.wire)))
      .and(expect.same(JlvmOperationForm.values.toVector.map(_.wire), JError.OperationForm.values.toVector.map(_.wire)))
      .and(expect.same("var", Errors.jlvmSite(Site.Var).wire))
  }
}
