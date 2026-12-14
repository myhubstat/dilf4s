package xyz.kd5ujc.jlvm

import xyz.kd5ujc.accumulators.trie.TrieError
import xyz.kd5ujc.core.canonical.CanonicalWire.given
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalJson, Cbor, DecodeFailure, Preview, ValueKind, WireProjection}
import xyz.kd5ujc.models.{codec_errors => codecViews, jlvm_errors => views, proofs_errors => proofViews}

export xyz.kd5ujc.models.jlvm_errors.{
  JlvmCryptoCauseKind => CryptoCauseKind,
  JlvmErrorKind,
  JlvmOperationForm => OperationForm,
  JlvmTreeHead => TreeHead
}

/** Native failures retain their causes whole; their wire view (jlvm-errors.cddl) is normative in every field. */
enum JlvmError {
  case Malformed(reason: JlvmError.MalformedReason)
  case Type(op: Site, reason: JlvmError.TypeReason)
  case Arity(op: Site, expected: JlvmError.ArgumentCount, actual: Int)
  case Arithmetic(op: Site, reason: JlvmError.ArithmeticReason)
  case Domain(op: Site, reason: JlvmError.DomainReason)
  case Crypto(op: Site, reason: JlvmError.CryptoReason)
  case Limit(reason: JlvmError.LimitReason)
  case OutOfGas(required: Long, available: Long)

  def kind: JlvmErrorKind = this match {
    case Malformed(_)     => JlvmErrorKind.Malformed
    case Type(_, _)       => JlvmErrorKind.Type
    case Arity(_, _, _)   => JlvmErrorKind.Arity
    case Arithmetic(_, _) => JlvmErrorKind.Arithmetic
    case Domain(_, _)     => JlvmErrorKind.Domain
    case Crypto(_, _)     => JlvmErrorKind.Crypto
    case Limit(_)         => JlvmErrorKind.Limit
    case OutOfGas(_, _)   => JlvmErrorKind.OutOfGas
  }

  def site: Option[Site] = this match {
    case Type(op, _)                              => Some(op)
    case Arity(op, _, _)                          => Some(op)
    case Arithmetic(op, _)                        => Some(op)
    case Domain(op, _)                            => Some(op)
    case Crypto(op, _)                            => Some(op)
    case Malformed(_) | Limit(_) | OutOfGas(_, _) => None
  }

  def cause: Option[CryptoCause] = this match {
    case Crypto(_, JlvmError.CryptoReason.Refused(c, _))                                                                         => Some(c)
    case Malformed(_) | Type(_, _) | Arity(_, _, _) | Arithmetic(_, _) | Domain(_, _) | Crypto(_, _) | Limit(_) | OutOfGas(_, _) => None
  }

  def message: String = this match {
    case Malformed(r)                  => r.message
    case Type(_, r)                    => r.message
    case Arity(_, expected, actual)    => s"takes ${expected.message} arguments, got $actual"
    case Arithmetic(_, r)              => r.message
    case Domain(_, r)                  => r.message
    case Crypto(_, r)                  => r.message
    case Limit(r)                      => r.message
    case OutOfGas(required, available) => s"out of gas: $required required, $available available"
  }
}

object JlvmError {
  enum Role {
    case Argument, Key, Keys, Mode, Entries, Prefix, From, Until, Root, Leaf, Rfc6962Leaf
    case HeadRoot(head: TreeHead)
    case Index, Siblings, Depth, Vkey, PublicValues, Proof, PublicKey, Alpha, A, B, Point, Scalar, Sum, Pairing
    case Input(index: Int)
    case Sibling(index: Int)
    case Pair(index: Int)
    case PairG1(index: Int)
    case PairG2(index: Int)
    case Path, Segment, Spread

    def message: String = this match {
      case Input(i)     => s"input[$i]"
      case Sibling(i)   => s"sibling[$i]"
      case Pair(i)      => s"pair[$i]"
      case PairG1(i)    => s"pair[$i].g1"
      case PairG2(i)    => s"pair[$i].g2"
      case HeadRoot(h)  => s"${h.wire}.root"
      case Argument     => "argument"
      case Key          => "key"
      case Keys         => "keys"
      case Mode         => "mode"
      case Entries      => "entries"
      case Prefix       => "prefix"
      case From         => "from"
      case Until        => "until"
      case Root         => "root"
      case Leaf         => "leaf"
      case Rfc6962Leaf  => "an rfc6962 leaf"
      case Index        => "index"
      case Siblings     => "siblings"
      case Depth        => "depth"
      case Vkey         => "vkey"
      case PublicValues => "publicValues"
      case Proof        => "proof"
      case PublicKey    => "pk"
      case Alpha        => "alpha"
      case A            => "a"
      case B            => "b"
      case Point        => "point"
      case Scalar       => "scalar"
      case Sum          => "a + b"
      case Pairing      => "a pair"
      case Path         => "a computed path"
      case Segment      => "a path segment"
      case Spread       => "a spread argument"
    }
  }

  enum Construct {
    case Operation(op: Op)
    case ArrayLiteral, ObjectLiteral
    def message: String = this match {
      case Operation(op) => op.wire
      case ArrayLiteral  => "array"
      case ObjectLiteral => "object"
    }
  }

  enum ArgumentCount {
    case Exactly(count: Int)
    case Between(min: Int, max: Int)
    case AtLeast(min: Int)
    def message: String = this match {
      case Exactly(n)      => n.toString
      case Between(lo, hi) => s"$lo to $hi"
      case AtLeast(lo)     => s"at least $lo"
    }
  }

  enum RemovedOp(val wire: String, val hint: String) {
    case ProveDlog extends RemovedOp("prove_dlog_verify", "use a one-leaf sigma_verify over {\"type\": \"dlog\"} (docs/specs/sigma.md)")
    case ProveDhTuple
        extends RemovedOp("prove_dhtuple_verify", "use a one-leaf sigma_verify over {\"type\": \"dhtuple\"} (docs/specs/sigma.md)")
    case Mpt extends RemovedOp("mpt_verify", "use trie_verify (docs/specs/trie.md)")
    case MptPrefix extends RemovedOp("mpt_prefix_verify", "use trie_prefix_verify (docs/specs/trie.md)")
    case Smt extends RemovedOp("smt_verify", "use trie_verify (docs/specs/trie.md)")
    case Noop extends RemovedOp("noop", "omit it: it does nothing")
  }

  object RemovedOp {
    private val byWire = RemovedOp.values.map(op => op.wire -> op).toMap
    def unapply(text: String): Option[RemovedOp] = byWire.get(text)
  }

  enum CallName {
    case Operation(op: Op, name: Preview)
    case Variable
    case Removed(op: RemovedOp)
    def spelling: String = this match {
      case Operation(_, name) => name.short
      case Variable           => "var"
      case Removed(op)        => op.wire
    }
    def suggestion: String = this match {
      case Removed(op)                => s"\"${op.wire}\" is not an operation: ${op.hint}"
      case Operation(_, _) | Variable => s"write the call as {\"$spelling\": [...]}"
    }
  }

  object CallName {
    def parse(text: String): Option[CallName] = text match {
      case "var"         => Some(CallName.Variable)
      case RemovedOp(op) => Some(CallName.Removed(op))
      case name          => Ops.named(name).map(op => CallName.Operation(op, Preview.of(name)))
    }
  }

  enum MalformedReason {
    case Canonical(cause: CanonicalError)

    /** The data's text or encoding, refused by the strict parser or the decoder (jlvm.md §7, "Inputs and results"). */
    case Data(cause: CanonicalError)
    case Render(cause: CanonicalJson.RenderError)
    case Decode(cause: DecodeFailure)
    case NotJson, HexTextSurface, MissingSubexpression, ObjectShape, VarPathShape, VarArguments, UnquotedDefault
    case VarPath(refusal: PathRefusal)
    case UnspellablePath(path: Preview)
    case NullDefault
    case SpreadUnsupported(op: Op)
    case SpreadArgumentList(op: Op)
    case SpreadKind(op: Op, actual: ValueKind)
    case BindingShadow(path: Preview, name: Preview)
    case ObjectKey(cause: CanonicalError)
    case FormArguments(op: Op, expected: ArgumentCount, actual: Int)
    case BindingName(name: Preview)
    case BindingShape, BindingsShape, DuplicateBinding
    case UnboundBinding(name: Preview)
    case UnsupportedOperation(op: Op, form: OperationForm)
    case ArrayCall(call: CallName)
    case RemovedOperation(op: RemovedOp)
    case UnknownOperation(name: Preview)

    def message: String = this match {
      case Canonical(e)           => e.toString
      case Data(e)                => s"the data: $e"
      case Render(e)              => e.toString
      case Decode(e)              => e.message
      case NotJson                => "not JSON"
      case HexTextSurface         => "a value with 0x-hex text has no JSON surface form"
      case MissingSubexpression   => "a node without its sub-expression"
      case ObjectShape            => "object takes an object: {\"object\": {key: expression, ...}}"
      case VarPathShape           => "a var path is text, an integer, or an expression computing one"
      case VarArguments           => "var takes a path, or [path, default]"
      case UnquotedDefault        => "a var default is a literal value: quote an object or array default with {\"literal\": ...}"
      case VarPath(r)             => r.message
      case UnspellablePath(p)     => s"the var path $p has no text form: use the exact-segment form"
      case NullDefault            => "a var default is never null: the canonical form cannot tell it from no default"
      case SpreadUnsupported(op)  => s"${op.wire} does not spread its argument"
      case SpreadArgumentList(op) => s"a spread ${op.wire} takes one expression, not an argument list"
      case SpreadKind(op, k)      => s"a spread ${op.wire} takes an array, got ${k.label}"
      case BindingShadow(p, n)    => s"$p starts with $n, which let binds: read the binding with a leading '$$'"
      case ObjectKey(e)           => s"an object key is not well-formed text: $e"
      case FormArguments(op, expected, actual) => s"${op.wire} takes ${expected.message} arguments, got $actual"
      case BindingName(n)                      => s"let cannot bind $n: names are non-empty, without '.' or a leading '$$'"
      case BindingShape                        => "a let binding is [name, expression]"
      case BindingsShape                       => "let takes [bindings, body]"
      case DuplicateBinding                    => "let binds a name twice"
      case UnboundBinding(n)                   => s"the binding $n is not bound"
      case UnsupportedOperation(op, form)      => s"${op.wire} has no ${form.wire} form"
      case ArrayCall(call) =>
        s"an array may not start with \"${call.spelling}\", which reads as a call: ${call.suggestion}; quote data with literal"
      case RemovedOperation(op) => s"\"${op.wire}\" is not an operation: ${op.hint}"
      case UnknownOperation(n)  => s"unknown operation $n: write single-key data as {\"object\": {...}} or {\"literal\": {...}}"
    }
  }

  /** Why a `var` path does not parse (jlvm.md section 4.1). */
  enum PathRefusal {
    case EmptyPathSegment(path: Preview)
    case EmptyBindingName(path: Preview)
    def message: String = this match {
      case EmptyPathSegment(p) => s"empty segment in var path $p"
      case EmptyBindingName(p) => s"empty binding name in $p"
    }
  }

  enum TypeReason {
    case Expected(expected: Vector[ValueKind], actual: ValueKind, role: Role = Role.Argument)
    case Ordering(left: ValueKind, right: ValueKind)
    case Length(actual: ValueKind)
    case TextRendering(actual: ValueKind)
    case Membership(needle: ValueKind, haystack: ValueKind)
    case ResultText(cause: CanonicalError)
    case Entry
    def message: String = this match {
      case Expected(ks, actual, role) => s"${role.message}: expected ${ks.map(_.label).mkString(" or ")}, got ${actual.label}"
      case Ordering(a, b)             => s"cannot order ${a.label} and ${b.label}"
      case TextRendering(k)           => s"cannot render ${k.label} as text"
      case Length(k)                  => s"cannot take the length of ${k.label}"
      case Membership(n, h)           => s"cannot look for ${n.label} in ${h.label}"
      case ResultText(e)              => s"the result is not well-formed text: $e"
      case Entry                      => "an entry is [key, value], with a value"
    }
  }

  enum ArithmeticReason {
    case DivisionByZero
    case ExponentRange(limit: Int)

    /** A rational with no finite decimal form, by its sign and its parts' bit lengths (the numerator's magnitude's). */
    case NonTerminatingDecimal(negative: Boolean, numeratorBits: Int, denominatorBits: Int)
    def message: String = this match {
      case DivisionByZero   => "division by zero"
      case ExponentRange(n) => s"the exponent must be an integer in -$n..$n"
      case NonTerminatingDecimal(neg, n, d) =>
        s"a ${if (neg) "negative " else ""}rational of $n/$d bits has no finite decimal form"
    }
  }

  enum DomainReason {
    case EmptySeparator, InvalidHex, NegativeInteger, PathSegmentWidth, MerkleProfile, TrieModeShape
    case IntegerWidth(max: Long)
    case IntegerDoesNotFit(width: Long)
    case ComputedPath(refusal: PathRefusal)
    case TrieMode(reason: TrieError.KeyReason)
    def message: String = this match {
      case EmptySeparator       => "the separator must not be empty"
      case InvalidHex           => "expected 0x followed by an even number of lowercase hex digits"
      case NegativeInteger      => "negative integer"
      case PathSegmentWidth     => "an integer path segment must fit in 64 bits"
      case MerkleProfile        => "the only optional profile is \"rfc6962\""
      case TrieModeShape        => "a mode is {\"fixed\": n} or {\"variable\": max}"
      case IntegerWidth(n)      => s"the width must be in 0..$n"
      case IntegerDoesNotFit(w) => s"the integer does not fit in $w bytes"
      case ComputedPath(r)      => r.message
      case TrieMode(r)          => r.message
    }
  }

  enum CryptoReason {
    case Refused(cause: CryptoCause, role: Role = Role.Argument)
    case Unavailable, NoRecoveredKey
    case ByteWidth(role: Role, expected: Long, actual: Long)
    case PairCount(max: Int, actual: Int)
    case PairWidth(index: Int, actual: Int)
    case TreeSize(head: views.JlvmTreeHead)
    case TreeHead(head: views.JlvmTreeHead)
    def message: String = this match {
      case Refused(e, role)           => s"${role.message}: ${e.message}"
      case Unavailable                => "not available yet"
      case NoRecoveredKey             => "the signature recovers no key (r or s out of range, high s, or r not an x-coordinate)"
      case ByteWidth(role, n, actual) => s"${role.message}: expected $n bytes, got $actual"
      case PairCount(n, actual)       => s"at most $n pairs, got $actual"
      case PairWidth(i, n)            => s"pair[$i]: expected [g1, g2], got $n elements"
      case TreeSize(head)             => s"${head.wire}.size is a tree size"
      case CryptoReason.TreeHead(h)   => s"${h.wire} is a tree head {root, size}"
    }
  }

  enum LimitReason {
    case NumberBits(op: Op, max: Int)
    case ValueWeight(where: Construct, max: Long)
    case Canonical(where: Construct, cause: CanonicalError)
    case ValueEncoding(op: Op, cause: Cbor.TooLarge)
    case DedupElements(op: Op, max: Int)
    case NegativeGas(requested: Long)
    case GasRange(requested: Long, max: Long)
    case SurfaceDepth(actual: Int, max: Int)
    case ProgramSize(max: Long)
    case ProgramDepth(max: Int)
    case CanonicalDepth(max: Long)
    case CanonicalWeight(max: Long)
    case ProgramEncoding(cause: Cbor.TooLarge)
    def message: String = this match {
      case NumberBits(op, n)    => s"${op.wire}: a number exceeds $n bits"
      case ValueWeight(at, n)   => s"${at.message}: the result exceeds weight $n"
      case Canonical(at, e)     => s"${at.message}: $e"
      case ValueEncoding(op, e) => s"${op.wire}: a value's encoding is over ${e.limit} bytes"
      case DedupElements(op, n) => s"${op.wire}: an array has more than $n elements"
      case NegativeGas(_)       => "a gas limit is negative"
      case GasRange(n, _)       => s"a gas limit of ${bitLength(n)} bits is over 2^53 - 1"
      case SurfaceDepth(n, max) => s"the program's JSON surface nests $n deep, deeper than $max"
      case ProgramSize(n)       => s"the program is larger than $n"
      case ProgramDepth(n)      => s"the program nests deeper than $n"
      case CanonicalDepth(n)    => s"the program nests deeper than its canonical form allows ($n levels)"
      case CanonicalWeight(n)   => s"the form weighs more than any program's, $n"
      case ProgramEncoding(e)   => s"the program's encoding is over ${e.limit} bytes"
    }
  }

  // ---- wire views (jlvm-errors.cddl): one exhaustive match per native type, so a native case added here does not
  // compile until it projects.

  /**
   * The whole error as the vectors record it: every reason typed, a Crypto refusal's cause lifted to the error
   * (`CryptoCause`'s view), and OutOfGas by its limit alone (its `required` may be summed only as far as the limit).
   */
  given WireProjection[JlvmError, views.JlvmError] = {
    case Malformed(r)                => views.JlvmError.Malformed(WireProjection[MalformedReason, views.JlvmMalformedReason].wire(r))
    case Type(op, r)                 => views.JlvmError.Type(op, WireProjection[TypeReason, views.JlvmTypeReason].wire(r))
    case Arity(op, expected, actual) => views.JlvmError.Arity(op, count(expected), actual.toLong)
    case Arithmetic(op, r)           => views.JlvmError.Arithmetic(op, WireProjection[ArithmeticReason, views.JlvmArithmeticReason].wire(r))
    case Domain(op, r)               => views.JlvmError.Domain(op, WireProjection[DomainReason, views.JlvmDomainReason].wire(r))
    case e @ Crypto(op, r) =>
      views.JlvmError.Crypto(
        op,
        WireProjection[CryptoReason, views.JlvmCryptoReason].wire(r),
        e.cause.map(WireProjection[CryptoCause, views.JlvmCryptoCause].wire)
      )
    case Limit(r)               => views.JlvmError.Limit(WireProjection[LimitReason, views.JlvmLimitReason].wire(r))
    case OutOfGas(_, available) => views.JlvmError.OutOfGas(available)
  }

  private def kind(k: ValueKind): codecViews.ValueKind = WireProjection[ValueKind, codecViews.ValueKind].wire(k)

  private def canonical(e: CanonicalError): codecViews.CanonicalError = WireProjection[CanonicalError, codecViews.CanonicalError].wire(e)

  given WireProjection[ArgumentCount, views.JlvmArgumentCount] = {
    case ArgumentCount.Exactly(n)      => views.JlvmArgumentCount.Exactly(n.toLong)
    case ArgumentCount.Between(lo, hi) => views.JlvmArgumentCount.Between(lo.toLong, hi.toLong)
    case ArgumentCount.AtLeast(lo)     => views.JlvmArgumentCount.AtLeast(lo.toLong)
  }

  given WireProjection[Role, views.JlvmRole] = {
    case Role.Argument     => views.JlvmRole.Argument
    case Role.Key          => views.JlvmRole.Key
    case Role.Keys         => views.JlvmRole.Keys
    case Role.Mode         => views.JlvmRole.Mode
    case Role.Entries      => views.JlvmRole.Entries
    case Role.Prefix       => views.JlvmRole.Prefix
    case Role.From         => views.JlvmRole.From
    case Role.Until        => views.JlvmRole.Until
    case Role.Root         => views.JlvmRole.Root
    case Role.Leaf         => views.JlvmRole.Leaf
    case Role.Rfc6962Leaf  => views.JlvmRole.Rfc6962Leaf
    case Role.HeadRoot(h)  => views.JlvmRole.HeadRoot(h)
    case Role.Index        => views.JlvmRole.Index
    case Role.Siblings     => views.JlvmRole.Siblings
    case Role.Depth        => views.JlvmRole.Depth
    case Role.Vkey         => views.JlvmRole.Vkey
    case Role.PublicValues => views.JlvmRole.PublicValues
    case Role.Proof        => views.JlvmRole.Proof
    case Role.PublicKey    => views.JlvmRole.PublicKey
    case Role.Alpha        => views.JlvmRole.Alpha
    case Role.A            => views.JlvmRole.A
    case Role.B            => views.JlvmRole.B
    case Role.Point        => views.JlvmRole.Point
    case Role.Scalar       => views.JlvmRole.Scalar
    case Role.Sum          => views.JlvmRole.Sum
    case Role.Pairing      => views.JlvmRole.Pairing
    case Role.Input(i)     => views.JlvmRole.Input(i.toLong)
    case Role.Sibling(i)   => views.JlvmRole.Sibling(i.toLong)
    case Role.Pair(i)      => views.JlvmRole.Pair(i.toLong)
    case Role.PairG1(i)    => views.JlvmRole.PairG1(i.toLong)
    case Role.PairG2(i)    => views.JlvmRole.PairG2(i.toLong)
    case Role.Path         => views.JlvmRole.Path
    case Role.Segment      => views.JlvmRole.Segment
    case Role.Spread       => views.JlvmRole.Spread
  }

  private def role(r: Role): views.JlvmRole = WireProjection[Role, views.JlvmRole].wire(r)

  private def count(c: ArgumentCount): views.JlvmArgumentCount = WireProjection[ArgumentCount, views.JlvmArgumentCount].wire(c)

  given WireProjection[Construct, views.JlvmConstruct] = {
    case Construct.Operation(op) => views.JlvmConstruct.Operation(op)
    case Construct.ArrayLiteral  => views.JlvmConstruct.ArrayLiteral
    case Construct.ObjectLiteral => views.JlvmConstruct.ObjectLiteral
  }

  private def construct(c: Construct): views.JlvmConstruct = WireProjection[Construct, views.JlvmConstruct].wire(c)

  given WireProjection[RemovedOp, views.JlvmRemovedOp] = {
    case RemovedOp.ProveDlog    => views.JlvmRemovedOp.ProveDlogVerify
    case RemovedOp.ProveDhTuple => views.JlvmRemovedOp.ProveDhtupleVerify
    case RemovedOp.Mpt          => views.JlvmRemovedOp.MptVerify
    case RemovedOp.MptPrefix    => views.JlvmRemovedOp.MptPrefixVerify
    case RemovedOp.Smt          => views.JlvmRemovedOp.SmtVerify
    case RemovedOp.Noop         => views.JlvmRemovedOp.Noop
  }

  private def removed(op: RemovedOp): views.JlvmRemovedOp = WireProjection[RemovedOp, views.JlvmRemovedOp].wire(op)

  given WireProjection[CallName, views.JlvmCallName] = {
    case CallName.Operation(op, name) => views.JlvmCallName.Operation(op, name)
    case CallName.Variable            => views.JlvmCallName.Variable
    case CallName.Removed(op)         => views.JlvmCallName.Removed(removed(op))
  }

  given WireProjection[PathRefusal, views.JlvmPathRefusal] = {
    case PathRefusal.EmptyPathSegment(p) => views.JlvmPathRefusal.EmptyPathSegment(p)
    case PathRefusal.EmptyBindingName(p) => views.JlvmPathRefusal.EmptyBindingName(p)
  }

  private def path(r: PathRefusal): views.JlvmPathRefusal = WireProjection[PathRefusal, views.JlvmPathRefusal].wire(r)

  /** A canonical form's decode failure as the schema holds it: its reason, its path's first steps, its whole depth. */
  private def decoded(f: DecodeFailure): views.JlvmMalformedReason =
    views.JlvmMalformedReason.Decode(
      WireProjection[xyz.kd5ujc.core.canonical.DecodeReason, codecViews.DecodeReason].wire(f.reason),
      f.path.iterator.take(DecodeFailure.MaxWirePath).toVector,
      f.path.size.toLong
    )

  given WireProjection[MalformedReason, views.JlvmMalformedReason] = {
    case MalformedReason.Canonical(e) => views.JlvmMalformedReason.Canonical(canonical(e))
    case MalformedReason.Data(e)      => views.JlvmMalformedReason.Data(canonical(e))
    case MalformedReason.Render(e) =>
      views.JlvmMalformedReason.Render(WireProjection[CanonicalJson.RenderError, codecViews.RenderError].wire(e))
    case MalformedReason.Decode(f)                      => decoded(f)
    case MalformedReason.NotJson                        => views.JlvmMalformedReason.NotJson
    case MalformedReason.HexTextSurface                 => views.JlvmMalformedReason.HexTextSurface
    case MalformedReason.MissingSubexpression           => views.JlvmMalformedReason.MissingSubexpression
    case MalformedReason.ObjectShape                    => views.JlvmMalformedReason.ObjectShape
    case MalformedReason.VarPathShape                   => views.JlvmMalformedReason.VarPathShape
    case MalformedReason.VarArguments                   => views.JlvmMalformedReason.VarArguments
    case MalformedReason.UnquotedDefault                => views.JlvmMalformedReason.UnquotedDefault
    case MalformedReason.VarPath(r)                     => views.JlvmMalformedReason.VarPath(path(r))
    case MalformedReason.UnspellablePath(p)             => views.JlvmMalformedReason.UnspellablePath(p)
    case MalformedReason.NullDefault                    => views.JlvmMalformedReason.NullDefault
    case MalformedReason.SpreadUnsupported(op)          => views.JlvmMalformedReason.SpreadUnsupported(op)
    case MalformedReason.SpreadArgumentList(op)         => views.JlvmMalformedReason.SpreadArgumentList(op)
    case MalformedReason.SpreadKind(op, k)              => views.JlvmMalformedReason.SpreadKind(op, kind(k))
    case MalformedReason.BindingShadow(p, n)            => views.JlvmMalformedReason.BindingShadow(p, n)
    case MalformedReason.ObjectKey(e)                   => views.JlvmMalformedReason.ObjectKey(canonical(e))
    case MalformedReason.FormArguments(op, expected, n) => views.JlvmMalformedReason.FormArguments(op, count(expected), n.toLong)
    case MalformedReason.BindingName(n)                 => views.JlvmMalformedReason.BindingName(n)
    case MalformedReason.BindingShape                   => views.JlvmMalformedReason.BindingShape
    case MalformedReason.BindingsShape                  => views.JlvmMalformedReason.BindingsShape
    case MalformedReason.DuplicateBinding               => views.JlvmMalformedReason.DuplicateBinding
    case MalformedReason.UnboundBinding(n)              => views.JlvmMalformedReason.UnboundBinding(n)
    case MalformedReason.UnsupportedOperation(op, form) => views.JlvmMalformedReason.UnsupportedOperation(op, form)
    case MalformedReason.ArrayCall(call) => views.JlvmMalformedReason.ArrayCall(WireProjection[CallName, views.JlvmCallName].wire(call))
    case MalformedReason.RemovedOperation(op) => views.JlvmMalformedReason.RemovedOperation(removed(op))
    case MalformedReason.UnknownOperation(n)  => views.JlvmMalformedReason.UnknownOperation(n)
  }

  given WireProjection[TypeReason, views.JlvmTypeReason] = {
    case TypeReason.Expected(ks, actual, r) => views.JlvmTypeReason.Expected(ks.map(kind), kind(actual), role(r))
    case TypeReason.Ordering(a, b)          => views.JlvmTypeReason.Ordering(kind(a), kind(b))
    case TypeReason.Length(k)               => views.JlvmTypeReason.Length(kind(k))
    case TypeReason.TextRendering(k)        => views.JlvmTypeReason.TextRendering(kind(k))
    case TypeReason.Membership(n, h)        => views.JlvmTypeReason.Membership(kind(n), kind(h))
    case TypeReason.ResultText(e)           => views.JlvmTypeReason.ResultText(canonical(e))
    case TypeReason.Entry                   => views.JlvmTypeReason.Entry
  }

  given WireProjection[ArithmeticReason, views.JlvmArithmeticReason] = {
    case ArithmeticReason.DivisionByZero   => views.JlvmArithmeticReason.DivisionByZero
    case ArithmeticReason.ExponentRange(n) => views.JlvmArithmeticReason.ExponentRange(n.toLong)
    case ArithmeticReason.NonTerminatingDecimal(neg, n, d) =>
      views.JlvmArithmeticReason.NonTerminatingDecimal(neg, n.toLong, d.toLong)
  }

  given WireProjection[DomainReason, views.JlvmDomainReason] = {
    case DomainReason.EmptySeparator   => views.JlvmDomainReason.EmptySeparator
    case DomainReason.InvalidHex       => views.JlvmDomainReason.InvalidHex
    case DomainReason.NegativeInteger  => views.JlvmDomainReason.NegativeInteger
    case DomainReason.PathSegmentWidth => views.JlvmDomainReason.PathSegmentWidth
    case DomainReason.MerkleProfile    => views.JlvmDomainReason.MerkleProfile
    case DomainReason.TrieModeShape    => views.JlvmDomainReason.TrieModeShape
    case DomainReason.TrieMode(r) => views.JlvmDomainReason.TrieMode(WireProjection[TrieError.KeyReason, proofViews.TrieKeyReason].wire(r))
    case DomainReason.IntegerWidth(n)      => views.JlvmDomainReason.IntegerWidth(n)
    case DomainReason.IntegerDoesNotFit(w) => views.JlvmDomainReason.IntegerDoesNotFit(w)
    case DomainReason.ComputedPath(r)      => views.JlvmDomainReason.ComputedPath(path(r))
  }

  given WireProjection[CryptoReason, views.JlvmCryptoReason] = {
    case CryptoReason.Refused(_, r)            => views.JlvmCryptoReason.Refused(role(r))
    case CryptoReason.Unavailable              => views.JlvmCryptoReason.Unavailable
    case CryptoReason.NoRecoveredKey           => views.JlvmCryptoReason.NoRecoveredKey
    case CryptoReason.ByteWidth(r, n, actual)  => views.JlvmCryptoReason.ByteWidth(role(r), n, actual)
    case CryptoReason.PairCount(max, actual)   => views.JlvmCryptoReason.PairCount(max.toLong, actual.toLong)
    case CryptoReason.PairWidth(index, actual) => views.JlvmCryptoReason.PairWidth(index.toLong, actual.toLong)
    case CryptoReason.TreeSize(head)           => views.JlvmCryptoReason.TreeSize(head)
    case CryptoReason.TreeHead(head)           => views.JlvmCryptoReason.TreeHead(head)
  }

  /** A non-negative number's bit length: how a caller's number is named (conformance.md section 8), never by itself. */
  def bitLength(n: Long): Long = (64 - java.lang.Long.numberOfLeadingZeros(n)).toLong

  /** A caller's gas limit is named by its bit length (conformance.md section 8), never by itself. */
  given WireProjection[LimitReason, views.JlvmLimitReason] = {
    case LimitReason.NumberBits(op, max)       => views.JlvmLimitReason.NumberBits(op, max.toLong)
    case LimitReason.ValueWeight(at, max)      => views.JlvmLimitReason.ValueWeight(construct(at), max)
    case LimitReason.Canonical(at, e)          => views.JlvmLimitReason.Canonical(construct(at), canonical(e))
    case LimitReason.ValueEncoding(op, e)      => views.JlvmLimitReason.ValueEncoding(op, e.limit)
    case LimitReason.DedupElements(op, max)    => views.JlvmLimitReason.DedupElements(op, max.toLong)
    case LimitReason.NegativeGas(_)            => views.JlvmLimitReason.NegativeGas
    case LimitReason.GasRange(requested, max)  => views.JlvmLimitReason.GasRange(bitLength(requested), max)
    case LimitReason.SurfaceDepth(actual, max) => views.JlvmLimitReason.SurfaceDepth(actual.toLong, max.toLong)
    case LimitReason.ProgramSize(max)          => views.JlvmLimitReason.ProgramSize(max)
    case LimitReason.ProgramDepth(max)         => views.JlvmLimitReason.ProgramDepth(max.toLong)
    case LimitReason.CanonicalDepth(max)       => views.JlvmLimitReason.CanonicalDepth(max)
    case LimitReason.CanonicalWeight(max)      => views.JlvmLimitReason.CanonicalWeight(max)
    case LimitReason.ProgramEncoding(e)        => views.JlvmLimitReason.ProgramEncoding(e.limit)
  }
}
