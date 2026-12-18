package xyz.kd5ujc.dilf4s.internal

import xyz.kd5ujc.crypto.keys.{KeyError => SK}
import xyz.kd5ujc.crypto.signing.{CryptoError => SC}
import xyz.kd5ujc.dilf4s.error.{CryptoError => JC, KeyError => JK}

/**
 * The reference's error families as the Java API's: one exhaustive match per family, so a kind added to a schema is
 * a compile error here until the Java family has it. Pure and total.
 */
object Errors {

  def preview(p: xyz.kd5ujc.core.canonical.Preview): xyz.kd5ujc.dilf4s.error.Preview =
    new xyz.kd5ujc.dilf4s.error.Preview(p.head, p.length, p.truncated)

  def jsonSyntaxReason(r: xyz.kd5ujc.models.codec_errors.JsonSyntaxReason): xyz.kd5ujc.dilf4s.error.JsonSyntaxReason =
    r match {
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.ExpectedValue => xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.EXPECTED_VALUE
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.ExpectedMemberName =>
        xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.EXPECTED_MEMBER_NAME
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.ExpectedColon => xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.EXPECTED_COLON
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.ExpectedCommaOrBracket =>
        xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.EXPECTED_COMMA_OR_BRACKET
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.ExpectedCommaOrBrace =>
        xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.EXPECTED_COMMA_OR_BRACE
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.TrailingContent => xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.TRAILING_CONTENT
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.UnterminatedString =>
        xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.UNTERMINATED_STRING
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.ControlCharacter => xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.CONTROL_CHARACTER
      case xyz.kd5ujc.models.codec_errors.JsonSyntaxReason.InvalidEscape    => xyz.kd5ujc.dilf4s.error.JsonSyntaxReason.INVALID_ESCAPE
    }

  def nonCanonicalReason(r: xyz.kd5ujc.models.codec_errors.NonCanonicalReason): xyz.kd5ujc.dilf4s.error.NonCanonicalReason =
    r match {
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.NonShortestArgument =>
        xyz.kd5ujc.dilf4s.error.NonCanonicalReason.NON_SHORTEST_ARGUMENT
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.KeyOrder     => xyz.kd5ujc.dilf4s.error.NonCanonicalReason.KEY_ORDER
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.NullMapValue => xyz.kd5ujc.dilf4s.error.NonCanonicalReason.NULL_MAP_VALUE
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.BignumLeadingZero =>
        xyz.kd5ujc.dilf4s.error.NonCanonicalReason.BIGNUM_LEADING_ZERO
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.BignumInRange   => xyz.kd5ujc.dilf4s.error.NonCanonicalReason.BIGNUM_IN_RANGE
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.BignumNotBytes  => xyz.kd5ujc.dilf4s.error.NonCanonicalReason.BIGNUM_NOT_BYTES
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.RationalNotPair => xyz.kd5ujc.dilf4s.error.NonCanonicalReason.RATIONAL_NOT_PAIR
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.RationalNotInteger =>
        xyz.kd5ujc.dilf4s.error.NonCanonicalReason.RATIONAL_NOT_INTEGER
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.RationalDenominator =>
        xyz.kd5ujc.dilf4s.error.NonCanonicalReason.RATIONAL_DENOMINATOR
      case xyz.kd5ujc.models.codec_errors.NonCanonicalReason.RationalNotReduced =>
        xyz.kd5ujc.dilf4s.error.NonCanonicalReason.RATIONAL_NOT_REDUCED
    }

  def notJson(r: xyz.kd5ujc.models.codec_errors.NotJson): xyz.kd5ujc.dilf4s.error.NotJson =
    r match {
      case xyz.kd5ujc.models.codec_errors.NotJson.Bytes                  => xyz.kd5ujc.dilf4s.error.NotJson.BYTES
      case xyz.kd5ujc.models.codec_errors.NotJson.NonTerminatingRational => xyz.kd5ujc.dilf4s.error.NotJson.NON_TERMINATING_RATIONAL
      case xyz.kd5ujc.models.codec_errors.NotJson.OverLongNumber         => xyz.kd5ujc.dilf4s.error.NotJson.OVER_LONG_NUMBER
    }

  def expansionRefusal(r: xyz.kd5ujc.models.hash_errors.ExpansionRefusal): xyz.kd5ujc.dilf4s.error.ExpansionRefusal =
    r match {
      case xyz.kd5ujc.models.hash_errors.ExpansionRefusal.EmptyDst     => xyz.kd5ujc.dilf4s.error.ExpansionRefusal.EMPTY_DST
      case xyz.kd5ujc.models.hash_errors.ExpansionRefusal.OutputLength => xyz.kd5ujc.dilf4s.error.ExpansionRefusal.OUTPUT_LENGTH
    }

  def pathRefusal(r: xyz.kd5ujc.models.crypto_errors.PathRefusal): xyz.kd5ujc.dilf4s.error.PathRefusal =
    r match {
      case xyz.kd5ujc.models.crypto_errors.PathRefusal.MissingMaster => xyz.kd5ujc.dilf4s.error.PathRefusal.MISSING_MASTER
      case xyz.kd5ujc.models.crypto_errors.PathRefusal.Malformed     => xyz.kd5ujc.dilf4s.error.PathRefusal.MALFORMED
      case xyz.kd5ujc.models.crypto_errors.PathRefusal.LeadingZero   => xyz.kd5ujc.dilf4s.error.PathRefusal.LEADING_ZERO
      case xyz.kd5ujc.models.crypto_errors.PathRefusal.TooManyDigits => xyz.kd5ujc.dilf4s.error.PathRefusal.TOO_MANY_DIGITS
      case xyz.kd5ujc.models.crypto_errors.PathRefusal.OutOfRange    => xyz.kd5ujc.dilf4s.error.PathRefusal.OUT_OF_RANGE
      case xyz.kd5ujc.models.crypto_errors.PathRefusal.TooDeep       => xyz.kd5ujc.dilf4s.error.PathRefusal.TOO_DEEP
    }

  def rootComponent(r: xyz.kd5ujc.models.proofs_errors.VtRootComponent): xyz.kd5ujc.dilf4s.error.RootComponent =
    r match {
      case xyz.kd5ujc.models.proofs_errors.VtRootComponent.Root    => xyz.kd5ujc.dilf4s.error.RootComponent.ROOT
      case xyz.kd5ujc.models.proofs_errors.VtRootComponent.State   => xyz.kd5ujc.dilf4s.error.RootComponent.STATE
      case xyz.kd5ujc.models.proofs_errors.VtRootComponent.History => xyz.kd5ujc.dilf4s.error.RootComponent.HISTORY
      case xyz.kd5ujc.models.proofs_errors.VtRootComponent.Parent  => xyz.kd5ujc.dilf4s.error.RootComponent.PARENT
    }

  def canonicalError(e: xyz.kd5ujc.core.canonical.CanonicalError): xyz.kd5ujc.dilf4s.error.CanonicalError =
    e match {
      case xyz.kd5ujc.core.canonical.CanonicalError.UnpairedSurrogate => new xyz.kd5ujc.dilf4s.error.CanonicalError.UnpairedSurrogate()
      case xyz.kd5ujc.core.canonical.CanonicalError.DuplicateKey(key) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.DuplicateKey(preview(key))
      case xyz.kd5ujc.core.canonical.CanonicalError.RationalTooWide(limit) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.RationalTooWide(limit)
      case xyz.kd5ujc.core.canonical.CanonicalError.IntegerTooWide(limit) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.IntegerTooWide(limit)
      case xyz.kd5ujc.core.canonical.CanonicalError.JsonSyntax(offset, reason) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.JsonSyntax(offset, jsonSyntaxReason(reason))
      case xyz.kd5ujc.core.canonical.CanonicalError.InvalidNumber(length, offset, bound) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.InvalidNumber(
          length.fold(java.util.OptionalLong.empty())(java.util.OptionalLong.of),
          offset.fold(java.util.OptionalLong.empty())(java.util.OptionalLong.of),
          bound.fold(java.util.Optional.empty[xyz.kd5ujc.dilf4s.error.NumberBound]())(x => java.util.Optional.of(numberBound(x)))
        )
      case xyz.kd5ujc.core.canonical.CanonicalError.NotJsonRepresentable(what) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.NotJsonRepresentable(notJson(what))
      case xyz.kd5ujc.core.canonical.CanonicalError.TypeMismatch(reason) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.TypeMismatch(schemaReason(reason))
      case xyz.kd5ujc.core.canonical.CanonicalError.UnexpectedEnd(offset) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.UnexpectedEnd(offset)
      case xyz.kd5ujc.core.canonical.CanonicalError.TrailingBytes(offset) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.TrailingBytes(offset)
      case xyz.kd5ujc.core.canonical.CanonicalError.DepthExceeded(limit) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.DepthExceeded(limit)
      case xyz.kd5ujc.core.canonical.CanonicalError.NonCanonical(offset, reason) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.NonCanonical(offset, nonCanonicalReason(reason))
      case xyz.kd5ujc.core.canonical.CanonicalError.Unsupported(offset, item) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.Unsupported(offset, unsupportedItem(item))
      case xyz.kd5ujc.core.canonical.CanonicalError.InvalidUtf8(offset) =>
        new xyz.kd5ujc.dilf4s.error.CanonicalError.InvalidUtf8(offset)
    }

  def schemaReason(r: xyz.kd5ujc.core.canonical.SchemaReason): xyz.kd5ujc.dilf4s.error.SchemaReason =
    r match {
      case xyz.kd5ujc.core.canonical.SchemaReason.ScaleBound(actual, maximum) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.ScaleBound(actual, maximum)
      case xyz.kd5ujc.core.canonical.SchemaReason.JsonDecoderRefusal(reason, path) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderRefusal(jsonDecoderReason(reason), jsonDecoderPath(path))
      case xyz.kd5ujc.core.canonical.SchemaReason.IntegerRange(negative, bits, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.IntegerRange(negative, bits.toLong, integerBound(lower), integerBound(upper))
      case xyz.kd5ujc.core.canonical.SchemaReason.ByteLength(actual, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.ByteLength(actual, lower, optionalInt(upper))
      case xyz.kd5ujc.core.canonical.SchemaReason.TextLength(actual, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.TextLength(actual, lower, optionalInt(upper))
      case xyz.kd5ujc.core.canonical.SchemaReason.ArrayLength(actual, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.ArrayLength(actual, lower, optionalInt(upper))
      case xyz.kd5ujc.core.canonical.SchemaReason.PatternMismatch(pattern, actual) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.PatternMismatch(profilePattern(pattern), preview(actual))
      case xyz.kd5ujc.core.canonical.SchemaReason.Misuse(misuse) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.Misuse(codecMisuse(misuse))
    }

  private def optionalInt(o: Option[Int]): java.util.OptionalInt = o.fold(java.util.OptionalInt.empty())(java.util.OptionalInt.of)

  def profilePattern(p: xyz.kd5ujc.core.canonical.TextPattern): xyz.kd5ujc.dilf4s.error.ProfilePattern =
    p match {
      case xyz.kd5ujc.core.canonical.TextPattern.Hex      => xyz.kd5ujc.dilf4s.error.ProfilePattern.HEX
      case xyz.kd5ujc.core.canonical.TextPattern.Hex0x    => xyz.kd5ujc.dilf4s.error.ProfilePattern.HEX0X
      case xyz.kd5ujc.core.canonical.TextPattern.Decimal  => xyz.kd5ujc.dilf4s.error.ProfilePattern.DECIMAL
      case xyz.kd5ujc.core.canonical.TextPattern.StateKey => xyz.kd5ujc.dilf4s.error.ProfilePattern.STATE_KEY
    }

  def jsonDecoderReason(r: xyz.kd5ujc.core.canonical.JsonDecoderReason): xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderReason =
    r match {
      case xyz.kd5ujc.core.canonical.JsonDecoderReason.WrongType(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderReason.WrongType(preview(expected), jsonKind(actual))
      case xyz.kd5ujc.core.canonical.JsonDecoderReason.MissingField =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderReason.MissingField()
      case xyz.kd5ujc.core.canonical.JsonDecoderReason.Custom(reason) =>
        new xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderReason.Custom(preview(reason))
    }

  def jsonKind(k: xyz.kd5ujc.core.canonical.JsonKind): xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind =
    k match {
      case xyz.kd5ujc.core.canonical.JsonKind.Null    => xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind.NULL
      case xyz.kd5ujc.core.canonical.JsonKind.Boolean => xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind.BOOLEAN
      case xyz.kd5ujc.core.canonical.JsonKind.Number  => xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind.NUMBER
      case xyz.kd5ujc.core.canonical.JsonKind.String  => xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind.STRING
      case xyz.kd5ujc.core.canonical.JsonKind.Array   => xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind.ARRAY
      case xyz.kd5ujc.core.canonical.JsonKind.Object  => xyz.kd5ujc.dilf4s.error.SchemaReason.JsonKind.OBJECT
    }

  /** A JSON decoder's path: `None` when its history names no path from the root. */
  def jsonDecoderPath(p: Option[xyz.kd5ujc.core.canonical.JsonDecoderPath]): xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderPath =
    p.fold[xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderPath](new xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderPath.Unnamed())(path =>
      new xyz.kd5ujc.dilf4s.error.SchemaReason.JsonDecoderPath.Path(
        java.util.List.of(path.segments.map(jsonPathSegment)*),
        path.depth.toLong
      )
    )

  def jsonPathSegment(s: xyz.kd5ujc.core.canonical.JsonPathSegment): xyz.kd5ujc.dilf4s.error.PathSegment =
    s match {
      case xyz.kd5ujc.core.canonical.JsonPathSegment.Key(name)    => new xyz.kd5ujc.dilf4s.error.PathSegment.Key(preview(name))
      case xyz.kd5ujc.core.canonical.JsonPathSegment.Index(index) => new xyz.kd5ujc.dilf4s.error.PathSegment.Index(index)
    }

  /** A range's end, if it has one. */
  def integerBound(
    b: Option[xyz.kd5ujc.core.canonical.IntegerBound]
  ): java.util.Optional[xyz.kd5ujc.dilf4s.error.SchemaReason.IntegerBound] =
    b.fold(java.util.Optional.empty[xyz.kd5ujc.dilf4s.error.SchemaReason.IntegerBound]())(end =>
      java.util.Optional.of(end match {
        case e: xyz.kd5ujc.core.canonical.IntegerBound.Exact =>
          new xyz.kd5ujc.dilf4s.error.SchemaReason.IntegerBound.Exact(e.value.bigInteger)
        case xyz.kd5ujc.core.canonical.IntegerBound.Wide(negative, bits) =>
          new xyz.kd5ujc.dilf4s.error.SchemaReason.IntegerBound.Wide(negative, bits.toLong)
      })
    )

  def numberBound(e: xyz.kd5ujc.models.codec_errors.NumberBound): xyz.kd5ujc.dilf4s.error.NumberBound =
    e match {
      case xyz.kd5ujc.models.codec_errors.NumberBound.Digits(digits, limit) => new xyz.kd5ujc.dilf4s.error.NumberBound.Digits(digits, limit)
      case xyz.kd5ujc.models.codec_errors.NumberBound.Scale(scale, limit)   => new xyz.kd5ujc.dilf4s.error.NumberBound.Scale(scale, limit)
      case xyz.kd5ujc.models.codec_errors.NumberBound.Exponents(exponents, limit) =>
        new xyz.kd5ujc.dilf4s.error.NumberBound.Exponents(exponents, limit)
    }

  def unsupportedItem(e: xyz.kd5ujc.models.codec_errors.UnsupportedItem): xyz.kd5ujc.dilf4s.error.UnsupportedItem =
    e match {
      case xyz.kd5ujc.models.codec_errors.UnsupportedItem.FloatOrSimple(info) =>
        new xyz.kd5ujc.dilf4s.error.UnsupportedItem.FloatOrSimple(info)
      case xyz.kd5ujc.models.codec_errors.UnsupportedItem.SimpleValue(value) =>
        new xyz.kd5ujc.dilf4s.error.UnsupportedItem.SimpleValue(value)
      case xyz.kd5ujc.models.codec_errors.UnsupportedItem.IndefiniteLength => new xyz.kd5ujc.dilf4s.error.UnsupportedItem.IndefiniteLength()
      case xyz.kd5ujc.models.codec_errors.UnsupportedItem.ReservedInfo(info) =>
        new xyz.kd5ujc.dilf4s.error.UnsupportedItem.ReservedInfo(info)
      case xyz.kd5ujc.models.codec_errors.UnsupportedItem.Tag(tag)   => new xyz.kd5ujc.dilf4s.error.UnsupportedItem.Tag(tag.bigInteger)
      case xyz.kd5ujc.models.codec_errors.UnsupportedItem.NonTextKey => new xyz.kd5ujc.dilf4s.error.UnsupportedItem.NonTextKey()
    }

  def hashError(e: xyz.kd5ujc.models.hash_errors.HashError): xyz.kd5ujc.dilf4s.error.HashError =
    e match {
      case xyz.kd5ujc.models.hash_errors.HashError.InvalidLength(algorithm, expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.HashError.InvalidLength(Hashes.algorithm(algorithm), expected, actual)
      case xyz.kd5ujc.models.hash_errors.HashError.InvalidHex(offset) => new xyz.kd5ujc.dilf4s.error.HashError.InvalidHex(offset)
      case xyz.kd5ujc.models.hash_errors.HashError.InvalidDomainTag(tag) =>
        new xyz.kd5ujc.dilf4s.error.HashError.InvalidDomainTag(preview(tag))
      case xyz.kd5ujc.models.hash_errors.HashError.InvalidExpansion(refusal, algorithm, limit) =>
        new xyz.kd5ujc.dilf4s.error.HashError.InvalidExpansion(expansionRefusal(refusal), Hashes.algorithm(algorithm), limit)
      case xyz.kd5ujc.models.hash_errors.HashError.UnknownAlgorithm(name) =>
        new xyz.kd5ujc.dilf4s.error.HashError.UnknownAlgorithm(preview(name))
    }

  def cryptoError(e: xyz.kd5ujc.crypto.signing.CryptoError): xyz.kd5ujc.dilf4s.error.CryptoError =
    e match {
      case xyz.kd5ujc.crypto.signing.CryptoError.InvalidEncoding(subject, reason) =>
        new xyz.kd5ujc.dilf4s.error.CryptoError.InvalidEncoding(cryptoSubject(subject), encodingReason(reason))
      case xyz.kd5ujc.crypto.signing.CryptoError.InvalidKey(reason) =>
        new xyz.kd5ujc.dilf4s.error.CryptoError.InvalidKey(keyReason(reason))
      case xyz.kd5ujc.crypto.signing.CryptoError.BackendFailure(operation, cause) =>
        new xyz.kd5ujc.dilf4s.error.CryptoError.BackendFailure(cryptoOperation(operation), cause)
    }

  def scheme(s: xyz.kd5ujc.crypto.signing.CryptoError.Scheme): xyz.kd5ujc.dilf4s.error.CryptoError.Scheme =
    s match {
      case SC.Scheme.Ed25519        => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.ED25519
      case SC.Scheme.Ed25519Bip32   => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.ED25519_BIP32
      case SC.Scheme.Secp256k1Ecdsa => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.SECP256K1_ECDSA
      case SC.Scheme.Bip340         => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.BIP340
      case SC.Scheme.TaggedSchnorr  => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.TAGGED_SCHNORR
      case SC.Scheme.P256           => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.P256
      case SC.Scheme.Ristretto255   => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.RISTRETTO255
      case SC.Scheme.Bls            => xyz.kd5ujc.dilf4s.error.CryptoError.Scheme.BLS
    }

  def cryptoSubject(s: xyz.kd5ujc.crypto.signing.CryptoError.Subject): xyz.kd5ujc.dilf4s.error.CryptoError.Subject =
    s match {
      case SC.Subject.SigningKey(sc)            => new JC.Subject.SigningKey(scheme(sc))
      case SC.Subject.VerifyingKey(sc)          => new JC.Subject.VerifyingKey(scheme(sc))
      case SC.Subject.Signature(sc)             => new JC.Subject.Signature(scheme(sc))
      case SC.Subject.Bip340Message             => JC.Subject.Input.BIP340_MESSAGE
      case SC.Subject.Bip340AuxiliaryRandomness => JC.Subject.Input.BIP340_AUXILIARY_RANDOMNESS
      case SC.Subject.NonceRandomness           => JC.Subject.Input.NONCE_RANDOMNESS
      case SC.Subject.RistrettoSeed             => JC.Subject.Input.RISTRETTO_SEED
      case SC.Subject.BlsAggregate              => JC.Subject.Input.BLS_AGGREGATE
      case SC.Subject.HashToCurveDst            => JC.Subject.Input.HASH_TO_CURVE_DST
      case SC.Subject.EcrecoverDigest           => JC.Subject.Input.ECRECOVER_DIGEST
      case SC.Subject.EcrecoverSignature        => JC.Subject.Input.ECRECOVER_SIGNATURE
    }

  private def backendFailure(f: xyz.kd5ujc.crypto.signing.CryptoError.BackendFailure): JC.BackendFailure =
    new JC.BackendFailure(cryptoOperation(f.operation), f.cause)

  def decodeFailure(f: xyz.kd5ujc.crypto.signing.CryptoError.DecodeFailure): xyz.kd5ujc.dilf4s.error.CryptoError.DecodeFailure =
    f match {
      case SC.DecodeFailure.Foreign(cause) => new JC.DecodeFailure.Foreign(cause)
      case SC.DecodeFailure.Backend(cause) => new JC.DecodeFailure.Backend(backendFailure(cause))
      case SC.DecodeFailure.Identity       => new JC.DecodeFailure.Identity()
      case SC.DecodeFailure.ZeroScalar     => new JC.DecodeFailure.ZeroScalar()
    }

  def recoveryError(e: xyz.kd5ujc.crypto.signing.Ecrecover.Error): xyz.kd5ujc.dilf4s.error.CryptoError.RecoveryError =
    e match {
      case xyz.kd5ujc.crypto.signing.Ecrecover.Error.DigestLength(actual)      => new JC.RecoveryError.DigestLength(actual)
      case xyz.kd5ujc.crypto.signing.Ecrecover.Error.SignatureLength(actual)   => new JC.RecoveryError.SignatureLength(actual)
      case xyz.kd5ujc.crypto.signing.Ecrecover.Error.InvalidRecoveryId(actual) => new JC.RecoveryError.InvalidRecoveryId(actual)
      case xyz.kd5ujc.crypto.signing.Ecrecover.Error.InvalidPublicKey(fault) =>
        new JC.RecoveryError.InvalidPublicKey(fault match {
          case xyz.kd5ujc.crypto.signing.Ecrecover.KeyFault.Length(actual)         => new JC.KeyFault.Length(actual)
          case xyz.kd5ujc.crypto.signing.Ecrecover.KeyFault.Prefix(actual, length) => new JC.KeyFault.Prefix(actual, length)
          case xyz.kd5ujc.crypto.signing.Ecrecover.KeyFault.NotOnCurve(cause)      => new JC.KeyFault.NotOnCurve(cause)
        })
    }

  def keyReason(r: xyz.kd5ujc.crypto.signing.CryptoError.KeyReason): xyz.kd5ujc.dilf4s.error.CryptoError.KeyReason =
    r match {
      case SC.KeyReason.ScalarRange(sc)           => new JC.KeyReason.ScalarRange(scheme(sc))
      case SC.KeyReason.InvalidPoint(sc)          => new JC.KeyReason.InvalidPoint(scheme(sc))
      case SC.KeyReason.CompressedPoint(sc)       => new JC.KeyReason.CompressedPoint(scheme(sc))
      case SC.KeyReason.Decode(sc, cause)         => new JC.KeyReason.Decode(scheme(sc), decodeFailure(cause))
      case SC.KeyReason.ScalarDecode(sc, cause)   => new JC.KeyReason.ScalarDecode(scheme(sc), decodeFailure(cause))
      case SC.KeyReason.Ed25519Bip32Scalar        => new JC.KeyReason.Ed25519Bip32Scalar()
      case SC.KeyReason.BlsSubgroup               => new JC.KeyReason.BlsSubgroup()
      case SC.KeyReason.Eip2333SeedLength(actual) => new JC.KeyReason.Eip2333SeedLength(actual)
      case SC.KeyReason.Eip2333Index(actual)      => new JC.KeyReason.Eip2333Index(actual)
      case SC.KeyReason.ZeroNonce                 => new JC.KeyReason.ZeroNonce()
      case SC.KeyReason.Recovery(cause)           => new JC.KeyReason.Recovery(recoveryError(cause))
    }

  def encodingReason(r: xyz.kd5ujc.crypto.signing.CryptoError.EncodingReason): xyz.kd5ujc.dilf4s.error.CryptoError.EncodingReason =
    r match {
      case SC.EncodingReason.Length(expected, actual) => new JC.EncodingReason.Length(expected, actual)
      case SC.EncodingReason.EcdsaScalarRange         => new JC.EncodingReason.EcdsaScalarRange()
      case SC.EncodingReason.HighS                    => new JC.EncodingReason.HighS()
      case SC.EncodingReason.RistrettoLength(actual)  => new JC.EncodingReason.RistrettoLength(actual)
      case SC.EncodingReason.RistrettoElement(cause)  => new JC.EncodingReason.RistrettoElement(decodeFailure(cause))
      case SC.EncodingReason.RistrettoScalar(cause)   => new JC.EncodingReason.RistrettoScalar(decodeFailure(cause))
      case SC.EncodingReason.BlsDecode(cause)         => new JC.EncodingReason.BlsDecode(backendFailure(cause))
      case SC.EncodingReason.OutsideG2                => new JC.EncodingReason.OutsideG2()
      case SC.EncodingReason.EmptyAggregate           => new JC.EncodingReason.EmptyAggregate()
      case SC.EncodingReason.InvalidDst               => new JC.EncodingReason.InvalidDst()
      case SC.EncodingReason.Recovery(cause)          => new JC.EncodingReason.Recovery(recoveryError(cause))
    }

  def cryptoOperation(o: xyz.kd5ujc.crypto.signing.CryptoError.Operation): xyz.kd5ujc.dilf4s.error.CryptoError.Operation =
    o match {
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.SecKeyVerify => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.SEC_KEY_VERIFY
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.PubkeyParse  => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.PUBKEY_PARSE
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.Verify       => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.VERIFY
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.PrivKeyTweakAdd =>
        xyz.kd5ujc.dilf4s.error.CryptoError.Operation.PRIV_KEY_TWEAK_ADD
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.PubKeyTweakAdd => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.PUB_KEY_TWEAK_ADD
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.SignSchnorr    => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.SIGN_SCHNORR
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.VerifySchnorr  => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.VERIFY_SCHNORR
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsSecret      => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_SECRET
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsG1Decode    => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_G1_DECODE
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsG2Decode    => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_G2_DECODE
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsPublicKey   => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_PUBLIC_KEY
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsSign        => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_SIGN
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsVerify      => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_VERIFY
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsAggregate   => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_AGGREGATE
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsPairing     => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_PAIRING
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsHashToCurve => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_HASH_TO_CURVE
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsMaster      => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_MASTER
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.BlsChild       => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.BLS_CHILD
      case xyz.kd5ujc.crypto.signing.CryptoError.Operation.EcdsaSign      => xyz.kd5ujc.dilf4s.error.CryptoError.Operation.ECDSA_SIGN
    }

  def keyError(e: xyz.kd5ujc.crypto.keys.KeyError): xyz.kd5ujc.dilf4s.error.KeyError =
    e match {
      case SK.InvalidEntropy(actual)  => new JK.InvalidEntropy(actual)
      case SK.InvalidMnemonic(reason) => new JK.InvalidMnemonic(mnemonicReason(reason))
      case SK.InvalidWordList(_, reason) =>
        new JK.InvalidWordList(wordListReason(reason), java.util.Optional.empty[xyz.kd5ujc.dilf4s.error.Preview]())
      case SK.InvalidPassphrase(reason) => new JK.InvalidPassphrase(passphraseReason(reason))
      case SK.InvalidDerivation(reason) => new JK.InvalidDerivation(derivationReason(reason))
      case SK.InvalidPath(reason)       => pathError(reason)
    }

  private def mnemonicReason(r: SK.MnemonicReason): JK.MnemonicReason =
    r match {
      case SK.MnemonicReason.UnassignedCodePoint => new JK.MnemonicReason.UnassignedCodePoint()
      case SK.MnemonicReason.WordCount(actual)   => new JK.MnemonicReason.WordCount(actual)
      case SK.MnemonicReason.UnknownWord(word)   => new JK.MnemonicReason.UnknownWord(word)
      case SK.MnemonicReason.Checksum            => new JK.MnemonicReason.Checksum()
    }

  private def wordListReason(r: SK.WordListReason): JK.WordListReason =
    r match {
      case SK.WordListReason.Count(actual)             => new JK.WordListReason.Count(actual)
      case SK.WordListReason.UnassignedCodePoint(word) => new JK.WordListReason.UnassignedCodePoint(word)
      case SK.WordListReason.InvalidWords              => new JK.WordListReason.InvalidWords()
      case SK.WordListReason.MissingResource           => new JK.WordListReason.MissingResource()
    }

  private def passphraseReason(r: SK.PassphraseReason): JK.PassphraseReason =
    r match {
      case SK.PassphraseReason.UnassignedCodePoint => JK.PassphraseReason.UNASSIGNED_CODE_POINT
      case SK.PassphraseReason.LoneSurrogate       => JK.PassphraseReason.LONE_SURROGATE
    }

  private def derivationReason(r: SK.DerivationReason): JK.DerivationReason =
    r match {
      case SK.DerivationReason.IndexOutOfRange(actual)  => new JK.DerivationReason.IndexOutOfRange(actual)
      case SK.DerivationReason.ChainCodeLength(actual)  => new JK.DerivationReason.ChainCodeLength(actual)
      case SK.DerivationReason.SeedLength(actual)       => new JK.DerivationReason.SeedLength(actual)
      case SK.DerivationReason.RootSecretLength(actual) => new JK.DerivationReason.RootSecretLength(actual)
      case SK.DerivationReason.HardenedOnly             => new JK.DerivationReason.HardenedOnly()
      case SK.DerivationReason.TweakOutOfRange          => new JK.DerivationReason.TweakOutOfRange()
      case SK.DerivationReason.PrivateKeyRequired       => new JK.DerivationReason.PrivateKeyRequired()
      case SK.DerivationReason.NonCanonicalPoint        => new JK.DerivationReason.NonCanonicalPoint()
      case SK.DerivationReason.ZeroKey(cause)           => new JK.DerivationReason.ZeroKey(cryptoError(cause))
      case SK.DerivationReason.Crypto(cause)            => new JK.DerivationReason.Crypto(cryptoError(cause))
      case SK.DerivationReason.PointDecode(cause)       => new JK.DerivationReason.PointDecode(cause)
    }

  private def pathError(r: SK.PathReason): JK.InvalidPath = {
    def at(segment: Int) = java.util.OptionalInt.of(segment)
    val none = java.util.OptionalInt.empty()
    r match {
      case SK.PathReason.MissingMaster             => new JK.InvalidPath(pathRefusal(r.refusal), none, none)
      case SK.PathReason.TooDeep                   => new JK.InvalidPath(pathRefusal(r.refusal), none, none)
      case SK.PathReason.Malformed(segment)        => new JK.InvalidPath(pathRefusal(r.refusal), at(segment), none)
      case SK.PathReason.LeadingZero(segment)      => new JK.InvalidPath(pathRefusal(r.refusal), at(segment), none)
      case SK.PathReason.TooManyDigits(segment, n) => new JK.InvalidPath(pathRefusal(r.refusal), at(segment), at(n))
      case SK.PathReason.OutOfRange(segment)       => new JK.InvalidPath(pathRefusal(r.refusal), at(segment), none)
    }
  }

  def vrfError(e: xyz.kd5ujc.crypto.vrf.VrfError): xyz.kd5ujc.dilf4s.error.VrfError =
    e match {
      case xyz.kd5ujc.crypto.vrf.VrfError.Malformed(subject, expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.VrfError.Malformed(vrfSubject(subject), expected, actual)
      case xyz.kd5ujc.crypto.vrf.VrfError.InvalidPublicKey    => new xyz.kd5ujc.dilf4s.error.VrfError.InvalidPublicKey()
      case xyz.kd5ujc.crypto.vrf.VrfError.SmallOrderPublicKey => new xyz.kd5ujc.dilf4s.error.VrfError.SmallOrderPublicKey()
      case xyz.kd5ujc.crypto.vrf.VrfError.InvalidGamma        => new xyz.kd5ujc.dilf4s.error.VrfError.InvalidGamma()
      case xyz.kd5ujc.crypto.vrf.VrfError.NonCanonicalScalar  => new xyz.kd5ujc.dilf4s.error.VrfError.NonCanonicalScalar()
      case xyz.kd5ujc.crypto.vrf.VrfError.ChallengeMismatch   => new xyz.kd5ujc.dilf4s.error.VrfError.ChallengeMismatch()
      case xyz.kd5ujc.crypto.vrf.VrfError.KeyMismatch         => new xyz.kd5ujc.dilf4s.error.VrfError.KeyMismatch()
      case xyz.kd5ujc.crypto.vrf.VrfError.HashToCurveFailed(reason) =>
        new xyz.kd5ujc.dilf4s.error.VrfError.HashToCurveFailed(hashToCurve(reason))
      case xyz.kd5ujc.crypto.vrf.VrfError.ZeroNonce => new xyz.kd5ujc.dilf4s.error.VrfError.ZeroNonce()
    }

  def vrfSubject(s: xyz.kd5ujc.crypto.vrf.VrfError.Subject): xyz.kd5ujc.dilf4s.error.VrfError.Subject =
    s match {
      case xyz.kd5ujc.crypto.vrf.VrfError.Subject.SigningKey(_) => xyz.kd5ujc.dilf4s.error.VrfError.Subject.SIGNING_KEY
      case xyz.kd5ujc.crypto.vrf.VrfError.Subject.PublicKey(_)  => xyz.kd5ujc.dilf4s.error.VrfError.Subject.PUBLIC_KEY
      case xyz.kd5ujc.crypto.vrf.VrfError.Subject.Proof(_)      => xyz.kd5ujc.dilf4s.error.VrfError.Subject.PROOF
      case xyz.kd5ujc.crypto.vrf.VrfError.Subject.Seed          => xyz.kd5ujc.dilf4s.error.VrfError.Subject.SEED
    }

  def hashToCurve(r: xyz.kd5ujc.crypto.vrf.VrfError.HashToCurveReason): xyz.kd5ujc.dilf4s.error.VrfError.HashToCurveReason =
    r match {
      case xyz.kd5ujc.crypto.vrf.VrfError.HashToCurveReason.CountersExhausted =>
        new xyz.kd5ujc.dilf4s.error.VrfError.HashToCurveReason.CountersExhausted()
      case xyz.kd5ujc.crypto.vrf.VrfError.HashToCurveReason.Elligator2NoPoint =>
        new xyz.kd5ujc.dilf4s.error.VrfError.HashToCurveReason.Elligator2NoPoint()
      case xyz.kd5ujc.crypto.vrf.VrfError.HashToCurveReason.PointDecode(cause) =>
        new xyz.kd5ujc.dilf4s.error.VrfError.HashToCurveReason.PointDecode(cause)
    }

  /**
   * A refusal of a KES operation that signs with a leaf: the scheme's own, or the leaf signer's `InvalidKey` (a nonce of
   * zero), kept whole as the Java `CryptoError.InvalidKey` its wire form is.
   */
  def kesRefusal(e: xyz.kd5ujc.crypto.kes.KesRefusal): xyz.kd5ujc.dilf4s.error.KesError =
    e match {
      case k: xyz.kd5ujc.crypto.kes.KesError => kesError(k)
      case l: xyz.kd5ujc.crypto.signing.CryptoError.InvalidKey =>
        new xyz.kd5ujc.dilf4s.error.KesError.LeafRefused(new xyz.kd5ujc.dilf4s.error.CryptoError.InvalidKey(keyReason(l.reason)))
    }

  def kesError(e: xyz.kd5ujc.crypto.kes.KesError): xyz.kd5ujc.dilf4s.error.KesError =
    e match {
      case xyz.kd5ujc.crypto.kes.KesError.Malformed(reason) => new xyz.kd5ujc.dilf4s.error.KesError.Malformed(kesMalformed(reason))
      case xyz.kd5ujc.crypto.kes.KesError.PeriodOutOfRange(period, first, total) =>
        new xyz.kd5ujc.dilf4s.error.KesError.PeriodOutOfRange(period, first, total)
      case xyz.kd5ujc.crypto.kes.KesError.Exhausted(period) => new xyz.kd5ujc.dilf4s.error.KesError.Exhausted(period)
      case xyz.kd5ujc.crypto.kes.KesError.InconsistentKey(reason) =>
        new xyz.kd5ujc.dilf4s.error.KesError.InconsistentKey(kesInconsistency(reason))
    }

  def kesSubject(s: xyz.kd5ujc.crypto.kes.KesError.Subject): xyz.kd5ujc.dilf4s.error.KesError.Subject =
    s match {
      case xyz.kd5ujc.crypto.kes.KesError.Subject.Seed         => xyz.kd5ujc.dilf4s.error.KesError.Subject.SEED
      case xyz.kd5ujc.crypto.kes.KesError.Subject.SigningKey   => xyz.kd5ujc.dilf4s.error.KesError.Subject.SIGNING_KEY
      case xyz.kd5ujc.crypto.kes.KesError.Subject.VerifyingKey => xyz.kd5ujc.dilf4s.error.KesError.Subject.VERIFYING_KEY
      case xyz.kd5ujc.crypto.kes.KesError.Subject.Signature    => xyz.kd5ujc.dilf4s.error.KesError.Subject.SIGNATURE
    }

  def kesMalformed(r: xyz.kd5ujc.crypto.kes.KesError.MalformedReason): xyz.kd5ujc.dilf4s.error.KesError.MalformedReason =
    r match {
      case xyz.kd5ujc.crypto.kes.KesError.MalformedReason.Width(subject, expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.KesError.MalformedReason.Width(kesSubject(subject), expected, actual)
      case xyz.kd5ujc.crypto.kes.KesError.MalformedReason.Depth(actual, max) =>
        new xyz.kd5ujc.dilf4s.error.KesError.MalformedReason.Depth(actual, max)
      case xyz.kd5ujc.crypto.kes.KesError.MalformedReason.Height(actual, max) =>
        new xyz.kd5ujc.dilf4s.error.KesError.MalformedReason.Height(actual, max)
      case xyz.kd5ujc.crypto.kes.KesError.MalformedReason.Heights(superHeight, subHeight, max) =>
        new xyz.kd5ujc.dilf4s.error.KesError.MalformedReason.Heights(superHeight, subHeight, max)
      case xyz.kd5ujc.crypto.kes.KesError.MalformedReason.HashOutput(outputSize, minimum) =>
        new xyz.kd5ujc.dilf4s.error.KesError.MalformedReason.HashOutput(outputSize, minimum)
    }

  def kesTree(t: xyz.kd5ujc.crypto.kes.KesError.TreeRole): xyz.kd5ujc.dilf4s.error.KesError.TreeRole =
    t match {
      case xyz.kd5ujc.crypto.kes.KesError.TreeRole.Sum   => xyz.kd5ujc.dilf4s.error.KesError.TreeRole.SUM
      case xyz.kd5ujc.crypto.kes.KesError.TreeRole.Super => xyz.kd5ujc.dilf4s.error.KesError.TreeRole.SUPER
      case xyz.kd5ujc.crypto.kes.KesError.TreeRole.Sub   => xyz.kd5ujc.dilf4s.error.KesError.TreeRole.SUB
    }

  def kesInconsistency(r: xyz.kd5ujc.crypto.kes.KesError.Inconsistency): xyz.kd5ujc.dilf4s.error.KesError.Inconsistency =
    r match {
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.RightSeed(height) =>
        new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.RightSeed(height)
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.RightSeedState(period, height) =>
        new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.RightSeedState(period, height)
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.ActiveSubtree(height) =>
        new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.ActiveSubtree(height)
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.LeafKey => new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.LeafKey()
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.LeafNotErased(tree) =>
        new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.LeafNotErased(kesTree(tree))
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.ErasedLeaf(tree) =>
        new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.ErasedLeaf(kesTree(tree))
      case xyz.kd5ujc.crypto.kes.KesError.Inconsistency.UncertifiedSubtree =>
        new xyz.kd5ujc.dilf4s.error.KesError.Inconsistency.UncertifiedSubtree()
    }

  def sigmaError(e: xyz.kd5ujc.crypto.sigma.SigmaError): xyz.kd5ujc.dilf4s.error.SigmaError = {
    import scala.jdk.OptionConverters._
    import xyz.kd5ujc.crypto.sigma.{SigmaError => S, Secp256k1Group}
    import xyz.kd5ujc.dilf4s.error.{SigmaError => J}
    def role(r: S.PointRole): J.PointRole = r match {
      case S.PointRole.PublicKey => J.PointRole.PK
      case S.PointRole.G         => J.PointRole.G
      case S.PointRole.H         => J.PointRole.H
      case S.PointRole.U         => J.PointRole.U
      case S.PointRole.V         => J.PointRole.V
    }
    def proposition(k: S.PropositionKind): J.PropositionType = k match {
      case S.PropositionKind.Dlog      => J.PropositionType.DLOG
      case S.PropositionKind.DhTuple   => J.PropositionType.DHTUPLE
      case S.PropositionKind.And       => J.PropositionType.AND
      case S.PropositionKind.Or        => J.PropositionType.OR
      case S.PropositionKind.Threshold => J.PropositionType.THRESHOLD
    }
    def valueKind(k: xyz.kd5ujc.core.canonical.ValueKind): J.ValueKind = k match {
      case xyz.kd5ujc.core.canonical.ValueKind.Null     => J.ValueKind.NULL
      case xyz.kd5ujc.core.canonical.ValueKind.Bool     => J.ValueKind.BOOL
      case xyz.kd5ujc.core.canonical.ValueKind.Int      => J.ValueKind.INT
      case xyz.kd5ujc.core.canonical.ValueKind.Rational => J.ValueKind.RATIONAL
      case xyz.kd5ujc.core.canonical.ValueKind.Text     => J.ValueKind.TEXT
      case xyz.kd5ujc.core.canonical.ValueKind.Bytes    => J.ValueKind.BYTES
      case xyz.kd5ujc.core.canonical.ValueKind.Array    => J.ValueKind.ARRAY
      case xyz.kd5ujc.core.canonical.ValueKind.Map      => J.ValueKind.MAP
    }
    def reason(r: S.PropositionReason): J.PropositionReason = r match {
      case S.PropositionReason.Identity(r)         => new J.PropositionReason.Identity(role(r))
      case S.PropositionReason.Depth(max)          => new J.PropositionReason.Depth(max.toLong)
      case S.PropositionReason.Leaves(max)         => new J.PropositionReason.Leaves(max.toLong)
      case S.PropositionReason.Threshold(k, n)     => new J.PropositionReason.Threshold(k.toLong, n.toLong)
      case S.PropositionReason.EmptyChildren       => new J.PropositionReason.EmptyChildren()
      case S.PropositionReason.Children(max)       => new J.PropositionReason.Children(max.toLong)
      case S.PropositionReason.Weight(max)         => new J.PropositionReason.Weight(max)
      case S.PropositionReason.PointBytes(r, kind) => new J.PropositionReason.PointBytes(role(r), kind.map(valueKind).toJava)
      case S.PropositionReason.ChildrenArray       => new J.PropositionReason.ChildrenArray()
      case S.PropositionReason.ThresholdInteger    => new J.PropositionReason.ThresholdInteger()
      case S.PropositionReason.UnknownType         => new J.PropositionReason.UnknownType()
      case S.PropositionReason.ExpectedObject      => new J.PropositionReason.ExpectedObject()
      case S.PropositionReason.Fields(k, count)    => new J.PropositionReason.Fields(proposition(k), count.toLong)
    }
    def decode(d: Secp256k1Group.DecodeError): J.GroupDecodeReason = d match {
      case Secp256k1Group.DecodeError.Width(expected, actual) => new J.GroupDecodeReason.Width(expected, actual)
      case Secp256k1Group.DecodeError.InvalidPrefix(actual)   => new J.GroupDecodeReason.InvalidPrefix(actual)
      case Secp256k1Group.DecodeError.CoordinateRange         => new J.GroupDecodeReason.CoordinateRange()
      case Secp256k1Group.DecodeError.NotOnCurve(cause)       => new J.GroupDecodeReason.NotOnCurve(cause)
      case Secp256k1Group.DecodeError.ForeignPoint            => new J.GroupDecodeReason.ForeignPoint()
      case Secp256k1Group.DecodeError.NonCanonicalEncoding    => new J.GroupDecodeReason.NonCanonicalEncoding()
    }
    e match {
      case S.InvalidProposition(r)         => new J.InvalidProposition(reason(r))
      case S.InvalidPoint(r, cause)        => new J.InvalidPoint(role(r), decode(cause))
      case S.ProofLength(expected, actual) => new J.ProofLength(expected, actual)
      case S.ResponseOutOfRange            => new J.ResponseOutOfRange()
    }
  }

  private def zkOperation(o: xyz.kd5ujc.crypto.zk.ZkError.Operation): xyz.kd5ujc.dilf4s.error.ZkError.Operation =
    o match {
      case xyz.kd5ujc.crypto.zk.ZkError.Operation.Add     => xyz.kd5ujc.dilf4s.error.ZkError.Operation.ADD
      case xyz.kd5ujc.crypto.zk.ZkError.Operation.Mul     => xyz.kd5ujc.dilf4s.error.ZkError.Operation.MUL
      case xyz.kd5ujc.crypto.zk.ZkError.Operation.Pairing => xyz.kd5ujc.dilf4s.error.ZkError.Operation.PAIRING
    }

  def zkMalformed(r: xyz.kd5ujc.crypto.zk.ZkError.MalformedReason): xyz.kd5ujc.dilf4s.error.ZkError.MalformedReason = {
    import xyz.kd5ujc.crypto.zk.{ZkError => S}
    import xyz.kd5ujc.dilf4s.error.{ZkError => J}
    def encoding(e: S.Encoding): J.Encoding = e match {
      case S.Encoding.G1Point => J.Encoding.G1_POINT
      case S.Encoding.G2Point => J.Encoding.G2_POINT
      case S.Encoding.Scalar  => J.Encoding.SCALAR
    }
    def coordinate(c: S.Coordinate): J.Coordinate = c match {
      case S.Coordinate.G1X     => J.Coordinate.G1_X
      case S.Coordinate.G1Y     => J.Coordinate.G1_Y
      case S.Coordinate.G2XImag => J.Coordinate.G2_X_IMAG
      case S.Coordinate.G2XReal => J.Coordinate.G2_X_REAL
      case S.Coordinate.G2YImag => J.Coordinate.G2_Y_IMAG
      case S.Coordinate.G2YReal => J.Coordinate.G2_Y_REAL
      case S.Coordinate.Fp2Real => J.Coordinate.FP2_REAL
      case S.Coordinate.Fp2Imag => J.Coordinate.FP2_IMAG
    }
    r match {
      case S.MalformedReason.Width(e, expected, actual) => new J.MalformedReason.Width(encoding(e), expected, actual)
      case S.MalformedReason.PairingInputWidth(actual)  => new J.MalformedReason.PairingInputWidth(actual)
      case S.MalformedReason.NonCanonical(c)            => new J.MalformedReason.NonCanonical(coordinate(c))
      case S.MalformedReason.Backend(o, status, width)  => new J.MalformedReason.Backend(zkOperation(o), status, width)
      case S.MalformedReason.BackendFailure(o, width, cause) =>
        new J.MalformedReason.BackendFailure(zkOperation(o), width, cause)
    }
  }

  def zkPoint(r: xyz.kd5ujc.crypto.zk.ZkError.PointReason): xyz.kd5ujc.dilf4s.error.ZkError.PointReason = {
    import xyz.kd5ujc.crypto.zk.{ZkError => S}
    import xyz.kd5ujc.dilf4s.error.{ZkError => J}
    r match {
      case S.PointReason.NotOnCurve(S.Group.G1)    => new J.PointReason.NotOnCurve(J.Group.G1)
      case S.PointReason.NotOnCurve(S.Group.G2)    => new J.PointReason.NotOnCurve(J.Group.G2)
      case S.PointReason.NotInSubgroup             => new J.PointReason.NotInSubgroup()
      case S.PointReason.Backend(o, status, width) => new J.PointReason.Backend(zkOperation(o), status, width)
    }
  }

  def zkError(e: xyz.kd5ujc.crypto.zk.ZkError): xyz.kd5ujc.dilf4s.error.ZkError =
    e match {
      case xyz.kd5ujc.crypto.zk.ZkError.Malformed(reason)    => new xyz.kd5ujc.dilf4s.error.ZkError.Malformed(zkMalformed(reason))
      case xyz.kd5ujc.crypto.zk.ZkError.InvalidPoint(reason) => new xyz.kd5ujc.dilf4s.error.ZkError.InvalidPoint(zkPoint(reason))
    }

  def groth16Error(e: xyz.kd5ujc.crypto.zk.Groth16Error): xyz.kd5ujc.dilf4s.error.Groth16Error = {
    import xyz.kd5ujc.crypto.zk.{Groth16Error => S}
    import xyz.kd5ujc.dilf4s.error.{Groth16Error => J}
    def malformed(r: S.MalformedReason): J.MalformedReason = r match {
      case S.MalformedReason.Width(subject, expected, actual) =>
        val s = subject match {
          case S.Subject.Proof         => J.Subject.PROOF
          case S.Subject.ProgramVKey   => J.Subject.PROGRAM_VKEY
          case S.Subject.Sp1ProofBytes => J.Subject.PROOF_BYTES
        }
        new J.MalformedReason.Width(s, expected, actual)
      case S.MalformedReason.EmptyIc                            => new J.MalformedReason.EmptyIc()
      case S.MalformedReason.NonCanonical(S.ProofCoordinate.AX) => new J.MalformedReason.NonCanonical(J.Coordinate.A_X)
      case S.MalformedReason.NonCanonical(S.ProofCoordinate.AY) => new J.MalformedReason.NonCanonical(J.Coordinate.A_Y)
      case S.MalformedReason.InputCount(expected, actual)       => new J.MalformedReason.InputCount(expected.toLong, actual.toLong)
      case S.MalformedReason.Curve(cause)                       => new J.MalformedReason.Curve(zkMalformed(cause.reason))
    }
    def invalid(r: S.InvalidReason): J.InvalidReason = r match {
      case S.InvalidReason.Identity(point) =>
        val p = point match {
          case S.ProofPoint.A => J.ProofPoint.A
          case S.ProofPoint.B => J.ProofPoint.B
          case S.ProofPoint.C => J.ProofPoint.C
        }
        new J.InvalidReason.Identity(p)
      case S.InvalidReason.InputNotInField(index) => new J.InvalidReason.InputNotInField(index.toLong)
      case S.InvalidReason.Curve(cause)           => new J.InvalidReason.Curve(zkPoint(cause.reason))
    }
    e match {
      case S.Malformed(reason)    => new J.Malformed(malformed(reason))
      case S.InvalidProof(reason) => new J.InvalidProof(invalid(reason))
      case S.PairingCheckFailed   => new J.PairingCheckFailed()
      case S.Rejected(framing) =>
        val f = framing match {
          case S.Framing.Selector => J.Framing.SELECTOR
          case S.Framing.ExitCode => J.Framing.EXIT_CODE
          case S.Framing.VkRoot   => J.Framing.VK_ROOT
        }
        new J.Rejected(f)
    }
  }

  def merkleError(e: xyz.kd5ujc.accumulators.merkle.MerkleError): xyz.kd5ujc.dilf4s.error.MerkleError =
    e match {
      case xyz.kd5ujc.accumulators.merkle.MerkleError.IndexOutOfRange(index, size) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.IndexOutOfRange(index.bigInteger, size.bigInteger)
      case xyz.kd5ujc.accumulators.merkle.MerkleError.InvalidSizes(oldSize, newSize) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.InvalidSizes(oldSize.bigInteger, newSize.bigInteger)
      case xyz.kd5ujc.accumulators.merkle.MerkleError.InvalidProof(reason) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.InvalidProof(merkleProofReason(reason))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.RootMismatch(expected, computed) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.RootMismatch(expected.toHex, computed.toHex)
      case xyz.kd5ujc.accumulators.merkle.MerkleError.Encoding(reason) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.Encoding(merkleEncodingReason(reason))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.TooLarge(limit) => new xyz.kd5ujc.dilf4s.error.MerkleError.TooLarge(limit)
    }

  private def merkleProofForm(f: xyz.kd5ujc.accumulators.merkle.MerkleError.ProofForm): xyz.kd5ujc.dilf4s.error.MerkleError.ProofForm =
    f match {
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofForm.Inclusion   => xyz.kd5ujc.dilf4s.error.MerkleError.ProofForm.INCLUSION
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofForm.Consistency => xyz.kd5ujc.dilf4s.error.MerkleError.ProofForm.CONSISTENCY
    }

  private def merkleProofReason(
    r: xyz.kd5ujc.accumulators.merkle.MerkleError.ProofReason
  ): xyz.kd5ujc.dilf4s.error.MerkleError.ProofReason =
    r match {
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofReason.PathTooShort(proof) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.ProofReason.PathTooShort(merkleProofForm(proof))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofReason.PathTooLong(proof) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.ProofReason.PathTooLong(merkleProofForm(proof))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofReason.EmptyOldTree =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.ProofReason.EmptyOldTree()
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofReason.EqualSizes =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.ProofReason.EqualSizes()
      case xyz.kd5ujc.accumulators.merkle.MerkleError.ProofReason.EmptyPath =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.ProofReason.EmptyPath()
    }

  private def merkleDigestSubject(
    s: xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject
  ): xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject =
    s match {
      case xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject.Path(index) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject.Path(index)
      case xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject.LeafHashes(index) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject.LeafHashes(index)
      case xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject.LeafHash =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject.LeafHash()
      case xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject.Root => new xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject.Root()
      case xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject.OldRoot =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject.OldRoot()
      case xyz.kd5ujc.accumulators.merkle.MerkleError.DigestSubject.NewRoot =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.DigestSubject.NewRoot()
    }

  private def merkleHead(h: xyz.kd5ujc.accumulators.merkle.MerkleHead): xyz.kd5ujc.dilf4s.error.MerkleError.Head =
    h match {
      case xyz.kd5ujc.accumulators.merkle.MerkleHead.Head    => xyz.kd5ujc.dilf4s.error.MerkleError.Head.HEAD
      case xyz.kd5ujc.accumulators.merkle.MerkleHead.OldHead => xyz.kd5ujc.dilf4s.error.MerkleError.Head.OLD_HEAD
      case xyz.kd5ujc.accumulators.merkle.MerkleHead.NewHead => xyz.kd5ujc.dilf4s.error.MerkleError.Head.NEW_HEAD
    }

  private def merkleEncodingReason(
    r: xyz.kd5ujc.accumulators.merkle.MerkleError.EncodingReason
  ): xyz.kd5ujc.dilf4s.error.MerkleError.EncodingReason =
    r match {
      case xyz.kd5ujc.accumulators.merkle.MerkleError.EncodingReason.Canonical(cause) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.EncodingReason.Canonical(canonicalError(cause))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.EncodingReason.Decode(cause) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.EncodingReason.Decode(canonicalDecodeFailure(cause))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.EncodingReason.InvalidDigest(subject, cause) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.EncodingReason.InvalidDigest(merkleDigestSubject(subject), hashError(cause))
      case xyz.kd5ujc.accumulators.merkle.MerkleError.EncodingReason.ProofWeight(limit) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.EncodingReason.ProofWeight(limit)
      case xyz.kd5ujc.accumulators.merkle.MerkleError.EncodingReason.HeadSize(head, negative, bits) =>
        new xyz.kd5ujc.dilf4s.error.MerkleError.EncodingReason.HeadSize(merkleHead(head), negative, bits)
    }

  /** A decoder's refusal: its typed path as the reference holds it, and its typed reason. */
  def canonicalDecodeFailure(f: xyz.kd5ujc.core.canonical.DecodeFailure): xyz.kd5ujc.dilf4s.error.DecodeFailure =
    new xyz.kd5ujc.dilf4s.error.DecodeFailure(java.util.List.of(f.path.map(pathSegment)*), decodeReason(f.reason))

  /** A decode failure's path segment: a map key, previewed, or an array index. */
  def pathSegment(s: xyz.kd5ujc.models.codec_errors.PathSegment): xyz.kd5ujc.dilf4s.error.PathSegment =
    s match {
      case xyz.kd5ujc.models.codec_errors.PathSegment.Key(key)     => new xyz.kd5ujc.dilf4s.error.PathSegment.Key(preview(key))
      case xyz.kd5ujc.models.codec_errors.PathSegment.Index(index) => new xyz.kd5ujc.dilf4s.error.PathSegment.Index(index)
    }

  private def decodeReason(r: xyz.kd5ujc.core.canonical.DecodeReason): xyz.kd5ujc.dilf4s.error.DecodeReason =
    r match {
      case xyz.kd5ujc.core.canonical.DecodeReason.ExpectedType(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.ExpectedType(java.util.List.of(expected.map(valueKind)*), valueKind(actual))
      case xyz.kd5ujc.core.canonical.DecodeReason.IntegerRange(negative, bits, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.IntegerRange(negative, bits, integerBound(lower), integerBound(upper))
      case xyz.kd5ujc.core.canonical.DecodeReason.ByteLength(actual, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.ByteLength(actual, lower, optionalInt(upper))
      case xyz.kd5ujc.core.canonical.DecodeReason.TextLength(actual, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.TextLength(
          actual,
          lower,
          upper.fold(java.util.OptionalInt.empty())(java.util.OptionalInt.of)
        )
      case xyz.kd5ujc.core.canonical.DecodeReason.ArrayLength(actual, lower, upper) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.ArrayLength(
          actual,
          lower,
          upper.fold(java.util.OptionalInt.empty())(java.util.OptionalInt.of)
        )
      case xyz.kd5ujc.core.canonical.DecodeReason.MissingKey(key) => new xyz.kd5ujc.dilf4s.error.DecodeReason.MissingKey(preview(key))
      case xyz.kd5ujc.core.canonical.DecodeReason.UnknownKeys(count, first) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.UnknownKeys(count, preview(first))
      case xyz.kd5ujc.core.canonical.DecodeReason.IntegerLiteral(expected, negative, actualBits) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.IntegerLiteral(expected, negative, actualBits)
      case xyz.kd5ujc.core.canonical.DecodeReason.TextLiteral(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.TextLiteral(preview(expected), preview(actual))
      case xyz.kd5ujc.core.canonical.DecodeReason.PatternMismatch(pattern, actual) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.PatternMismatch(profilePattern(pattern), preview(actual))
      case xyz.kd5ujc.core.canonical.DecodeReason.UnknownTextAlternative(actual) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.UnknownTextAlternative(preview(actual))
      case xyz.kd5ujc.core.canonical.DecodeReason.NoMapAlternative(keys) => new xyz.kd5ujc.dilf4s.error.DecodeReason.NoMapAlternative(keys)
      case xyz.kd5ujc.core.canonical.DecodeReason.UnknownEnumInteger(enumName, negative, actualBits) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.UnknownEnumInteger(preview(enumName), negative, actualBits)
      case xyz.kd5ujc.core.canonical.DecodeReason.InvalidPreview(refusal) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.InvalidPreview(previewRefusal(refusal))
      case xyz.kd5ujc.core.canonical.DecodeReason.Canonical(cause) =>
        new xyz.kd5ujc.dilf4s.error.DecodeReason.Canonical(canonicalError(cause))
      case xyz.kd5ujc.core.canonical.DecodeReason.Misuse(misuse) => new xyz.kd5ujc.dilf4s.error.DecodeReason.Misuse(codecMisuse(misuse))
    }

  private def valueKind(k: xyz.kd5ujc.core.canonical.ValueKind): xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind =
    k match {
      case xyz.kd5ujc.core.canonical.ValueKind.Null     => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.NULL
      case xyz.kd5ujc.core.canonical.ValueKind.Bool     => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.BOOL
      case xyz.kd5ujc.core.canonical.ValueKind.Int      => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.INT
      case xyz.kd5ujc.core.canonical.ValueKind.Rational => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.RATIONAL
      case xyz.kd5ujc.core.canonical.ValueKind.Text     => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.TEXT
      case xyz.kd5ujc.core.canonical.ValueKind.Bytes    => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.BYTES
      case xyz.kd5ujc.core.canonical.ValueKind.Array    => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.ARRAY
      case xyz.kd5ujc.core.canonical.ValueKind.Map      => xyz.kd5ujc.dilf4s.error.DecodeReason.ValueKind.MAP
    }

  private def previewRefusal(r: xyz.kd5ujc.models.codec_errors.PreviewRefusal): xyz.kd5ujc.dilf4s.error.DecodeReason.PreviewRefusal =
    r match {
      case xyz.kd5ujc.models.codec_errors.PreviewRefusal.HeadTooLong => xyz.kd5ujc.dilf4s.error.DecodeReason.PreviewRefusal.HEAD_TOO_LONG
      case xyz.kd5ujc.models.codec_errors.PreviewRefusal.LengthBelowHead =>
        xyz.kd5ujc.dilf4s.error.DecodeReason.PreviewRefusal.LENGTH_BELOW_HEAD
      case xyz.kd5ujc.models.codec_errors.PreviewRefusal.HeadNotFull => xyz.kd5ujc.dilf4s.error.DecodeReason.PreviewRefusal.HEAD_NOT_FULL
    }

  private def codecMisuse(m: xyz.kd5ujc.models.codec_errors.CodecMisuse): xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse =
    m match {
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaFunctions => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_FUNCTIONS
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaIntegerBounds =>
        xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_INTEGER_BOUNDS
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaSizeBounds =>
        xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_SIZE_BOUNDS
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaPattern => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_PATTERN
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaTextLiteral =>
        xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_TEXT_LITERAL
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaIntegerLiteral =>
        xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_INTEGER_LITERAL
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaName      => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_NAME
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaCases     => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_CASES
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaFields    => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_FIELDS
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.SchemaNames     => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.SCHEMA_NAMES
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.RevokedFunction => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.REVOKED_FUNCTION
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.NotAValue       => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.NOT_A_VALUE
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.WeightBudget    => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.WEIGHT_BUDGET
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.NotAResult      => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.NOT_A_RESULT
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.NotACodec       => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.NOT_A_CODEC
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.CircularCodec   => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.CIRCULAR_CODEC
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.NoDecoder       => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.NO_DECODER
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.NoEncoder       => xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.NO_ENCODER
      case xyz.kd5ujc.models.codec_errors.CodecMisuse.EncodedNotAValue =>
        xyz.kd5ujc.dilf4s.error.DecodeReason.CodecMisuse.ENCODED_NOT_A_VALUE
    }

  def poseidonError(e: xyz.kd5ujc.models.proofs_errors.PoseidonError): xyz.kd5ujc.dilf4s.error.PoseidonError =
    e match {
      case xyz.kd5ujc.models.proofs_errors.PoseidonError.InputCount(count, max) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonError.InputCount(count, max)
      case xyz.kd5ujc.models.proofs_errors.PoseidonError.NonCanonical(negative, bits) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonError.NonCanonical(negative, bits)
    }

  def poseidonMerkleError(e: xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError): xyz.kd5ujc.dilf4s.error.PoseidonMerkleError =
    e match {
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.Position(negative, positionBits, depth) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.Position(negative, positionBits, depth)
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.Depth(negative, depthBits) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.Depth(negative, depthBits)
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.OccupiedPosition(positionBits) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.OccupiedPosition(positionBits)
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.Encoding(reason) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.Encoding(poseidonMerkleEncodingReason(reason))
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.DepthMismatch(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.DepthMismatch(expected, actual)
    }

  private def poseidonElementSubject(
    s: xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.ElementSubject
  ): xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.ElementSubject =
    s match {
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.ElementSubject.Sibling(index) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.ElementSubject.Sibling(index)
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.ElementSubject.Leaf =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.ElementSubject.Leaf()
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.ElementSubject.Root =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.ElementSubject.Root()
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.ElementSubject.Entry(index) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.ElementSubject.Entry(index)
    }

  private def poseidonMerkleEncodingReason(
    r: xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.EncodingReason
  ): xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.EncodingReason =
    r match {
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.EncodingReason.Canonical(cause) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.EncodingReason.Canonical(canonicalError(cause))
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.EncodingReason.Decode(cause) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.EncodingReason.Decode(canonicalDecodeFailure(cause))
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.EncodingReason.ProofWeight(limit) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.EncodingReason.ProofWeight(limit)
      case xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.EncodingReason.Element(subject, cause) =>
        new xyz.kd5ujc.dilf4s.error.PoseidonMerkleError.EncodingReason.Element(poseidonElementSubject(subject), poseidonError(cause))
    }

  def trieError(e: xyz.kd5ujc.accumulators.trie.TrieError): xyz.kd5ujc.dilf4s.error.TrieError =
    e match {
      case xyz.kd5ujc.accumulators.trie.TrieError.InvalidKey(reason) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.InvalidKey(trieKeyReason(reason))
      case xyz.kd5ujc.accumulators.trie.TrieError.MissingNode(hash) => new xyz.kd5ujc.dilf4s.error.TrieError.MissingNode(hash.toHex)
      case xyz.kd5ujc.accumulators.trie.TrieError.InvalidNode(reason) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.InvalidNode(trieNodeReason(reason))
      case xyz.kd5ujc.accumulators.trie.TrieError.InvalidProof(reason) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.InvalidProof(trieProofReason(reason))
      case xyz.kd5ujc.accumulators.trie.TrieError.RootMismatch(expected, computed) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.RootMismatch(expected.toHex, computed.toHex)
      case xyz.kd5ujc.accumulators.trie.TrieError.Encoding(reason) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.Encoding(trieEncodingReason(reason))
      case xyz.kd5ujc.accumulators.trie.TrieError.NotCovered(query) => new xyz.kd5ujc.dilf4s.error.TrieError.NotCovered(trieQuery(query))
      case xyz.kd5ujc.accumulators.trie.TrieError.TooLarge(limit)   => new xyz.kd5ujc.dilf4s.error.TrieError.TooLarge(limit)
    }

  private def trieKeyMode(m: xyz.kd5ujc.accumulators.trie.KeyMode): xyz.kd5ujc.dilf4s.error.TrieError.KeyMode =
    m match {
      case f: xyz.kd5ujc.accumulators.trie.KeyMode.Fixed    => new xyz.kd5ujc.dilf4s.error.TrieError.KeyMode.Fixed(f.bytes)
      case v: xyz.kd5ujc.accumulators.trie.KeyMode.Variable => new xyz.kd5ujc.dilf4s.error.TrieError.KeyMode.Variable(v.maxBytes)
    }

  private def trieKeyReason(r: xyz.kd5ujc.accumulators.trie.TrieError.KeyReason): xyz.kd5ujc.dilf4s.error.TrieError.KeyReason =
    r match {
      case xyz.kd5ujc.accumulators.trie.TrieError.KeyReason.FixedLength(bytes, actual) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.KeyReason.FixedLength(bytes, actual)
      case xyz.kd5ujc.accumulators.trie.TrieError.KeyReason.VariableLength(maxBytes, actual) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.KeyReason.VariableLength(maxBytes, actual)
      case xyz.kd5ujc.accumulators.trie.TrieError.KeyReason.FixedWidth(bytes, maximum) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.KeyReason.FixedWidth(bytes, maximum)
      case xyz.kd5ujc.accumulators.trie.TrieError.KeyReason.VariableWidth(maxBytes, maximum) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.KeyReason.VariableWidth(maxBytes, maximum)
      case xyz.kd5ujc.accumulators.trie.TrieError.KeyReason.StoreMode(store, trie) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.KeyReason.StoreMode(trieKeyMode(store), trieKeyMode(trie))
    }

  private def trieNodeReason(r: xyz.kd5ujc.accumulators.trie.TrieError.NodeReason): xyz.kd5ujc.dilf4s.error.TrieError.NodeReason =
    r match {
      case xyz.kd5ujc.accumulators.trie.TrieError.NodeReason.BranchChildren => xyz.kd5ujc.dilf4s.error.TrieError.NodeReason.BRANCH_CHILDREN
    }

  private def trieProofReason(r: xyz.kd5ujc.accumulators.trie.TrieError.ProofReason): xyz.kd5ujc.dilf4s.error.TrieError.ProofReason =
    r match {
      case xyz.kd5ujc.accumulators.trie.TrieError.ProofReason.LeafEnd(bit, mode) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.ProofReason.LeafEnd(bit, trieKeyMode(mode))
      case xyz.kd5ujc.accumulators.trie.TrieError.ProofReason.BranchChildren =>
        new xyz.kd5ujc.dilf4s.error.TrieError.ProofReason.BranchChildren()
      case xyz.kd5ujc.accumulators.trie.TrieError.ProofReason.BranchValue(bit, mode) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.ProofReason.BranchValue(bit, trieKeyMode(mode))
      case xyz.kd5ujc.accumulators.trie.TrieError.ProofReason.BranchDepth(bit, mode) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.ProofReason.BranchDepth(bit, trieKeyMode(mode))
      case xyz.kd5ujc.accumulators.trie.TrieError.ProofReason.IncompleteListing =>
        new xyz.kd5ujc.dilf4s.error.TrieError.ProofReason.IncompleteListing()
    }

  private def trieRecordField(f: xyz.kd5ujc.accumulators.trie.TrieError.RecordField): xyz.kd5ujc.dilf4s.error.TrieError.RecordField =
    f match {
      case xyz.kd5ujc.accumulators.trie.TrieError.RecordField.StubHash    => xyz.kd5ujc.dilf4s.error.TrieError.RecordField.STUB_HASH
      case xyz.kd5ujc.accumulators.trie.TrieError.RecordField.LeafValue   => xyz.kd5ujc.dilf4s.error.TrieError.RecordField.LEAF_VALUE
      case xyz.kd5ujc.accumulators.trie.TrieError.RecordField.BranchValue => xyz.kd5ujc.dilf4s.error.TrieError.RecordField.BRANCH_VALUE
    }

  private def trieDigestSubject(s: xyz.kd5ujc.accumulators.trie.TrieError.DigestSubject): xyz.kd5ujc.dilf4s.error.TrieError.DigestSubject =
    s match {
      case xyz.kd5ujc.accumulators.trie.TrieError.DigestSubject.Root => new xyz.kd5ujc.dilf4s.error.TrieError.DigestSubject.Root()
      case xyz.kd5ujc.accumulators.trie.TrieError.DigestSubject.Record(index, field) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.DigestSubject.Record(index, trieRecordField(field))
      case xyz.kd5ujc.accumulators.trie.TrieError.DigestSubject.ValueHash(index) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.DigestSubject.ValueHash(index)
    }

  private def trieEncodingReason(
    r: xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason
  ): xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason =
    r match {
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.Canonical(cause) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.Canonical(canonicalError(cause))
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.Decode(cause) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.Decode(canonicalDecodeFailure(cause))
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.InvalidDigest(subject, cause) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.InvalidDigest(trieDigestSubject(subject), hashError(cause))
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.ProofWeight(limit) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.ProofWeight(limit)
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.SegmentLength(bits, bytes) =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.SegmentLength(bits, bytes)
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.SegmentPadding =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.SegmentPadding()
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.NullEntryValue =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.NullEntryValue()
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.UnfinishedBranches =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.UnfinishedBranches()
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.TrailingRecords =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.TrailingRecords()
      case xyz.kd5ujc.accumulators.trie.TrieError.EncodingReason.BranchChildren =>
        new xyz.kd5ujc.dilf4s.error.TrieError.EncodingReason.BranchChildren()
    }

  private def trieQuery(q: xyz.kd5ujc.accumulators.trie.TrieError.Query): xyz.kd5ujc.dilf4s.error.TrieError.Query =
    q match {
      case xyz.kd5ujc.accumulators.trie.TrieError.Query.Key    => xyz.kd5ujc.dilf4s.error.TrieError.Query.KEY
      case xyz.kd5ujc.accumulators.trie.TrieError.Query.Prefix => xyz.kd5ujc.dilf4s.error.TrieError.Query.PREFIX
      case xyz.kd5ujc.accumulators.trie.TrieError.Query.Range  => xyz.kd5ujc.dilf4s.error.TrieError.Query.RANGE
    }

  def stateKeyError(e: xyz.kd5ujc.models.codec_errors.StateKeyError): xyz.kd5ujc.dilf4s.error.StateKeyError =
    e match {
      case xyz.kd5ujc.models.codec_errors.StateKeyError.Empty          => new xyz.kd5ujc.dilf4s.error.StateKeyError.Empty()
      case xyz.kd5ujc.models.codec_errors.StateKeyError.TooLong(limit) => new xyz.kd5ujc.dilf4s.error.StateKeyError.TooLong(limit)
      case xyz.kd5ujc.models.codec_errors.StateKeyError.NotUtf8        => new xyz.kd5ujc.dilf4s.error.StateKeyError.NotUtf8()
      case xyz.kd5ujc.models.codec_errors.StateKeyError.TooManySegments(key, limit) =>
        new xyz.kd5ujc.dilf4s.error.StateKeyError.TooManySegments(preview(key), limit)
      case xyz.kd5ujc.models.codec_errors.StateKeyError.InvalidSegment(key, segment) =>
        new xyz.kd5ujc.dilf4s.error.StateKeyError.InvalidSegment(preview(key), segment)
      case xyz.kd5ujc.models.codec_errors.StateKeyError.SegmentTooLong(key, segment, limit) =>
        new xyz.kd5ujc.dilf4s.error.StateKeyError.SegmentTooLong(preview(key), segment, limit)
      case xyz.kd5ujc.models.codec_errors.StateKeyError.NamespaceFull(namespace) =>
        new xyz.kd5ujc.dilf4s.error.StateKeyError.NamespaceFull(preview(namespace))
    }

  def storeError(e: xyz.kd5ujc.storage.StoreError): xyz.kd5ujc.dilf4s.error.StoreError =
    e match {
      case xyz.kd5ujc.storage.StoreError.Encoding(context, reason) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.Encoding(storeContext(context), storeEncodingReason(reason))
      case xyz.kd5ujc.storage.StoreError.NotFound(keyBytes, prefix) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.NotFound(keyBytes, preview(prefix))
      case xyz.kd5ujc.storage.StoreError.VersionConflict(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.VersionConflict(expected, actual)
      case xyz.kd5ujc.storage.StoreError.UnknownVersion(requested, latest) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.UnknownVersion(requested, latest)
      case xyz.kd5ujc.storage.StoreError.Pruned(requested, floor) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.Pruned(requested, floor)
      case xyz.kd5ujc.storage.StoreError.Backend(operation, cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.Backend(backendOperation(operation), cause)
      case xyz.kd5ujc.storage.StoreError.Corrupt(reason)       => new xyz.kd5ujc.dilf4s.error.StoreError.Corrupt(corruptionReason(reason))
      case xyz.kd5ujc.storage.StoreError.InvalidConfig(reason) => new xyz.kd5ujc.dilf4s.error.StoreError.InvalidConfig(configReason(reason))
    }

  private def storeContext(c: xyz.kd5ujc.storage.StoreContext): xyz.kd5ujc.dilf4s.error.StoreError.Context =
    c match {
      case xyz.kd5ujc.storage.StoreContext.Key            => xyz.kd5ujc.dilf4s.error.StoreError.Context.KEY
      case xyz.kd5ujc.storage.StoreContext.Value          => xyz.kd5ujc.dilf4s.error.StoreError.Context.VALUE
      case xyz.kd5ujc.storage.StoreContext.Namespace      => xyz.kd5ujc.dilf4s.error.StoreError.Context.NAMESPACE
      case xyz.kd5ujc.storage.StoreContext.StateKey       => xyz.kd5ujc.dilf4s.error.StoreError.Context.STATE_KEY
      case xyz.kd5ujc.storage.StoreContext.VersionRecord  => xyz.kd5ujc.dilf4s.error.StoreError.Context.VERSION_RECORD
      case xyz.kd5ujc.storage.StoreContext.TrieNode       => xyz.kd5ujc.dilf4s.error.StoreError.Context.TRIE_NODE
      case xyz.kd5ujc.storage.StoreContext.MerkleLogState => xyz.kd5ujc.dilf4s.error.StoreError.Context.MERKLE_LOG_STATE
    }

  private def storeEncodingReason(r: xyz.kd5ujc.storage.EncodingReason): xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason =
    r match {
      case xyz.kd5ujc.storage.EncodingReason.FixedWidth(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.FixedWidth(expected, actual)
      case xyz.kd5ujc.storage.EncodingReason.InvalidUtf8 => new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.InvalidUtf8()
      case xyz.kd5ujc.storage.EncodingReason.UnterminatedComponent =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.UnterminatedComponent()
      case xyz.kd5ujc.storage.EncodingReason.InvalidEscape => new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.InvalidEscape()
      case xyz.kd5ujc.storage.EncodingReason.Canonical(cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.Canonical(canonicalError(cause))
      case xyz.kd5ujc.storage.EncodingReason.Decode(cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.Decode(canonicalDecodeFailure(cause))
      case xyz.kd5ujc.storage.EncodingReason.Hash(cause) => new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.Hash(hashError(cause))
      case xyz.kd5ujc.storage.EncodingReason.EncodedSize(cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.EncodedSize(new xyz.kd5ujc.dilf4s.error.EncodeError.TooLarge(cause.limit))
      case xyz.kd5ujc.storage.EncodingReason.StateKey(cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.StateKey(stateKeyError(cause))
      case xyz.kd5ujc.storage.EncodingReason.NamespaceCharacters(actual, maximum) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.NamespaceCharacters(actual, maximum)
      case xyz.kd5ujc.storage.EncodingReason.NamespaceBytes(name, minimum, maximum) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.EncodingReason.NamespaceBytes(preview(name), minimum, maximum)
    }

  private def storedRecord(r: xyz.kd5ujc.storage.StoredRecord): xyz.kd5ujc.dilf4s.error.StoreError.StoredRecord =
    r match {
      case xyz.kd5ujc.storage.StoredRecord.Version      => xyz.kd5ujc.dilf4s.error.StoreError.StoredRecord.VERSION
      case xyz.kd5ujc.storage.StoredRecord.TrieState    => xyz.kd5ujc.dilf4s.error.StoreError.StoredRecord.TRIE_STATE
      case xyz.kd5ujc.storage.StoredRecord.VersionIndex => xyz.kd5ujc.dilf4s.error.StoreError.StoredRecord.VERSION_INDEX
    }

  private def corruptionReason(r: xyz.kd5ujc.storage.CorruptionReason): xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason =
    r match {
      case xyz.kd5ujc.storage.CorruptionReason.Width(record, actual, expected) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.Width(storedRecord(record), actual, expected)
      case xyz.kd5ujc.storage.CorruptionReason.VersionRecordCount(actual, expected) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.VersionRecordCount(actual, expected)
      case xyz.kd5ujc.storage.CorruptionReason.Canonical(context, cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.Canonical(storeContext(context), canonicalError(cause))
      case xyz.kd5ujc.storage.CorruptionReason.Decode(context, cause) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.Decode(storeContext(context), canonicalDecodeFailure(cause))
      case xyz.kd5ujc.storage.CorruptionReason.Hash(cause) => new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.Hash(hashError(cause))
      case xyz.kd5ujc.storage.CorruptionReason.TrieBranchInvariant =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.TrieBranchInvariant()
      case xyz.kd5ujc.storage.CorruptionReason.NodeHashMismatch(expected, computed) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.NodeHashMismatch(expected.toHex, computed.toHex)
      case xyz.kd5ujc.storage.CorruptionReason.MissingPerfectNode(level, index) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.MissingPerfectNode(level, index)
      case xyz.kd5ujc.storage.CorruptionReason.SequenceRecordTooShort(actual, minimum) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.SequenceRecordTooShort(actual, minimum)
      case xyz.kd5ujc.storage.CorruptionReason.MissingSequenceEntry(sequence) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.MissingSequenceEntry(sequence)
      case xyz.kd5ujc.storage.CorruptionReason.MissingHead(sequence) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.MissingHead(sequence)
      case xyz.kd5ujc.storage.CorruptionReason.StoresOutOfStep(state, history, values) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.StoresOutOfStep(state, history, values)
      case xyz.kd5ujc.storage.CorruptionReason.IndexOutOfStep(sequence, currentPresent, nextPresent) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.CorruptionReason.IndexOutOfStep(sequence, currentPresent, nextPresent)
    }

  def backendOperation(o: xyz.kd5ujc.storage.BackendOperation): xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation =
    o match {
      case xyz.kd5ujc.storage.BackendOperation.LoadLibrary => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.LOAD_LIBRARY
      case xyz.kd5ujc.storage.BackendOperation.Compact     => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.COMPACT
      case xyz.kd5ujc.storage.BackendOperation.Get         => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.GET
      case xyz.kd5ujc.storage.BackendOperation.MultiGet    => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.MULTI_GET
      case xyz.kd5ujc.storage.BackendOperation.BatchPut    => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.BATCH_PUT
      case xyz.kd5ujc.storage.BackendOperation.BatchDelete => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.BATCH_DELETE
      case xyz.kd5ujc.storage.BackendOperation.Write       => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.WRITE
      case xyz.kd5ujc.storage.BackendOperation.Seek        => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.SEEK
      case xyz.kd5ujc.storage.BackendOperation.Iterate     => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.ITERATE
      case xyz.kd5ujc.storage.BackendOperation.Status      => xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Call.STATUS
      case xyz.kd5ujc.storage.BackendOperation.Open(path)  => new xyz.kd5ujc.dilf4s.error.StoreError.BackendOperation.Open(path)
    }

  def configReason(r: xyz.kd5ujc.storage.ConfigReason): xyz.kd5ujc.dilf4s.error.StoreError.ConfigReason =
    r match {
      case xyz.kd5ujc.storage.ConfigReason.ScanChunkSize(actual, minimum) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.ConfigReason.ScanChunkSize(actual, minimum)
      case xyz.kd5ujc.storage.ConfigReason.BlockCacheBytes(actual, minimum) =>
        new xyz.kd5ujc.dilf4s.error.StoreError.ConfigReason.BlockCacheBytes(actual, minimum)
    }

  private def versionKeyFormat(
    f: xyz.kd5ujc.accumulators.versioned.VersionKeyFormat
  ): xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionKeyFormat =
    f match {
      case xyz.kd5ujc.accumulators.versioned.VersionKeyFormat.Configured =>
        xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionKeyFormat.CONFIGURED
      case xyz.kd5ujc.accumulators.versioned.VersionKeyFormat.UnsignedLong =>
        xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionKeyFormat.UNSIGNED_LONG
      case xyz.kd5ujc.accumulators.versioned.VersionKeyFormat.Bytes => xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionKeyFormat.BYTES
    }

  private def versionRefusal(
    r: xyz.kd5ujc.accumulators.versioned.VersionRefusal
  ): xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionRefusal =
    r match {
      case xyz.kd5ujc.accumulators.versioned.VersionRefusal.Width(format, actual, maximum) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionRefusal.Width(versionKeyFormat(format), actual, maximum)
      case xyz.kd5ujc.accumulators.versioned.VersionRefusal.EncodedWidth(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionRefusal.EncodedWidth(expected, actual)
      case xyz.kd5ujc.accumulators.versioned.VersionRefusal.ValueRange(value, maximum) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionRefusal.ValueRange(value, maximum)
      case xyz.kd5ujc.accumulators.versioned.VersionRefusal.EncodedRange(bytes, maximum) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionRefusal.EncodedRange(bytes.toHex, maximum)
    }

  private def topSlot(s: xyz.kd5ujc.accumulators.versioned.VtTopSlot): xyz.kd5ujc.dilf4s.error.VersionedTrieError.TopSlot =
    s match {
      case xyz.kd5ujc.accumulators.versioned.VtTopSlot.Version     => xyz.kd5ujc.dilf4s.error.VersionedTrieError.TopSlot.VERSION
      case xyz.kd5ujc.accumulators.versioned.VtTopSlot.StateRoot   => xyz.kd5ujc.dilf4s.error.VersionedTrieError.TopSlot.STATE_ROOT
      case xyz.kd5ujc.accumulators.versioned.VtTopSlot.HistoryRoot => xyz.kd5ujc.dilf4s.error.VersionedTrieError.TopSlot.HISTORY_ROOT
    }

  private def proofPart(p: xyz.kd5ujc.accumulators.versioned.ProofPart): xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofPart =
    p match {
      case xyz.kd5ujc.accumulators.versioned.ProofPart.Top     => xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofPart.TOP
      case xyz.kd5ujc.accumulators.versioned.ProofPart.State   => xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofPart.STATE
      case xyz.kd5ujc.accumulators.versioned.ProofPart.History => xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofPart.HISTORY
    }

  private def proofQuery(q: xyz.kd5ujc.accumulators.versioned.ProofQuery): xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery =
    q match {
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.Key(key) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.Key(preview(key))
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.Namespace(namespace) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.Namespace(preview(namespace))
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.StateRange(from, until) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.StateRange(
          preview(from),
          until.fold(java.util.Optional.empty[xyz.kd5ujc.dilf4s.error.Preview]())(u => java.util.Optional.of(preview(u)))
        )
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.TopSlot(slot) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.TopSlot(topSlot(slot))
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.Version(key) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.Version(key.toHex)
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.HistoryFromHead =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.HistoryFromHead()
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.Versions(from, until) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.Versions(
          from.toHex,
          until.fold(java.util.Optional.empty[String]())(u => java.util.Optional.of(u.toHex))
        )
      case xyz.kd5ujc.accumulators.versioned.ProofQuery.HistoryThrough(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.ProofQuery.HistoryThrough(version.toHex)
    }

  private def snapshotResource(
    r: xyz.kd5ujc.accumulators.versioned.SnapshotResource
  ): xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotResource =
    r match {
      case xyz.kd5ujc.accumulators.versioned.SnapshotResource.Items => xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotResource.ITEMS
      case xyz.kd5ujc.accumulators.versioned.SnapshotResource.Bytes => xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotResource.BYTES
    }

  private def limitSubject(s: xyz.kd5ujc.accumulators.versioned.LimitSubject): xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject =
    s match {
      case xyz.kd5ujc.accumulators.versioned.LimitSubject.Proof => new xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject.Proof()
      case xyz.kd5ujc.accumulators.versioned.LimitSubject.Delta => new xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject.Delta()
      case xyz.kd5ujc.accumulators.versioned.LimitSubject.SnapshotChunk =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject.SnapshotChunk()
      case xyz.kd5ujc.accumulators.versioned.LimitSubject.ValueCommitment =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject.ValueCommitment()
      case xyz.kd5ujc.accumulators.versioned.LimitSubject.StateValue(key) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject.StateValue(preview(key))
      case xyz.kd5ujc.accumulators.versioned.LimitSubject.SnapshotTotal(resource, reached) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.LimitSubject.SnapshotTotal(snapshotResource(resource), reached)
    }

  private def snapshotPart(p: xyz.kd5ujc.accumulators.versioned.SnapshotPart): xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotPart =
    p match {
      case xyz.kd5ujc.accumulators.versioned.SnapshotPart.State   => xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotPart.STATE
      case xyz.kd5ujc.accumulators.versioned.SnapshotPart.History => xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotPart.HISTORY
    }

  private def snapshotRefusal(
    r: xyz.kd5ujc.accumulators.versioned.SnapshotRefusal
  ): xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal =
    r match {
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.UntrustedHead =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.UntrustedHead()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.MissingInitialHead =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.MissingInitialHead()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.RepeatedHead =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.RepeatedHead()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.AfterHeadVersion =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.AfterHeadVersion()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.StateAfterHistory =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.StateAfterHistory()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.WrongHeadStateRoot =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.WrongHeadStateRoot()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.IncompleteHistory =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.IncompleteHistory()
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.ChunkSize(part, actual, maximum) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.ChunkSize(snapshotPart(part), actual, maximum)
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.NullValue(key) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.NullValue(preview(key))
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.KeysOutOfOrder(previous, next) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.KeysOutOfOrder(preview(previous), preview(next))
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.VersionsOutOfOrder(previous, next) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.VersionsOutOfOrder(previous.toHex, next.toHex)
      case xyz.kd5ujc.accumulators.versioned.SnapshotRefusal.VersionAfterHead(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.SnapshotRefusal.VersionAfterHead(version.toHex)
    }

  private def versionedDigestSubject(
    s: xyz.kd5ujc.accumulators.versioned.DigestSubject
  ): xyz.kd5ujc.dilf4s.error.VersionedTrieError.DigestSubject =
    s match {
      case xyz.kd5ujc.accumulators.versioned.DigestSubject.Encoded   => xyz.kd5ujc.dilf4s.error.VersionedTrieError.DigestSubject.ENCODED
      case xyz.kd5ujc.accumulators.versioned.DigestSubject.Root      => xyz.kd5ujc.dilf4s.error.VersionedTrieError.DigestSubject.ROOT
      case xyz.kd5ujc.accumulators.versioned.DigestSubject.StateRoot => xyz.kd5ujc.dilf4s.error.VersionedTrieError.DigestSubject.STATE_ROOT
    }

  private def malformedReason(
    r: xyz.kd5ujc.accumulators.versioned.MalformedReason
  ): xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason =
    r match {
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.Canonical(cause) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.Canonical(canonicalError(cause))
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.Decode(cause) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.Decode(canonicalDecodeFailure(cause))
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.Digest(cause, subject) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.Digest(hashError(cause), versionedDigestSubject(subject))
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.ProofWeight(limit) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.ProofWeight(limit)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.MissingProof(part) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.MissingProof(proofPart(part))
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.WrongTopSlot(slot) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.WrongTopSlot(topSlot(slot))
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.MissingVersion =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.MissingVersion()
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.InvalidHeadHistory =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.InvalidHeadHistory()
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.HistoricalProofForCurrent =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.HistoricalProofForCurrent()
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.MissingAsOfStateRoot =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.MissingAsOfStateRoot()
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.WriteRemoveOverlap =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.WriteRemoveOverlap()
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.DuplicateWrite =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.DuplicateWrite()
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.VersionMismatch(actual, expected) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.VersionMismatch(actual.toHex, expected.toHex)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.WrongHistoricalStateRoot(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.WrongHistoricalStateRoot(version.toHex)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.CommittedVersionClaimedAbsent(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.CommittedVersionClaimedAbsent(version.toHex)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.AbsentVersionClaimedPresent(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.AbsentVersionClaimedPresent(version.toHex)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.AnswerAfterTarget(answer, target) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.AnswerAfterTarget(answer.toHex, target.toHex)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.WrongAsOfHistory(target) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.WrongAsOfHistory(target.toHex)
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.NullUpsert(key) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.NullUpsert(preview(key))
      case xyz.kd5ujc.accumulators.versioned.MalformedReason.Snapshot(cause) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.MalformedReason.Snapshot(snapshotRefusal(cause))
    }

  def versionedTrieError(e: xyz.kd5ujc.accumulators.versioned.VersionedTrieError): xyz.kd5ujc.dilf4s.error.VersionedTrieError =
    e match {
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.Key(error) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.Key(stateKeyError(error))
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.InvalidVersion(reason) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.InvalidVersion(versionRefusal(reason))
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.Empty => new xyz.kd5ujc.dilf4s.error.VersionedTrieError.Empty()
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.VersionNotIncreasing(head, next) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionNotIncreasing(head, next)
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.VersionConflict(expected, actual) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.VersionConflict(
          expected.fold(java.util.Optional.empty[String]())(x => java.util.Optional.of(x)),
          actual.fold(java.util.Optional.empty[String]())(x => java.util.Optional.of(x))
        )
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.CommitRewrite(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.CommitRewrite(version)
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.NotRetained(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.NotRetained(version)
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.UnknownVersion(version) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.UnknownVersion(version)
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.RootMismatch(component, expected, computed) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.RootMismatch(
          rootComponent(component),
          expected.fold(java.util.Optional.empty[String]())(r => java.util.Optional.of(r.toHex)),
          computed.fold(java.util.Optional.empty[String]())(r => java.util.Optional.of(r.toHex))
        )
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.NotCovered(query) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.NotCovered(proofQuery(query))
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.Malformed(reason) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.Malformed(malformedReason(reason))
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.TooLarge(subject, limit) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.TooLarge(limitSubject(subject), limit)
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.TooDeep(subject, depth, limit) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.TooDeep(limitSubject(subject), depth, limit)
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.Store(error) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.Store(storeError(error))
      case xyz.kd5ujc.accumulators.versioned.VersionedTrieError.Trie(error) =>
        new xyz.kd5ujc.dilf4s.error.VersionedTrieError.Trie(trieError(error))
    }

  def cryptoCause(e: xyz.kd5ujc.jlvm.CryptoCause): xyz.kd5ujc.dilf4s.error.CryptoCause =
    e match {
      case xyz.kd5ujc.jlvm.CryptoCause.Signing(error) =>
        new xyz.kd5ujc.dilf4s.error.CryptoCause.Signing(cryptoError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Sigma(error) => new xyz.kd5ujc.dilf4s.error.CryptoCause.Sigma(sigmaError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Zk(error)    => new xyz.kd5ujc.dilf4s.error.CryptoCause.Zk(zkError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Groth16(error) =>
        new xyz.kd5ujc.dilf4s.error.CryptoCause.Groth16(groth16Error(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Vrf(error)    => new xyz.kd5ujc.dilf4s.error.CryptoCause.Vrf(vrfError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Hash(error)   => new xyz.kd5ujc.dilf4s.error.CryptoCause.Hash(hashError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Merkle(error) => new xyz.kd5ujc.dilf4s.error.CryptoCause.Merkle(merkleError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Trie(error)   => new xyz.kd5ujc.dilf4s.error.CryptoCause.Trie(trieError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.Poseidon(error) =>
        new xyz.kd5ujc.dilf4s.error.CryptoCause.Poseidon(poseidonError(error))
      case xyz.kd5ujc.jlvm.CryptoCause.PoseidonMerkle(error) =>
        new xyz.kd5ujc.dilf4s.error.CryptoCause.PoseidonMerkle(poseidonMerkleError(error))
    }

  // ---------------------------------------------------------------------------------------------- the JLVM

  /** A JLVM error: its kind's typed reason, and a library's refusal kept as its typed cause. */
  def jlvmError(e: xyz.kd5ujc.jlvm.JlvmError): xyz.kd5ujc.dilf4s.error.JlvmError = {
    import xyz.kd5ujc.jlvm.{JlvmError => S}
    import xyz.kd5ujc.dilf4s.error.{JlvmError => J}
    e match {
      case S.Malformed(reason)             => new J.Malformed(jlvmMalformed(reason))
      case S.Type(op, reason)              => new J.Type(jlvmSite(op), jlvmType(reason))
      case S.Arity(op, expected, actual)   => new J.Arity(jlvmSite(op), argumentCount(expected), actual.toLong)
      case S.Arithmetic(op, reason)        => new J.Arithmetic(jlvmSite(op), jlvmArithmetic(reason))
      case S.Domain(op, reason)            => new J.Domain(jlvmSite(op), jlvmDomain(reason))
      case S.Crypto(op, reason)            => new J.Crypto(jlvmSite(op), jlvmCrypto(reason))
      case S.Limit(reason)                 => new J.Limit(jlvmLimit(reason))
      case S.OutOfGas(required, available) => new J.OutOfGas(required, available)
    }
  }

  def jlvmSite(s: xyz.kd5ujc.jlvm.Site): xyz.kd5ujc.dilf4s.error.JlvmError.Site =
    s match {
      case op: xyz.kd5ujc.jlvm.Op                     => jlvmOp(op)
      case xyz.kd5ujc.models.jlvm_errors.JlvmSite.Var => new xyz.kd5ujc.dilf4s.error.JlvmError.Site.Var()
    }

  def jlvmOp(op: xyz.kd5ujc.jlvm.Op): xyz.kd5ujc.dilf4s.error.JlvmError.Op = {
    import xyz.kd5ujc.dilf4s.error.{JlvmError => J}
    import xyz.kd5ujc.models.jlvm.{JlvmOp => SOp}
    op match {
      case SOp.If                      => J.Op.IF
      case SOp.And                     => J.Op.AND
      case SOp.Or                      => J.Op.OR
      case SOp.Not                     => J.Op.NOT
      case SOp.Truthy                  => J.Op.TRUTHY
      case SOp.Default                 => J.Op.DEFAULT
      case SOp.Let                     => J.Op.LET
      case SOp.Eq                      => J.Op.EQ
      case SOp.Ne                      => J.Op.NE
      case SOp.StrictEq                => J.Op.STRICT_EQ
      case SOp.StrictNe                => J.Op.STRICT_NE
      case SOp.Lt                      => J.Op.LT
      case SOp.Le                      => J.Op.LE
      case SOp.Gt                      => J.Op.GT
      case SOp.Ge                      => J.Op.GE
      case SOp.Add                     => J.Op.ADD
      case SOp.Sub                     => J.Op.SUB
      case SOp.Mul                     => J.Op.MUL
      case SOp.Div                     => J.Op.DIV
      case SOp.Mod                     => J.Op.MOD
      case SOp.Min                     => J.Op.MIN
      case SOp.Max                     => J.Op.MAX
      case SOp.Abs                     => J.Op.ABS
      case SOp.Round                   => J.Op.ROUND
      case SOp.RoundHalfUp             => J.Op.ROUND_HALF_UP
      case SOp.Floor                   => J.Op.FLOOR
      case SOp.Ceil                    => J.Op.CEIL
      case SOp.Pow                     => J.Op.POW
      case SOp.Map                     => J.Op.MAP
      case SOp.Filter                  => J.Op.FILTER
      case SOp.Reduce                  => J.Op.REDUCE
      case SOp.All                     => J.Op.ALL
      case SOp.Some                    => J.Op.SOME
      case SOp.None                    => J.Op.NONE
      case SOp.Find                    => J.Op.FIND
      case SOp.Count                   => J.Op.COUNT
      case SOp.Merge                   => J.Op.MERGE
      case SOp.In                      => J.Op.IN
      case SOp.Intersect               => J.Op.INTERSECT
      case SOp.Unique                  => J.Op.UNIQUE
      case SOp.Slice                   => J.Op.SLICE
      case SOp.Reverse                 => J.Op.REVERSE
      case SOp.Flatten                 => J.Op.FLATTEN
      case SOp.Length                  => J.Op.LENGTH
      case SOp.Cat                     => J.Op.CAT
      case SOp.Substr                  => J.Op.SUBSTR
      case SOp.Lower                   => J.Op.LOWER
      case SOp.Upper                   => J.Op.UPPER
      case SOp.Join                    => J.Op.JOIN
      case SOp.Split                   => J.Op.SPLIT
      case SOp.Trim                    => J.Op.TRIM
      case SOp.StartsWith              => J.Op.STARTS_WITH
      case SOp.EndsWith                => J.Op.ENDS_WITH
      case SOp.Keys                    => J.Op.KEYS
      case SOp.Values                  => J.Op.VALUES
      case SOp.Entries                 => J.Op.ENTRIES
      case SOp.Get                     => J.Op.GET
      case SOp.Has                     => J.Op.HAS
      case SOp.Set                     => J.Op.SET
      case SOp.Unset                   => J.Op.UNSET
      case SOp.Exists                  => J.Op.EXISTS
      case SOp.Missing                 => J.Op.MISSING
      case SOp.MissingSome             => J.Op.MISSING_SOME
      case SOp.TypeOf                  => J.Op.TYPE_OF
      case SOp.Hex                     => J.Op.HEX
      case SOp.Unhex                   => J.Op.UNHEX
      case SOp.HexToInt                => J.Op.HEX_TO_INT
      case SOp.BytesToInt              => J.Op.BYTES_TO_INT
      case SOp.IntToBytes              => J.Op.INT_TO_BYTES
      case SOp.Sha256                  => J.Op.SHA256
      case SOp.Sha3_256                => J.Op.SHA3_256
      case SOp.Keccak256               => J.Op.KECCAK256
      case SOp.Blake2b256              => J.Op.BLAKE2B256
      case SOp.Ed25519Verify           => J.Op.ED25519_VERIFY
      case SOp.Ed25519VerifyStrict     => J.Op.ED25519_VERIFY_STRICT
      case SOp.Secp256k1Verify         => J.Op.SECP256K1_VERIFY
      case SOp.Bip340Verify            => J.Op.BIP340_VERIFY
      case SOp.Ecrecover               => J.Op.ECRECOVER
      case SOp.BlsVerify               => J.Op.BLS_VERIFY
      case SOp.BlsAggregateVerify      => J.Op.BLS_AGGREGATE_VERIFY
      case SOp.Poseidon                => J.Op.POSEIDON
      case SOp.PmtVerify               => J.Op.PMT_VERIFY
      case SOp.Groth16Verify           => J.Op.GROTH16_VERIFY
      case SOp.EcvrfVerify             => J.Op.ECVRF_VERIFY
      case SOp.Bn254Add                => J.Op.BN254_ADD
      case SOp.Bn254Mul                => J.Op.BN254_MUL
      case SOp.Bn254Pairing            => J.Op.BN254_PAIRING
      case SOp.SchnorrVerify           => J.Op.SCHNORR_VERIFY
      case SOp.SigmaVerify             => J.Op.SIGMA_VERIFY
      case SOp.MerkleVerify            => J.Op.MERKLE_VERIFY
      case SOp.MerkleConsistencyVerify => J.Op.MERKLE_CONSISTENCY_VERIFY
      case SOp.TrieVerify              => J.Op.TRIE_VERIFY
      case SOp.TriePrefixVerify        => J.Op.TRIE_PREFIX_VERIFY
      case SOp.TrieRangeVerify         => J.Op.TRIE_RANGE_VERIFY
    }
  }

  private def argumentCount(c: xyz.kd5ujc.jlvm.JlvmError.ArgumentCount): xyz.kd5ujc.dilf4s.error.JlvmError.ArgumentCount = {
    import xyz.kd5ujc.jlvm.JlvmError.{ArgumentCount => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{ArgumentCount => J}
    c match {
      case S.Exactly(n)      => new J.Exactly(n.toLong)
      case S.Between(lo, hi) => new J.Between(lo.toLong, hi.toLong)
      case S.AtLeast(lo)     => new J.AtLeast(lo.toLong)
    }
  }

  private def treeHead(h: xyz.kd5ujc.models.jlvm_errors.JlvmTreeHead): xyz.kd5ujc.dilf4s.error.JlvmError.TreeHead =
    h match {
      case xyz.kd5ujc.models.jlvm_errors.JlvmTreeHead.Head    => xyz.kd5ujc.dilf4s.error.JlvmError.TreeHead.HEAD
      case xyz.kd5ujc.models.jlvm_errors.JlvmTreeHead.OldHead => xyz.kd5ujc.dilf4s.error.JlvmError.TreeHead.OLD_HEAD
      case xyz.kd5ujc.models.jlvm_errors.JlvmTreeHead.NewHead => xyz.kd5ujc.dilf4s.error.JlvmError.TreeHead.NEW_HEAD
    }

  private def jlvmRole(r: xyz.kd5ujc.jlvm.JlvmError.Role): xyz.kd5ujc.dilf4s.error.JlvmError.Role = {
    import xyz.kd5ujc.jlvm.{JlvmError => S}
    import xyz.kd5ujc.dilf4s.error.{JlvmError => J}
    r match {
      case S.Role.Argument     => new J.Role.Argument()
      case S.Role.Key          => new J.Role.Key()
      case S.Role.Keys         => new J.Role.Keys()
      case S.Role.Mode         => new J.Role.Mode()
      case S.Role.Entries      => new J.Role.Entries()
      case S.Role.Prefix       => new J.Role.Prefix()
      case S.Role.From         => new J.Role.From()
      case S.Role.Until        => new J.Role.Until()
      case S.Role.Root         => new J.Role.Root()
      case S.Role.Leaf         => new J.Role.Leaf()
      case S.Role.Rfc6962Leaf  => new J.Role.Rfc6962Leaf()
      case S.Role.HeadRoot(h)  => new J.Role.HeadRoot(treeHead(h))
      case S.Role.Index        => new J.Role.Index()
      case S.Role.Siblings     => new J.Role.Siblings()
      case S.Role.Depth        => new J.Role.Depth()
      case S.Role.Vkey         => new J.Role.Vkey()
      case S.Role.PublicValues => new J.Role.PublicValues()
      case S.Role.Proof        => new J.Role.Proof()
      case S.Role.PublicKey    => new J.Role.PublicKey()
      case S.Role.Alpha        => new J.Role.Alpha()
      case S.Role.A            => new J.Role.A()
      case S.Role.B            => new J.Role.B()
      case S.Role.Point        => new J.Role.Point()
      case S.Role.Scalar       => new J.Role.Scalar()
      case S.Role.Sum          => new J.Role.Sum()
      case S.Role.Pairing      => new J.Role.Pairing()
      case S.Role.Input(i)     => new J.Role.Input(i.toLong)
      case S.Role.Sibling(i)   => new J.Role.Sibling(i.toLong)
      case S.Role.Pair(i)      => new J.Role.Pair(i.toLong)
      case S.Role.PairG1(i)    => new J.Role.PairG1(i.toLong)
      case S.Role.PairG2(i)    => new J.Role.PairG2(i.toLong)
      case S.Role.Path         => new J.Role.Path()
      case S.Role.Segment      => new J.Role.Segment()
      case S.Role.Spread       => new J.Role.Spread()
    }
  }

  private def removedOp(op: xyz.kd5ujc.jlvm.JlvmError.RemovedOp): xyz.kd5ujc.dilf4s.error.JlvmError.RemovedOp = {
    import xyz.kd5ujc.jlvm.JlvmError.{RemovedOp => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{RemovedOp => J}
    op match {
      case S.ProveDlog    => J.PROVE_DLOG_VERIFY
      case S.ProveDhTuple => J.PROVE_DHTUPLE_VERIFY
      case S.Mpt          => J.MPT_VERIFY
      case S.MptPrefix    => J.MPT_PREFIX_VERIFY
      case S.Smt          => J.SMT_VERIFY
      case S.Noop         => J.NOOP
    }
  }

  private def pathRefusal(r: xyz.kd5ujc.jlvm.JlvmError.PathRefusal): xyz.kd5ujc.dilf4s.error.JlvmError.PathRefusal = {
    import xyz.kd5ujc.jlvm.JlvmError.{PathRefusal => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{PathRefusal => J}
    r match {
      case S.EmptyPathSegment(p) => new J.EmptyPathSegment(preview(p))
      case S.EmptyBindingName(p) => new J.EmptyBindingName(preview(p))
    }
  }

  private def operationForm(f: xyz.kd5ujc.models.jlvm_errors.JlvmOperationForm): xyz.kd5ujc.dilf4s.error.JlvmError.OperationForm =
    f match {
      case xyz.kd5ujc.models.jlvm_errors.JlvmOperationForm.Strict => xyz.kd5ujc.dilf4s.error.JlvmError.OperationForm.STRICT
      case xyz.kd5ujc.models.jlvm_errors.JlvmOperationForm.Lookup => xyz.kd5ujc.dilf4s.error.JlvmError.OperationForm.LOOKUP
    }

  private def callName(c: xyz.kd5ujc.jlvm.JlvmError.CallName): xyz.kd5ujc.dilf4s.error.JlvmError.CallName = {
    import xyz.kd5ujc.jlvm.JlvmError.{CallName => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{CallName => J}
    c match {
      case S.Operation(op, name) => new J.Operation(jlvmOp(op), preview(name))
      case S.Variable            => new J.Variable()
      case S.Removed(op)         => new J.Removed(removedOp(op))
    }
  }

  /** A canonical JSON renderer's refusal. */
  def renderError(e: xyz.kd5ujc.core.canonical.CanonicalJson.RenderError): xyz.kd5ujc.dilf4s.error.RenderError =
    e match {
      case xyz.kd5ujc.core.canonical.CanonicalJson.RenderError.Canonical(c) =>
        new xyz.kd5ujc.dilf4s.error.RenderError.Canonical(canonicalError(c))
      case xyz.kd5ujc.core.canonical.CanonicalJson.RenderError.TooLarge(l) => new xyz.kd5ujc.dilf4s.error.RenderError.TooLarge(l)
    }

  private def jlvmMalformed(r: xyz.kd5ujc.jlvm.JlvmError.MalformedReason): xyz.kd5ujc.dilf4s.error.JlvmError.MalformedReason = {
    import xyz.kd5ujc.jlvm.JlvmError.{MalformedReason => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{MalformedReason => J}
    r match {
      case S.Canonical(cause)                    => new J.Canonical(canonicalError(cause))
      case S.Data(cause)                         => new J.Data(canonicalError(cause))
      case S.Render(cause)                       => new J.Render(renderError(cause))
      case S.Decode(failure)                     => new J.Decode(canonicalDecodeFailure(failure))
      case S.NotJson                             => new J.NotJson()
      case S.HexTextSurface                      => new J.HexTextSurface()
      case S.MissingSubexpression                => new J.MissingSubexpression()
      case S.ObjectShape                         => new J.ObjectShape()
      case S.VarPathShape                        => new J.VarPathShape()
      case S.VarArguments                        => new J.VarArguments()
      case S.UnquotedDefault                     => new J.UnquotedDefault()
      case S.VarPath(refusal)                    => new J.VarPath(pathRefusal(refusal))
      case S.UnspellablePath(path)               => new J.UnspellablePath(preview(path))
      case S.NullDefault                         => new J.NullDefault()
      case S.SpreadUnsupported(op)               => new J.SpreadUnsupported(jlvmOp(op))
      case S.SpreadArgumentList(op)              => new J.SpreadArgumentList(jlvmOp(op))
      case S.SpreadKind(op, actual)              => new J.SpreadKind(jlvmOp(op), valueKind(actual))
      case S.BindingShadow(path, name)           => new J.BindingShadow(preview(path), preview(name))
      case S.ObjectKey(cause)                    => new J.ObjectKey(canonicalError(cause))
      case S.FormArguments(op, expected, actual) => new J.FormArguments(jlvmOp(op), argumentCount(expected), actual.toLong)
      case S.BindingName(name)                   => new J.BindingName(preview(name))
      case S.BindingShape                        => new J.BindingShape()
      case S.BindingsShape                       => new J.BindingsShape()
      case S.DuplicateBinding                    => new J.DuplicateBinding()
      case S.UnboundBinding(name)                => new J.UnboundBinding(preview(name))
      case S.UnsupportedOperation(op, form)      => new J.UnsupportedOperation(jlvmOp(op), operationForm(form))
      case S.ArrayCall(call)                     => new J.ArrayCall(callName(call))
      case S.RemovedOperation(op)                => new J.RemovedOperation(removedOp(op))
      case S.UnknownOperation(name)              => new J.UnknownOperation(preview(name))
    }
  }

  private def jlvmType(r: xyz.kd5ujc.jlvm.JlvmError.TypeReason): xyz.kd5ujc.dilf4s.error.JlvmError.TypeReason = {
    import xyz.kd5ujc.jlvm.JlvmError.{TypeReason => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{TypeReason => J}
    r match {
      case S.Expected(expected, actual, role) =>
        new J.Expected(java.util.List.of(expected.map(valueKind)*), valueKind(actual), jlvmRole(role))
      case S.Ordering(left, right)        => new J.Ordering(valueKind(left), valueKind(right))
      case S.Length(actual)               => new J.Length(valueKind(actual))
      case S.TextRendering(actual)        => new J.TextRendering(valueKind(actual))
      case S.Membership(needle, haystack) => new J.Membership(valueKind(needle), valueKind(haystack))
      case S.ResultText(cause)            => new J.ResultText(canonicalError(cause))
      case S.Entry                        => new J.Entry()
    }
  }

  private def jlvmArithmetic(r: xyz.kd5ujc.jlvm.JlvmError.ArithmeticReason): xyz.kd5ujc.dilf4s.error.JlvmError.ArithmeticReason = {
    import xyz.kd5ujc.jlvm.JlvmError.{ArithmeticReason => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{ArithmeticReason => J}
    r match {
      case S.DivisionByZero                   => new J.DivisionByZero()
      case S.ExponentRange(limit)             => new J.ExponentRange(limit.toLong)
      case S.NonTerminatingDecimal(neg, n, d) => new J.NonTerminatingDecimal(neg, n.toLong, d.toLong)
    }
  }

  private def jlvmDomain(r: xyz.kd5ujc.jlvm.JlvmError.DomainReason): xyz.kd5ujc.dilf4s.error.JlvmError.DomainReason = {
    import xyz.kd5ujc.jlvm.JlvmError.{DomainReason => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{DomainReason => J}
    r match {
      case S.EmptySeparator           => new J.EmptySeparator()
      case S.InvalidHex               => new J.InvalidHex()
      case S.NegativeInteger          => new J.NegativeInteger()
      case S.PathSegmentWidth         => new J.PathSegmentWidth()
      case S.MerkleProfile            => new J.MerkleProfile()
      case S.TrieModeShape            => new J.TrieModeShape()
      case S.TrieMode(reason)         => new J.TrieMode(trieKeyReason(reason))
      case S.IntegerWidth(max)        => new J.IntegerWidth(max)
      case S.IntegerDoesNotFit(width) => new J.IntegerDoesNotFit(width)
      case S.ComputedPath(refusal)    => new J.ComputedPath(pathRefusal(refusal))
    }
  }

  private def jlvmCrypto(r: xyz.kd5ujc.jlvm.JlvmError.CryptoReason): xyz.kd5ujc.dilf4s.error.JlvmError.CryptoReason = {
    import xyz.kd5ujc.jlvm.JlvmError.{CryptoReason => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{CryptoReason => J}
    r match {
      case S.Refused(cause, role)              => new J.Refused(jlvmRole(role), cryptoCause(cause))
      case S.Unavailable                       => new J.Unavailable()
      case S.NoRecoveredKey                    => new J.NoRecoveredKey()
      case S.ByteWidth(role, expected, actual) => new J.ByteWidth(jlvmRole(role), expected, actual)
      case S.PairCount(max, actual)            => new J.PairCount(max.toLong, actual.toLong)
      case S.PairWidth(index, actual)          => new J.PairWidth(index.toLong, actual.toLong)
      case S.TreeSize(head)                    => new J.TreeSize(treeHead(head))
      case S.TreeHead(head)                    => new J.TreeHead(treeHead(head))
    }
  }

  private def construct(c: xyz.kd5ujc.jlvm.JlvmError.Construct): xyz.kd5ujc.dilf4s.error.JlvmError.Construct = {
    import xyz.kd5ujc.jlvm.JlvmError.{Construct => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{Construct => J}
    c match {
      case S.Operation(op) => new J.Operation(jlvmOp(op))
      case S.ArrayLiteral  => new J.ArrayLiteral()
      case S.ObjectLiteral => new J.ObjectLiteral()
    }
  }

  private def jlvmLimit(r: xyz.kd5ujc.jlvm.JlvmError.LimitReason): xyz.kd5ujc.dilf4s.error.JlvmError.LimitReason = {
    import xyz.kd5ujc.jlvm.JlvmError.{LimitReason => S}
    import xyz.kd5ujc.dilf4s.error.JlvmError.{LimitReason => J}
    r match {
      case S.NumberBits(op, max)       => new J.NumberBits(jlvmOp(op), max.toLong)
      case S.ValueWeight(at, max)      => new J.ValueWeight(construct(at), max)
      case S.Canonical(at, cause)      => new J.Canonical(construct(at), canonicalError(cause))
      case S.ValueEncoding(op, e)      => new J.ValueEncoding(jlvmOp(op), e.limit)
      case S.DedupElements(op, max)    => new J.DedupElements(jlvmOp(op), max.toLong)
      case S.NegativeGas(_)            => new J.NegativeGas()
      case S.GasRange(requested, max)  => new J.GasRange(xyz.kd5ujc.jlvm.JlvmError.bitLength(requested), max)
      case S.SurfaceDepth(actual, max) => new J.SurfaceDepth(actual.toLong, max.toLong)
      case S.ProgramSize(max)          => new J.ProgramSize(max)
      case S.ProgramDepth(max)         => new J.ProgramDepth(max.toLong)
      case S.CanonicalDepth(max)       => new J.CanonicalDepth(max)
      case S.CanonicalWeight(max)      => new J.CanonicalWeight(max)
      case S.ProgramEncoding(e)        => new J.ProgramEncoding(e.limit)
    }
  }
}
