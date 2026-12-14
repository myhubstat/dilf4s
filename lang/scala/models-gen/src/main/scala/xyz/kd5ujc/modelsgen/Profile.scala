package xyz.kd5ujc.modelsgen

import cats.syntax.all._

import xyz.kd5ujc.modelsgen.Ast.Occ

/**
 * The **dilf4s canonical profile** of CDDL as a language-neutral model: every emitter (Scala, TypeScript, Rust, Go and
 * Python) reads its rules through here, so all of them accept exactly the same schemas and check exactly the same
 * shapes.
 *
 *   - a map of text-literal keys (each required or `?` optional) is a [[ModelRule.Record]]
 *   - a labelled integer enumeration `&(a: 1, b: 2)` is a [[ModelRule.Enumeration]]
 *   - a choice of map rules and text literals is a [[ModelRule.Union]], decoded by key set; it must be unambiguous (some
 *     required key of one alternative is outside the other, for every pair), which is checked here. A choice may also
 *     name a choice of text literals (an error family's kinds), whose texts it then takes as its own
 *   - a choice of inline maps, each led by a distinct `"kind"` text literal, is a [[ModelRule.ErrorFamily]]: an error
 *     type with its kinds in the rule named like it with `-kind`, and a codec like every model's. So is one such map
 *     beside a `-kind` rule of its one kind literal (a family of one kind, whose kind rule is a closed choice of one).
 *     An error's field may hold another error family, never one that holds it back, or a bounded array of what it may
 *     hold, and never free text (text or sized text) at any depth: a pattern or a preview bounds what it holds. Only a
 *     vector schema ([[ModuleRole.Vectors]]) holds a family in a wire type
 *   - a choice of rules that are each one text literal is a [[ModelRule.NamedTexts]]: a closed type whose members are
 *     named by their rules ([[ModelRule.TextMember]]), so a text need not be an identifier
 *   - the `;` comment directly above a rule, an error kind or a field is its documentation ([[CddlParser.docs]])
 *   - a rule whose whole body is an unsigned integer literal (`max-depth = 256`) is a [[ModelRule.Constant]]: a named
 *     value, not a type. Range bounds and sizes may name it (`0..max-depth`); a field or element may not
 *   - a rule named `preview` is [[ModelRule.PreviewType]]: each SDK's `Preview` (caller text as an error holds it,
 *     conformance.md section 8), so its body must be the preview's normative fields,
 *     `{ "head": text, "length": uint .le 9007199254740991 }`.
 *     Nothing is emitted for it; an error's field may name it, a wire type may not
 *   - anything else in the profile (a primitive, a range, a sized string, a homogeneous array, a text-keyed map, a
 *     reference) is a [[ModelRule.Alias]]
 *
 * Everything outside the profile (integer map keys, tags, floats, groups, inline choices, `.regexp` patterns other
 * than [[Profile.Patterns]]) is a typed [[GenError]].
 */
enum FieldType {

  /**
   * CDDL `uint`, `int` and `nint` follow RFC 8610: major type 0 (0..2^64-1), either major type (-2^64..2^64-1), and
   * major type 1 (-2^64..-1). A wider integer must be an explicit range.
   */
  case Uint, Int, Nint
  case Bytes, Text, Bool, AnyValue

  /** An integer in `lo..hi`, inclusive. */
  case IntRange(lo: BigInt, hi: BigInt)

  /** A byte string of `lo` to `hi` bytes; `hi == Int.MaxValue` is unbounded. */
  case SizedBytes(lo: scala.Int, hi: scala.Int)

  /** Text of `lo` to `hi` UTF-8 bytes; `hi == Int.MaxValue` is unbounded. */
  case SizedText(lo: scala.Int, hi: scala.Int)

  /**
   * Text matching the whole of one of [[Profile.Patterns]]; with `size`, also of `lo` to `hi` UTF-8 bytes (`hi ==
   * Int.MaxValue` is unbounded), checked first: a pattern bounds a text's alphabet, a size its length.
   */
  case Matching(pattern: String, size: Option[(scala.Int, scala.Int)] = None)
  case LitInt(value: scala.Int)
  case LitText(value: String)
  case Ref(target: QName)
  case TextMap(value: FieldType)
  case Vec(element: FieldType, min: scala.Int, max: Option[scala.Int])

  /** The SDK's `Preview` of caller text: an error's field only, never part of a wire type. */
  case Preview
}

/** A record field: its wire key, whether it may be absent, its type, and its documentation (the CDDL comment above it). */
final case class ProfileField(key: String, optional: Boolean, tpe: FieldType, doc: Vector[String] = Vector.empty)

/** A record alternative of a union, with the keys it requires and the keys it allows. */
final case class UnionAlternative(rule: QName, required: Set[String], allowed: Set[String])

/**
 * A choice of text literals that a union names, whose texts are among the union's: each text with its member's name
 * in the choice's own type (the text in PascalCase, or for a [[ModelRule.NamedTexts]] its rule's name), and whether
 * the choice is a [[ModelRule.NamedTexts]], whose members are not the texts themselves in Scala.
 */
final case class TextChoice(rule: QName, texts: Vector[String], names: Vector[String], named: Boolean = false)

/** One kind of an error family, with its fields in schema order and its documentation (the CDDL comment above it). */
final case class ErrorCase(kind: String, member: String, fields: Vector[ProfileField], doc: Vector[String] = Vector.empty)

/** One member of a [[ModelRule.NamedTexts]]: its identifier (from its rule's name), its text, and its documentation. */
final case class NamedText(name: String, text: String, doc: Vector[String])

enum ModelRule {
  case Record(fields: Vector[ProfileField])
  case Enumeration(cases: Vector[(String, BigInt)])
  case Union(alternatives: Vector[UnionAlternative], texts: Vector[String], choices: Vector[TextChoice])

  /**
   * An error family: one case per kind, its kinds the text choice `kinds` lists in the same order. Encoded as a map of
   * its `"kind"` and that kind's fields; only a vector schema's wire types hold one.
   */
  case ErrorFamily(kinds: QName, cases: Vector[ErrorCase])
  case Alias(tpe: FieldType)

  /** A named unsigned integer (a spec limit), emitted as a constant in every language. */
  case Constant(value: BigInt)

  /** The rule `preview`: the SDK's own `Preview` type, which an error's field may hold. Nothing is emitted for it. */
  case PreviewType

  /**
   * A choice of rules that are each one text literal (`op = op-not / op-eq`, `op-not = "!"`): a closed type whose
   * members are named by their rules, not their texts, so a text need not be an identifier. Scala an enum carrying
   * `wire`, Rust an enum with `wire()`, `from_wire` and `ALL`, TypeScript a union of the texts.
   */
  case NamedTexts(members: Vector[NamedText])

  /** A rule that is one text literal: a member of a [[NamedTexts]], or a literal a field names. Nothing is emitted. */
  case TextMember(text: String)
}

/**
 * What a schema module is for, from its name: a vector schema (`*-vectors`, the schema of a file in `shared/vectors`)
 * may hold error families in its wire types; no other module may, even through another module's rules, so a statement
 * or proof format never holds an error's reason (conformance.md section 2).
 */
enum ModuleRole {
  case Vectors, Plain
}

object ModuleRole {
  def of(module: String): ModuleRole = if (module.endsWith("-vectors")) Vectors else Plain
}

final class Profile(val schema: Schema) {

  private def outside(rule: QName, what: ProfileRefusal): GenError =
    GenError.Unsupported(rule.toString, UnsupportedFeature.OutsideProfile(what))

  /** The rule naming the kinds of family `family`: its name with `-kind`, in its module. */
  private def kindRuleOf(family: QName): QName = QName(family.module, s"${family.name}-kind")

  /** Whether `rule` is one map with a `"kind"` entry beside a kind rule of one text literal: a family of one kind. */
  private def familyOfOne(rule: QName, entries: Vector[REntry]): Boolean =
    entries.exists(_.key.contains(RKey.TextKey("kind"))) && oneLiteral(kindRuleOf(rule))

  /** Whether `q` is a rule whose whole body is one text literal (a rule that does not resolve is not). */
  private def oneLiteral(q: QName): Boolean =
    schema.lookup(q).isDefined && schema.rule(q).exists {
      case RuleDef(_, RuleBody.Type(RT.LitText(_))) => true
      case _                                        => false
    }

  /** Whether `q` (one text literal) lists the kind of a family of one kind: `x-kind` beside one kind-led map `x`. */
  private def kindOfOne(q: QName): Boolean =
    q.name.endsWith("-kind") && {
      val family = QName(q.module, q.name.stripSuffix("-kind"))
      schema.lookup(family).isDefined && schema.rule(family).exists {
        case RuleDef(_, RuleBody.Type(RT.MapT(es))) => familyOfOne(family, es)
        case _                                      => false
      }
    }

  /**
   * An error family's alternatives, each a map led by its `"kind"`: a choice of two or more ([[Profile.ErrorFamilyOf]]),
   * or a family of one kind.
   */
  private object Family {
    def unapply(d: RuleDef): Option[Vector[Vector[REntry]]] = d match {
      case RuleDef(_, RuleBody.Type(Profile.ErrorFamilyOf(alternatives))) => Some(alternatives)
      case RuleDef(q, RuleBody.Type(RT.MapT(es))) if familyOfOne(q, es)   => Some(Vector(es))
      case _                                                              => None
    }
  }

  /**
   * A type in field, element or alias position. An error family's field (`inError`) may name another error family,
   * which nests one error in another (a reason with fields of its own); so may a vector schema's wire type.
   */
  def fieldType(rule: QName, t: RT, inError: Boolean = false): Either[GenError, FieldType] = t match {
    case RT.Prim(PrimKind.Uint)  => FieldType.Uint.asRight
    case RT.Prim(PrimKind.Int)   => FieldType.Int.asRight
    case RT.Prim(PrimKind.Nint)  => FieldType.Nint.asRight
    case RT.Prim(PrimKind.Bytes) => FieldType.Bytes.asRight
    case RT.Prim(PrimKind.Text)  => FieldType.Text.asRight
    case RT.Prim(PrimKind.Bool)  => FieldType.Bool.asRight
    case RT.Prim(PrimKind.Any)   => FieldType.AnyValue.asRight
    case RT.IntRange(lo, hi)     => FieldType.IntRange(lo, hi).asRight
    case RT.SizedBytes(lo, hi)   => FieldType.SizedBytes(lo, hi).asRight
    case RT.SizedText(lo, hi)    => FieldType.SizedText(lo, hi).asRight
    case RT.Ref(q) =>
      schema.rule(q).flatMap {
        case RuleDef(_, RuleBody.Type(RT.LitInt(_))) =>
          outside(rule, ProfileRefusal.ConstantInField(q)).asLeft
        case Family(_) if !inError && ModuleRole.of(rule.module) != ModuleRole.Vectors =>
          outside(rule, ProfileRefusal.ErrorFamilyInField(q)).asLeft
        // a rule that is one text literal stands for its text, but the kinds of a family of one kind are a closed type
        case RuleDef(_, RuleBody.Type(RT.LitText(v))) if !kindOfOne(q) => FieldType.LitText(v).asRight
        case _ if q.name == Profile.PreviewRule                        => FieldType.Preview.asRight
        case _                                                         => FieldType.Ref(q).asRight
      }
    case RT.LitInt(v) if v >= Int.MinValue && v <= Int.MaxValue => FieldType.LitInt(v.toInt).asRight
    case RT.LitText(v)                                          => FieldType.LitText(v).asRight
    case RT.MatchingText(pattern, size) =>
      Either.cond(
        Profile.Patterns.contains(pattern),
        FieldType.Matching(pattern, size),
        outside(
          rule,
          ProfileRefusal.UnsupportedPattern(pattern)
        )
      )
    case Profile.TextMapOf(value) => fieldType(rule, value, inError).map(FieldType.TextMap(_))
    // a homogeneous array of any occurrence: `[x]` is exactly one, `[? x]` and `[0*1 x]` at most one. Its occurrence is
    // a size: `0 <= min <= max <= ` the codec ceiling, as a `.size` bound is, checked before anything is narrowed
    case RT.Arr(Vector(REntry(occ, _, None, element, _))) =>
      Profile
        .arrayBounds(occ)
        .toRight(outside(rule, ProfileRefusal.ArrayOccurrence(occ)))
        .flatMap((min, max) => fieldType(rule, element, inError).map(FieldType.Vec(_, min, max)))
    case other => outside(rule, ProfileRefusal.FieldTypeInPosition(other)).asLeft
  }

  /**
   * The fields of a record. Two keys that any emitter would give the same name (camelCase in Scala and TypeScript,
   * snake_case in Rust) are a [[GenError.NameClash]] for every language, so all of them accept the same schemas.
   */
  def fields(rule: QName, entries: Vector[REntry], inError: Boolean = false): Either[GenError, Vector[ProfileField]] =
    entries.traverse {
      case e @ REntry(occ, _, Some(RKey.TextKey(key)), value, _) if occ == Occ.Once || occ == Occ.Optional =>
        fieldType(rule, value, inError).map(ProfileField(key, occ == Occ.Optional, _, e.doc))
      case REntry(occ, _, key, _, _) =>
        outside(rule, ProfileRefusal.MapEntry(occ, key)).asLeft
    }.flatMap { fs =>
      val clash = Profile.Namings.collectFirst(Function.unlift { name =>
        fs.groupBy(f => name(f.key)).collectFirst { case (n, xs) if xs.size > 1 => n -> xs.map(_.key) }
      })
      val unnamed =
        fs.find(f => Profile.Namings.exists(n => n != Profile.Naming.Wire && !Profile.isIdentifier(n(f.key).stripPrefix("r#"))))
      // a TypeScript record reads its fields as properties, and every object inherits these
      val inherited =
        fs.find(f => Profile.ObjectMembers(Profile.Naming.Camel(f.key)))
      unnamed
        .map(f => outside(rule, ProfileRefusal.InvalidKeyIdentifier(f.key)))
        .orElse(inherited.map(f => outside(rule, ProfileRefusal.InheritedMember(f.key))))
        .orElse(clash.map { case (n, keys) => GenError.NameClash(rule.toString, n, keys) })
        .toLeft(fs)
    }

  /** A wire type never holds a preview, at any depth: a preview is built from caller text, never decoded. */
  private def wire(rule: QName, t: FieldType): Either[GenError, Unit] = t match {
    case FieldType.Preview            => outside(rule, ProfileRefusal.PreviewInWire).asLeft
    case FieldType.TextMap(value)     => wire(rule, value)
    case FieldType.Vec(element, _, _) => wire(rule, element)
    case _                            => ().asRight
  }

  private def enumeration(rule: QName, cases: Vector[(String, BigInt)]): Either[GenError, ModelRule] = {
    val names = cases.map { case (l, _) => CanonicalEmitter.pascal(l) }
    val unnamed = cases.collect { case (l, _) if !Profile.isIdentifier(CanonicalEmitter.pascal(l)) => l }
    val dupNames = names.diff(names.distinct)
    val dupValues = cases.map(_._2).diff(cases.map(_._2).distinct)
    val outOfRange = cases.collect { case (l, v) if v < Profile.IntMin || v > Profile.IntMax => l }
    if (dupNames.nonEmpty || dupValues.nonEmpty) outside(rule, ProfileRefusal.RepeatedEnumeration(dupNames, dupValues)).asLeft
    else if (unnamed.nonEmpty) outside(rule, ProfileRefusal.InvalidEnumerationLabels(unnamed)).asLeft
    else if (outOfRange.nonEmpty) outside(rule, ProfileRefusal.EnumerationOutOfRange(outOfRange)).asLeft
    else ModelRule.Enumeration(cases).asRight
  }

  /**
   * Required and permitted keys of a map rule (a choice alternative). A family, of one kind too, is no record, so no
   * choice holds one as an alternative.
   */
  private def keySets(alt: QName): Either[GenError, UnionAlternative] =
    schema.rule(alt).flatMap {
      case _ if alt.name == Profile.PreviewRule =>
        outside(alt, ProfileRefusal.PreviewAlternative).asLeft
      case Family(_) => outside(alt, ProfileRefusal.NonMapAlternative).asLeft
      case RuleDef(_, RuleBody.Type(RT.MapT(es))) =>
        fields(alt, es).map(fs => UnionAlternative(alt, fs.filterNot(_.optional).map(_.key).toSet, fs.map(_.key).toSet))
      case _ => outside(alt, ProfileRefusal.NonMapAlternative).asLeft
    }

  /**
   * The texts of a choice of text literals only, or of rules that are each one ([[ModelRule.NamedTexts]]), which a union
   * may name as one of its alternatives.
   */
  private def textChoice(alt: QName): Either[GenError, Option[TextChoice]] =
    schema.rule(alt).flatMap {
      case RuleDef(_, RuleBody.Type(RT.LitText(t))) if kindOfOne(alt) =>
        TextChoice(alt, Vector(t), Vector(CanonicalEmitter.pascal(t))).some.asRight
      case RuleDef(_, RuleBody.Type(RT.Choice(as))) =>
        as.traverse {
          case RT.LitText(t) => Some(t)
          case _             => None
        }.map(ts => TextChoice(alt, ts, ts.map(CanonicalEmitter.pascal)))
          .fold(namedTexts(alt, as).map(_.map(ms => TextChoice(alt, ms.map(_.text), ms.map(_.name), named = true))))(_.some.asRight)
      case _ => none[TextChoice].asRight
    }

  /**
   * The text of a rule that is one text literal, with its documentation: never the kinds of a family of one kind, which
   * are a closed choice of their own.
   */
  private def textMember(q: QName): Either[GenError, Option[String]] =
    schema.rule(q).map {
      case RuleDef(_, RuleBody.Type(RT.LitText(t))) if !kindOfOne(q) => Some(t)
      case _                                                         => None
    }

  /**
   * A choice whose alternatives are all rules of one text literal: their names, the prefix they share up to a `-`
   * (`op-` of `op-not`) removed, become the members' identifiers (`Not`; words are split at `-` only, so `op-sha3_256`
   * is `Sha3_256`). `None` when no alternative is such a rule; a choice mixing them with anything else is refused.
   */
  private def namedTexts(q: QName, alts: Vector[RT]): Either[GenError, Option[Vector[NamedText]]] =
    alts.traverse {
      case RT.Ref(a) => textMember(a).map(_.map(a -> _))
      case _         => none[(QName, String)].asRight
    }.flatMap { found =>
      if (found.forall(_.isEmpty)) none[Vector[NamedText]].asRight
      else
        found.sequence.toRight(outside(q, ProfileRefusal.MixedTextAlternatives)).flatMap { members =>
          val names = members.map(_._1.name)
          val shared = names.reduceLeftOption((a, b) => a.zip(b).takeWhile((x, y) => x == y).map(_._1).mkString).getOrElse("")
          val prefix = shared.take(shared.lastIndexOf('-') + 1)
          val named = members.map { case (r, t) => NamedText(Profile.memberName(r.name.drop(prefix.length)), t, schema.doc(r)) }
          val texts = named.map(_.text)
          val ids = named.map(_.name)
          if (texts.distinct.size != texts.size)
            outside(q, ProfileRefusal.RepeatedTexts(texts.diff(texts.distinct))).asLeft
          else
            ids
              .diff(ids.distinct)
              .headOption
              .map(id => GenError.NameClash(q.toString, id, names))
              .orElse(named.find(m => !Profile.isIdentifier(m.name)).map(m => outside(q, ProfileRefusal.InvalidMemberIdentifier(m.name))))
              .toLeft(named.some)
        }
    }

  private def union(rule: QName, refs: Vector[QName], texts: Vector[String]): Either[GenError, ModelRule] =
    refs.traverse(a => textChoice(a).map(_.toRight(a))).flatMap { classified =>
      val choices = classified.collect { case Right(c) => c }
      val all = texts ++ choices.flatMap(_.texts)
      val repeated = all.diff(all.distinct).distinct
      if (repeated.nonEmpty) outside(rule, ProfileRefusal.RepeatedTexts(repeated)).asLeft
      else records(rule, classified.collect { case Left(a) => a }, texts, choices)
    }

  private def records(rule: QName, alts: Vector[QName], texts: Vector[String], choices: Vector[TextChoice]): Either[GenError, ModelRule] =
    alts.traverse(keySets).flatMap { ks =>
      // ambiguous by wire keys (decoding), or by field names (TypeScript encodes a union by its present fields)
      val ambiguous = (for {
        name <- Profile.Namings
        a    <- ks
        b    <- ks
        if CanonicalEmitter.pascal(a.rule.name) < CanonicalEmitter.pascal(b.rule.name) &&
        (a.required.map(name.apply) -- b.allowed.map(name.apply)).isEmpty && (b.required.map(name.apply) -- a.allowed
          .map(name.apply)).isEmpty
      } yield (a.rule, b.rule)).distinct
      if (ambiguous.nonEmpty) GenError.Unsupported(rule.toString, UnsupportedFeature.AmbiguousAlternatives(ambiguous)).asLeft
      else ModelRule.Union(ks, texts, choices).asRight
    }

  /**
   * An error family's field (kind `kind`'s field `key`) holds an integer, a boolean, a kind (an enumeration or a choice
   * of texts), a pattern, a preview, another family, or an array of these with a finite maximum, through aliases: never
   * free text (text or sized text: what an error says is typed, and caller text is a preview), bytes, a map, an
   * unbounded array or a record, so what an error holds stays bounded by what its kind admits.
   */
  private def errorField(rule: QName, kind: String, key: String, t: FieldType, seen: Set[QName]): Either[GenError, Unit] = t match {
    case FieldType.Uint | FieldType.Int | FieldType.Nint | FieldType.Bool => ().asRight
    case FieldType.IntRange(_, _) | FieldType.Matching(_, _)              => ().asRight
    case FieldType.Preview                                                => ().asRight
    case FieldType.Text | FieldType.SizedText(_, _)                       => outside(rule, ProfileRefusal.FreeTextInError(kind, key)).asLeft
    case FieldType.Vec(element, _, Some(_))                               => errorField(rule, kind, key, element, seen)
    case FieldType.Vec(_, _, None)                                        => outside(rule, ProfileRefusal.UnboundedErrorArray).asLeft
    case FieldType.Ref(q) if seen(q)                                      => outside(rule, ProfileRefusal.AliasCycle(q)).asLeft
    case FieldType.Ref(q) =>
      schema.rule(q).flatMap {
        // another error family, nested: checked on its own, and never back to this one
        case Family(_) =>
          nests(q, rule).flatMap(nested => Either.cond(!nested, (), outside(rule, ProfileRefusal.NestedError(q, rule))))
        case _ =>
          this.rule(q).flatMap {
            case ModelRule.Alias(target)         => errorField(rule, kind, key, target, seen + q)
            case ModelRule.Enumeration(_)        => ().asRight
            case ModelRule.NamedTexts(_)         => ().asRight
            case ModelRule.Union(Vector(), _, _) => ().asRight
            case _                               => outside(rule, ProfileRefusal.ErrorField(FieldType.Ref(q))).asLeft
          }
      }
    case other => outside(rule, ProfileRefusal.ErrorField(other)).asLeft
  }

  /**
   * The error families an error family's fields name: directly, as an array's elements, or through aliases (of a
   * family, or of an array of one), so no path back to a family is hidden. A rule that does not resolve keeps its own
   * error.
   */
  private def nested(q: QName): Either[GenError, Set[QName]] = {
    @scala.annotation.tailrec
    def named(todo: List[RT], seen: Set[QName], found: Set[QName]): Either[GenError, Set[QName]] = todo match {
      case Nil                                               => found.asRight
      case RT.Arr(Vector(REntry(_, _, _, inner, _))) :: rest => named(inner :: rest, seen, found)
      case RT.Ref(r) :: rest if seen(r)                      => named(rest, seen, found)
      case RT.Ref(r) :: rest =>
        schema.rule(r) match {
          case Left(e)                                => e.asLeft
          case Right(Family(_))                       => named(rest, seen + r, found + r)
          case Right(RuleDef(_, RuleBody.Type(body))) => named(body :: rest, seen + r, found)
          case Right(_)                               => named(rest, seen + r, found)
        }
      case _ :: rest => named(rest, seen, found)
    }
    schema.rule(q).flatMap {
      case Family(alternatives) =>
        named(alternatives.flatten.toList.map(_.value), Set.empty, Set.empty)
      case _ => Set.empty[QName].asRight
    }
  }

  /**
   * The error families a wire rule's type reaches, in the order first met: named directly, or through other rules
   * (records, aliases, choices, arrays and maps, in any module), never through a family's own fields.
   */
  private def familiesReached(start: RT): Either[GenError, Vector[QName]] = {
    def parts(t: RT): List[RT] = t match {
      case RT.MapT(es)   => es.toList.map(_.value)
      case RT.Arr(es)    => es.toList.map(_.value)
      case RT.Choice(as) => as.toList
      case _             => Nil
    }
    @scala.annotation.tailrec
    def go(todo: List[RT], seen: Set[QName], found: Vector[QName]): Either[GenError, Vector[QName]] = todo match {
      case Nil                          => found.asRight
      case RT.Ref(r) :: rest if seen(r) => go(rest, seen, found)
      case RT.Ref(r) :: rest =>
        schema.rule(r) match {
          case Left(e)                                => e.asLeft
          case Right(Family(_))                       => go(rest, seen + r, found :+ r)
          case Right(RuleDef(_, RuleBody.Type(body))) => go(body :: rest, seen + r, found)
          case Right(_)                               => go(rest, seen + r, found)
        }
      case t :: rest => go(parts(t) ++ rest, seen, found)
    }
    go(List(start), Set.empty, Vector.empty)
  }

  /**
   * A wire rule's families: none outside a vector schema ([[ModuleRole]]). A vector schema's may hold any: no family
   * holds free text ([[errorField]]), so a vector records none (conformance.md section 2).
   */
  private def wireFamilies(q: QName, body: RT): Either[GenError, Unit] =
    familiesReached(body).flatMap { families =>
      ModuleRole.of(q.module) match {
        case ModuleRole.Plain   => families.headOption.map(f => outside(q, ProfileRefusal.ErrorFamilyReached(f))).toLeft(())
        case ModuleRole.Vectors => ().asRight
      }
    }

  /** Whether family `from` reaches family `to` through nested fields (itself included). */
  private def nests(from: QName, to: QName): Either[GenError, Boolean] = {
    @scala.annotation.tailrec
    def go(frontier: List[QName], seen: Set[QName]): Either[GenError, Boolean] = frontier match {
      case Nil                  => false.asRight
      case q :: _ if q == to    => true.asRight
      case q :: rest if seen(q) => go(rest, seen)
      case q :: rest =>
        nested(q) match {
          case Left(e)   => e.asLeft
          case Right(ns) => go(ns.toList.sortBy(_.toString) ++ rest, seen + q)
        }
    }
    go(List(from), Set.empty)
  }

  private def errorFamily(q: QName, alternatives: Vector[Vector[REntry]]): Either[GenError, ModelRule] = {
    val kindRule = kindRuleOf(q)
    alternatives.traverse { es =>
      // every "kind" entry is the discriminator: a second one, or one that is not a literal, would be lost
      es.filter(_.key.contains(RKey.TextKey("kind"))) match {
        case Vector(e @ REntry(occ, _, _, RT.LitText(k), _)) if occ == Occ.Once && k.matches("[A-Z][A-Za-z0-9]*") =>
          fields(q, es.filterNot(_.key.contains(RKey.TextKey("kind"))), inError = true)
            .flatMap(fs =>
              fs.traverse_(f => errorField(q, k, f.key, f.tpe, Set.empty)).as(ErrorCase(k, CanonicalEmitter.pascal(k), fs, e.doc))
            )
        case Vector(REntry(occ, _, _, RT.LitText(k), _)) if occ == Occ.Once =>
          outside(q, ProfileRefusal.InvalidErrorKind(k)).asLeft
        case _ => outside(q, ProfileRefusal.ErrorKindField(es)).asLeft
      }
    }.flatMap { cases =>
      val kinds = cases.map(_.kind)
      if (kinds.distinct.size != kinds.size)
        outside(q, ProfileRefusal.RepeatedErrorKinds(kinds.diff(kinds.distinct))).asLeft
      else
        // a family without a kind rule lists no kinds; a kind rule that is there but does not resolve keeps its own error
        schema.lookup(kindRule).fold(none[TextChoice].asRight[GenError])(_ => textChoice(kindRule)).flatMap {
          case Some(choice) if choice.texts == kinds =>
            ModelRule.ErrorFamily(kindRule, cases.zip(choice.names).map((c, member) => c.copy(member = member))).asRight
          case listed => outside(q, ProfileRefusal.ErrorKindOrder(kindRule, kinds, listed.map(_.texts))).asLeft
        }
    }
  }

  /** The model of one rule, or the first profile violation. */
  def rule(q: QName): Either[GenError, ModelRule] =
    schema.rule(q).flatMap {
      case RuleDef(_, body) if q.name == Profile.PreviewRule =>
        val shape = outside(q, ProfileRefusal.PreviewShape(body))
        body match {
          case RuleBody.Type(RT.MapT(es)) =>
            fields(q, es)
              .flatMap(fs => Either.cond(fs.map(_.copy(doc = Vector.empty)) == Profile.PreviewFields, ModelRule.PreviewType, shape))
          case _ => shape.asLeft
        }
      case RuleDef(_, RuleBody.Type(t @ Profile.TextMapOf(_))) =>
        fieldType(q, t).flatTap(wire(q, _)).flatTap(_ => wireFamilies(q, t)).map(ModelRule.Alias(_))
      case Family(alternatives) => errorFamily(q, alternatives)
      case RuleDef(_, RuleBody.Type(t @ RT.MapT(es))) =>
        fields(q, es).flatTap(_.traverse_(f => wire(q, f.tpe))).flatTap(_ => wireFamilies(q, t)).map(ModelRule.Record(_))
      case RuleDef(_, RuleBody.Type(RT.IntEnum(cs))) => enumeration(q, cs)
      case RuleDef(_, RuleBody.Type(RT.LitInt(v))) =>
        Either.cond(v >= 0 && v <= Profile.UintMax, ModelRule.Constant(v), outside(q, ProfileRefusal.ConstantOutOfRange(v)))
      // the kinds of a family of one kind: a closed choice of its one text
      case RuleDef(_, RuleBody.Type(RT.LitText(t))) if kindOfOne(q) => ModelRule.Union(Vector(), Vector(t), Vector()).asRight
      case RuleDef(_, RuleBody.Type(RT.LitText(t)))                 => ModelRule.TextMember(t).asRight
      case RuleDef(_, RuleBody.Type(RT.Choice(alts))) if namedTexts(q, alts).exists(_.isDefined) =>
        namedTexts(q, alts).map(ms => ModelRule.NamedTexts(ms.getOrElse(Vector.empty)))
      case RuleDef(_, RuleBody.Type(RT.Choice(alts))) =>
        namedTexts(q, alts) >> alts.traverse {
          case RT.Ref(a)     => Left(a).some
          case RT.LitText(t) => Right(t).some
          case _             => none[Either[QName, String]]
        }
          .toRight(outside(q, ProfileRefusal.InlineChoice(alts)))
          .flatMap(as => union(q, as.collect { case Left(a) => a }, as.collect { case Right(t) => t }))
          .flatTap(_ => wireFamilies(q, RT.Choice(alts)))
      case RuleDef(_, RuleBody.Type(t))      => fieldType(q, t).flatTap(wire(q, _)).flatTap(_ => wireFamilies(q, t)).map(ModelRule.Alias(_))
      case RuleDef(_, RuleBody.GroupBody(_)) => outside(q, ProfileRefusal.GroupRule).asLeft
    }

  /** Every rule of a module in name order, with its model. */
  def module(name: String): Either[GenError, Vector[(QName, ModelRule)]] =
    schema.modules
      .get(name)
      .toRight(GenError.UnknownModule(name, "configuration"))
      .flatMap(m => m.rules.keys.toVector.sorted.map(QName(name, _)).traverse(q => rule(q).map(q -> _)))
}

object Profile {

  /**
   * An array occurrence's bounds as sizes, if they are: `0 <= min <= max <= `[[Schema.MaxSizeBound]] (`max` unbounded
   * when absent, `min` then at most the bound), conformance.md section 6, the rule every SDK's codecs apply.
   */
  def arrayBounds(occ: Occ): Option[(Int, Option[Int])] =
    Option.when(occ.min >= 0 && occ.min <= occ.max.getOrElse(Schema.MaxSizeBound) && occ.max.forall(_ <= Schema.MaxSizeBound))(
      occ.min.toInt -> occ.max.map(_.toInt)
    )

  /**
   * The `.regexp` patterns of the profile. Each SDK implements these as named validators instead of carrying a
   * regular-expression engine; adding one means adding it to every SDK core.
   */
  /** A [[ModelRule.NamedTexts]] member's identifier from its rule's name (prefix removed): words split at `-` only. */
  def memberName(s: String): String = s.split("-").toList.filter(_.nonEmpty).map(w => w.take(1).toUpperCase + w.drop(1)).mkString

  /** Whether `s` is an identifier in every target language (ASCII letters, digits and `_`, not starting with a digit). */
  def isIdentifier(s: String): Boolean = s != "_" && s.matches("[A-Za-z_][A-Za-z0-9_]*")

  /** Members of `Object.prototype`: a field with one of these names would be "present" on every object. */
  val ObjectMembers: Set[String] = Set(
    "constructor",
    "hasOwnProperty",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toLocaleString",
    "toString",
    "valueOf",
    "__proto__",
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__"
  )

  /** The rule that is each SDK's `Preview`, and the fields its body must have: the preview's normative fields. */
  val PreviewRule: String = "preview"

  /** The longest text a preview describes: 2^53 - 1 UTF-8 bytes, which every SDK holds exactly (TypeScript a `number`). */
  val MaxPreviewLength: BigInt = (BigInt(1) << 53) - 1

  val PreviewFields: Vector[ProfileField] =
    Vector(ProfileField("head", false, FieldType.Text), ProfileField("length", false, FieldType.IntRange(0, MaxPreviewLength)))

  /** CDDL `int` (RFC 8610: major types 0 and 1). */
  val IntMin: BigInt = -(BigInt(1) << 64)
  val IntMax: BigInt = (BigInt(1) << 64) - 1

  /** CDDL `uint` (major type 0): the range of a constant. */
  val UintMax: BigInt = IntMax

  val Patterns: Vector[String] =
    Vector("([0-9a-f]{2})*", "0x([0-9a-f]{2})*", "0|[1-9][0-9]*", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*")

  /**
   * How each emitter names a wire key: the key itself, camelCase (Scala, TypeScript), snake_case (Rust) and PascalCase
   * (Go, whose exported names `xY` and `XY` would both make `XY`).
   */
  enum Naming {
    case Wire, Camel, Snake, Pascal

    def apply(key: String): String = this match {
      case Wire   => key
      case Camel  => CanonicalEmitter.fieldName(key).stripPrefix("`").stripSuffix("`")
      case Snake  => RustEmitter.fieldName(key)
      case Pascal => GoEmitter.fieldName(key)
    }
  }

  val Namings: Vector[Naming] = Naming.values.toVector

  /** A choice of inline maps, its alternatives `//` in one map rule: an error family's shape (`{ "kind": "A", ... // "kind": "B" }`). */
  object ErrorFamilyOf {
    def unapply(t: RT): Option[Vector[Vector[REntry]]] = t match {
      case RT.Choice(alts) if alts.size > 1 =>
        alts.traverse {
          case RT.MapT(es) if !TextMapOf.unapply(RT.MapT(es)).isDefined => Some(es)
          case _                                                        => None
        }
      case _ => None
    }
  }

  /** `{ * text => T }`: a map with arbitrary text keys. */
  object TextMapOf {
    def unapply(t: RT): Option[RT] = t match {
      case RT.MapT(Vector(REntry(occ, _, Some(RKey.OfType(RT.Prim(PrimKind.Text), _)), value, _))) if occ == Occ.Star =>
        Some(value)
      case _ => None
    }
  }
}
