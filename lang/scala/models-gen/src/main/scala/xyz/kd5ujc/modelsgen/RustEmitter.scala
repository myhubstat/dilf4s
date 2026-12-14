package xyz.kd5ujc.modelsgen

import cats.syntax.all._

/**
 * Emits Rust for the dilf4s canonical profile ([[Profile]]): one module per schema file, against the runtime in
 * `lang/rust/core/src/codec.rs`. The output mirrors [[CanonicalEmitter]]: the same rules, the same shape checks, the
 * same field order. Rust-specific choices:
 *
 *   - a record is a struct; a field holding a literal (`"version": 1`) carries no data, so it is left out of the struct
 *     and written and checked by the codec
 *   - an enumeration is a fieldless enum; a union is an enum with one variant per alternative (a choice of texts it
 *     names is one variant holding that choice's enum)
 *   - an error family is an enum with a variant per kind, `kind()`, `Display`, `core::error::Error` and a codec: a map
 *     of its `"kind"` and that kind's fields, decoded by its kind first (`c::kind_of`)
 *   - an alias is a type alias plus a codec constant (`TREE_INDEX`)
 *   - integer ranges use the smallest of `u32`, `u64`, `i32`, `i64` that holds them, otherwise `BigInt`; a byte
 *     string of one fixed size is an array `[u8; N]`
 *   - a field whose type contains its own record by value is boxed
 *
 * Output is deterministic and clippy-clean; it is not rustfmt-formatted (the parent module is `#[rustfmt::skip]`).
 */
final class RustEmitter(
  models:  Map[QName, ModelRule],
  docs:    QName => Vector[String] = _ => Vector.empty,
  schemas: String = "shared/schemas"
) {

  /** Where the schemas were read from, on one line of a doc comment. */
  private val schemaDir: String = schemas.flatMap {
    case '\n' => "\\n"
    case '\r' => "\\r"
    case c    => c.toString
  }

  import RustEmitter._

  private def outside(rule: QName, what: ProfileRefusal): GenError =
    GenError.Unsupported(rule.toString, UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Rust, what)))

  private def typeName(q: QName): String = CanonicalEmitter.pascal(q.name)

  private def path(from: String, q: QName, name: String): String =
    if (q.module == from) name else s"super::${CanonicalEmitter.packageSegment(q.module)}::$name"

  /** Rules reachable from each rule through fields held by value (not through `Vec` or maps). */
  private val byValue: Map[QName, Set[QName]] = {
    def refs(t: FieldType): Set[QName] = t match {
      case FieldType.Ref(q) => Set(q)
      case _                => Set.empty
    }
    models.map {
      case (q, ModelRule.Record(fs))            => q -> fs.flatMap(f => refs(f.tpe)).toSet
      case (q, ModelRule.Union(as, _, cs))      => q -> (as.map(_.rule) ++ cs.map(_.rule)).toSet
      case (q, ModelRule.ErrorFamily(_, cases)) => q -> cases.flatMap(_.fields.flatMap(f => refs(f.tpe))).toSet
      case (q, ModelRule.Alias(t))              => q -> refs(t)
      case (q, _)                               => q -> Set.empty[QName]
    }
  }

  private def reaches(from: QName, to: QName): Boolean = {
    @scala.annotation.tailrec
    def go(frontier: List[QName], seen: Set[QName]): Boolean = frontier match {
      case Nil                  => false
      case q :: _ if q == to    => true
      case q :: rest if seen(q) => go(rest, seen)
      case q :: rest            => go(byValue.getOrElse(q, Set.empty).toList ++ rest, seen + q)
    }
    go(List(from), Set.empty)
  }

  /** Whether a field holds an error family directly (not through an alias). */
  private def family(t: FieldType): Boolean = t match {
    case FieldType.Ref(q) =>
      models.get(q) match {
        case Some(ModelRule.ErrorFamily(_, _)) => true
        case _                                 => false
      }
    case _ => false
  }

  /** Rust type, codec type and codec expression of a field or element type. */
  private enum Storage { case Data, Literal }
  private final case class Rs(tpe: String, codecType: String, codec: String, storage: Storage = Storage.Data)

  /**
   * `from` is the module the code is emitted into: an alias's target is expanded in the alias's own context (`rule`),
   * but every path in the result is written relative to `from`.
   */
  private def rs(rule: QName, t: FieldType, resolving: Set[QName], from: String): Either[GenError, Rs] = t match {
    case FieldType.Uint     => Rs("u64", "c::U64In", "c::UINT").asRight
    case FieldType.Int      => Rs("i128", "c::I128In", "c::INT").asRight
    case FieldType.Nint     => Rs("i128", "c::I128In", "c::NINT").asRight
    case FieldType.Bytes    => Rs("Vec<u8>", "c::Bytes", "c::Bytes").asRight
    case FieldType.Text     => Rs("String", "c::Text", "c::Text").asRight
    case FieldType.Bool     => Rs("bool", "c::Bool", "c::Bool").asRight
    case FieldType.AnyValue => Rs("c::Value", "c::Any", "c::Any").asRight
    case FieldType.IntRange(lo, hi) =>
      NativeInteger
        .forRange(lo, hi)
        .fold(Rs("c::BigInt", "c::BigIntIn", s"c::BigIntIn { lo: Some(${bigBound(lo)}), hi: Some(${bigBound(hi)}) }")) { n =>
          Rs(n.rustType, s"c::${n.rustCodec}", s"c::${n.rustCodec} { lo: ${number(lo)}, hi: ${number(hi)} }")
        }
        .asRight
    case FieldType.SizedBytes(lo, hi) if lo == hi => Rs(s"[u8; $lo]", s"c::FixedBytes<$lo>", s"c::FixedBytes::<$lo>").asRight
    case FieldType.SizedBytes(lo, hi)             => Rs("Vec<u8>", "c::SizedBytes", s"c::SizedBytes { lo: $lo, hi: ${bound(hi)} }").asRight
    case FieldType.SizedText(lo, hi)              => Rs("String", "c::SizedText", s"c::SizedText { lo: $lo, hi: ${bound(hi)} }").asRight
    case FieldType.Matching(p, None)              => Rs("String", "c::Matching", s"c::Matching(c::TextPattern::${patternName(p)})").asRight
    case FieldType.Matching(p, Some((lo, hi))) =>
      Rs(
        "String",
        "c::SizedMatching",
        s"c::SizedMatching { pattern: c::TextPattern::${patternName(p)}, lo: $lo, hi: ${bound(hi)} }"
      ).asRight
    case FieldType.LitInt(v)  => Rs("()", "c::LiteralInt", s"c::LiteralInt($v)", Storage.Literal).asRight
    case FieldType.LitText(v) => Rs("()", "c::LiteralText", s"c::LiteralText(${string(v)})", Storage.Literal).asRight
    // an error's field: the core's Preview, decoded only as `Preview::of` could have built it
    case FieldType.Preview => Rs("c::Preview", "c::Previewed", "c::Previewed").asRight
    case FieldType.Ref(q) =>
      models.get(q).toRight(GenError.UnresolvedName(rule.module, q.name)).flatMap {
        case ModelRule.Alias(_) if resolving(q) => outside(rule, ProfileRefusal.AliasCycle(q)).asLeft
        case ModelRule.Alias(target) =>
          rs(q, target, resolving + q, from)
            .flatMap(r => element(rule, r).as(Rs(path(from, q, typeName(q)), r.codecType, path(from, q, constName(q)))))
        case _ =>
          val n = path(from, q, typeName(q))
          Rs(n, s"c::ModelOf<$n>", s"c::ModelOf::<$n>::NEW").asRight
      }
    case FieldType.TextMap(value) =>
      rs(rule, value, resolving, from).flatMap(v =>
        element(rule, v).as(Rs(s"BTreeMap<String, ${v.tpe}>", s"c::TextMapOf<${v.codecType}>", s"c::TextMapOf(${v.codec})"))
      )
    case FieldType.Vec(e, min, max) =>
      rs(rule, e, resolving, from).flatMap(v =>
        element(rule, v).as(
          Rs(
            s"Vec<${v.tpe}>",
            s"c::VecOf<${v.codecType}>",
            s"c::VecOf { element: ${v.codec}, min: $min, max: ${max.fold("None")(m => s"Some($m)")} }"
          )
        )
      )
  }

  /** Literals carry no data, so they only make sense as required record fields. */
  private def element(rule: QName, r: Rs): Either[GenError, Unit] =
    Either.cond(r.storage == Storage.Data, (), outside(rule, ProfileRefusal.LiteralOutsideRecord))

  /** A rule's doc comment: where it is defined (and `more`), then its CDDL comment. */
  private def doc(rule: QName, more: String = ""): String =
    (s"/// `${rule.name}` (`$schemaDir/${rule.module}.cddl`).$more" +: Vector(lines(CanonicalEmitter.paragraph(docs(rule)), ""))
      .filter(_.nonEmpty))
      .mkString("\n")

  /** Rust doc comment lines at `indent`, one per line: brackets escaped, so prose never reads as an intra-doc link. */
  private def lines(text: Vector[String], indent: String): String =
    text.map(l => if (l.isEmpty) s"$indent///" else s"$indent/// ${l.replace("[", "\\[").replace("]", "\\]")}").mkString("\n")

  /** Documentation from the schema when it has some, else `fallback` (written as is: it may hold an intra-doc link). */
  private def documented(text: Vector[String], fallback: String, indent: String): String =
    if (text.isEmpty) s"$indent/// $fallback" else lines(text, indent)

  private final case class Field(key: String, name: String, rs: Rs, optional: Boolean, boxed: Boolean, doc: Vector[String])

  private def fields(rule: QName, profiled: Vector[ProfileField]): Either[GenError, Vector[Field]] =
    profiled.traverse { f =>
      rs(rule, f.tpe, Set.empty, rule.module).flatMap { r =>
        val boxed = f.tpe match {
          case FieldType.Ref(q) => reaches(q, rule)
          case _                => false
        }
        if (r.storage == Storage.Literal && f.optional) outside(rule, ProfileRefusal.OptionalLiteral(f.key)).asLeft
        else
          Field(
            f.key,
            fieldName(f.key),
            if (boxed) Rs(s"Box<${r.tpe}>", s"c::Boxed<${r.codecType}>", s"c::Boxed(${r.codec})") else r,
            f.optional,
            boxed,
            f.doc
          ).asRight
      }
    }.flatMap { fs =>
      fs.groupBy(_.name)
        .toVector
        .sortBy(_._1)
        .collectFirst { case (n, xs) if xs.size > 1 => GenError.NameClash(rule.toString, n, xs.map(_.key)) }
        .toLeft(fs)
    }

  // ---- recursive models: walks that keep their own stacks (conformance.md section 4)

  /** The rules each rule refers to, through any field, element, map value, alias or alternative. */
  private val refersTo: Map[QName, Set[QName]] = {
    def refs(t: FieldType): Set[QName] = t match {
      case FieldType.Ref(q)       => Set(q)
      case FieldType.Vec(e, _, _) => refs(e)
      case FieldType.TextMap(v)   => refs(v)
      case _                      => Set.empty
    }
    models.map {
      case (q, ModelRule.Record(fs))            => q -> fs.flatMap(f => refs(f.tpe)).toSet
      case (q, ModelRule.Union(as, _, cs))      => q -> (as.map(_.rule) ++ cs.map(_.rule)).toSet
      case (q, ModelRule.ErrorFamily(_, cases)) => q -> cases.flatMap(_.fields.flatMap(f => refs(f.tpe))).toSet
      case (q, ModelRule.Alias(t))              => q -> refs(t)
      case (q, _)                               => q -> Set.empty[QName]
    }
  }

  /** The rules each rule reaches through one reference or more. */
  private lazy val reached: Map[QName, Set[QName]] = {
    @scala.annotation.tailrec
    def go(frontier: List[QName], seen: Set[QName]): Set[QName] = frontier match {
      case Nil                  => seen
      case q :: rest if seen(q) => go(rest, seen)
      case q :: rest            => go(refersTo.getOrElse(q, Set.empty).toList ++ rest, seen + q)
    }
    models.keySet.iterator.map(q => q -> go(refersTo.getOrElse(q, Set.empty).toList, Set.empty)).toMap
  }

  /** Where a field holds the recursive rule: the rule itself, or within an array's elements or a map's values. */
  private enum Holding {
    case Node
    case Elements(of: Holding)
    case Values(of: Holding)
  }

  /** Where `t` holds `pivot`, aliases read through, if it does. */
  private def holding(t: FieldType, pivot: QName, seen: Set[QName] = Set.empty): Option[Holding] = t match {
    case FieldType.Ref(q) if q == pivot => Some(Holding.Node)
    case FieldType.Ref(q) if !seen(q) =>
      models.get(q) match {
        case Some(ModelRule.Alias(target)) => holding(target, pivot, seen + q)
        case _                             => None
      }
    case FieldType.Vec(e, _, _) => holding(e, pivot, seen).map(Holding.Elements(_))
    case FieldType.TextMap(v)   => holding(v, pivot, seen).map(Holding.Values(_))
    case _                      => None
  }

  /** The rules of `cycle` that `t` holds, aliases read through (an alias is a name, not a value). */
  private def held(t: FieldType, cycle: Set[QName], seen: Set[QName] = Set.empty): Set[QName] = t match {
    case FieldType.Ref(q) if seen(q) => Set.empty
    case FieldType.Ref(q) =>
      models.get(q) match {
        case Some(ModelRule.Alias(target)) => held(target, cycle, seen + q)
        case _                             => Set(q).filter(cycle)
      }
    case FieldType.Vec(e, _, _) => held(e, cycle, seen)
    case FieldType.TextMap(v)   => held(v, cycle, seen)
    case _                      => Set.empty
  }

  /**
   * The rule `rule`'s cycle passes through, which the walks are generated for: the one rule the cycle's records hold
   * (a record, or a choice of the cycle's other records), or none when `rule` is on no cycle. A cycle whose records
   * hold more than one of its rules is refused: a walk keeps a stack of one rule.
   */
  private def pivotOf(rule: QName): Either[GenError, Option[QName]] = {
    val cycle = reached.getOrElse(rule, Set.empty).filter(r => reached.getOrElse(r, Set.empty)(rule))
    val holds = cycle.toVector.flatMap(q =>
      models.get(q).collect { case ModelRule.Record(fs) => fs.flatMap(f => held(f.tpe, cycle)) }.getOrElse(Vector.empty)
    )
    holds.distinct.sortBy(q => (q.module, q.name)) match {
      case _ if cycle.isEmpty => None.asRight
      case Vector(p)          => Some(p).asRight
      case several            => outside(rule, ProfileRefusal.RecursionThroughSeveral(several)).asLeft
    }
  }

  /** Whether values of `t` are `Copy` in Rust, so a walk copies rather than clones them. */
  private def copied(t: FieldType, seen: Set[QName] = Set.empty): Boolean = t match {
    case FieldType.Uint | FieldType.Int | FieldType.Nint | FieldType.Bool => true
    case FieldType.IntRange(lo, hi)                                       => NativeInteger.forRange(lo, hi).nonEmpty
    case FieldType.SizedBytes(lo, hi)                                     => lo == hi
    case FieldType.Ref(q) if !seen(q) =>
      models.get(q).exists {
        case ModelRule.Alias(target)   => copied(target, seen + q)
        case ModelRule.Enumeration(_)  => true
        case ModelRule.NamedTexts(_)   => true
        case ModelRule.Union(as, _, _) => as.isEmpty
        case _                         => false
      }
    case _ => false
  }

  /** What comparing two values of a field's Rust type costs, which orders a walk's checks: the cheap ones first. */
  private enum Cost {

    /** A scalar compared in O(1): an integer, a flag, a choice of texts. */
    case Scalar

    /** A text, an array or a map: its length, compared first, then its contents. */
    case Measured

    /** Contents with no length to compare first: fixed bytes, a big integer, a value, a record. */
    case Content
  }

  /** The [[Cost]] of comparing values of `t`. */
  private def cost(t: FieldType, seen: Set[QName] = Set.empty): Cost = t match {
    case FieldType.SizedBytes(lo, hi) if lo == hi => Cost.Content
    case FieldType.Bytes | FieldType.SizedBytes(_, _) | FieldType.Text | FieldType.SizedText(_, _) | FieldType.Matching(_, _) |
        FieldType.Vec(_, _, _) | FieldType.TextMap(_) =>
      Cost.Measured
    case FieldType.Ref(q) if !seen(q) =>
      models.get(q) match {
        case Some(ModelRule.Alias(target)) => cost(target, seen + q)
        case _                             => if (copied(t)) Cost.Scalar else Cost.Content
      }
    case _ => if (copied(t)) Cost.Scalar else Cost.Content
  }

  /**
   * A value of `t` that holds no rule of `avoid`, cheapest first (a text, then a choice of texts, then the record of
   * fewest fields, a family's kind of fewest fields), written in module `from`; none when every value of `t` holds one.
   * A walk puts it where a child is still to come or was taken, and never reads it: it is a value of the Rust type, which
   * the schema may refuse (an empty array of at least one element).
   */
  private def placeholder(t: FieldType, avoid: Set[QName], from: String, seen: Set[QName]): Option[String] = t match {
    case FieldType.Uint | FieldType.Int | FieldType.Nint => Some("0")
    case FieldType.IntRange(lo, hi)                      => Some(NativeInteger.forRange(lo, hi).fold("c::BigInt::default()")(_ => "0"))
    case FieldType.Bool                                  => Some("false")
    case FieldType.AnyValue                              => Some("c::Value::Null")
    case FieldType.Preview                               => Some("c::Preview::of(\"\")")
    case FieldType.SizedBytes(lo, hi) if lo == hi        => Some(s"[0; $lo]")
    case FieldType.Bytes | FieldType.SizedBytes(_, _)    => Some("Vec::new()")
    case FieldType.Text | FieldType.SizedText(_, _) | FieldType.Matching(_, _) => Some("String::new()")
    case FieldType.Vec(_, _, _)                                                => Some("Vec::new()")
    case FieldType.TextMap(_)                                                  => Some("BTreeMap::new()")
    case FieldType.Ref(q) if avoid(q) || seen(q)                               => None
    case FieldType.Ref(q) =>
      models.get(q).flatMap {
        case ModelRule.Alias(target) => placeholder(target, avoid, from, seen + q)
        case _                       => valueOf(q, avoid, from, seen + q)
      }
    case _ => None
  }

  /** [[placeholder]] of rule `q` itself. */
  private def valueOf(q: QName, avoid: Set[QName], from: String, seen: Set[QName], named: Option[String] = None): Option[String] = {
    val name = named.getOrElse(path(from, q, typeName(q)))
    models.get(q).flatMap {
      case ModelRule.Enumeration(cases)  => cases.headOption.map { case (l, _) => s"$name::${CanonicalEmitter.pascal(l)}" }
      case ModelRule.NamedTexts(members) => members.headOption.map(m => s"$name::${m.name}")
      case ModelRule.Record(fs) =>
        filled(
          q,
          fs.filter(f =>
            f.tpe match {
              case FieldType.LitInt(_) | FieldType.LitText(_) => false
              case _                                          => true
            }
          ),
          avoid,
          from,
          seen
        ).map(vs => if (vs.isEmpty) name else s"$name { ${vs.mkString(", ")} }")
      case ModelRule.ErrorFamily(_, cases) =>
        cases
          .sortBy(_.fields.size)
          .iterator
          .flatMap(c =>
            filled(q, c.fields, avoid, from, seen)
              .map(vs => if (vs.isEmpty) s"$name::${c.kind}" else s"$name::${c.kind} { ${vs.mkString(", ")} }")
          )
          .nextOption()
      case ModelRule.Union(as, texts, cs) =>
        def fewest(a: UnionAlternative) = models.get(a.rule).collect { case ModelRule.Record(fs) => fs.size }.getOrElse(Int.MaxValue)
        texts.headOption
          .map(t => s"$name::${CanonicalEmitter.pascal(t)}")
          .orElse(
            cs.headOption
              .flatMap(ch => ch.names.headOption.map(m => s"$name::${typeName(ch.rule)}(${path(from, ch.rule, typeName(ch.rule))}::$m)"))
          )
          .orElse(
            as.sortBy(fewest)
              .iterator
              .flatMap(a => placeholder(FieldType.Ref(a.rule), avoid, from, seen).map(v => s"$name::${typeName(a.rule)}($v)"))
              .nextOption()
          )
      case _ => None
    }
  }

  /** `name: value` for each of rule `q`'s fields `fs`, a [[placeholder]] for each, `None` for an optional one. */
  private def filled(q: QName, fs: Vector[ProfileField], avoid: Set[QName], from: String, seen: Set[QName]): Option[Vector[String]] =
    fs.traverse { f =>
      val boxed = f.tpe match {
        case FieldType.Ref(r) => reaches(r, q)
        case _                => false
      }
      if (f.optional) Some(s"${fieldName(f.key)}: None")
      else placeholder(f.tpe, avoid, from, seen).map(v => s"${fieldName(f.key)}: ${if (boxed) s"Box::new($v)" else v}")
    }

  /** A data field of a record a walk takes apart: its Rust name, and where it holds the recursive rule, if it does. */
  private final case class Part(name: String, optional: Boolean, boxed: Boolean, copy: Boolean, cost: Cost, holds: Option[Holding]) {

    /** The field's name as a derived `Debug` shows it. */
    def shown: String = name.stripPrefix("r#")
  }

  /** The data fields of record `rule`, each with where it holds `pivot`. */
  private def parts(rule: QName, pivot: QName): Either[GenError, Vector[Part]] =
    models.get(rule) match {
      case Some(ModelRule.Record(fs)) =>
        fields(rule, fs).map(_.zip(fs).collect {
          case (f, p) if f.rs.storage == Storage.Data =>
            Part(f.name, f.optional, f.boxed, copied(p.tpe), cost(p.tpe), holding(p.tpe, pivot))
        })
      case _ => Vector.empty.asRight
    }

  /** One alternative of a recursive choice: a record (with its data fields), a text, or a choice of texts. */
  private enum Alternative {
    case Of(variant: String, tpe: String, parts: Vector[Part])
    case Text(variant: String)
    case Choice(variant: String)
  }

  /** The source of `pivot`'s walks, for a recursive rule that is its cycle's pivot ([[pivotOf]]); none for any other. */
  private def recursion(rule: QName): Either[GenError, Option[String]] =
    pivotOf(rule).flatMap {
      case Some(p) if p == rule =>
        valueOf(p, Set(p), p.module, Set(p), Some("Self")).toRight(outside(p, ProfileRefusal.RecursionWithoutLeaf(p))).flatMap { leaf =>
          models.get(p) match {
            case Some(ModelRule.Union(as, texts, cs)) =>
              as.traverse(a => parts(a.rule, p).map(ps => Alternative.Of(typeName(a.rule), path(p.module, a.rule, typeName(a.rule)), ps)))
                .map(rs =>
                  Some(
                    walks(
                      typeName(p),
                      leaf,
                      Left(
                        rs ++ texts.map(t => Alternative.Text(CanonicalEmitter.pascal(t))) ++ cs
                          .map(ch => Alternative.Choice(typeName(ch.rule)))
                      )
                    )
                  )
                )
            case _ => parts(p, p).map(ps => Some(walks(typeName(p), leaf, Right(ps))))
          }
        }
      case _ => None.asRight
    }

  /** The derive a model has: none of `Clone`, `Debug` and `PartialEq` for a recursive rule's pivot, whose walks implement them. */
  private def derives(walked: Option[String], all: String): String =
    walked.fold(s"#[derive($all)]")(_ =>
      "///\n/// It holds itself, as deep as a caller builds it: its `Clone`, `PartialEq` and `Drop` keep their own stacks, and\n/// its `Debug` shows `c::DEBUG_DEPTH` levels (conformance.md section 4)."
    )

  /**
   * The walks of recursive model `n` (a choice of `alternatives`, or a record of `fields`): its `Clone`, `PartialEq` and
   * `Drop`, each with a stack of its own nodes, never the native one, and its `Debug`, which shows what a derived one
   * would to `c::DEBUG_DEPTH` levels, recursing that far and no further. `leaf` is a value of it that holds none of it.
   * The traits are named by path, so a rule named like one (`clone = uint`) does not hide it.
   */
  private def walks(n: String, leaf: String, shape: Either[Vector[Alternative], Vector[Part]]): String = {
    def v(i:        Int) = s"v$i"
    def w(i:        Int) = s"w$i"
    def k(i:        Int) = s"k$i"
    def holding(ps: Vector[Part]) = ps.filter(_.holds.nonEmpty)
    // each a statement or expression on `a`'s (and `b`'s) fields, a place; nested at level `i`, on references
    def shellOf(h: Holding, e: String, boxed: Boolean, i: Int): String = h match {
      case Holding.Node                   => if (boxed) "Box::new(Self::leaf())" else "Self::leaf()"
      case Holding.Elements(Holding.Node) => s"$e.iter().map(|_| Self::leaf()).collect()"
      case Holding.Values(Holding.Node)   => s"$e.keys().map(|${k(i)}| (${k(i)}.clone(), Self::leaf())).collect()"
      case Holding.Elements(x)            => s"$e.iter().map(|${v(i)}| ${shellOf(x, v(i), false, i + 1)}).collect()"
      case Holding.Values(x) => s"$e.iter().map(|(${k(i)}, ${v(i)})| (${k(i)}.clone(), ${shellOf(x, v(i), false, i + 1)})).collect()"
    }
    def shellPart(p: Part, a: String): String = p.holds match {
      case None if p.copy                   => s"$a.${p.name}"
      case None                             => s"$a.${p.name}.clone()"
      case Some(Holding.Node) if p.optional => s"$a.${p.name}.as_ref().map(|_| ${shellOf(Holding.Node, "", p.boxed, 1)})"
      case Some(h) if p.optional            => s"$a.${p.name}.as_ref().map(|${v(0)}| ${shellOf(h, v(0), p.boxed, 1)})"
      case Some(h)                          => shellOf(h, s"$a.${p.name}", p.boxed, 0)
    }
    def construct(tpe: String, ps: Vector[Part], a: String) = s"$tpe { ${ps.map(p => s"${p.name}: ${shellPart(p, a)}").mkString(", ")} }"
    // on a field (`place`) or, nested, on references: a place's iterator is zipped with a reference to the other place
    def pairOf(h: Holding, t: String, f: String, place: Boolean, i: Int): String = {
      val zipped = if (place) s"&$f" else f
      h match {
        case Holding.Node                   => if (place) s"out.push((&mut $t, &$f));" else s"out.push(($t, $f));"
        case Holding.Elements(Holding.Node) => s"out.extend($t.iter_mut().zip($zipped));"
        case Holding.Values(Holding.Node)   => s"out.extend($t.values_mut().zip($f.values()));"
        case Holding.Elements(x) => s"for (${v(i)}, ${w(i)}) in $t.iter_mut().zip($zipped) { ${pairOf(x, v(i), w(i), false, i + 1)} }"
        case Holding.Values(x)   => s"for (${v(i)}, ${w(i)}) in $t.values_mut().zip($f.values()) { ${pairOf(x, v(i), w(i), false, i + 1)} }"
      }
    }
    def pairPart(p: Part, a: String, b: String): Option[String] = p.holds.map { h =>
      val (t, f) = (s"$a.${p.name}", s"$b.${p.name}")
      if (p.optional) {
        val (m, r) = if (p.boxed) ("as_deref_mut", "as_deref") else ("as_mut", "as_ref")
        s"if let (Some(${v(0)}), Some(${w(0)})) = ($t.$m(), $f.$r()) { ${pairOf(h, v(0), w(0), false, 1)} }"
      } else pairOf(h, t, f, true, 0)
    }
    def pushOf(h: Holding, x: String, y: String, place: Boolean, i: Int): String = {
      val zipped = if (place) s"&$y" else y
      h match {
        case Holding.Node                   => if (place) s"out.push((&$x, &$y));" else s"out.push(($x, $y));"
        case Holding.Elements(Holding.Node) => s"out.extend($x.iter().zip($zipped));"
        case Holding.Values(Holding.Node)   => s"out.extend($x.values().zip($y.values()));"
        case Holding.Elements(z) => s"for (${v(i)}, ${w(i)}) in $x.iter().zip($zipped) { ${pushOf(z, v(i), w(i), false, i + 1)} }"
        case Holding.Values(z)   => s"for (${v(i)}, ${w(i)}) in $x.values().zip($y.values()) { ${pushOf(z, v(i), w(i), false, i + 1)} }"
      }
    }
    def pushPart(p: Part, a: String, b: String): Option[String] = p.holds.map { h =>
      val (x, y) = (s"$a.${p.name}", s"$b.${p.name}")
      if (p.optional) {
        val r = if (p.boxed) "as_deref" else "as_ref"
        s"if let (Some(${v(0)}), Some(${w(0)})) = ($x.$r(), $y.$r()) { ${pushOf(h, v(0), w(0), false, 1)} }"
      } else pushOf(h, x, y, true, 0)
    }
    // what must agree besides the nodes held, at every level: what costs O(1) (a presence, a length, a scalar), then
    // what may cost more (a text's or fixed bytes' contents, keys, what is nested), so a cheap difference is found first
    def shapeOf(h: Holding, x: String, y: String, place: Boolean, i: Int): (Vector[String], Vector[String]) = {
      val zipped = if (place) s"&$y" else y
      def nested(z: Holding, pairs: String): Vector[String] = {
        val (c, d) = shapeOf(z, v(i), w(i), false, i + 1)
        Option.when((c ++ d).nonEmpty)(s"$pairs.all(|(${v(i)}, ${w(i)})| ${(c ++ d).mkString(" && ")})").toVector
      }
      h match {
        case Holding.Node        => (Vector.empty, Vector.empty)
        case Holding.Elements(z) => (Vector(s"$x.len() == $y.len()"), nested(z, s"$x.iter().zip($zipped)"))
        case Holding.Values(z) =>
          (Vector(s"$x.len() == $y.len()"), s"$x.keys().eq($y.keys())" +: nested(z, s"$x.values().zip($y.values())"))
      }
    }
    def checkPart(p: Part, a: String, b: String): (Vector[String], Vector[String]) = {
      val (x, y) = (s"$a.${p.name}", s"$b.${p.name}")
      val present = s"$x.is_some() == $y.is_some()"
      p.holds match {
        case None =>
          (p.cost, p.optional) match {
            case (Cost.Scalar, _)       => (Vector(s"$x == $y"), Vector.empty)
            case (Cost.Measured, false) => (Vector(s"$x.len() == $y.len()"), Vector(s"$x == $y"))
            case (Cost.Measured, true) =>
              (
                Vector(present, s"$x.as_ref().zip($y.as_ref()).is_none_or(|(${v(0)}, ${w(0)})| ${v(0)}.len() == ${w(0)}.len())"),
                Vector(s"$x == $y")
              )
            case (Cost.Content, false) => (Vector.empty, Vector(s"$x == $y"))
            case (Cost.Content, true)  => (Vector(present), Vector(s"$x == $y"))
          }
        case Some(h) if p.optional =>
          val r = if (p.boxed) "as_deref" else "as_ref"
          def within(cs: Vector[String]) =
            Option.when(cs.nonEmpty)(s"$x.$r().zip($y.$r()).is_none_or(|(${v(0)}, ${w(0)})| ${cs.mkString(" && ")})").toVector
          val (c, d) = shapeOf(h, v(0), w(0), false, 1)
          (present +: within(c), within(d))
        case Some(h) => shapeOf(h, x, y, true, 0)
      }
    }
    // the fields' and shapes' checks first, the cheap before the costly, so no pair is pushed for nodes that differ
    def matchedBody(ps: Vector[Part], a: String, b: String, indent: String): String = {
      val (cheap, costly) = ps.map(checkPart(_, a, b)).unzip
      val checks = cheap.flatten ++ costly.flatten
      val pushes = holding(ps).flatMap(pushPart(_, a, b))
      val refused =
        Option.when(checks.nonEmpty)(s"let agree = ${checks.mkString(" && ")};\n${indent}if !agree {\n$indent    return false;\n$indent}")
      (refused.toVector ++ pushes :+ "true").map(indent + _).mkString("\n")
    }
    def ownedOf(h: Holding, e: String, boxed: Boolean, i: Int): String = h match {
      case Holding.Node                   => s"out.push(${if (boxed) s"*$e" else e});"
      case Holding.Elements(Holding.Node) => s"out.extend($e);"
      case Holding.Values(Holding.Node)   => s"out.extend($e.into_values());"
      case Holding.Elements(z)            => s"for ${v(i)} in $e { ${ownedOf(z, v(i), false, i + 1)} }"
      case Holding.Values(z)              => s"for ${v(i)} in $e.into_values() { ${ownedOf(z, v(i), false, i + 1)} }"
    }
    def surrenderPart(p: Part, a: String): Option[String] = p.holds.map { h =>
      val x = s"$a.${p.name}"
      if (p.optional) s"if let Some(${v(0)}) = $x.take() { ${ownedOf(h, v(0), p.boxed, 1)} }"
      else
        h match {
          case Holding.Node                   => s"out.push(core::mem::replace(&mut $x, Self::leaf()));"
          case Holding.Elements(Holding.Node) => s"out.append(&mut $x);"
          case _                              => ownedOf(h, s"core::mem::take(&mut $x)", false, 0)
        }
    }
    def shownOf(h: Holding, e: String, i: Int): String = h match {
      case Holding.Node => s"core::fmt::from_fn(move |f| $e.shown(d, f))"
      case Holding.Elements(z) =>
        s"core::fmt::from_fn(move |f| f.debug_list().entries($e.iter().map(|${v(i)}| ${shownOf(z, v(i), i + 1)})).finish())"
      case Holding.Values(z) =>
        s"core::fmt::from_fn(move |f| f.debug_map().entries($e.iter().map(|(${k(i)}, ${v(i)})| (${k(i)}, ${shownOf(z, v(i), i + 1)}))).finish())"
    }
    def shownPart(p: Part, a: String): String = p.holds match {
      case None                  => s"&$a.${p.name}"
      case Some(h) if p.optional => s"&$a.${p.name}.${if (p.boxed) "as_deref" else "as_ref"}().map(|${v(0)}| ${shownOf(h, v(0), 1)})"
      case Some(h)               => s"&${shownOf(h, s"$a.${p.name}", 0)}"
    }
    def shownStruct(name: String, ps: Vector[Part], a: String, indent: String): String =
      s"""f.debug_struct("$name")""" + ps
        .map(p => s"""\n$indent.field("${p.shown}", ${shownPart(p, a)})""")
        .mkString + s"\n$indent.finish()"
    def block(statements: Vector[String], indent: String) = statements.map(indent + _).mkString("\n")
    val i2 = "        "
    val i3 = "            "
    val i4 = "                "
    val (shell, pair, matched, surrender, shown) = shape match {
      case Left(alternatives) =>
        val holders = alternatives.collect { case Alternative.Of(v, t, ps) if holding(ps).nonEmpty => (v, t, ps) }
        val wild = alternatives.size > 1 || holders.size < alternatives.size
        val texts = alternatives.collect { case Alternative.Text(v) => s"(Self::$v, Self::$v)" }
        val shellArms = alternatives.map {
          case Alternative.Of(v, t, ps) if holding(ps).nonEmpty => s"${i3}Self::$v(a) => Self::$v(${construct(t, ps, "a")}),"
          case Alternative.Of(v, _, _)                          => s"${i3}Self::$v(a) => Self::$v(a.clone()),"
          case Alternative.Text(v)                              => s"${i3}Self::$v => Self::$v,"
          case Alternative.Choice(v)                            => s"${i3}Self::$v(a) => Self::$v(*a),"
        }
        val pairArms = holders.map {
          case (v, _, ps) => s"${i3}(Self::$v(a), Self::$v(b)) => {\n${block(holding(ps).flatMap(pairPart(_, "a", "b")), i4)}\n$i3}"
        } ++
          Option.when(wild)(s"${i3}_ => {}")
        val matchedArms = alternatives.collect {
          case Alternative.Of(v, _, ps) if holding(ps).nonEmpty =>
            s"${i3}(Self::$v(a), Self::$v(b)) => {\n${matchedBody(ps, "a", "b", i4)}\n$i3}"
          case Alternative.Of(v, _, _) => s"${i3}(Self::$v(a), Self::$v(b)) => a == b,"
          case Alternative.Choice(v)   => s"${i3}(Self::$v(a), Self::$v(b)) => a == b,"
        } ++ Option.when(texts.nonEmpty)(s"$i3${texts.mkString(" | ")} => true,") ++ Option.when(alternatives.size > 1)(s"${i3}_ => false,")
        val surrenderArms = holders.map {
          case (v, _, ps) => s"${i3}Self::$v(a) => {\n${block(holding(ps).flatMap(surrenderPart(_, "a")), i4)}\n$i3}"
        } ++
          Option.when(holders.size < alternatives.size)(s"${i3}_ => {}")
        val shownArms = alternatives.map {
          case Alternative.Of(v, _, ps) if holding(ps).nonEmpty =>
            s"""${i3}Self::$v(a) => f.debug_tuple("$v").field(&core::fmt::from_fn(move |f| ${shownStruct(v, ps, "a", i4)})).finish(),"""
          case Alternative.Of(v, _, _) => s"""${i3}Self::$v(a) => f.debug_tuple("$v").field(a).finish(),"""
          case Alternative.Text(v)     => s"""${i3}Self::$v => f.write_str("$v"),"""
          case Alternative.Choice(v)   => s"""${i3}Self::$v(a) => f.debug_tuple("$v").field(a).finish(),"""
        }
        def matching(on: String, rows: Vector[String]) = s"${i2}match $on {\n${rows.mkString("\n")}\n$i2}"
        (
          matching("self", shellArms),
          matching("(self, from)", pairArms),
          matching("(self, other)", matchedArms),
          matching("self", surrenderArms),
          matching("self", shownArms)
        )
      case Right(ps) =>
        (
          s"$i2${construct("Self", ps, "self")}",
          block(holding(ps).flatMap(pairPart(_, "self", "from")), i2),
          matchedBody(ps, "self", "other", i2),
          block(holding(ps).flatMap(surrenderPart(_, "self")), i2),
          s"$i2${shownStruct(n, ps, "self", i3)}"
        )
    }
    s"""
       |impl $n {
       |    /// A `$n` that holds none: what a walk puts where one is still to come, or was taken.
       |    fn leaf() -> Self {
       |        $leaf
       |    }
       |
       |    /// This node, each `$n` it holds a [`Self::leaf`].
       |    fn shell(&self) -> Self {
       |$shell
       |    }
       |
       |    /// Each `$n` this shell of `from` holds, with the one `from` holds in its place.
       |    fn pair<'a, 'b>(&'a mut self, from: &'b Self, out: &mut Vec<(&'a mut Self, &'b Self)>) {
       |$pair
       |    }
       |
       |    /// Whether this node and `other` agree but for the `$n`s they hold, each pushed with its counterpart.
       |    fn matched<'a>(&'a self, other: &'a Self, out: &mut Vec<(&'a Self, &'a Self)>) -> bool {
       |$matched
       |    }
       |
       |    /// Moves the `$n`s this node holds to `out`, a [`Self::leaf`] left where one was boxed.
       |    fn surrender(&mut self, out: &mut Vec<Self>) {
       |$surrender
       |    }
       |
       |    /// This node as a derived `Debug` shows it, `depth` levels into what is formatted: `…` past [`c::DEBUG_DEPTH`].
       |    fn shown(&self, depth: usize, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
       |        if depth >= c::DEBUG_DEPTH {
       |            return f.write_str("…");
       |        }
       |        let d = depth.saturating_add(1);
       |$shown
       |    }
       |}
       |
       |impl core::clone::Clone for $n {
       |    fn clone(&self) -> Self {
       |        let mut copy = self.shell();
       |        let mut work = Vec::new();
       |        copy.pair(self, &mut work);
       |        while let Some((to, from)) = work.pop() {
       |            *to = from.shell();
       |            to.pair(from, &mut work);
       |        }
       |        copy
       |    }
       |}
       |
       |impl core::cmp::PartialEq for $n {
       |    fn eq(&self, other: &Self) -> bool {
       |        let mut work = Vec::from([(self, other)]);
       |        while let Some((a, b)) = work.pop() {
       |            if !a.matched(b, &mut work) {
       |                return false;
       |            }
       |        }
       |        true
       |    }
       |}
       |
       |impl core::cmp::Eq for $n {}
       |
       |impl core::fmt::Debug for $n {
       |    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
       |        self.shown(0, f)
       |    }
       |}
       |
       |impl core::ops::Drop for $n {
       |    fn drop(&mut self) {
       |        let mut work = Vec::new();
       |        self.surrender(&mut work);
       |        while let Some(mut next) = work.pop() {
       |            next.surrender(&mut work);
       |        }
       |    }
       |}
       |""".stripMargin
  }

  private def record(rule: QName, profiled: Vector[ProfileField]): Either[GenError, String] =
    (fields(rule, profiled), recursion(rule)).tupled.map { (fs, walked) =>
      val n = typeName(rule)
      val data = fs.filter(_.rs.storage == Storage.Data)
      val struct =
        if (data.isEmpty) s"pub struct $n;"
        else
          s"pub struct $n {\n${data.map { f =>
              val t = if (f.optional) s"Option<${f.rs.tpe}>" else f.rs.tpe
              s"${documented(f.doc, s"The `${string(f.key).drop(1).dropRight(1)}` entry.", "    ")}\n    pub ${f.name}: $t,"
            }.mkString("\n")}\n}"
      val enc = fs.map { f =>
        if (f.rs.storage == Storage.Literal) s"            c::field(${string(f.key)}, &${f.rs.codec}, &(), inner)?,"
        else if (f.optional) s"            c::optional_field(${string(f.key)}, &${f.rs.codec}, self.${f.name}.as_ref(), inner)?,"
        else s"            c::field(${string(f.key)}, &${f.rs.codec}, &self.${f.name}, inner)?,"
      }.mkString("\n")
      val keys = fs.map(f => string(f.key)).mkString(", ")
      val dec = fs.zipWithIndex.map {
        case (f, i) =>
          val call = s"fields.${if (f.optional) "optional" else "required"}(${string(f.key)}, &${f.rs.codec})?"
          if (f.rs.storage == Storage.Literal) s"        $call;" else s"        let f$i = $call;"
      }.mkString("\n")
      val build =
        if (data.isEmpty) "Self"
        else s"Self { ${fs.zipWithIndex.collect { case (f, i) if f.rs.storage == Storage.Data => s"${f.name}: f$i" }.mkString(", ")} }"
      val decodeBody =
        if (fs.isEmpty) s"        c::Fields::of(value, &[]).map(|_| Self)"
        else s"        let fields = c::Fields::of(value, &[$keys])?;\n$dec\n        Ok($build)"
      s"""${doc(rule)}
         |${derives(walked, "Clone, Debug, PartialEq, Eq")}
         |$struct
         |
         |impl c::Model for $n {
         |    fn to_value_at(&self, at: c::Encoding<'_>) -> Result<c::Value, c::ToCborError> {
         |        let inner = at.nested()?;
         |        inner.record([
         |$enc
         |        ])
         |    }
         |
         |    fn from_value(value: &c::Value) -> Result<Self, c::DecodeFailure> {
         |$decodeBody
         |    }
         |}
         |${walked.getOrElse("")}""".stripMargin.replace(
        "        let inner = at.nested()?;\n        inner.record([\n\n        ])",
        "        at.nested()?.record([])"
      )
    }

  private def enumeration(rule: QName, cases: Vector[(String, BigInt)]): Either[GenError, String] =
    cases.find { case (_, v) => v < Profile.IntMin || v > Profile.IntMax }.fold {
      val n = typeName(rule)
      val names = cases.map { case (l, v) => (CanonicalEmitter.pascal(l), l, v) }
      val select = s"c::enum_case(value, &[${names.map { case (_, _, v) => number(v) }.mkString(", ")}], ${string(n)})?"
      val decodeCase = names match {
        case Vector((cn, _, _)) => s"        $select;\n        Ok(Self::$cn)"
        case _                  => s"        Ok(match $select {\n${arms(names.map { case (cn, _, _) => s"Self::$cn" })}\n        })"
      }
      names.collectFirst { case (cn, _, _) if reserved(cn) => GenError.ReservedName(rule.toString, Language.Rust, cn) }.toLeft {
        s"""${doc(rule)}
         |#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
         |pub enum $n {
         |${names.map { case (cn, l, v) => s"    /// `$l`, written as $v.\n    $cn," }.mkString("\n")}
         |}
         |
         |impl $n {
         |    /// The integer this case is written as.
         |    pub const fn wire(self) -> i128 {
         |        match self {
         |${names.map { case (cn, _, v) => s"            Self::$cn => ${number(v)}," }.mkString("\n")}
         |        }
         |    }
         |}
         |
         |impl c::Model for $n {
         |    fn to_value_at(&self, at: c::Encoding<'_>) -> Result<c::Value, c::ToCborError> {
         |        at.leaf(c::Value::int(self.wire()))
         |    }
         |
         |    fn from_value(value: &c::Value) -> Result<Self, c::DecodeFailure> {
         |        // G3: an integer, of any width, that is no case is refused as UnknownEnumInteger, by its bit length
         |${decodeCase}
         |    }
         |}
         |""".stripMargin
      }
    } { case (l, _) => outside(rule, ProfileRefusal.EnumerationCaseOutOfRange(l)).asLeft }

  private def union(
    rule:    QName,
    alts:    Vector[UnionAlternative],
    texts:   Vector[String],
    choices: Vector[TextChoice]
  ): Either[GenError, String] = {
    val n = typeName(rule)
    val recordVariants = alts.map(a => typeName(a.rule) -> path(rule.module, a.rule, typeName(a.rule)))
    val textVariants = texts.map(t => CanonicalEmitter.pascal(t) -> t)
    // a named choice of texts is one variant holding its enum; each of its texts selects that variant
    val choiceVariants = choices.map(ch => (typeName(ch.rule), path(rule.module, ch.rule, typeName(ch.rule)), ch.texts))
    val choiceTexts = choiceVariants.zip(choices).flatMap { case ((v, t, ts), ch) => ts.zip(ch.names).map((x, m) => (v, s"$t::$m", x)) }
    // each variant with the alternative it comes from: a rule name, or a text literal as written in CDDL
    val sources =
      alts.map(a => typeName(a.rule) -> a.rule.name) ++ texts.map(t => CanonicalEmitter.pascal(t) -> CanonicalEmitter.literal(t)) ++
      choices.map(ch => typeName(ch.rule) -> ch.rule.name)
    val problem = sources
      .groupBy(_._1)
      .toVector
      .sortBy(_._1)
      .collectFirst { case (v, xs) if xs.size > 1 => GenError.NameClash(rule.toString, v, xs.map(_._2)) }
      .orElse(sources.collectFirst {
        case (v, s) if !Profile.isIdentifier(v) => outside(rule, ProfileRefusal.InvalidAlternativeName(s))
      })
      .orElse(sources.collectFirst { case (v, _) if reserved(v) => GenError.ReservedName(rule.toString, Language.Rust, v) })
    problem.toLeft(()).flatMap(_ => recursion(rule)).map { walked =>
      val variants = recordVariants.map { case (v, t) => s"    /// A [`$t`].\n    $v($t)," } ++
        textVariants.map { case (v, t) => s"    /// The text `${string(t).drop(1).dropRight(1)}`.\n    $v," } ++
        choiceVariants.map { case (v, t, _) => s"    /// A [`$t`].\n    $v($t)," }
      val enc = recordVariants.map { case (v, _) => s"            Self::$v(a) => c::Model::to_value_at(a, at)," } ++
        textVariants.map { case (v, t) => s"            Self::$v => at.leaf(c::Value::text(${string(t)}))," } ++
        choiceVariants.map { case (v, _, _) => s"            Self::$v(a) => c::Model::to_value_at(a, at)," }
      def keys(s: Set[String]) = s"&[${s.toList.sorted.map(string).mkString(", ")}]"
      val records = alts.map(a => s"(${keys(a.required)}, ${keys(a.allowed)})").mkString(", ")
      // the selector gives only indices of the alternatives it is given, records first: the last one is the default
      val decodes = recordVariants.map { case (v, t) => s"<$t as c::Model>::from_value(value).map(Self::$v)" } ++
        textVariants.map { case (v, _) => s"Ok(Self::$v)" } ++ choiceTexts.map { case (v, c, _) => s"Ok(Self::$v($c))" }
      val select =
        s"c::select_alternative(value, &[$records], &[${(texts ++ choiceTexts.map(_._3)).map(string).mkString(", ")}])?"
      // a choice of one (the kinds of a family of one kind) is that one once selected: no one-armed match
      val decodeBody = decodes match {
        case Vector(only) => s"        $select;\n        $only"
        case _            => s"        match $select {\n${arms(decodes)}\n        }"
      }
      val values = textVariants.map { case (v, _) => s"Self::$v" } ++ choiceTexts.map { case (v, c, _) => s"Self::$v($c)" }
      // a choice lists its text alternatives, so a test can ask for something of each (a vector row per kind): all of
      // them (`ALL`) when they are all it has, or `TEXTS` beside its records
      val (listName, listDoc) =
        if (recordVariants.isEmpty) ("ALL", "Every alternative") else ("TEXTS", "Every text alternative (not the records)")
      // a choice of texts alone (an error's kinds) also gives each text's position in `ALL`: a binding finds a kind's
      // class by it (Python's `CLASSES`), never by the text
      val index = Option
        .when(recordVariants.isEmpty && choiceVariants.isEmpty)(
          s"""
             |
             |    /// This alternative's position in [`Self::ALL`].
             |    pub const fn index(self) -> usize {
             |        match self {
             |${textVariants.zipWithIndex.map { case ((v, _), i) => s"            Self::$v => $i," }.mkString("\n")}
             |        }
             |    }""".stripMargin
        )
        .getOrElse("")
      val all = Option
        .when(values.nonEmpty)(
          s"""
             |impl $n {
             |    /// $listDoc, in schema order.
             |    pub const $listName: [Self; ${values.size}] = [${values.mkString(", ")}];$index
             |}
             |""".stripMargin
        )
        .getOrElse("")
      // a choice of texts alone shows as its text, as written
      val display = Option
        .when(recordVariants.isEmpty)(
          s"""
             |impl core::fmt::Display for $n {
             |    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
             |        match self {
             |${(textVariants.map { case (v, t) => s"            Self::$v => f.write_str(${string(t)})," } ++
            choiceVariants.map { case (v, _, _) => s"            Self::$v(a) => core::fmt::Display::fmt(a, f)," }).mkString("\n")}
             |        }
             |    }
             |}
             |""".stripMargin
        )
        .getOrElse("")
      s"""${doc(rule)}
         |${derives(walked, if (recordVariants.isEmpty) "Clone, Copy, Debug, PartialEq, Eq, Hash" else "Clone, Debug, PartialEq, Eq")}
         |pub enum $n {
         |${variants.mkString("\n")}
         |}
         |
         |impl c::Model for $n {
         |    fn to_value_at(&self, at: c::Encoding<'_>) -> Result<c::Value, c::ToCborError> {
         |        match self {
         |${enc.mkString("\n")}
         |        }
         |    }
         |
         |    fn from_value(value: &c::Value) -> Result<Self, c::DecodeFailure> {
         |$decodeBody
         |    }
         |}
         |$all$display${walked.getOrElse("")}""".stripMargin
    }
  }

  /** Whether a field type renders with `Display` (text, integers, a preview, a choice of texts, a family) rather than `Debug` (an array, a record). */
  @scala.annotation.tailrec
  private def displayed(t: FieldType): Boolean = t match {
    case FieldType.Ref(q) =>
      models.get(q) match {
        case Some(ModelRule.Alias(target)) => displayed(target)
        // a choice of texts shows as its wire text, a family as its own Display: never a variant's name
        case Some(ModelRule.NamedTexts(_))             => true
        case Some(ModelRule.Union(alternatives, _, _)) => alternatives.isEmpty
        case Some(ModelRule.ErrorFamily(_, _))         => true
        case _                                         => false
      }
    case FieldType.Vec(_, _, _) => false
    case _                      => true
  }

  /** `match` arms for alternatives `0..n`, each its expression: the last is `_`, every index past the others. */
  private def arms(bodies: Vector[String]): String =
    bodies.zipWithIndex.map { case (b, i) => s"            ${if (i == bodies.size - 1) "_" else i.toString} => $b," }.mkString("\n")

  /** An enum with a variant per kind (struct variants for kinds with fields), its `kind()`, `Display` and `Error`. */
  private def errorFamily(rule: QName, kinds: QName, cases: Vector[ErrorCase]): Either[GenError, String] = {
    val n = typeName(rule)
    val k = path(rule.module, kinds, typeName(kinds))
    cases.collectFirst { case c if reserved(c.kind) => GenError.ReservedName(rule.toString, Language.Rust, c.kind) }
      .toLeft(())
      .flatMap(_ => cases.traverse(c => fields(rule, c.fields).map(c -> _)))
      .map { withFields =>
        def escaped(text: String) = string(text).drop(1).dropRight(1).replace("{", "{{").replace("}", "}}")
        val variants = withFields.map {
          case (c, fs) =>
            val body =
              if (fs.isEmpty) ""
              else
                s" {\n${fs
                    .zip(c.fields)
                    .map { (f, p) =>
                      s"${documented(p.doc, s"Its `${string(f.key).drop(1).dropRight(1)}`.", "        ")}\n        ${f.name}: ${
                          if (f.optional) s"Option<${f.rs.tpe}>" else f.rs.tpe
                        },"
                    }
                    .mkString("\n")}\n    }"
            s"${documented(c.doc, s"The kind `${c.kind}`.", "    ")}\n    ${c.kind}$body,"
        }
        val kindArms = withFields.map {
          case (c, fs) => s"            Self::${c.kind}${if (fs.isEmpty) "" else " { .. }"} => $k::${c.member},"
        }
        val displayArms = withFields.map {
          case (c, Vector()) => s"            Self::${c.kind} => f.write_str(${string(c.kind)}),"
          case (c, fs) =>
            val bindings = fs.zipWithIndex.map { case (f, i) => s"${f.name}: a$i" }.mkString(", ")
            val shown = fs.zipWithIndex.map {
              case (f, i) =>
                val spec = if (!f.optional && displayed(c.fields.find(_.key == f.key).fold[FieldType](FieldType.Text)(_.tpe))) "" else ":?"
                s"${escaped(f.key)}: {a$i$spec}"
            }
            s"""            Self::${c.kind} { $bindings } => write!(f, "${c.kind} (${shown.mkString(", ")})"),"""
        }
        // a kind that is only another family wraps it: `?` lifts the inner error (Rust's orphan rule keeps the
        // conversion beside both types, so it is generated), unless two kinds wrap the same family
        val wrapping = withFields.collect {
          case (c, Vector(f)) if !f.optional && !f.boxed && c.fields.exists(p => family(p.tpe)) => (c, f)
        }
        val froms = wrapping.groupBy(_._2.rs.tpe).toVector.sortBy(_._1).collect {
          case (inner, Vector((c, f))) =>
            s"""
               |impl From<$inner> for $n {
               |    fn from(${f.name}: $inner) -> Self {
               |        Self::${c.kind} { ${f.name} }
               |    }
               |}
               |""".stripMargin
        }
        // the codec: a map of the kind's "kind" and fields, each variant's fields bound as a0.. (a field may be named like
        // a local), decoded by its kind first
        val encodeArms = withFields.map {
          case (c, fs) =>
            val bind = if (fs.isEmpty) "" else s" { ${fs.zipWithIndex.map { case (f, i) => s"${f.name}: a$i" }.mkString(", ")} }"
            val entries = s"c::field(\"kind\", &c::LiteralText(${string(c.kind)}), &(), inner)?" +: fs.zipWithIndex.map {
              case (f, i) =>
                if (f.optional) s"c::optional_field(${string(f.key)}, &${f.rs.codec}, a$i.as_ref(), inner)?"
                else s"c::field(${string(f.key)}, &${f.rs.codec}, a$i, inner)?"
            }
            s"            Self::${c.kind}$bind => inner.record([\n${entries.map(e => s"                $e,").mkString("\n")}\n            ]),"
        }
        // each kind's decoding, as its statements at `indent` and its result
        def decoding(c: ErrorCase, fs: Vector[Field], indent: String): (Vector[String], String) = {
          val keys = ("kind" +: fs.map(_.key)).map(string).mkString(", ")
          if (fs.isEmpty) (Vector.empty, s"c::Fields::of(value, &[$keys]).map(|_| Self::${c.kind})")
          else {
            val reads = fs.zipWithIndex.map {
              case (f, i) => s"${indent}let f$i = fields.${if (f.optional) "optional" else "required"}(${string(f.key)}, &${f.rs.codec})?;"
            }
            val build = fs.zipWithIndex.map { case (f, i) => s"${f.name}: f$i" }.mkString(", ")
            (s"${indent}let fields = c::Fields::of(value, &[$keys])?;" +: reads, s"Ok(Self::${c.kind} { $build })")
          }
        }
        val kindTexts = cases.map(c => string(c.kind)).mkString(", ")
        val kindOf = s"c::kind_of(value, &[$kindTexts])?"
        // a family of one kind is that kind once its kind is read: no one-armed match
        val decodeBody = withFields match {
          case Vector((c, fs)) =>
            val (statements, result) = decoding(c, fs, "        ")
            (s"        $kindOf;" +: statements :+ s"        $result").mkString("\n")
          case _ =>
            val bodies = withFields.map {
              case (c, fs) =>
                decoding(c, fs, "                ") match {
                  case (Vector(), result)   => result
                  case (statements, result) => s"{\n${statements.mkString("\n")}\n                $result\n            }"
                }
            }
            s"        match $kindOf {\n${arms(bodies)}\n        }"
        }
        s"""${doc(rule, s" An error family: its kinds are [`$k`].")}
           |#[derive(Clone, Debug, PartialEq, Eq)]
           |pub enum $n {
           |${variants.mkString("\n")}
           |}
           |
           |impl $n {
           |    /// This error's kind.
           |    pub const fn kind(&self) -> $k {
           |        match self {
           |${kindArms.mkString("\n")}
           |        }
           |    }
           |}
           |
           |impl core::fmt::Display for $n {
           |    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
           |        match self {
           |${displayArms.mkString("\n")}
           |        }
           |    }
           |}
           |
           |impl core::error::Error for $n {}
           |
           |impl c::Model for $n {
           |    fn to_value_at(&self, at: c::Encoding<'_>) -> Result<c::Value, c::ToCborError> {
           |        let inner = at.nested()?;
           |        match self {
           |${encodeArms.mkString("\n")}
           |        }
           |    }
           |
           |    fn from_value(value: &c::Value) -> Result<Self, c::DecodeFailure> {
           |$decodeBody
           |    }
           |}
           |${froms.mkString}""".stripMargin
      }
  }

  /** A fieldless enum named by the members' rules, each written as its text: `wire()`, `from_wire`, `ALL`. */
  private def namedTexts(rule: QName, members: Vector[NamedText]): Either[GenError, String] = {
    val n = typeName(rule)
    members.collectFirst { case m if m.name == "Self" => GenError.ReservedName(rule.toString, Language.Rust, m.name) }.toLeft {
      val variants =
        members.map(m => s"${documented(m.doc, s"The text `${string(m.text).drop(1).dropRight(1)}`.", "    ")}\n    ${m.name},")
      s"""${doc(rule)}
         |#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
         |pub enum $n {
         |${variants.mkString("\n")}
         |}
         |
         |impl $n {
         |    /// Every member, in schema order.
         |    pub const ALL: [Self; ${members.size}] = [${members.map(m => s"Self::${m.name}").mkString(", ")}];
         |
         |    /// This member's position in [`Self::ALL`]: a binding finds an error kind's class by it, never by its text.
         |    pub const fn index(self) -> usize {
         |        match self {
         |${members.zipWithIndex.map { case (m, i) => s"            Self::${m.name} => $i," }.mkString("\n")}
         |        }
         |    }
         |
         |    /// The text this member is written as.
         |    pub const fn wire(self) -> &'static str {
         |        match self {
         |${members.map(m => s"            Self::${m.name} => ${string(m.text)},").mkString("\n")}
         |        }
         |    }
         |
         |    /// The member written as `wire`, if any.
         |    pub fn from_wire(wire: &str) -> Option<Self> {
         |        match wire {
         |${members.map(m => s"            ${string(m.text)} => Some(Self::${m.name}),").mkString("\n")}
         |            _ => None,
         |        }
         |    }
         |}
         |
         |impl core::fmt::Display for $n {
         |    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
         |        f.write_str(self.wire())
         |    }
         |}
         |
         |impl c::Model for $n {
         |    fn to_value_at(&self, at: c::Encoding<'_>) -> Result<c::Value, c::ToCborError> {
         |        at.leaf(c::Value::text(self.wire()))
         |    }
         |
         |    fn from_value(value: &c::Value) -> Result<Self, c::DecodeFailure> {
         |        Ok(match c::select_alternative(value, &[], &[${members.map(m => string(m.text)).mkString(", ")}])? {
         |${arms(members.map(m => s"Self::${m.name}"))}
         |        })
         |    }
         |}
         |""".stripMargin
    }
  }

  private def alias(rule: QName, t: FieldType): Either[GenError, String] =
    rs(rule, t, Set(rule), rule.module).flatMap(r => element(rule, r).as(r)).map { r =>
      s"""${doc(rule)}
         |pub type ${typeName(rule)} = ${r.tpe};
         |
         |/// The codec of [`${typeName(rule)}`].
         |pub const ${constName(rule)}: ${r.codecType} = ${r.codec};
         |""".stripMargin
    }

  private def constant(rule: QName, v: BigInt): String =
    s"""${doc(rule)}
       |pub const ${constName(rule)}: u64 = ${number(v)};
       |""".stripMargin

  /**
   * The module's constants in the narrower integer types, one submodule per type (`as_usize::MAX_DEPTH`), each holding
   * the constants that fit it: a site that needs another type than `u64` takes the value without a cast, and one that
   * does not fit is not there, so using it does not compile. `usize` holds what fits 32 bits, on every target.
   */
  private def narrowed(constants: Vector[(QName, BigInt)]): Vector[String] =
    NarrowTypes.flatMap {
      case (tpe, max) =>
        val fitting = constants.filter(_._2 <= max)
        Option.when(fitting.nonEmpty) {
          val items = fitting.map {
            case (q, v) => s"    /// [`super::${constName(q)}`] as a `$tpe`.\n    pub const ${constName(q)}: $tpe = ${number(v)};"
          }
          s"""/// The constants that fit a `$tpe`.
           |pub mod as_$tpe {
           |${items.mkString("\n\n")}
           |}
           |""".stripMargin
        }
    }

  /** The source of one module. */
  /**
   * The first name this module would declare twice, or declare over a reserved name: types (and unit structs, which
   * are values too) and codec constants each share a namespace, and must not shadow what the generated code refers to
   * (`String`, `Vec`, `Result`, ...) or be a keyword (`Self`, or a module named `type`).
   */
  private def namespaceClash(name: String, rules: Vector[(QName, ModelRule)]): Option[GenError] = {
    def literal(t: FieldType) = t match {
      case FieldType.LitInt(_) | FieldType.LitText(_) => true
      case _                                          => false
    }
    val types = rules.map { case (q, _) => typeName(q) -> q.name }
    val values = rules.collect {
      case (q, ModelRule.Alias(_) | ModelRule.Constant(_))             => constName(q) -> q.name
      case (q, ModelRule.Record(fs)) if fs.forall(f => literal(f.tpe)) => typeName(q)  -> q.name
    }
    def duplicate(names: Vector[(String, String)]): Option[GenError] =
      names.groupBy(_._1).toVector.sortBy(_._1).collectFirst { case (n, xs) if xs.size > 1 => GenError.NameClash(name, n, xs.map(_._2)) }
    def reservedIn(names: Vector[(String, String)]): Option[GenError] =
      names.collectFirst { case (n, _) if reserved(n) => GenError.ReservedName(name, Language.Rust, n) }
    val segment = CanonicalEmitter.packageSegment(name)
    Option
      .when(keywords(segment) || segment == "c")(GenError.ReservedName(name, Language.Rust, segment))
      .orElse(duplicate(types))
      .orElse(duplicate(values))
      .orElse(reservedIn(types))
      .orElse(reservedIn(values))
  }

  def module(name: String): Either[GenError, String] = {
    val rules = models.toVector.collect { case (q, m) if q.module == name => q -> m }.sortBy(_._1.name)
    namespaceClash(name, rules).toLeft(()).flatMap { _ =>
      rules.traverse {
        case (q, ModelRule.Record(fs))             => record(q, fs).map(Some(_))
        case (q, ModelRule.Enumeration(cs))        => enumeration(q, cs).map(Some(_))
        case (q, ModelRule.Union(as, texts, cs))   => union(q, as, texts, cs).map(Some(_))
        case (q, ModelRule.ErrorFamily(ks, cases)) => errorFamily(q, ks, cases).map(Some(_))
        case (q, ModelRule.Alias(t))               => alias(q, t).map(Some(_))
        case (q, ModelRule.Constant(v))            => Some(constant(q, v)).asRight
        case (_, ModelRule.PreviewType)            => None.asRight
        case (q, ModelRule.NamedTexts(ms))         => namedTexts(q, ms).map(Some(_))
        case (_, ModelRule.TextMember(_))          => None.asRight
      }.map { bodies =>
        val constants = rules.collect { case (q, ModelRule.Constant(v)) => q -> v }
        val code = (bodies.flatten ++ narrowed(constants)).mkString("\n")
        // imports follow the code itself: doc comments and string literals removed, then whole identifiers only, so
        // a type named `ByteString` does not import `String`
        val body = code.linesIterator.filterNot(_.trim.startsWith("//")).mkString("\n").replaceAll("\"(\\\\.|[^\"\\\\])*\"", "\"\"")
        val imports = List(
          "alloc::boxed::Box"            -> "Box",
          "alloc::collections::BTreeMap" -> "BTreeMap",
          "alloc::string::String"        -> "String",
          "alloc::vec::Vec"              -> "Vec"
        ).collect { case (i, used) if s"(?<![A-Za-z0-9_:])$used\\b".r.findFirstIn(body).isDefined => s"use $i;" } ++
          Option.when(body.contains("c::"))("use crate::codec as c;")
        s"""//! GENERATED by models-gen from `$schemaDir/$name.cddl`. Do not edit.
           |
           |${imports.map(_ + "\n").mkString}${if (imports.isEmpty) "" else "\n"}$code""".stripMargin
      }
    }
  }

  /** `generated/mod.rs`, declaring every module. */
  def index(modules: Vector[String]): String =
    s"""//! The wire models of `$schemaDir`, one module per schema file. GENERATED by models-gen. Do not edit.
       |
       |// the schemas' comments are prose, which names kinds and types without code spans; a large family's codec is one
       |// long function, and a family or choice of two decodes by a two-armed match on the selector's index
       |#![allow(clippy::doc_markdown, clippy::too_many_lines, clippy::single_match_else)]
       |
       |${modules.sorted.map(m => s"pub mod ${CanonicalEmitter.packageSegment(m)};").mkString("\n")}
       |""".stripMargin
}

object RustEmitter {

  // scalafix:off DisableSyntax.noTry
  /** Rust 2024 keywords, strict and reserved. */
  private val keywords = Set(
    "abstract",
    "as",
    "async",
    "await",
    "become",
    "box",
    "break",
    "const",
    "continue",
    "crate",
    "do",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "final",
    "fn",
    "for",
    "gen",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "macro",
    "match",
    "mod",
    "move",
    "mut",
    "override",
    "priv",
    "pub",
    "ref",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "unsafe",
    "unsized",
    "use",
    "virtual",
    "where",
    "while",
    "yield"
  )
  // scalafix:on DisableSyntax.noTry

  /** Keywords that cannot be raw identifiers. */
  private val unrawable = Set("crate", "self", "Self", "super")

  /** The narrower types a constant is also given in, with the largest value each holds on every target. */
  private val NarrowTypes: Vector[(String, BigInt)] =
    Vector("u16" -> BigInt(65535), "u32" -> BigInt("4294967295"), "usize" -> BigInt("4294967295"))

  /** Names the generated code refers to, which a generated type or constant must not shadow. */
  private val reserved = Set("Self", "Box", "BTreeMap", "String", "Vec", "Option", "Result", "Some", "None", "Ok", "Err")

  private[modelsgen] def snakeWords(s: String): List[String] =
    s.replaceAll("([a-z0-9])([A-Z])", "$1_$2").split("[-_ .]+").toList.filter(_.nonEmpty).map(_.toLowerCase)

  /** A wire key as a Rust field name: `contentHash` is `content_hash`, `type` is `r#type`. */
  def fieldName(key: String): String = {
    val snake = snakeWords(key) match {
      case Nil   => "_"
      case words => words.mkString("_")
    }
    if (unrawable(snake)) s"${snake}_" else if (keywords(snake)) s"r#$snake" else snake
  }

  def constName(q: QName): String = snakeWords(q.name).mkString("_").toUpperCase

  def patternName(pattern: String): String = pattern match {
    case "([0-9a-f]{2})*"   => "Hex"
    case "0x([0-9a-f]{2})*" => "Hex0x"
    case "0|[1-9][0-9]*"    => "Decimal"
    case _                  => "StateKey"
  }

  /** A Rust string literal. */
  def string(s: String): String =
    "\"" + s.flatMap {
      case '"'          => "\\\""
      case '\\'         => "\\\\"
      case '\n'         => "\\n"
      case '\r'         => "\\r"
      case '\t'         => "\\t"
      case c if c < ' ' => f"\\u{${c.toInt}%x}"
      case c            => c.toString
    } + "\""

  /** A decimal literal with `_` every three digits (clippy's `unreadable_literal`). */
  def number(n: BigInt): String = {
    val digits = n.abs.toString
    val grouped = if (digits.length <= 4) digits else digits.reverse.grouped(3).mkString("_").reverse
    if (n.signum < 0) s"-$grouped" else grouped
  }

  def bigBound(n: BigInt): String = {
    val magnitude = n.abs.toByteArray.dropWhile(_ == 0).map(b => f"0x${b & 0xff}%02x").mkString(", ")
    s"c::BigBound { negative: ${n.signum < 0}, magnitude: &[$magnitude] }"
  }

  def bound(hi: Int): String = if (hi == Int.MaxValue) "None" else s"Some($hi)"
}
