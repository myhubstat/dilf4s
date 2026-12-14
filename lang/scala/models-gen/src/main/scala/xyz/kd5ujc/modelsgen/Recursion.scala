package xyz.kd5ujc.modelsgen

import cats.syntax.all._

/**
 * The recursive models of a schema (conformance.md section 4): which rules lie on a cycle of references, the one rule a
 * cycle's records hold (its pivot), and where a field holds it. An emitter generates walks with stacks of their own for
 * the pivot, so a model a caller nests as deep as it likes is compared, hashed and rendered without a frame per level.
 */
final class Recursion(models: Map[QName, ModelRule]) {

  import Recursion.Holding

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

  /** The rules on `rule`'s cycle, `rule` among them: those it reaches that reach it; none when it is on no cycle. */
  def cycleOf(rule: QName): Set[QName] = reached.getOrElse(rule, Set.empty).filter(r => reached.getOrElse(r, Set.empty)(rule))

  /** Where `t` holds `pivot`, aliases read through, if it does. */
  def holding(t: FieldType, pivot: QName, seen: Set[QName] = Set.empty): Option[Holding] = t match {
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
  def pivotOf(rule: QName): Either[ProfileRefusal, Option[QName]] = {
    val cycle = cycleOf(rule)
    val holds = cycle.toVector.flatMap(q =>
      models.get(q).collect { case ModelRule.Record(fs) => fs.flatMap(f => held(f.tpe, cycle)) }.getOrElse(Vector.empty)
    )
    holds.distinct.sortBy(q => (q.module, q.name)) match {
      case _ if cycle.isEmpty => None.asRight
      case Vector(p)          => Some(p).asRight
      case several            => ProfileRefusal.RecursionThroughSeveral(several).asLeft
    }
  }
}

object Recursion {

  /** Where a field holds the recursive rule: the rule itself, or within an array's elements or a map's values. */
  enum Holding {
    case Node
    case Elements(of: Holding)
    case Values(of: Holding)
  }
}
