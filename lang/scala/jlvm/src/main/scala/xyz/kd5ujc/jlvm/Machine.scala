package xyz.kd5ujc.jlvm

import cats.Monad
import cats.mtl.{Raise, Stateful}
import cats.syntax.all._

import scala.annotation.tailrec
import scala.collection.immutable.SortedMap

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalValue, Preview, ValueKind}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.numerics.Ratio

/** Gas used so far, against the limit; and the lint warnings so far, distinct, at most [[Warning.Max]]. */
final case class Meter(used: Gas, limit: Gas, warnings: Vector[Warning] = Vector.empty) {
  def warn(w: Warning): Meter =
    if (warnings.size >= Warning.Max || warnings.contains(w)) this else copy(warnings = warnings :+ w)
}

/** Where a plain data path resolved, and whether an outer element or the data also holds its first key. */
final case class Resolved(value: CanonicalValue, ambiguous: Boolean)

/**
 * An enclosing callback's contribution to plain paths: the element, or in `reduce` the pair `{current, accumulator}`
 * that metakit merged into the data. Frames are not values, so building one can never fail a bound.
 */
enum Frame {
  case Element(value: CanonicalValue)
  case Accumulating(current: CanonicalValue, accumulator: CanonicalValue)

  /** What `""` reads: the element. */
  def element: CanonicalValue = this match {
    case Element(v)         => v
    case Accumulating(c, _) => c
  }

  /** The value this frame binds to `key`, if it binds it. */
  def lookup(key: String): Option[CanonicalValue] = this match {
    case Element(CMap(m))                           => m.get(key)
    case Element(_)                                 => scala.None
    case Accumulating(c, _) if key == "current"     => Option(c)
    case Accumulating(_, a) if key == "accumulator" => Option(a)
    case Accumulating(_, _)                         => scala.None
  }
}

/**
 * What a node sees: the input data, the `$` bindings (host bindings, then `let` and callback bindings), and inside
 * callbacks the enclosing frames, innermost first (docs/specs/jlvm.md §4.1). Binding names are chosen by the program,
 * so they are kept sorted, never hashed: names made to collide cannot slow a bind or a read.
 */
final case class Scope private (
  data:        CanonicalValue,
  bindings:    SortedMap[String, CanonicalValue],
  frames:      List[Frame],
  frameCount:  Long,
  frameLevels: Long
) {
  def bind(entries: (String, CanonicalValue)*): Scope = copy(bindings = bindings ++ entries)

  // the count and the search levels travel with the frames, so pricing a frame search never walks the list
  def enter(frame: Frame): Scope =
    copy(frames = frame :: frames, frameCount = frameCount + 1, frameLevels = Scope.add(frameLevels, Scope.levels(frame)))

  /**
   * A plain data path. `""` is the innermost element, or the data outside callbacks. Otherwise the path is read from
   * the innermost frame binding its first key, else from the data: metakit's merged scope, with the element's keys
   * shadowing the data's.
   */
  def resolve[S](path: Vector[S])(using segment: PathSegment[S]): Resolved =
    path.headOption match {
      case scala.Some(first) =>
        origin(first) match {
          case Origin.InFrame(inner, ambiguous) => Resolved(Values.at(inner, path, 1), ambiguous)
          case Origin.InData                    => Resolved(Values.at(data, path), ambiguous = false)
        }
      case scala.None => Resolved(frames.headOption.fold(data)(_.element), ambiguous = false)
    }

  /** Where a plain path whose first segment is `first` starts ([[resolve]]): its innermost frame binding the key, else the data. */
  def origin[S](first: S)(using segment: PathSegment[S]): Origin =
    if (frames.isEmpty) Origin.InData
    else {
      val key = segment.key(first)
      Scope.innermost(frames, key) match {
        case scala.Some((inner, outer)) =>
          Origin.InFrame(inner, outer.exists(_.lookup(key).isDefined) || Scope.present(Values.step(data, first)))
        case scala.None => Origin.InData
      }
    }
}

/** Where a plain data path starts ([[Scope.origin]]). */
enum Origin {

  /**
   * The innermost frame binding the path's first key: the walk goes on from its second segment. `ambiguous` when an
   * outer frame or the data also holds the key.
   */
  case InFrame(value: CanonicalValue, ambiguous: Boolean)

  /** The data: the walk starts at the first segment. */
  case InData
}

object Scope {
  def apply(data: CanonicalValue, bindings: SortedMap[String, CanonicalValue]): Scope = new Scope(data, bindings, Nil, 0L, 0L)

  /**
   * What the innermost of `frames` binding `key` binds it to, and the frames outside that one; none if no frame binds
   * it. Frames are searched only until one binds the key, so a read builds no list of every frame's binding.
   */
  @tailrec
  def innermost(frames: List[Frame], key: String): Option[(CanonicalValue, List[Frame])] =
    frames match {
      case frame :: outer =>
        frame.lookup(key) match {
          case scala.Some(v) => Option((v, outer))
          case scala.None    => innermost(outer, key)
        }
      case Nil => scala.None
    }

  /** Whether a read found anything: every value but null. */
  def present(v: CanonicalValue): Boolean = v match {
    case CNull => false
    case _     => true
  }

  /** A sum of non-negative counts, saturating instead of wrapping. */
  def add(a: Long, b: Long): Long = if (a > Long.MaxValue - b) Long.MaxValue else a + b

  /**
   * The levels a plain path's lookup in `frame` searches: a map element's [[GasSchedule.levels]], as `get` pays; any
   * other frame compares its key with at most two names, constant work paid by the frame count.
   */
  def levels(frame: Frame): Long = frame match {
    case Frame.Element(CMap(m)) => GasSchedule.levels(m.size.toLong)
    case _                      => 0L
  }
}

/**
 * One step of evaluation, as data. The semantics ([[Semantics]]) says what each node does in terms of these steps; the
 * two drivers ([[Machine.stackMachine]], [[Machine.recursive]]) only decide how to run them, so they cannot disagree
 * on values, errors or gas.
 */
enum Step {
  case Done(value: CanonicalValue)
  case Fail(error: JlvmError)

  /** Pay `amount`, then continue. `next` is not run unless the charge succeeds: no work happens before it is paid for. */
  case Charge(amount: Gas, next: () => Step)

  /**
   * Pay `amount` of the gas left, then continue: a charge summed over values a caller supplies, which stops summing at
   * the first sum the gas left cannot pay ([[GasSchedule.within]]), so nothing is sized that is not paid for.
   */
  case ChargeWithin(amount: Gas => Gas, next: () => Step)

  /** Evaluate `node` in `scope`, then continue with its value. */
  case Eval(node: Node, scope: Scope, k: CanonicalValue => Step)

  /** Record a lint warning, then continue. Costs nothing. */
  case Note(warning: Warning, next: () => Step)
}

/** The evaluation rules (docs/specs/jlvm.md §Evaluation), parameterised by a gas schedule. */
final class Semantics private[jlvm] (schedule: GasSchedule, crypto: CryptoOps, kernels: Kernels) {

  import Node._
  import Step._

  private def result(r: Either[JlvmError, CanonicalValue]): Step = r.fold(Fail(_), Done(_))

  /** The size charge of an operation on its evaluated arguments (taken after the arguments, before the work). */
  private def sized(op: Op, args: Vector[CanonicalValue]): Gas = schedule.sized(op, args)

  private def base(op: Op): Gas = schedule.cost(op).base

  /** Evaluates `nodes` left to right, then continues with all their values. */
  private def all(nodes: Vector[Node], scope: Scope)(k: Vector[CanonicalValue] => Step): Step = {
    def go(i: Int, acc: Vector[CanonicalValue]): Step =
      if (i >= nodes.size) k(acc) else Eval(nodes(i), scope, v => go(i + 1, acc :+ v))
    go(0, Vector.empty)
  }

  def start(node: Node, scope: Scope): Step =
    node match {
      case Const(v) => Charge(schedule.literal, () => Done(v))

      case Read(ref, default) => read(ref, default, scope)

      // a computed path is paid for before it is parsed or converted: text by its size, an array by its segments
      case ReadAt(path, default) =>
        Eval(
          path,
          scope,
          {
            case t @ CText(text) =>
              Charge(
                schedule.pathText(t),
                () => VarRef.parse(text).fold(e => Fail(JlvmError.Domain(Site.Var, DomainReason.ComputedPath(e))), read(_, default, scope))
              )
            // each segment's count is O(1), and the segments are counted only as far as the gas left can pay for
            case CArray(ss) =>
              ChargeWithin(
                left =>
                  GasSchedule
                    .within(readCost(0L) + frameCost(scope, if (ss.isEmpty) 0L else segments(ss(0))), ss.size, left)((g, i) =>
                      g + schedule.perPathSegment * segments(ss(i))
                    )
                    .merge,
                () => readComputed(ss, default, scope)
              )
            case other =>
              Fail(JlvmError.Type(Site.Var, TypeReason.Expected(Vector(ValueKind.Text, ValueKind.Array), ValueKind.of(other), Role.Path)))
          }
        )

      case ArrayOf(items) =>
        Charge(
          schedule.literal + schedule.element * items.size.toLong,
          () => all(items, scope)(vs => result(Values.array(Construct.ArrayLiteral, vs)))
        )

      case ObjectOf(shape, values) =>
        Charge(
          schedule.literal + schedule.element * values.size.toLong,
          () => all(values, scope)(vs => result(Values.shaped(Construct.ObjectLiteral, shape, vs)))
        )

      case Strict(op, args) =>
        Charge(
          base(op),
          () => all(args, scope)(vs => Charge(sized(op, vs), () => operate(op, vs)))
        )

      case Spread(op, arg) =>
        Charge(
          base(op),
          () =>
            Eval(
              arg,
              scope,
              {
                // each element is an argument: it pays `element` first, and the elements are then sized only as far as
                // the gas left can pay for
                case CArray(vs) =>
                  Charge(schedule.element * vs.size.toLong, () => ChargeWithin(schedule.sizedWithin(op, vs, _), () => operate(op, vs)))
                case other => Fail(JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Array), ValueKind.of(other), Role.Spread)))
              }
            )
        )

      case Cond(branches, otherwise) => Charge(base(Op.If), () => cond(branches, otherwise, scope))

      case Logic(kind, args) => Charge(base(kind.op), () => logic(kind, args, scope, 0))

      // each binding is an insertion into the scope, paid like a field of an object literal, and like a path segment once
      // more per KeyBlock of its name, since the insertion compares names
      case Bind(bindings, body) =>
        Charge(
          base(Op.Let) + schedule.element * bindings.foldLeft(0L) { case (n, (name, _)) => n + Values.segmentCount(name) },
          () => bind(bindings, body, scope)
        )

      case Each(kind, over, body) =>
        Charge(base(kind.op), () => collection(kind.op, over, scope)(vs => iterate(kind, vs, body, scope)))

      case Quorum(over, body, min) =>
        Charge(
          base(Op.Some),
          () =>
            collection(Op.Some, over, scope) { vs =>
              min.fold(quorum(vs, body, scope, 1L, 0, 0L)) { m =>
                Eval(
                  m,
                  scope,
                  mv =>
                    Values
                      .integer(Op.Some, mv)
                      .fold(Fail(_), n => quorum(vs, body, scope, n.max(BigInt(0)).min(BigInt(Long.MaxValue)).toLong, 0, 0L))
                )
              }
            }
        )

      case Fold(over, body, init) =>
        Charge(
          base(Op.Reduce),
          () =>
            collection(Op.Reduce, over, scope) { vs =>
              init.fold(vs.headOption.fold[Step](Done(CNull))(first => fold(vs, body, scope, 1, first)))(i =>
                Eval(i, scope, acc => fold(vs, body, scope, 0, acc))
              )
            }
        )

      // each key is a path parsed at run time, and searches every enclosing frame: both are paid before resolving
      case Lookup(op, args) =>
        Charge(
          base(op),
          () =>
            all(args, scope) { vs =>
              // each key's charge is O(1), and the keys are priced only as far as the gas left can pay for
              val keys = Lookups.paths(op, vs)
              ChargeWithin(
                left =>
                  // a key's whole text bounds its first segment, which every frame compares: priced without parsing it
                  GasSchedule
                    .within(sized(op, vs), keys.size, left)((g, i) =>
                      g + schedule.pathText(keys(i)) + frameCost(scope, segments(keys(i)), searches(keys(i)))
                    )
                    .merge,
                () => result(Lookups(op, vs, p => scope.resolve(p).value))
              )
            }
        )

      case Crypto(op, args) =>
        Charge(
          base(op),
          () =>
            all(args, scope) { vs =>
              Charge(sized(op, vs), () => crypto(op, vs).fold(Fail(JlvmError.Crypto(op, CryptoReason.Unavailable)))(result))
            }
        )
    }

  // ---- variables

  /** The access, and each segment. */
  private def readCost(segments: Long): Gas = schedule.varAccess + schedule.perPathSegment * segments

  /** A computed path's segment: text as [[Values.segmentCount]], anything else (an index) as one. */
  private def segments(v: CanonicalValue): Long = v match {
    case CText(t) => Values.segmentCount(t)
    case _        => 1L
  }

  /**
   * A plain path inside callbacks may consult every enclosing frame, and each compares its first key with the frame's
   * element: O(the key's length) where keys share a prefix. So each frame pays the first segment's count. A frame whose
   * element is a map is searched for that key as `get` searches: `get`'s [[Search]] rates per level of each such map
   * ([[Scope.levels]]), with the first segment's count bounding the key's blocks. A path with no first key (a binding,
   * or the empty path) searches no frame.
   */
  private def frameCost(scope: Scope, firstSegment: Long): Gas = frameCost(scope, firstSegment, firstSegment > 0)

  /** A `missing` key searches the frames unless it is `""`, the empty path, which reads the element itself. */
  private def searches(key: CanonicalValue): Boolean = key match {
    case CText("") => false
    case _         => true
  }

  /** [[frameCost]], searching the map frames only when `searches`: a `missing` key of `""` is the empty path. */
  private def frameCost(scope: Scope, firstSegment: Long, searches: Boolean): Gas =
    schedule.perPathSegment * scope.frameCount * firstSegment + (schedule.frameSearch match {
      case scala.Some(s) if searches => (s.perLevel + s.perBlock * firstSegment) * scope.frameLevels
      case _                         => Gas.Zero
    })

  /**
   * Charges for the access and each segment (a binding name counts as one, and each counts once more per
   * [[Values.KeyBlock]] of its length), and for each frame a plain path may search ([[frameCost]]), then reads.
   */
  private def read(ref: VarRef, default: Option[CanonicalValue], scope: Scope): Step = {
    val cost = ref match {
      case VarRef.Data(p) if p.isEmpty => readCost(0L)
      case VarRef.Data(p)              => readCost(count(p)) + frameCost(scope, Values.segmentCount(p(0)))
      case VarRef.Bound(n, p)          => readCost(Values.segmentCount(n) + count(p))
    }
    Charge(cost, () => lookup(ref, default, scope))
  }

  /** A written path's segments, each counted as [[Values.segmentCount]]: summed by position, boxing nothing. */
  private def count(p: Vector[String]): Long = {
    @tailrec
    def go(i: Int, n: Long): Long = if (i >= p.length) n else go(i + 1, n + Values.segmentCount(p(i)))
    go(0, 0L)
  }

  /** Reads a path already paid for. */
  private def lookup(ref: VarRef, default: Option[CanonicalValue], scope: Scope): Step =
    ref match {
      case VarRef.Data(path) => readData(path, default, scope)
      case VarRef.Bound(name, path) =>
        scope.bindings.get(name) match {
          case scala.Some(v) => Done(orDefault(Values.at(v, path), default))
          case scala.None    => default.fold(Fail(JlvmError.Malformed(MalformedReason.UnboundBinding(Preview.of(name)))))(Done(_))
        }
    }

  /** Reads a data path already paid for, written or computed; a read the data and a frame both answer is noted. */
  private def readData[S: PathSegment](path: Vector[S], default: Option[CanonicalValue], scope: Scope): Step =
    resolved(scope.resolve(path), path, default)

  /** What `path` resolved to ([[Scope.resolve]]), or `default` for null, noting first an ambiguous read. */
  private def resolved[S: PathSegment](r: Resolved, path: Vector[S], default: Option[CanonicalValue]): Step = {
    val v = orDefault(r.value, default)
    if (r.ambiguous) Note(Warning.AmbiguousPath(Preview.of(PathSegment.render(path))), () => Done(v)) else Done(v)
  }

  private def orDefault(v: CanonicalValue, default: Option[CanonicalValue]): CanonicalValue =
    v match {
      case CNull => default.getOrElse(CNull)
      case _     => v
    }

  /**
   * A segment of a computed data path: text is an exact key (it may contain `.`); an integer is an index, or the key
   * that is its decimal form, and must fit in 64 bits.
   */
  private def segment(v: CanonicalValue): Either[JlvmError, CText | CInt] =
    v match {
      case t: CText                     => t.asRight
      case i @ CInt(n) if n.isValidLong => i.asRight
      case other                        => refusal(other).asLeft
    }

  /** Why `v`, a value that is not a segment ([[segment]]), is refused: an integer past 64 bits, or another kind. */
  private def refusal(v: CanonicalValue): JlvmError =
    v match {
      case CInt(_) => JlvmError.Domain(Site.Var, DomainReason.PathSegmentWidth)
      case other => JlvmError.Type(Site.Var, TypeReason.Expected(Vector(ValueKind.Text, ValueKind.Int), ValueKind.of(other), Role.Segment))
    }

  /**
   * Reads a computed data path already paid for, as a written path reads ([[readData]]). A pass checks its values first,
   * building nothing, before any frame is searched: the first value that is not a segment is the refusal, whether or
   * not the walk would reach it. A read that is not ambiguous then walks the path's own values where they lie, so no
   * copy of it is built; an ambiguous one is read as its segments ([[pathOf]]), which its warning renders.
   */
  private def readComputed(ss: Vector[CanonicalValue], default: Option[CanonicalValue], scope: Scope): Step =
    checked(ss, 0) match {
      case scala.Some(refusal) => Fail(refusal)
      case scala.None =>
        ss.headOption match {
          case scala.None => readData(Vector.empty[CText | CInt], default, scope)
          case scala.Some(head) =>
            segment(head).fold(
              Fail(_),
              first =>
                scope.origin(first) match {
                  case Origin.InFrame(inner, true) =>
                    pathOf(ss).fold(Fail(_), path => resolved(Resolved(Values.at(inner, path, 1), ambiguous = true), path, default))
                  case Origin.InFrame(inner, false) => walkedFrom(inner, ss, 1, default)
                  case Origin.InData                => walkedFrom(scope.data, ss, 0, default)
                }
            )
        }
    }

  /** The value at the checked computed path `ss` from `v`, from its segment `from` on ([[walked]]), or `default` for null. */
  private def walkedFrom(v: CanonicalValue, ss: Vector[CanonicalValue], from: Int, default: Option[CanonicalValue]): Step =
    walked(v, ss, from).fold(Fail(_), w => Done(orDefault(w, default)))

  /** The value at the computed path `ss` from `v`, from its segment `from` on, as [[Values.at]] walks. */
  @tailrec
  private def walked(v: CanonicalValue, ss: Vector[CanonicalValue], from: Int): Either[JlvmError, CanonicalValue] =
    if (from >= ss.length) Right(v)
    else
      segment(ss(from)) match {
        case Left(e) => Left(e)
        case Right(s) =>
          Values.step(v, s) match {
            case CNull => Right(CNull)
            case next  => walked(next, ss, from + 1)
          }
      }

  /** The first value of `ss` from `from` on that is not a segment ([[segment]]), refused; building nothing for the others. */
  @tailrec
  private def checked(ss: Vector[CanonicalValue], from: Int): Option[JlvmError] =
    if (from >= ss.length) scala.None
    else
      ss(from) match {
        case _: CText                 => checked(ss, from + 1)
        case CInt(n) if n.isValidLong => checked(ss, from + 1)
        case other                    => Option(refusal(other))
      }

  /** A computed data path as its own segments ([[PathSegment]]), or the first value that is not a segment. */
  private def pathOf(ss: Vector[CanonicalValue]): Either[JlvmError, Vector[CText | CInt]] = {
    val (refusals, path) = ss.partitionMap(segment)
    refusals.headOption.toLeft(path)
  }

  // ---- operations

  /**
   * An operation, after its size charge. `+` and `*` fold in charged steps; `cat` and `join` pay for rendering numbers
   * before they render them, and `join` for its separators before it builds its result.
   */
  private def operate(op: Op, vs: Vector[CanonicalValue]): Step =
    op match {
      case Op.Add | Op.Mul =>
        PureOps
          .operands(op, vs)
          .fold(
            Fail(_),
            {
              case first +: rest => accumulate(op, rest, 0, first)
              case _             => Done(PureOps.identity(op))
            }
          )
      case Op.Join =>
        Charge(
          schedule.rendered(PureOps.rendered(op, vs)),
          () =>
            PureOps.joining(vs).fold(Fail(_), j => Charge(schedule.cost(op).perUnit * j.separatorBytes, () => result(PureOps.joined(j))))
        )
      case Op.Min | Op.Max =>
        PureOps
          .operands(op, vs)
          .fold(
            Fail(_),
            rs =>
              rs.zip(vs) match {
                case first +: rest => extremum(op, rest, 0, first)
                case _             => Fail(JlvmError.Arity(op, ArgumentCount.AtLeast(1), 0))
              }
          )
      case Op.Cat => Charge(schedule.rendered(PureOps.rendered(op, vs)), () => strict(op, vs))
      case _      => strict(op, vs)
    }

  private def strict(op: Op, vs: Vector[CanonicalValue]): Step =
    PureOps(op, vs, kernels).fold(Fail(JlvmError.Malformed(MalformedReason.UnsupportedOperation(op, OperationForm.Strict))))(result)

  /**
   * `+` or `*`, left to right. Each step is the binary operation on the accumulator and the next operand: the operands
   * were paid for by the size charge, and each step after the first also pays the size charge of its accumulator. Every
   * intermediate is checked against the number bound, so the accumulator stays bounded too.
   */
  private def accumulate(op: Op, rest: Vector[Ratio], i: Int, acc: Ratio): Step =
    if (i >= rest.size) result(Values.num(op, acc))
    else {
      def next(): Step = PureOps.combine(op, acc, rest(i)).fold(Fail(_), accumulate(op, rest, i + 1, _))
      if (i == 0) next() else Values.num(op, acc).fold(Fail(_), a => Charge(sized(op, Vector(a)), () => next()))
    }

  /**
   * `min` or `max`, left to right, keeping the first of equal operands. Each comparison after the first pays
   * [[GasSchedule.compared]] on the accumulator before it runs: the operands were paid for by the size charge, but the
   * accumulator is compared again at every step.
   */
  private def extremum(op: Op, rest: Vector[(Ratio, CanonicalValue)], i: Int, acc: (Ratio, CanonicalValue)): Step =
    if (i >= rest.size) Done(acc._2)
    else {
      def next(): Step = {
        val x = rest(i)
        val keep = if (op == Op.Min) acc._1 <= x._1 else acc._1 >= x._1
        extremum(op, rest, i + 1, if (keep) acc else x)
      }
      if (i == 0) next() else Charge(schedule.compared(op, acc._2), () => next())
    }

  // ---- lazy forms

  /** Each condition tested is charged one element: the step of moving to it. */
  private def cond(branches: Vector[(Node, Node)], otherwise: Node, scope: Scope): Step =
    branches match {
      case (c, t) +: rest =>
        Charge(schedule.element, () => Eval(c, scope, v => if (Values.truthy(v)) Eval(t, scope, Done(_)) else cond(rest, otherwise, scope)))
      case _ => Eval(otherwise, scope, Done(_))
    }

  /** `and` stops at the first falsy value, `or` and `default` at the first truthy one. */
  private def logic(kind: Logical, args: Vector[Node], scope: Scope, i: Int): Step =
    if (i >= args.size)
      Done(kind match {
        case Logical.And     => True
        case Logical.Or      => False
        case Logical.Default => CNull
      })
    else
      Eval(
        args(i),
        scope,
        v => {
          val decisive = kind match {
            case Logical.And => !Values.truthy(v)
            case _           => Values.truthy(v)
          }
          val last = i == args.size - 1
          if (decisive || (last && kind != Logical.Default)) Done(v) else logic(kind, args, scope, i + 1)
        }
      )

  private def bind(bindings: Vector[(String, Node)], body: Node, scope: Scope): Step =
    bindings match {
      case (name, x) +: rest => Eval(x, scope, v => bind(rest, body, scope.bind(name -> v)))
      case _                 => Eval(body, scope, Done(_))
    }

  // ---- callbacks

  /** Evaluates the collection; null (absent) is empty, as in metakit. Charges per element before any body runs. */
  private def collection(op: Op, over: Node, scope: Scope)(k: Vector[CanonicalValue] => Step): Step =
    Eval(
      over,
      scope,
      {
        case CArray(vs) => Charge(schedule.cost(op).perUnit * vs.size.toLong, () => k(vs))
        case CNull      => k(Vector.empty)
        case other      => Fail(JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Array), ValueKind.of(other))))
      }
    )

  /** The element is bound as `$current` and is the innermost frame for plain paths. */
  private def element(scope: Scope, vs: Vector[CanonicalValue], i: Int): Scope =
    scope.bind("current" -> vs(i), "index" -> Values.count(i.toLong)).enter(Frame.Element(vs(i)))

  private def iterate(kind: Iteration, vs: Vector[CanonicalValue], body: Node, scope: Scope): Step = {
    def go(i: Int, acc: Vector[CanonicalValue], n: Long): Step =
      if (i >= vs.size)
        kind match {
          case Iteration.Map    => result(Values.array(kind.op, acc))
          case Iteration.Filter => result(Values.array(kind.op, acc))
          case Iteration.All    => Done(Values.bool(vs.nonEmpty))
          case Iteration.None   => Done(True)
          case Iteration.Find   => Done(CNull)
          case Iteration.Count  => Done(Values.count(n))
        }
      else
        Charge(
          schedule.callbackRun,
          () =>
            Eval(
              body,
              element(scope, vs, i),
              r => {
                val t = Values.truthy(r)
                // map's result weighs 1 plus its elements' weights: `n` keeps their sum, refused at the first excess
                lazy val held = Scope.add(n, r.weight)
                kind match {
                  case Iteration.Map if Scope.add(1L, held) > Values.MaxWeight =>
                    Fail(JlvmError.Limit(LimitReason.ValueWeight(Construct.Operation(Op.Map), Values.MaxWeight)))
                  case Iteration.Map                                   => go(i + 1, acc :+ r, held)
                  case Iteration.Filter                                => go(i + 1, if (t) acc :+ vs(i) else acc, n)
                  case Iteration.All if !t                             => Done(False)
                  case Iteration.None if t                             => Done(False)
                  case Iteration.Find if t                             => Done(vs(i))
                  case Iteration.Count                                 => go(i + 1, acc, if (t) n + 1 else n)
                  case Iteration.All | Iteration.None | Iteration.Find => go(i + 1, acc, n)
                }
              }
            )
        )
    go(0, Vector.empty, 0L)
  }

  /** Stops as soon as `min` elements satisfy the body; `min` of 0 holds even for an empty array. */
  private def quorum(vs: Vector[CanonicalValue], body: Node, scope: Scope, min: Long, i: Int, n: Long): Step =
    if (n >= min) Done(True)
    else if (i >= vs.size) Done(False)
    else
      Charge(
        schedule.callbackRun,
        () => Eval(body, element(scope, vs, i), r => quorum(vs, body, scope, min, i + 1, if (Values.truthy(r)) n + 1 else n))
      )

  private def accumulating(scope: Scope, vs: Vector[CanonicalValue], i: Int, acc: CanonicalValue): Scope =
    scope.bind("current" -> vs(i), "index" -> Values.count(i.toLong), "accumulator" -> acc).enter(Frame.Accumulating(vs(i), acc))

  private def fold(vs: Vector[CanonicalValue], body: Node, scope: Scope, i: Int, acc: CanonicalValue): Step =
    if (i >= vs.size) Done(acc)
    else
      Charge(
        schedule.callbackRun,
        () => Eval(body, accumulating(scope, vs, i, acc), next => fold(vs, body, scope, i + 1, next))
      )
}

object Machine {

  /**
   * The production driver: the explicit continuation stack of [[stackMachine]], as a direct tail-recursive function of
   * (step, stack, meter). Pure and constant-stack, without a monad stack per step: about 12x faster than running the
   * same steps through `tailRecM` over `EitherT[State]`.
   */
  def direct(semantics: Semantics, first: Step, meter: Meter): (Meter, Either[JlvmError, CanonicalValue]) = {
    import Step._
    @scala.annotation.tailrec
    def loop(step: Step, ks: List[CanonicalValue => Step], m: Meter): (Meter, Either[JlvmError, CanonicalValue]) =
      step match {
        case Done(v) =>
          ks match {
            case k :: rest => loop(k(v), rest, m)
            case Nil       => (m, Right(v))
          }
        case Fail(e) => (m, Left(e))
        case Charge(g, next) =>
          val total = m.used + g
          if (total <= m.limit) loop(next(), ks, m.copy(used = total))
          else (m.copy(used = m.limit), Left(JlvmError.OutOfGas(total.value, m.limit.value)))
        case ChargeWithin(amount, next) => loop(Charge(amount(m.limit - m.used), next), ks, m)
        case Eval(n, s, k)              => loop(semantics.start(n, s), k :: ks, m)
        case Note(w, next)              => loop(next(), ks, m.warn(w))
      }
    loop(first, Nil, meter)
  }

  import Step._

  private def charge[F[_]: Monad](amount: Gas)(using S: Stateful[F, Meter], R: Raise[F, JlvmError]): F[Unit] =
    S.get.flatMap { m =>
      val total = m.used + amount
      if (total <= m.limit) S.set(m.copy(used = total))
      else S.set(m.copy(used = m.limit)) >> R.raise(JlvmError.OutOfGas(total.value, m.limit.value))
    }

  /** An explicit continuation stack, run by `tailRecM`: constant host stack whatever the program. */
  def stackMachine[F[_]: Monad](semantics: Semantics, first: Step)(using S: Stateful[F, Meter], R: Raise[F, JlvmError]): F[CanonicalValue] =
    (first, List.empty[CanonicalValue => Step]).tailRecM[F, CanonicalValue] {
      case (Done(v), Nil)        => v.asRight[(Step, List[CanonicalValue => Step])].pure[F]
      case (Done(v), k :: ks)    => (k(v), ks).asLeft[CanonicalValue].pure[F]
      case (Fail(e), _)          => R.raise(e)
      case (Charge(g, next), ks) => charge[F](g).map(_ => (next(), ks).asLeft[CanonicalValue])
      case (ChargeWithin(amount, next), ks) =>
        S.get.map(m => (Charge(amount(m.limit - m.used), next), ks).asLeft[CanonicalValue])
      case (Eval(n, s, k), ks) => (semantics.start(n, s), k :: ks).asLeft[CanonicalValue].pure[F]
      case (Note(w, next), ks) => S.modify(_.warn(w)).map(_ => (next(), ks).asLeft[CanonicalValue])
    }

  /** The reference driver: each node is a nested computation in `F`, mirroring the program's structure. */
  def recursive[F[_]: Monad](semantics: Semantics, step: Step)(using S: Stateful[F, Meter], R: Raise[F, JlvmError]): F[CanonicalValue] =
    step match {
      case Done(v)         => v.pure[F]
      case Fail(e)         => R.raise(e)
      case Charge(g, next) => charge[F](g) >> recursive(semantics, next())
      case ChargeWithin(amount, next) =>
        S.get.flatMap(m => recursive(semantics, Charge(amount(m.limit - m.used), next)))
      case Eval(n, s, k) => recursive(semantics, semantics.start(n, s)).flatMap(v => recursive(semantics, k(v)))
      case Note(w, next) => S.modify(_.warn(w)) >> recursive(semantics, next())
    }
}
