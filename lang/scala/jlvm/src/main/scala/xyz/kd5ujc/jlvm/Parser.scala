package xyz.kd5ujc.jlvm

import cats.syntax.all._

import scala.annotation.tailrec
import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.{CanonicalEntries, CanonicalError, CanonicalJson, CanonicalValue, Cbor, CodePointOrder, Codec, Preview}
import xyz.kd5ujc.core.hash.{Digest, DomainTag, Hasher, TaggedHash}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.jlvm.SurfaceTree.{Kind, Source}
import xyz.kd5ujc.models.{jlvm => W}

import scodec.bits.ByteVector

/**
 * The JSON authoring surface and the canonical program form (docs/specs/jlvm.md §1).
 *
 * Surface rules:
 *   - a single-key object whose key is an operation is that operation. An array value is its argument list. Any other
 *     value is one argument, except that a [[Ops.Variadic]] operation takes the elements of that value's array
 *     (`{"+": {"values": x}}`);
 *   - `{"literal": x}` quotes `x`; `{"object": {...}}` is a map expression with any keys; `{"var": p}` and
 *     `{"var": [p, default]}` read a variable, with `p` a path or an expression computing one;
 *   - a single key starting with `_` is a map expression: no operation's name starts with `_`, so host triggers such
 *     as `{"_result": ...}` read as data;
 *   - any other single key is an error, so whether `{"count": 3}` is code never depends on the operation list, and
 *     typos such as `iff` are rejected;
 *   - an array headed by an operation's name (or `var`) is an error, so text shaped like a call is never data by
 *     accident; objects with any other number of keys are map expressions; arrays are evaluated element-wise; JSON
 *     null is the null literal; `0x`-hex strings are bytes ([[JsonSurface]]).
 *
 * Input is validated by the strict canonical JSON parser first (duplicate keys, depth, exact numbers), then read
 * structurally with nulls still visible, so a null field cannot turn a map expression into an operation
 * ([[SurfaceTree]]); every scalar and literal is read by that parser from its own span. No other JSON parser reads a
 * program. [[render]] writes the surface back.
 */
object Parser {

  /** Surface keywords that are not operations. */
  val Literal: String = "literal"
  val Variable: String = "var"
  val ObjectKey: String = "object"

  /** Single keys with this prefix are data: the namespace of host triggers (`_result`, `_emit`, `_spawn`). */
  val DataPrefix: String = "_"

  /**
   * Names that are not operations although they read like one, each with what to write instead: the parse error
   * names it.
   */
  val Removed: scala.collection.immutable.Map[String, String] = RemovedOp.values.map(op => op.wire -> op.hint).toMap

  /** Names that may not head an array, which would read as a call. */
  def callName(s: String): Boolean = CallName.parse(s).isDefined

  private def malformed[A](reason: MalformedReason): Either[JlvmError, A] = JlvmError.Malformed(reason).asLeft

  def parse(json: String): Either[JlvmError, Program] = parse(json, Kernels.Default)

  /**
   * [[parse]] with `kernels` ordering object keys, and told of each expression read and each span of text read back:
   * production passes the default.
   */
  private[jlvm] def parse(json: String, kernels: Kernels): Either[JlvmError, Program] =
    SurfaceTree.read(json, kernels.steps.spanned).leftMap(canonicalError).flatMap(program(_, kernels))

  /** The program of text the strict parser accepted, split into its tree ([[SurfaceTree.read]]). */
  private[jlvm] def program(read: Option[Source], kernels: Kernels): Either[JlvmError, Program] =
    for {
      src  <- read.toRight(JlvmError.Malformed(MalformedReason.NotJson))
      expr <- expression(src.root)(using src, kernels)
      prog <- Program.from(expr, kernels)
    } yield prog

  /** A scalar, a literal or a default: its span through the strict parser, then `0x`-hex strings as bytes. */
  private def value(j: SurfaceTree)(using src: Source): Either[JlvmError, CanonicalValue] =
    src.value(j).bimap(e => JlvmError.Malformed(MalformedReason.Canonical(e)), JsonSurface.fromCanonicalJson)

  /** The program's expression, read from the surface tree by [[run]]: an explicit stack, so no depth overflows it. */
  private def expression(j: SurfaceTree)(using src: Source, kernels: Kernels): Either[JlvmError, Expr] = run(node(j), Nil)

  /** A sub-tree still to read: as an expression, as a plain list of them (a `let` pair, a literal path), or as bindings. */
  private enum Part {
    case Expression(j: SurfaceTree)
    case Elements(items: Vector[SurfaceTree])
    case Bindings(j: SurfaceTree)
  }

  /** What reading one node gives: an expression or a refusal, or the parts to read next and how to make it of them. */
  private enum Read {
    case Done(result: Either[JlvmError, Expr])
    case One(part: Part, make: Expr => Expr)

    /** `whole`: every part is read even after one is refused, and the first refusal is the result (as `mapN` reads). */
    case Many(parts: List[Part], make: Vector[Expr] => Expr, whole: Boolean)
  }

  /** A node whose parts are being read, innermost on top of the stack. */
  private enum Frame {
    case One(make: Expr => Expr)
    case Many(rest: List[Part], built: Vector[Expr], make: Vector[Expr] => Expr, whole: Boolean, refused: Option[JlvmError])
  }

  /**
   * Reads `next`, then hands its result to the frame on top: depth first, left to right, each node counted and each span
   * read back in the order a recursive reading takes them, and a refusal stops the reading where it would.
   */
  @tailrec
  private def run(next: Read, open: List[Frame])(using src: Source, kernels: Kernels): Either[JlvmError, Expr] =
    next match {
      case Read.One(part, make) => run(read(part), Frame.One(make) :: open)
      case Read.Many(parts, make, whole) =>
        val (n, o) = advance(Frame.Many(parts, Vector.empty, make, whole, scala.None), open)
        run(n, o)
      case Read.Done(r) =>
        (r, open) match {
          case (_, Nil)                          => r
          case (Right(e), Frame.One(make) :: up) => run(Read.Done(Right(make(e))), up)
          case (Right(e), (m: Frame.Many) :: up) =>
            val (n, o) = advance(m.copy(built = m.built :+ e), up)
            run(n, o)
          case (Left(e), (m: Frame.Many) :: up) if m.whole =>
            val (n, o) = advance(m.copy(refused = m.refused.orElse(scala.Some(e))), up)
            run(n, o)
          case (Left(_), _ :: up) => run(next, up)
        }
    }

  /** The frame's next part, or the frame done. */
  private def advance(m: Frame.Many, up: List[Frame])(using src: Source, kernels: Kernels): (Read, List[Frame]) =
    m.rest match {
      case p :: ps => (read(p), m.copy(rest = ps) :: up)
      case Nil     => (Read.Done(m.refused.toLeft(m.make(m.built))), up)
    }

  private def read(part: Part)(using src: Source, kernels: Kernels): Read =
    part match {
      case Part.Expression(j)   => node(j)
      case Part.Elements(items) => elements(items)
      // a `let`'s `[name, expression]` pairs: a name is never code, so a pair is exempt from the array check
      case Part.Bindings(j) =>
        j.kind match {
          case Kind.Arr(pairs) =>
            val parts = pairs.toList.map { pair =>
              pair.kind match {
                case Kind.Arr(items) => Part.Elements(items)
                case _               => Part.Expression(pair)
              }
            }
            Read.Many(parts, Expr.Arr(_), whole = false)
          case _ => node(j)
        }
    }

  private def expressions(items: Vector[SurfaceTree]): List[Part] = items.toList.map(Part.Expression(_))

  /** One step per JSON value read as an expression: its own reading, its sub-expressions left to [[run]]. */
  private def node(j: SurfaceTree)(using src: Source, kernels: Kernels): Read = {
    kernels.steps.step()
    j.kind match {
      case Kind.Null                    => Read.Done(Expr.Lit(CanonicalValue.CNull).asRight)
      case Kind.Scalar | Kind.Str       => Read.Done(value(j).map(Expr.Lit(_)))
      case Kind.Arr(items)              => array(items)
      case Kind.Obj(Vector((key, arg))) => single(key, arg)
      case Kind.Obj(fields)             => mapExpr(fields)
    }
  }

  /** An array headed by a call's name is rejected, so text shaped like a call is never read as data by accident. */
  private def array(items: Vector[SurfaceTree])(using src: Source): Read =
    items.headOption.flatMap(src.string).flatMap(CallName.parse) match {
      case Some(call) => Read.Done(malformed(MalformedReason.ArrayCall(call)))
      case scala.None => elements(items)
    }

  private def elements(items: Vector[SurfaceTree]): Read = Read.Many(expressions(items), Expr.Arr(_), whole = false)

  /** The fields in [[Kernels.keys]] order: keys a program chooses are compared, never hashed. */
  private def mapExpr(fields: Vector[(String, SurfaceTree)])(using kernels: Kernels): Read =
    Read.Many(
      fields.toList.map { case (_, v) => Part.Expression(v) },
      xs => Expr.Obj(TreeMap.from(fields.map(_._1).zip(xs))(using kernels.keys)),
      whole = false
    )

  private def single(key: String, arg: SurfaceTree)(using src: Source, kernels: Kernels): Read =
    key match {
      case Literal  => Read.Done(value(arg).map(Expr.Lit(_)))
      case Variable => variable(arg)
      case ObjectKey =>
        arg.kind match {
          case Kind.Obj(fields) => mapExpr(fields)
          case _                => Read.Done(malformed(MalformedReason.ObjectShape))
        }
      case data if data.startsWith(DataPrefix) => mapExpr(Vector(data -> arg))
      case RemovedOp(removed) =>
        Read.Done(malformed(MalformedReason.RemovedOperation(removed)))
      case name =>
        Ops
          .named(name)
          .fold(
            Read.Done(
              malformed[Expr](
                MalformedReason.UnknownOperation(Preview.of(name))
              )
            )
          )(operation(_, arg))
    }

  private def operation(op: Op, arg: SurfaceTree): Read =
    arg.kind match {
      // the bindings and the body are both read, and a refusal in the bindings comes first
      case Kind.Arr(Vector(bindings, body)) if op == Op.Let =>
        Read.Many(List(Part.Bindings(bindings), Part.Expression(body)), Expr.Apply(op, _), whole = true)
      case Kind.Arr(items)                => Read.Many(expressions(items), Expr.Apply(op, _), whole = false)
      case _ if Ops.Variadic.contains(op) => Read.One(Part.Expression(arg), Expr.Spread(op, _))
      case _                              => Read.One(Part.Expression(arg), a => Expr.Apply(op, Vector(a)))
    }

  /**
   * A path is text or an integer; an object or an array is an expression computing the path. Only a string's or a
   * number's span is read back, so a nested computed path is read once, not once per level.
   */
  private def path(j: SurfaceTree, default: Option[CanonicalValue])(using src: Source): Read =
    src.string(j).orElse(src.integer(j).map(_.toString)) match {
      case Some(p) => Read.Done(VarRef.parsed(p).map(Expr.Var(_, default)))
      case scala.None =>
        j.kind match {
          case Kind.Obj(_) => Read.One(Part.Expression(j), Expr.VarAt(_, default))
          // a literal array here is the path's segments, not code, so it is exempt from the array check
          case Kind.Arr(items) => Read.One(Part.Elements(items), Expr.VarAt(_, default))
          case _               => Read.Done(malformed(MalformedReason.VarPathShape))
        }
    }

  private def variable(arg: SurfaceTree)(using src: Source): Read =
    arg.kind match {
      case Kind.Arr(Vector(p)) => path(p, None)
      case Kind.Arr(Vector(p, default)) =>
        defaultValue(default).fold(e => Read.Done(e.asLeft), d => path(p, Some(d).filter(_ != CanonicalValue.CNull)))
      case Kind.Arr(_) => Read.Done(malformed(MalformedReason.VarArguments))
      case _           => path(arg, None)
    }

  /**
   * A default is a literal value, never evaluated. An object or array default could be mistaken for code, so it is
   * quoted, `{"literal": ...}`.
   */
  private def defaultValue(j: SurfaceTree)(using src: Source): Either[JlvmError, CanonicalValue] =
    j.kind match {
      case Kind.Obj(Vector((Literal, x))) => value(x)
      case Kind.Obj(_) | Kind.Arr(_) =>
        malformed(MalformedReason.UnquotedDefault)
      case _ => value(j)
    }

  // ------------------------------------------------------------------ the surface, written back

  /**
   * The surface text of a program: [[parse]] reads it back as the same program. Every program has one: a tree whose
   * literal or default has no surface form (`0x`-hex text, a rational with no terminating decimal within the JSON
   * bounds) is no program ([[surface]], from [[Program.from]]). Scalars and literals are written by
   * [[JsonSurface.render]].
   */
  def render(p: Program): Either[JlvmError, String] = toJson(p.expr)(using Literals.Written).map(Out.print)

  /**
   * That every literal and default of `e` has a surface form, refusing the first the text writes as [[render]] would
   * (jlvm.md section 1, "Every program has a surface form"): the same walk, each literal only checked
   * ([[JsonSurface.check]], which writes no digit), and no text joined.
   */
  private[jlvm] def surface(e: Expr): Either[JlvmError, Unit] = toJson(e)(using Literals.Checked).void

  /**
   * What [[toJson]] does with what it writes: renders it, or only checks that each literal and default has a surface
   * form, writing no name, key or literal. A name or key never fails to render once a program's canonical form exists:
   * it is valid text, far under the rendering bound.
   */
  private enum Literals {
    case Written, Checked

    def apply(v: CanonicalValue): Either[JlvmError, Out] =
      this match {
        case Written => JsonSurface.render(v).map(Out.Raw(_))
        case Checked => JsonSurface.check(v).as(Out.Raw(""))
      }

    def name(s: String): Either[JlvmError, String] =
      this match {
        case Written => text(s)
        case Checked => "".asRight
      }
  }

  /** JSON being written: text already rendered, or a container of it. A map expression may hold null fields, which no value can. */
  private enum Out {
    case Raw(text: String)
    case Arr(items: Vector[Out])

    /** Each member's name already written as JSON text. */
    case Obj(fields: Vector[(String, Out)])
  }

  private object Out {

    private enum Token {
      case Text(value: String)
      case Value(value: Out)
    }

    /** Compact text from a worklist: no recursion, and no text copied once per level. */
    def print(o: Out): String = {
      @tailrec
      def go(todo: List[Token], acc: Vector[String]): String =
        todo match {
          case Nil                                 => acc.mkString
          case Token.Text(text) :: rest            => go(rest, acc :+ text)
          case Token.Value(Out.Raw(text)) :: rest  => go(rest, acc :+ text)
          case Token.Value(Out.Arr(items)) :: rest => go(within("[", items.map(i => List(Token.Value(i))), "]") ::: rest, acc)
          case Token.Value(Out.Obj(fields)) :: rest =>
            go(within("{", fields.map { case (k, v) => List(Token.Text(k), Token.Text(":"), Token.Value(v)) }, "}") ::: rest, acc)
        }
      go(List(Token.Value(o)), Vector.empty)
    }

    private def within(open: String, parts: Vector[List[Token]], close: String): List[Token] =
      Token.Text(open) :: parts.toList.zipWithIndex.flatMap { case (part, i) => if (i == 0) part else Token.Text(",") :: part } ::: List(
        Token.Text(close)
      )
  }

  private def text(s: String): Either[JlvmError, String] =
    CanonicalValue
      .text(s)
      .leftMap(e => JlvmError.Malformed(MalformedReason.Canonical(e)))
      .flatMap(v => CanonicalJson.render(v).leftMap(e => JlvmError.Malformed(MalformedReason.Render(e))))

  private def member(name: String, arg: Out)(using literal: Literals): Either[JlvmError, Out] =
    literal.name(name).map(k => Out.Obj(Vector(k -> arg)))

  private def quoted(v: CanonicalValue)(using literal: Literals): Either[JlvmError, Out] = literal(v).flatMap(member(Literal, _))

  private def defaultJson(v: CanonicalValue)(using literal: Literals): Either[JlvmError, Out] =
    v match {
      case CanonicalValue.CArray(_) | CanonicalValue.CMap(_) => quoted(v)
      case other                                             => literal(other)
    }

  /** Depth is bounded by [[Program.MaxDepth]], so this recursion is bounded too. */
  private def toJson(e: Expr)(using literal: Literals): Either[JlvmError, Out] =
    e match {
      case Expr.Lit(v @ (CanonicalValue.CArray(_) | CanonicalValue.CMap(_))) => quoted(v)
      case Expr.Lit(v)                                                       => literal(v)
      case Expr.Var(ref, default) =>
        literal
          .name(ref.render)
          .map(Out.Raw(_))
          .flatMap(r => default.fold(r.asRight[JlvmError])(d => defaultJson(d).map(dj => Out.Arr(Vector(r, dj)))))
          .flatMap(member(Variable, _))
      case Expr.VarAt(path, default) =>
        // a literal path is quoted, or it would read as a static one; an object path with no default is written bare,
        // so a computed path adds one JSON level, as in the canonical form; a bare array would read as [path, default]
        val pathJson = path match {
          case Expr.Lit(v) => quoted(v)
          case other       => toJson(other)
        }
        (pathJson, default.traverse(defaultJson)).tupled.flatMap {
          case (pj @ Out.Obj(_), scala.None) => member(Variable, pj)
          case (pj, dj)                      => member(Variable, Out.Arr(pj +: dj.toVector))
        }
      case Expr.Apply(Op.Let, Vector(Expr.Arr(pairs), body)) =>
        // binding names are written plainly: letBindings reads them back as names, whatever they spell
        (
          pairs.traverse {
            case Expr.Arr(Vector(n @ Expr.Lit(CanonicalValue.CText(_)), x)) => (toJson(n), toJson(x)).mapN((a, b) => Out.Arr(Vector(a, b)))
            case other                                                      => toJson(other)
          },
          toJson(body)
        ).tupled.flatMap((ps, b) => member(Op.Let.wire, Out.Arr(Vector(Out.Arr(ps), b))))
      case Expr.Apply(op, args) => args.traverse(toJson).flatMap(as => member(op.wire, Out.Arr(as)))
      case Expr.Spread(op, arg) => toJson(arg).flatMap(member(op.wire, _))
      case Expr.Arr(items)      =>
        // a leading text naming a call is quoted: unquoted, the array would not parse
        items.zipWithIndex.traverse {
          case (Expr.Lit(t @ CanonicalValue.CText(s)), 0) if callName(s) => quoted(t)
          case (x, _)                                                    => toJson(x)
        }.map(Out.Arr(_))
      case Expr.Obj(fields) =>
        // in code-point order of the keys, as the text writes them, whatever ordering the map was built with
        CodePointOrder.sorted(fields.toVector).traverse { case (k, x) => (literal.name(k), toJson(x)).tupled.map(k -> _) }.flatMap {
          case Vector((k, (_, x))) if !k.startsWith(DataPrefix) => member(k, x).flatMap(member(ObjectKey, _))
          case fs                                               => Out.Obj(fs.map(_._2)).asRight
        }
    }

  /**
   * How deep [[render]] nests a program's JSON, counted as the canonical JSON parser counts it (every array and object,
   * empty ones included), so [[Program.from]] can bound it without rendering. It follows [[toJson]] case by case. A worklist of
   * (expression, nesting of the JSON container holding it), so an unchecked tree cannot overflow the stack.
   */
  private[jlvm] def surfaceDepth(e: Expr, kernels: Kernels): Int = {
    @tailrec
    def go(todo: List[(Expr, Int)], deepest: Int): Int =
      todo match {
        case Nil => deepest
        case (x, l) :: tl =>
          kernels.steps.step()
          val (own, children) = surfaceStep(x, l)
          go(children ::: tl, math.max(deepest, own))
      }
    go(List(e -> 0), 0)
  }

  /**
   * A literal value's nesting, every array and map counted, an empty one as 1: bounded by the value depth (256), so this
   * recursion is bounded too.
   */
  private def valueDepth(v: CanonicalValue): Int =
    v match {
      case CanonicalValue.CArray(vs) => 1 + vs.foldLeft(0)((d, x) => math.max(d, valueDepth(x)))
      case CanonicalValue.CMap(m)    => 1 + m.values.foldLeft(0)((d, x) => math.max(d, valueDepth(x)))
      case _                         => 0
    }

  /** A literal or default as [[toJson]] writes it: quoted, `{"literal": v}`, when it is an array or a map. */
  private def literalDepth(v: CanonicalValue): Int =
    v match {
      case CanonicalValue.CArray(_) | CanonicalValue.CMap(_) => 1 + valueDepth(v)
      case _                                                 => 0
    }

  /** The deepest level one node opens itself at, and its sub-expressions with the level of the container holding each. */
  private def surfaceStep(e: Expr, l: Int): (Int, List[(Expr, Int)]) = {
    def defaults(d: Option[CanonicalValue]) = d.fold(0)(literalDepth)
    e match {
      case Expr.Lit(v)                                       => (l + literalDepth(v), Nil)
      case Expr.Var(_, scala.None)                           => (l + 1, Nil)
      case Expr.Var(_, d)                                    => (l + 2 + defaults(d), Nil)
      case Expr.VarAt(Expr.Lit(v), scala.None)               => (l + 2 + valueDepth(v), Nil)
      case Expr.VarAt(Expr.Lit(v), d)                        => (math.max(l + 3 + valueDepth(v), l + 2 + defaults(d)), Nil)
      case Expr.VarAt(p @ Expr.Arr(_), scala.None)           => (l + 2, List(p -> (l + 2)))
      case Expr.VarAt(p, scala.None)                         => (l + 1, List(p -> (l + 1)))
      case Expr.VarAt(p, d)                                  => (l + 2 + defaults(d), List(p -> (l + 2)))
      case Expr.Apply(Op.Let, Vector(Expr.Arr(pairs), body)) =>
        // the pairs array, and each [name, expression] with its name written plainly
        val steps = pairs.toList.map {
          case Expr.Arr(Vector(Expr.Lit(CanonicalValue.CText(_)), x)) => (l + 4, List(x -> (l + 4)))
          case other                                                  => (l + 3, List(other -> (l + 3)))
        }
        (steps.foldLeft(l + 3)((d, s) => math.max(d, s._1)), (body -> (l + 2)) :: steps.flatMap(_._2))
      case Expr.Apply(_, as) => (l + 2, as.toList.map(_ -> (l + 2)))
      case Expr.Spread(_, a) => (l + 1, List(a -> (l + 1)))
      case Expr.Arr(items) =>
        items.toList match {
          // a leading text naming a call is quoted
          case Expr.Lit(CanonicalValue.CText(s)) :: rest if callName(s) => (l + 2, rest.map(_ -> (l + 1)))
          case is                                                       => (l + 1, is.map(_ -> (l + 1)))
        }
      case Expr.Obj(fields) =>
        fields.toList match {
          case List((k, x)) if !k.startsWith(DataPrefix) => (l + 2, List(x -> (l + 2)))
          case fs                                        => (l + 1, fs.map(_._2 -> (l + 1)))
        }
    }
  }

  // ------------------------------------------------------------------ canonical program form (shared/schemas/jlvm.cddl)

  /** A node's sub-expressions, in the order [[toWire]] writes them. */
  private def subexpressions(e: Expr): Vector[Expr] =
    e match {
      case Expr.VarAt(p, _)             => Vector(p)
      case Expr.Apply(_, as)            => as
      case Expr.Spread(_, a)            => Vector(a)
      case Expr.Arr(items)              => items
      case Expr.Obj(fields)             => fields.values.toVector
      case Expr.Lit(_) | Expr.Var(_, _) => Vector.empty
    }

  /** The wire tree of `e`, built bottom-up on an explicit stack ([[CanonicalForm.fold]]). */
  def toWire(e: Expr): W.JlvmExpr =
    CanonicalForm
      .fold[Expr, Expr, W.JlvmExpr, Nothing](e)(x => (x, subexpressions(x)).asRight) { (x, ws) =>
        val one = ws.headOption.getOrElse(W.JlvmNull())
        (x match {
          case Expr.Lit(CanonicalValue.CNull) => W.JlvmNull()
          case Expr.Lit(v)                    => W.JlvmLit(v)
          case Expr.Var(ref, default)         => W.JlvmVar(ref.render, default)
          case Expr.VarAt(_, default)         => W.JlvmVarAt(one, default)
          case Expr.Apply(op, _)              => W.JlvmApply(op, ws)
          case Expr.Spread(op, _)             => W.JlvmSpread(op, one)
          case Expr.Arr(_)                    => W.JlvmArray(ws)
          case Expr.Obj(fields) =>
            W.JlvmMap(fields.keys.zip(ws).foldLeft(CanonicalEntries.empty[W.JlvmExpr]) { case (acc, (k, w)) => acc.updated(k, w) })
        }).asRight
      }
      .fold(identity, identity)

  /** The expression a wire tree denotes, built bottom-up on an explicit stack: the first `var` path that does not parse is the error. */
  def fromWire(w: W.JlvmExpr): Either[JlvmError, Expr] =
    CanonicalForm.fold[W.JlvmExpr, W.JlvmExpr, Expr, JlvmError](w)(x => (x, CanonicalForm.parts(x)).asRight) { (x, es) =>
      def one(make: Expr => Expr) = es.headOption.toRight(JlvmError.Malformed(MalformedReason.MissingSubexpression)).map(make)
      x match {
        case W.JlvmNull()        => Expr.Lit(CanonicalValue.CNull).asRight
        case W.JlvmLit(v)        => Expr.Lit(v).asRight
        case W.JlvmVar(p, d)     => VarRef.parsed(p).map(Expr.Var(_, d))
        case W.JlvmVarAt(_, d)   => one(Expr.VarAt(_, d))
        case W.JlvmApply(op, _)  => Expr.Apply(op, es).asRight
        case W.JlvmSpread(op, _) => one(Expr.Spread(op, _))
        case W.JlvmArray(_)      => Expr.Arr(es).asRight
        case W.JlvmMap(fields)   => Expr.Obj(TreeMap.from(CanonicalForm.keysOf(fields).zip(es))(using Kernels.CodePoints)).asRight
      }
    }

  def canonical(p: Program): Either[JlvmError, CanonicalValue] =
    CanonicalForm.write(toWire(p.expr), MaxCanonicalWeight).leftMap(encodingError)

  /**
   * An encoder's refusal: past its weight budget, the heaviest form a program may have, is a [[JlvmError.Limit]]
   * (`CanonicalWeight`, as a form read past it is); the rest as [[canonicalError]].
   */
  private def encodingError(e: Codec.Refusal): JlvmError = e match {
    case c: CanonicalError => canonicalError(c)
    case t: Cbor.TooLarge  => JlvmError.Limit(LimitReason.CanonicalWeight(t.limit.toLong))
  }

  /** A depth bound is a [[JlvmError.Limit]], however it is reached; anything else malformed is [[JlvmError.Malformed]]. */
  private[jlvm] def canonicalError(e: CanonicalError): JlvmError = e match {
    case CanonicalError.DepthExceeded(n) => JlvmError.Limit(LimitReason.CanonicalDepth(n))
    case other                           => JlvmError.Malformed(MalformedReason.Canonical(other))
  }

  /**
   * The heaviest canonical form any program has (jlvm.md section 1, "Reading a canonical form"): 64 per unit of the
   * largest program's size, where a form needs at most 40 (an operation's node writes 38 besides its arguments).
   */
  val MaxCanonicalWeight: Long = xyz.kd5ujc.models.limits.JlvmMaxCanonicalWeight.toLong

  /**
   * The program a canonical form denotes, its refusals in the normative order (jlvm.md section 1): a form heavier than
   * [[MaxCanonicalWeight]] is a [[JlvmError.Limit]] from its cached weight, before anything reads it (decoding walks
   * the value as the schema reads it, so a value built with shared parts would be expanded); then the decoder's shape
   * errors, then `var` paths that do not parse ([[JlvmError.Malformed]]); then [[Program.from]]'s bounds and checks.
   */
  def fromCanonical(v: CanonicalValue): Either[JlvmError, Program] =
    if (v.weight > MaxCanonicalWeight) Left(JlvmError.Limit(LimitReason.CanonicalWeight(MaxCanonicalWeight)))
    else
      CanonicalForm
        .read(v)
        .leftMap(e => JlvmError.Malformed(MalformedReason.Decode(e)))
        .flatMap(w => fromWire(w).flatMap(Program.from))

  /** A program's canonical CBOR; one past `Cbor.MaxEncodedBytes` is a [[JlvmError.Limit]], never a throw. */
  def encode(p: Program): Either[JlvmError, ByteVector] =
    canonical(p).flatMap(Cbor.encode(_).leftMap(e => JlvmError.Limit(LimitReason.ProgramEncoding(e))))

  def decode(bytes: ByteVector): Either[JlvmError, Program] =
    Cbor.decode(bytes).leftMap(canonicalError).flatMap(fromCanonical)

  /** A program's identity: the tagged hash of its canonical form. */
  def id[H: Hasher](p: Program): Either[JlvmError, Digest[H]] =
    encode(p).map(TaggedHash[H](DomainTag.literal(ProgramTag)).apply)

  private[kd5ujc] val ProgramTag = "dilf4s/jlvm/program/v1"
}
