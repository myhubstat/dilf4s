package xyz.kd5ujc.core.canonical

import cats.syntax.all._

import scala.runtime.ScalaRunTime
import scala.util.hashing.MurmurHash3

import xyz.kd5ujc.models.jlvm._
import xyz.kd5ujc.models.sigma_vectors.{SigmaProposition, SigmaType}
import xyz.kd5ujc.test.fixture
import xyz.kd5ujc.test.stack.StackProbe

import weaver.SimpleIOSuite

/**
 * A generated model that holds itself compares, hashes and renders without a frame per level (conformance.md section
 * 4): its case classes' equality and hash keep stacks of their own, and their rendering shows `Walks.Depth` levels, as
 * Rust's generated `Debug` does, and `…` past them. A `JlvmExpr` 20,000 deep, through each record of its cycle, and a
 * `SigmaProposition` as deep, are compared, hashed and rendered on half a normal stack; within the depth they agree with
 * what Scala derives.
 */
object ModelWalksStackSuite extends SimpleIOSuite {

  private val Deep = 20000

  private val lit: CanonicalValue = CanonicalValue.CInt(1L)

  /** A node of each record of `JlvmExpr`'s cycle, around the one below it, and how its rendering opens and closes. */
  private val kinds: List[(String, JlvmExpr => JlvmExpr, String, String)] = List(
    ("a variable path", e => JlvmVarAt(e, None), "JlvmVarAt(", ",None)"),
    ("an operation's arguments", e => JlvmApply(JlvmOp.Add, Vector(e)), "JlvmApply(+,Vector(", "))"),
    ("a spread argument", e => JlvmSpread(JlvmOp.Add, e), "JlvmSpread(+,", ")"),
    ("an array's elements", e => JlvmArray(Vector(e)), "JlvmArray(Vector(", "))"),
    ("a map's values", e => JlvmMap(CanonicalEntries.from(List("a" -> e)).fixture), "JlvmMap(TreeMap(a -> ", "))")
  )

  private def chain(n: Int, bottom: JlvmExpr)(node: JlvmExpr => JlvmExpr): JlvmExpr = (1 to n).foldLeft(bottom)((e, _) => node(e))

  private def elided(open: String, close: String): String = open * Walks.Depth + Walks.Elided + close * Walks.Depth

  test("a JlvmExpr 20,000 deep, through each record of its cycle, is compared, hashed and rendered") {
    StackProbe.fits("20,000 deep") {
      kinds.map {
        case (what, node, open, close) =>
          val deep = chain(Deep, JlvmNull())(node)
          val twin = chain(Deep, JlvmNull())(node)
          val other = chain(Deep, JlvmVar("x", None))(node)
          (what, deep == twin, deep.hashCode == twin.hashCode, deep == other, deep.toString == elided(open, close))
      }
    } { rs =>
      rs.foldMap {
        case (what, same, sameHash, otherBottom, rendered) =>
          expect(same, s"$what: two models built alike are equal")
            .and(expect(sameHash, s"$what: and hash alike"))
            .and(expect(!otherBottom, s"$what: a model whose deepest node differs is another"))
            .and(expect(rendered, s"$what: the rendering shows ${Walks.Depth} levels, then …"))
      }
    }
  }

  test("a SigmaProposition 20,000 deep is compared, hashed and rendered") {
    def prop(children: Option[Vector[SigmaProposition]]) = SigmaProposition(SigmaType.And, None, None, None, None, None, None, children)
    def nest(bottom:   SigmaProposition) = (1 to Deep).foldLeft(bottom)((p, _) => prop(Some(Vector(p))))
    val leaf = SigmaProposition(SigmaType.Dlog, Some("0x02"), None, None, None, None, None, None)
    StackProbe.fits("20,000 deep") {
      val deep = nest(leaf)
      (
        deep == nest(leaf),
        deep.hashCode == nest(leaf).hashCode,
        deep == nest(leaf.copy(pk = Some("0x03"))),
        deep == nest(prop(None)),
        deep.toString
      )
    } {
      case (same, sameHash, otherKey, otherKind, rendered) =>
        expect(same, "two propositions built alike are equal")
          .and(expect(sameHash, "and hash alike"))
          .and(expect(!otherKey, "a proposition whose deepest key differs is another"))
          .and(expect(!otherKind, "and one whose deepest node is of another type"))
          .and(expect.same(elided("SigmaProposition(and,None,None,None,None,None,None,Some(Vector(", ")))"), rendered))
    }
  }

  pureTest("the walks' hash and rendering are what Scala derives for a case class") {
    // records that hold no JlvmExpr keep the derived methods: the walks' formulas match them
    expect
      .same(JlvmLit(lit).hashCode, Walks.productHash("JlvmLit", lit))
      .and(expect.same(JlvmVar("x", Some(lit)).hashCode, Walks.productHash("JlvmVar", "x", Some(lit))))
      .and(expect.same(JlvmVar("x", Some(lit)).toString, Walks.rendered("JlvmVar", "x", Some(lit))))
  }

  pureTest("a shallow model hashes and renders as the derived methods would, from what it holds") {
    val map = JlvmMap(CanonicalEntries.from(List("b" -> JlvmLit(lit), "a" -> JlvmVarAt(JlvmNull(), Some(lit)))).fixture)
    val model = JlvmApply(JlvmOp.Max, Vector(JlvmSpread(JlvmOp.Cat, JlvmArray(Vector(map, JlvmVar("y", None)))), JlvmNull()))
    val nodes = List[Product](model, map, JlvmSpread(JlvmOp.Cat, JlvmArray(Vector(map))), JlvmVarAt(map, None))
    nodes
      .foldMap(n => expect.same(MurmurHash3.caseClassHash(n), n.hashCode).and(expect.same(ScalaRunTime._toString(n), n.toString)))
      .and(
        expect.same(
          "JlvmApply(max,Vector(JlvmSpread(cat,JlvmArray(Vector(JlvmMap(TreeMap(a -> JlvmVarAt(JlvmNull(),Some(1)), b -> JlvmLit(1))), JlvmVar(y,None)))), JlvmNull()))",
          model.toString
        )
      )
  }

  pureTest("nodes are equal only when every field and every node they hold are") {
    val null0: JlvmExpr = JlvmNull()
    def map(entries: (String, JlvmExpr)*): JlvmExpr = JlvmMap(CanonicalEntries.from(entries).fixture)
    val pairs = List(
      ("equal maps", map("a" -> null0, "b" -> JlvmLit(lit)), map("b" -> JlvmLit(lit), "a" -> null0), true),
      ("a map with another key", map("a" -> null0), map("b" -> null0), false),
      ("a map with another value", map("a" -> null0), map("a" -> JlvmLit(lit)), false),
      ("a map of another size", map("a" -> null0), map("a" -> null0, "b" -> null0), false),
      ("another operation", JlvmApply(JlvmOp.Add, Vector(null0)), JlvmApply(JlvmOp.Mul, Vector(null0)), false),
      ("arrays of other lengths", JlvmArray(Vector(null0)), JlvmArray(Vector(null0, null0)), false),
      ("a default and none", JlvmVarAt(null0, Some(lit)), JlvmVarAt(null0, None), false),
      ("records of other kinds", JlvmArray(Vector(null0)), JlvmApply(JlvmOp.Add, Vector(null0)), false),
      ("a record and a node that holds none", JlvmArray(Vector()), null0, false),
      ("equal leaves held", JlvmArray(Vector(JlvmVar("x", Some(lit)))), JlvmArray(Vector(JlvmVar("x", Some(lit)))), true),
      ("other leaves held", JlvmArray(Vector(JlvmLit(lit))), JlvmArray(Vector(JlvmLit(CanonicalValue.CNull))), false)
    )
    pairs.foldMap {
      case (what, a, b, equal) =>
        expect(a.equals(b) == equal, s"$what: equal is $equal").and(expect(b.equals(a) == equal, s"$what: and the other way"))
    }
  }

  pureTest("a rendering shows as many levels of a model as its depth, its leaf among them, and no more") {
    val (open, close) = ("JlvmArray(Vector(", "))")
    def arrays(n: Int) = chain(n, JlvmNull())(e => JlvmArray(Vector(e))).toString
    expect
      .same(open * (Walks.Depth - 1) + "JlvmNull()" + close * (Walks.Depth - 1), arrays(Walks.Depth - 1))
      .and(expect.same(elided(open, close), arrays(Walks.Depth)))
  }

  pureTest("a field a caller left null compares, hashes and renders as the derived methods take it") {
    // no literal null: a caller's null, from Java or a cast
    val nil: JlvmExpr = Option.empty[JlvmExpr].orNull
    val nils: Vector[JlvmExpr] = Option.empty[Vector[JlvmExpr]].orNull
    val noDefault: Option[CanonicalValue] = Option.empty[Option[CanonicalValue]].orNull
    val noEntries = Option.empty[AnyRef].orNull.asInstanceOf[CanonicalEntries[JlvmExpr]]
    val noChildren: Option[Vector[SigmaProposition]] = Option.empty[Option[Vector[SigmaProposition]]].orNull
    val nullHeld = CanonicalEntries.from(List("a" -> nil)).fixture
    val sigma = SigmaProposition(SigmaType.And, None, None, None, None, None, None, noChildren)
    val sigmaNil = sigma.copy(children = Some(Vector(Option.empty[SigmaProposition].orNull)))
    val nodes = List[Product](
      JlvmArray(nils),
      JlvmApply(JlvmOp.Add, Vector(nil, JlvmNull())),
      JlvmVarAt(nil, None),
      JlvmVarAt(JlvmNull(), noDefault),
      JlvmMap(noEntries),
      JlvmMap(nullHeld),
      JlvmSpread(JlvmOp.Cat, JlvmArray(Vector(nil))),
      sigma,
      sigmaNil
    )
    // each against itself built anew, and against the node it would be with the null filled
    val pairs: List[(String, AnyRef, AnyRef, Boolean)] = List(
      ("an array left null and an empty one", JlvmArray(nils), JlvmArray(Vector()), false),
      ("two arrays left null", JlvmArray(nils), JlvmArray(nils), true),
      ("a node held null and one held", JlvmApply(JlvmOp.Add, Vector(nil)), JlvmApply(JlvmOp.Add, Vector(JlvmNull())), false),
      ("two nodes held null", JlvmApply(JlvmOp.Add, Vector(nil)), JlvmApply(JlvmOp.Add, Vector(nil)), true),
      ("a path left null and one held", JlvmVarAt(nil, None), JlvmVarAt(JlvmNull(), None), false),
      ("a default left null and none", JlvmVarAt(JlvmNull(), noDefault), JlvmVarAt(JlvmNull(), None), false),
      ("two defaults left null", JlvmVarAt(JlvmNull(), noDefault), JlvmVarAt(JlvmNull(), noDefault), true),
      ("a map left null and an empty one", JlvmMap(noEntries), JlvmMap(CanonicalEntries.empty), false),
      ("a value held null and one held", JlvmMap(nullHeld), JlvmMap(CanonicalEntries.from(List("a" -> JlvmNull())).fixture), false),
      ("two values held null", JlvmMap(nullHeld), JlvmMap(CanonicalEntries.from(List("a" -> nil)).fixture), true),
      ("children left null and none", sigma, sigma.copy(children = None), false),
      ("a child held null and one held", sigmaNil, sigma.copy(children = Some(Vector(sigma.copy(children = None)))), false)
    )
    nodes
      .foldMap(n => expect.same(MurmurHash3.caseClassHash(n), n.hashCode).and(expect.same(ScalaRunTime._toString(n), n.toString)))
      .and(expect.same("JlvmApply(+,Vector(null, JlvmNull()))", nodes(1).toString))
      .and(expect.same("JlvmMap(TreeMap(a -> null))", nodes(5).toString))
      .and(pairs.foldMap {
        case (what, a, b, equal) =>
          expect(a.equals(b) == equal, s"$what: equal is $equal").and(expect(b.equals(a) == equal, s"$what: and the other way"))
      })
  }

  pureTest("equality ends at the first pair of held nodes that differ, taking no pair after it") {
    // a node that holds pairs without end, the first of which differ: a walk that took them all first would never end
    val endless = Walks.same[String]("root", "other root")((a, _) => Option.when(a == "root")(Iterator.continually("x" -> "y")))
    expect(!endless, "the first pair differs")
  }
}
