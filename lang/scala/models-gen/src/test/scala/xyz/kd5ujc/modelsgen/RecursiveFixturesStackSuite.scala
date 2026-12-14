package xyz.kd5ujc.modelsgen

import cats.syntax.all._

import scala.runtime.ScalaRunTime
import scala.util.hashing.MurmurHash3

import xyz.kd5ujc.core.canonical.{CanonicalEntries, Walks}
import xyz.kd5ujc.fixtures.fixture_tree.{Bare, Branch, Mark, Maybe, Node, Tree}
import xyz.kd5ujc.test.fixture
import xyz.kd5ujc.test.stack.StackProbe
import xyz.kd5ujc.walkfixtures.walk_branch.{Branch => Bough, Walks => Steps}
import xyz.kd5ujc.walkfixtures.walk_deep.{Deep => Held}
import xyz.kd5ujc.walkfixtures.walk_shadow.{Node => Shadowed}
import xyz.kd5ujc.walkfixtures.walk_tree.{Leaf, Tree => Grove}

import weaver.{Expectations, SimpleIOSuite}

/**
 * The emitter's fixtures that hold themselves (`lang/rust/fixtures/schemas/fixture-tree.cddl`), generated as Scala:
 * a model a caller nests 20,000 deep, through each place a field can hold one (optionally, in an array of arrays, as a
 * map's values, by value, through an alias), is compared, hashed and rendered on half a normal stack, as Rust's
 * generated walks are (conformance.md section 4).
 */
object RecursiveFixturesStackSuite extends SimpleIOSuite {

  private val Deep = 20000

  private def node(label: String): Node = Node(label, BigInt(0), None, Vector(), CanonicalEntries.empty)

  /** `Deep` nodes over `bottom`, each holding the one below it by `link`. */
  private def nodes(bottom: Node)(link: Node => Node): Node = (1 to Deep).foldLeft(bottom)((n, _) => link(n))
  private def trees(bottom: Tree)(link: Tree => Tree): Tree = (1 to Deep).foldLeft(bottom)((t, _) => link(t))

  /**
   * Whether `deep` equals `twin`, built alike, and hashes alike, differs from `other` (equal but at its deepest node),
   * and renders `name` as many times as a rendering shows levels, then `…` for each of the `elided` it cuts at the depth.
   */
  private def walked[A](what: String, deep: A, twin: A, other: A, name: String, elided: Int): Expectations = {
    val rendered = deep.toString
    expect(deep == twin, s"$what: two models built alike are equal")
      .and(expect(deep.hashCode == twin.hashCode, s"$what: and hash alike"))
      .and(expect(deep != other, s"$what: a model whose deepest node differs is another"))
      .and(expect.same(Walks.Depth, rendered.split(java.util.regex.Pattern.quote(s"$name("), -1).length - 1))
      .and(expect.same(elided, rendered.count(_ == '…')))
  }

  test("a record nested 20,000 deep through each place is compared, hashed and rendered") {
    StackProbe.fits("20,000 deep") {
      val links: List[(String, Node => Node)] = List(
        "optionally"            -> (n => node("").copy(next = Some(n))),
        "in an array of arrays" -> (n => node("").copy(rows = Vector(Vector(), Vector(n)))),
        "as a map's values"     -> (n => node("").copy(named = CanonicalEntries.from(List("k" -> Vector(n))).fixture))
      )
      links.foldMap {
        case (what, link) => walked(what, nodes(node(""))(link), nodes(node(""))(link), nodes(node("x"))(link), "Node", 1)
      }
    }(identity)
  }

  test("a choice nested 20,000 deep through each place is compared, hashed and rendered") {
    StackProbe.fits("20,000 deep") {
      // each branch holds the one below it beside an empty tree (both cut at the depth), or beside a text and a record
      val links: List[(String, String, Int, Tree => Tree)] = List(
        ("by value", "Branch", 2, t => Branch(t, Vector(Tree.Empty))),
        ("through an alias", "Branch", 3, t => Branch(Mark.Red, Vector(Bare(BigInt(1)), t))),
        ("optionally", "Maybe", 1, t => Maybe(Some(t), BigInt(2)))
      )
      links.foldMap {
        case (what, name, elided, link) =>
          walked(what, trees(Bare(BigInt(1)))(link), trees(Bare(BigInt(1)))(link), trees(Bare(BigInt(2)))(link), name, elided)
      }
    }(identity)
  }

  pureTest("choices of other alternatives, and a shallow model, compare and render as derived") {
    val tree: Tree = Branch(Maybe(None, BigInt(3)), Vector(Tree.Empty, Mark.Blue, Bare(BigInt(4))))
    expect
      .same("Branch(Maybe(None,3),Vector(Empty, blue, Bare(4)))", tree.toString)
      .and(expect(tree == Branch(Maybe(None, BigInt(3)), Vector(Tree.Empty, Mark.Blue, Bare(BigInt(4)))), "built alike"))
      .and(expect(tree != Branch(Maybe(None, BigInt(3)), Vector(Tree.Empty, Mark.Red, Bare(BigInt(4)))), "another text held"))
      .and(expect(tree != Branch(Maybe(None, BigInt(3)), Vector(Tree.Empty, Mark.Blue)), "fewer held"))
      .and(expect((Maybe(None, BigInt(3)): Tree) != (Bare(BigInt(3)): Tree), "another alternative"))
  }

  pureTest("records that differ in a field or in their shape are unequal") {
    val top = node("a").copy(
      weight = BigInt(1),
      next = Some(node("b")),
      rows = Vector(Vector(node("c"))),
      named = CanonicalEntries.from(List("k" -> Vector(node("d")))).fixture
    )
    val changed: List[(String, Node)] = List(
      "no next"            -> top.copy(next = None),
      "another row"        -> top.copy(rows = top.rows :+ Vector()),
      "a longer row"       -> top.copy(rows = Vector(Vector(node("c"), node("e")))),
      "another key"        -> top.copy(named = CanonicalEntries.from(List("j" -> Vector(node("d")))).fixture),
      "another entry"      -> top.copy(named = top.named.updated("l", Vector())),
      "another weight"     -> top.copy(weight = BigInt(9)),
      "another label held" -> top.copy(next = Some(node("x")))
    )
    expect(top == top.copy(), "a copy is equal").and(changed.foldMap { case (what, other) => expect(top != other, what) })
  }

  pureTest("a model that holds itself round-trips") {
    val tree: Tree = Branch(Maybe(Some(Mark.Blue), BigInt(2)), Vector(Tree.Empty, Bare(BigInt(3))))
    val top = node("a").copy(rows = Vector(Vector(node("c"))), named = CanonicalEntries.from(List("k" -> Vector(node("d")))).fixture)
    expect
      .same(Right(Right(tree)), Tree.codec.encode(tree).map(Tree.codec.decoder.decode))
      .and(expect.same(Right(Right(top)), Node.codec.encode(top).map(Node.codec.decoder.decode)))
  }

  /**
   * A `Held` that holds `d` under the 32 maps of its field, one entry each, built by `make`: built untyped, as no fold
   * types 32 levels of maps, and given the field's type, `U`, which `make` names.
   */
  private def over[U](make: (BigInt, U) => Held)(d: Held): Held =
    make(BigInt(0), (1 to 32).foldLeft[Any](d)((held, _) => CanonicalEntries.from(List("k" -> held)).fixture).asInstanceOf[U])

  test("a record held under 32 maps at each level is compared, hashed and rendered on a stack of its own") {
    // a rendering of 16 levels takes 512 maps; each is a step of the walk's stack, not a frame of the host's
    def deeps(label: Int) = (1 to 2000).foldLeft(Held(BigInt(label), CanonicalEntries.empty))((d, _) => over(Held.apply)(d))
    StackProbe.fits("2,000 records under 64,000 maps")(walked("under maps", deeps(1), deeps(1), deeps(2), "Deep", 1))(identity)
  }

  test("a choice whose records hold it from another module, beside texts named as the walks' names, walks 20,000 deep") {
    def branch(kids:   Vector[Grove], first: Option[Grove]): Grove = Bough(kids, first, Steps(BigInt(0)))
    def groves(bottom: Grove) = (1 to Deep).foldLeft(bottom)((t, _) => branch(Vector(Grove.Walks, t), Some(Grove.Iterator)))
    StackProbe.fits("20,000 deep")(walked("from another module", groves(Grove.None), groves(Grove.None), groves(Grove.Some), "Branch", 3))(
      identity
    )
  }

  pureTest("a choice of texts named as the walks' names, and a rule named as their runtime, compare and render as derived") {
    val grove = Bough(Vector(Grove.Walks, Grove.Some, Grove.None, Grove.Iterator, Leaf(BigInt(1))), Some(Leaf(BigInt(2))), Steps(BigInt(3)))
    expect
      .same("Branch(Vector(Walks, Some, None, Iterator, Leaf(1)),Some(Leaf(2)),Walks(3))", grove.toString)
      .and(expect(grove == grove.copy(), "a copy is equal"))
      .and(expect(grove != grove.copy(steps = Steps(BigInt(4))), "another rule's field"))
      .and(expect(grove != grove.copy(kids = grove.kids.updated(0, Grove.Some)), "another text held"))
      .and(expect.same(Right(Right(grove)), Grove.codec.encode(grove).map(Grove.codec.decoder.decode)))
  }

  pureTest("a record whose fields are named as its package's first segment and `scala` compares, hashes and renders as derived") {
    // its fields `xyz` and `scala` are in scope in its methods, which name the walks and `Any` from the root
    val node = Shadowed(true, false, Some(Shadowed(false, true, None)))
    expect
      .same("Node(true,false,Some(Node(false,true,None)))", node.toString)
      .and(expect.same(ScalaRunTime._toString(node), node.toString))
      .and(expect.same(MurmurHash3.caseClassHash(node), node.hashCode))
      .and(expect(node == Shadowed(true, false, Some(Shadowed(false, true, None))), "built alike"))
      .and(expect(node != Shadowed(true, false, Some(Shadowed(true, true, None))), "another flag held"))
      .and(expect(node != Shadowed(true, false, Some(Shadowed(false, false, None))), "another `scala` held"))
      .and(expect.same(Right(Right(node)), Shadowed.codec.encode(node).map(Shadowed.codec.decoder.decode)))
  }
}
