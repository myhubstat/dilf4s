package xyz.kd5ujc.benchmarks

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue}
import xyz.kd5ujc.jlvm.{Compiled, Jlvm, JlvmError, JsonSurface, Parser}

import weaver.SimpleIOSuite

import EqualityCases.{Layout, LevelBuilt}
import GasCases.{GasCase, Work}
import GasRatios.{Shown, Task}

object EqualityCasesSuite extends SimpleIOSuite {

  /**
   * Each case's name, group, adjustment, charge and outcome, as `check` prints them (and `gas_ratios.rs` alike): the
   * near-copies' comparisons are false by design, as `tools/gas/shape.py`'s suites expect. An outcome tells `false`
   * from any other value, so a case whose value is an array of comparisons (the walk-order pair's 64) shows `ok`
   * whatever they gave; a level-built layout case's value is its last evaluation's, so its `in` rows show `false` on
   * both harnesses. The level-built test below pins every one of those values exactly on the JVM alone: Rust's `check`
   * shows only `ok`, `false` or an error's kind.
   */
  private val expected: List[(String, String, Long, Long, Shown)] = {
    import Shown.{False, Ok}
    List(
      ("==: [acc, acc] x12 from [1], built twice", "==", 32L, 294938L, Ok),
      ("==: [acc, acc] x20 from [1], built twice", "==", 32L, 75497498L, Ok),
      ("==: [acc, acc] x21 from [1], built twice", "==", 32L, 150994970L, Ok),
      ("!=: [acc, acc] x20 from [1], built twice", "!=", 32L, 75497498L, False),
      ("===: [acc, acc] x20 from [1], built twice", "===", 32L, 75497498L, Ok),
      ("==: [acc, acc] x20 against one differing in the last leaf", "==", 32L, 75497498L, False),
      ("==: [acc x16] x5 from [1], built twice", "==", 32L, 52009418L, Ok),
      ("==: [acc, acc] x20 from [[]], built twice", "==", 32L, 75497498L, Ok),
      ("==: [acc, acc] x20 from a literal one-text array, built twice", "==", 32L, 100663322L, Ok),
      ("==: {a: acc, b: acc} x19 from [1], built twice", "==", 32L, 88080314L, Ok),
      ("==: data binary trees of depth 17, unshared", "==", 32L, 6291482L, Ok),
      ("==: data maps of 16,384 short keys, unshared", "==", 32L, 1870922L, Ok),
      ("==: data map trees of depth 15, unshared", "==", 32L, 4718522L, Ok),
      ("==: data [a0] and [a1], binary trees of depth 17 the data still holds", "==", 32L, 6291506L, Ok),
      ("==: data map trees of depth 15, each given a new key while the data holds it", "==", 32L, 4718594L, Ok),
      ("==: 64 brooms of 255 arrays over a 65,535-byte text, built twice, compared 64 times", "==", 5248L, 6467523200L, Ok),
      ("==: 64 brooms of 240 arrays over one tree of depth 15 per side, built twice", "==", 82L, 101030474L, Ok),
      ("==: 16 brooms of 240 arrays over their own trees of depth 15 from the data, built twice", "==", 82L, 25257674L, Ok),
      ("==: a spine of 250 arrays a list also holds, node by node, compared 4096 times", "==", 131072L, 49553408L, Ok),
      (
        "==: binary trees of depth 17 built a level at a time, children taken in a shuffled order, compared 64 times",
        "==",
        5248L,
        402656384L,
        Ok
      ),
      ("==: binary trees of depth 17 built a level at a time, children taken in order, compared 64 times", "==", 5248L, 402656384L, Ok),
      ("in: [acc, acc] x12 in [it, built again]", "in", 32L, 442423L, Ok),
      ("in: [acc, acc] x20 in [it, built again]", "in", 32L, 113246263L, Ok),
      ("in: [acc, acc] x21 in [it, built again]", "in", 32L, 226492471L, Ok),
      ("in: [acc, acc] x19 against 8 copies differing in the last leaf", "in", 32L, 254803904L, False),
      ("in: [acc, acc] x18 against 1 copy differing in the last leaf", "in", 32L, 28311607L, False),
      ("in: [acc, acc] x18 against 2 copies differing in the last leaf", "in", 32L, 42467366L, False),
      ("in: [acc, acc] x18 against 4 copies differing in the last leaf", "in", 32L, 70778884L, False),
      ("in: [acc, acc] x18 against 8 copies differing in the last leaf", "in", 32L, 127401920L, False),
      ("in: [acc, acc] x18 against 16 copies differing in the last leaf", "in", 32L, 240647992L, False),
      ("in: data tree of depth 14 against 1 unshared copy differing in the last leaf", "in", 32L, 1179703L, False),
      ("in: data tree of depth 14 against 2 unshared copies differing in the last leaf", "in", 32L, 1769510L, False),
      ("in: data tree of depth 14 against 4 unshared copies differing in the last leaf", "in", 32L, 2949124L, False),
      ("in: data tree of depth 14 against 8 unshared copies differing in the last leaf", "in", 32L, 5308352L, False),
      ("in: data tree of depth 14 against 16 unshared copies differing in the last leaf", "in", 32L, 10026808L, False),
      ("unique: [x, y], [acc, acc] x18, built twice", "unique", 21L, 37750194L, Ok),
      ("intersect: [x] in [y], [acc, acc] x18, built twice", "intersect", 32L, 37749710L, Ok),
      ("unique: data [x, y], binary trees of depth 16, unshared", "unique", 0L, 6292914L, Ok),
      ("intersect: data [x] in [y], binary trees of depth 16, unshared", "intersect", 32L, 6292430L, Ok),
      ("unique: [x, y], {a: acc, b: acc} x17, built twice", "unique", 21L, 44041458L, Ok),
      ("unique: data [x, y], map trees of depth 14, unshared", "unique", 0L, 4719858L, Ok),
      ("unique: [x, y], [acc x16] x5, built twice", "unique", 21L, 104020242L, Ok),
      ("unique: [x, y], [acc, acc] x18 from [[]], built twice", "unique", 21L, 37750194L, Ok),
      ("unique: [x, y], [acc, acc] x17 from a one-text array, built twice", "unique", 21L, 25167282L, Ok),
      ("unique: x16 and 8 copies differing in the last leaf", "unique", 21L, 42473595L, Ok),
      ("intersect: [x16] in 8 copies differing in the last leaf", "intersect", 32L, 42471368L, False),
      ("unique: data tree d13 and 8 unshared copies differing in the last leaf", "unique", 0L, 3545211L, Ok),
      ("unique: data [x, y], maps of 16,384 keys of 1-3 characters, unshared", "unique", 0L, 3743250L, Ok),
      ("unique: data [x, y], map trees {aa, b} of depth 14, unshared", "unique", 0L, 5506242L, Ok),
      ("unique: [x, y], {aa: acc, b: acc} x17, built twice", "unique", 21L, 50332866L, Ok),
      ("unique: data [x, y], 256 4096-bit integers each", "unique", 0L, 800274L, Ok),
      (
        "==: binary trees of depth 14 built a level at a time, children taken in a shuffled order, compared 512 times",
        "==",
        41984L,
        402678784L,
        Ok
      ),
      (
        "==: binary trees of depth 14 built a level at a time, children taken in order, compared 512 times",
        "==",
        41984L,
        402678784L,
        Ok
      ),
      (
        "==: binary trees of depth 15 built a level at a time, children taken in a shuffled order, compared 512 times",
        "==",
        41984L,
        805331968L,
        Ok
      ),
      (
        "==: binary trees of depth 15 built a level at a time, children taken in order, compared 512 times",
        "==",
        41984L,
        805331968L,
        Ok
      ),
      (
        "==: binary trees of depth 16 built a level at a time, children taken in a shuffled order, compared 384 times",
        "==",
        31488L,
        1207978752L,
        Ok
      ),
      (
        "==: binary trees of depth 16 built a level at a time, children taken in order, compared 384 times",
        "==",
        31488L,
        1207978752L,
        Ok
      ),
      (
        "in: binary tree of depth 14 built a level at a time, children taken in a shuffled order, against 1 copy differing in the last leaf, 512 times",
        "in",
        41984L,
        604025856L,
        False
      ),
      (
        "in: binary tree of depth 14 built a level at a time, children taken in order, against 1 copy differing in the last leaf, 512 times",
        "in",
        41984L,
        604025856L,
        False
      ),
      (
        "in: binary tree of depth 14 built a level at a time, children taken in a shuffled order, against 4 copies differing in the last leaf, 256 times",
        "in",
        20992L,
        754998528L,
        False
      ),
      (
        "in: binary tree of depth 14 built a level at a time, children taken in order, against 4 copies differing in the last leaf, 256 times",
        "in",
        20992L,
        754998528L,
        False
      ),
      (
        "in: binary tree of depth 14 built a level at a time, children taken in a shuffled order, against 16 copies differing in the last leaf, 192 times",
        "in",
        15744L,
        1925205696L,
        False
      ),
      (
        "in: binary tree of depth 14 built a level at a time, children taken in order, against 16 copies differing in the last leaf, 192 times",
        "in",
        15744L,
        1925205696L,
        False
      ),
      (
        "unique: [x, y], binary trees of depth 16 built a level at a time, children taken in a shuffled order, 192 times",
        "unique",
        8832L,
        1208248704L,
        Ok
      ),
      (
        "unique: [x, y], binary trees of depth 16 built a level at a time, children taken in order, 192 times",
        "unique",
        8832L,
        1208248704L,
        Ok
      ),
      (
        "intersect: [x] in [y], binary trees of depth 16 built a level at a time, children taken in a shuffled order, 192 times",
        "intersect",
        15744L,
        1208155776L,
        Ok
      ),
      (
        "intersect: [x] in [y], binary trees of depth 16 built a level at a time, children taken in order, 192 times",
        "intersect",
        15744L,
        1208155776L,
        Ok
      ),
      (
        "merkle_verify: leaf 2 of 16, a binary tree of depth 16 built a level at a time, children taken in a shuffled order, 192 times",
        "merkle_verify",
        22656L,
        327839424L,
        Ok
      ),
      (
        "trie_verify: present, 32-byte keys, its value a binary tree of depth 16 built a level at a time, children taken in a shuffled order, 192 times",
        "trie_verify",
        36480L,
        378738240L,
        Ok
      ),
      (
        "trie_prefix_verify: 1 entry, 32-byte keys, its value a binary tree of depth 16 built a level at a time, children taken in a shuffled order, 192 times",
        "trie_prefix_verify",
        36480L,
        433082112L,
        Ok
      ),
      (
        "trie_range_verify: 1 entry, 32-byte keys, its value a binary tree of depth 16 built a level at a time, children taken in a shuffled order, 192 times",
        "trie_range_verify",
        43392L,
        433483584L,
        Ok
      ),
      (
        "merkle_verify: leaf 2 of 16, a binary tree of depth 16 built a level at a time, children taken in order, 192 times",
        "merkle_verify",
        22656L,
        327839424L,
        Ok
      ),
      (
        "trie_verify: present, 32-byte keys, its value a binary tree of depth 16 built a level at a time, children taken in order, 192 times",
        "trie_verify",
        36480L,
        378738240L,
        Ok
      ),
      (
        "trie_prefix_verify: 1 entry, 32-byte keys, its value a binary tree of depth 16 built a level at a time, children taken in order, 192 times",
        "trie_prefix_verify",
        36480L,
        433082112L,
        Ok
      ),
      (
        "trie_range_verify: 1 entry, 32-byte keys, its value a binary tree of depth 16 built a level at a time, children taken in order, 192 times",
        "trie_range_verify",
        43392L,
        433483584L,
        Ok
      )
    )
  }

  test("each equality, membership and deduplication case: exactly these, in order, each charged and checked exactly") {
    Jlvm.load[IO].flatMap { jlvm =>
      EqualityCases.all
        .traverse(GasRatios.prepare(jlvm))
        .leftMap(GasRatios.Failure(_))
        .liftTo[IO]
        .flatMap { prepared =>
          // every baseline evaluates to a value: a failed one's gas and time would be a partial evaluation's
          val baselines = prepared.map { p =>
            p.c.name -> (p.baseline match {
              case Task.Evaluation(b, data) => Some(Shown.of(jlvm.evaluate(b, data, Map.empty, GasRatios.unlimited).result))
              case _                        => None
            })
          }
          prepared
            .traverse(p => GasRatios.checked(jlvm, p).map(shown => p.charged(jlvm).map((p.c.name, p.c.group, p.c.adjust, _, shown))))
            .map(rows => (baselines, rows.sequence))
        }
        .map { (baselines, got) =>
          expect
            .same(75, EqualityCases.all.size)
            .and(expect.same(EqualityCases.all.map(_.name -> Some(Shown.Ok)), baselines))
            .and(expect.same(Right(expected), got))
            // each an evaluation of the operation it names, over plain data: no deduplication recipe
            .and(expect.same(List.fill(75)(Work.Evaluate), EqualityCases.all.map(_.work)))
            .and(expect.same(Nil, EqualityCases.all.filter(c => DedupInputs.isRecipe(c.data)).map(_.name)))
        }
    }
  }

  /** A depth's level-built trees, laid out `how`, as a case's name says: [[EqualityCases.LevelBuilt]]. */
  private def built(d: Int, how: Layout, what: String = "binary trees"): String =
    s"$what of depth $d built a level at a time, children taken ${how.how}"

  private type Outcome = Either[JlvmError | CanonicalError, CanonicalValue]

  /** `[tree]`'s value, as the data's parser gives it: what a level-built tree's last level holds. */
  private def wrapped(tree: String): Outcome = JsonSurface.parse(s"[$tree]")

  /**
   * Each level-built evaluation case laid out `how`: its name, its trees' depth, each lowest level its data holds and
   * the tree that level builds, and the case's value. The walk-order pair keeps its 64 comparisons; every other case
   * keeps its last evaluation's value, after the number of evaluations its name gives.
   */
  private def levelBuilt(how: Layout): List[(String, Int, List[(String, String)], Outcome)] = {
    def array(n: Int, v: Outcome): Outcome = v.flatMap(x => CanonicalValue.array(Vector.fill(n)(x)))
    val (yes, no) = (Right(CanonicalValue.CBool(true)), Right(CanonicalValue.CBool(false)))
    val (equal, near) = (EqualityCases.tree(_: Int), EqualityCases.nearTree(_: Int, "2"))
    def pair(d: Int) = List("lx" -> equal(d), "ly" -> equal(d))
    (s"==: ${built(17, how)}, compared 64 times", 17, pair(17), array(64, yes)) ::
    List(14 -> 512, 15 -> 512, 16 -> 384).map((d, n) => (s"==: ${built(d, how)}, compared $n times", d, pair(d), yes)) ++
    List((1, "1 copy", 512), (4, "4 copies", 256), (16, "16 copies", 192)).map { (k, copies, n) =>
      (
        s"in: ${built(14, how, "binary tree")}, against $copies differing in the last leaf, $n times",
        14,
        ("lx" -> equal(14)) :: (1 to k).toList.map(i => s"lc$i" -> near(14)),
        no
      )
    } ++ List(
      (s"unique: [x, y], ${built(16, how)}, 192 times", 16, pair(16), array(1, wrapped(equal(16)))),
      (s"intersect: [x] in [y], ${built(16, how)}, 192 times", 16, pair(16), yes)
    ) ++ List(
      "merkle_verify: leaf 2 of 16,",
      "trie_verify: present, 32-byte keys, its value",
      "trie_prefix_verify: 1 entry, 32-byte keys, its value",
      "trie_range_verify: 1 entry, 32-byte keys, its value"
    ).map(what => (s"$what ${built(16, how, "a binary tree")}, 192 times", 16, List("lx" -> equal(16)), yes))
  }

  test("each level-built case: its trees the data's, wrapped once, its near-copies differing in the last leaf alone, its value exact") {
    // per case: the tree each lowest level of its data builds, and its program's value; or the data's refusal
    type Evaluated = Option[Either[JlvmError, (List[(String, Outcome)], Outcome)]]
    val byName = EqualityCases.all.map(c => c.name -> c).toMap
    Jlvm.load[IO].map { jlvm =>
      def run(program: String, data: CanonicalValue): Outcome =
        Parser.parse(program).flatMap(Compiled(_)).flatMap(p => jlvm.evaluate(p, data, Map.empty, GasRatios.unlimited).result)
      val all =
        Layout.values.toList.flatMap(how => levelBuilt(how).map((name, d, lowest, value) => (name, LevelBuilt(d, how), lowest, value)))
      val got: List[(String, Evaluated)] = all.map {
        case (name, tree, lowest, _) =>
          name -> byName.get(name).map { c =>
            JsonSurface
              .parse(c.data)
              .map(data => (lowest.map((from, _) => from -> run(tree.build(from).noSpaces, data)), run(c.program, data)))
          }
      }
      val wanted: List[(String, Evaluated)] = all.map {
        case (name, _, lowest, value) => name -> Some(Right((lowest.map((from, t) => from -> wrapped(t)), value)))
      }
      expect.same(26, all.size).and(expect.same(wanted, got))
    }
  }

  test(
    "each level-built case's own levels, from its data: in order exactly, shuffled with exactly these adjacencies, its last leaf exactly there"
  ) {
    // every level-built case: the evaluations and the two encoded trees, by name, with its trees' depth and layout
    val all: List[(String, Int, Layout)] = Layout.values.toList.flatMap { how =>
      (levelBuilt(how).map((name, d, _, _) => name -> d) :+ (s"encode result: ${built(17, how, "a binary tree")}" -> 17))
        .map((name, d) => (name, d, how))
    }
    val prefix = "$accumulator."
    // each level's children, from the lowest level's parents' up to the root's, as indices into the level below
    def levels(c: GasCase): Option[List[Vector[Int]]] =
      JsonSurface
        .parse(c.data)
        .toOption
        .flatMap {
          case m: CanonicalValue.CMap => m.entries.get("levels")
          case _                      => None
        }
        .flatMap {
          case CanonicalValue.CArray(ls) =>
            ls.toList.traverse {
              case CanonicalValue.CArray(parents) =>
                parents.flatTraverse {
                  case CanonicalValue.CArray(children) =>
                    children.traverse {
                      case CanonicalValue.CText(path) if path.startsWith(prefix) => path.drop(prefix.length).toIntOption
                      case _                                                     => None
                    }
                  case _ => None
                }
              case _ => None
            }
          case _ => None
        }
    // how many of a level's sibling pairs are adjacent in the level below
    def adjacent(children: Vector[Int]) = (0 until children.size / 2).count(p => (children(2 * p) - children(2 * p + 1)).abs == 1)
    // where in the lowest level the last leaf a walk meets lies: each parent's second child's, from the root down
    def lastLeaf(ls: List[Vector[Int]]): Option[Int] =
      ls.reverse.foldLeft(Option(0))((p, children) => p.flatMap(i => children.lift(2 * i + 1)))
    def observed(ls: List[Vector[Int]], how: Layout) = how match {
      case Layout.InOrder  => Left(ls)
      case Layout.Shuffled => Right(ls.map(adjacent))
    }
    val shuffledLast = List(14 -> 3132, 15 -> 10036, 16 -> 7246, 17 -> 44094).toMap
    GasRatios.load.map {
      case (_, cases) =>
        val byName = cases.map(c => c.name -> c).toMap
        val got = all.map {
          case (name, d, how) =>
            name -> byName.get(name).flatMap(levels).map(ls => (ls.map(_.sorted), observed(ls, how), lastLeaf(ls), LevelBuilt(d, how).last))
        }
        val wanted = all.map {
          case (name, d, how) =>
            // the levels from 2^(d-1) children down to the root's 2, each a permutation of the level below
            val ranges = (d - 1 to 1 by -1).toList.map(i => Vector.range(0, 1 << i))
            val (layout, last) = how match {
              case Layout.InOrder  => (Left(ranges), Some((1 << (d - 1)) - 1))
              case Layout.Shuffled => (Right(List(2, 2, 2, 0, 1, 1, 1, 0, 1, 1, 1, 2, 1, 2, 0, 1).takeRight(d - 1)), shuffledLast.get(d))
            }
            name -> last.map(l => (ranges, layout, Some(l), l))
        }
        expect.same(28, all.size).and(expect.same(wanted, got))
    }
  }
}
