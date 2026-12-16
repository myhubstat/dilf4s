package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8

import xyz.kd5ujc.core.canonical.CanonicalValue._

import weaver.Expectations

/**
 * The node count's definition (docs/specs/jlvm.md section 2's weight table, every payload term removed), walked
 * recursively and unsaturated, and the checks a value's cached [[CanonicalValue.nodes]] must pass against it: for the
 * core and JLVM suites alike.
 */
object NodeCounts extends Expectations.Helpers {

  /** The definition: 1 a scalar, 2 a rational, 1 and its items an array, 1 and 1 a key and its value a map. Unsaturated. */
  def referenceNodes(v: CanonicalValue): BigInt = v match {
    case CNull | CBool(_) | CInt(_) | CText(_) | CBytes(_) => BigInt(1)
    case CRational(_)                                      => BigInt(2)
    case CArray(vs)                                        => BigInt(1) + vs.map(referenceNodes).sum
    case CMap(m)                                           => BigInt(1) + m.toList.map { case (_, x) => BigInt(1) + referenceNodes(x) }.sum
  }

  /** What the weight counts beyond the nodes: UTF-8 bytes of text and keys, byte-string bytes, limbs past each part's first. */
  def referencePayload(v: CanonicalValue): BigInt = v match {
    case CNull | CBool(_) => BigInt(0)
    case CInt(i)          => BigInt(i.bitLength / 64)
    case CRational(r)     => BigInt(r.numerator.bitLength / 64 + r.denominator.bitLength / 64)
    case CText(s)         => BigInt(s.getBytes(UTF_8).length)
    case CBytes(b)        => BigInt(b.size)
    case CArray(vs)       => vs.map(referencePayload).sum
    case CMap(m)          => m.toList.map { case (k, x) => BigInt(k.getBytes(UTF_8).length) + referencePayload(x) }.sum
  }

  /** Where node counts and weights saturate. */
  val Max: BigInt = BigInt(Long.MaxValue)

  /**
   * `v`'s cached node count against the definition, the weight, and the payload, each named by `name`: for a value the
   * definition can walk, so one whose weight does not saturate.
   */
  def counted(name: String, v: CanonicalValue): Expectations = {
    val nodes = referenceNodes(v)
    expect
      .same(name -> nodes.min(Max).toLong, name -> v.nodes)
      .and(expect(v.nodes <= v.weight, s"$name: nodes ${v.nodes} exceed weight ${v.weight}"))
      .and(expect.same(name -> (nodes + referencePayload(v)).min(Max).toLong, name -> v.weight))
      .and(expect.same(name -> referencePayload(v), name -> (BigInt(v.weight) - BigInt(v.nodes))))
  }

  /** A value built, and the same value decoded from its encoding: one node count and one weight. */
  def agree(name: String, built: CanonicalValue, decoded: CanonicalValue): Expectations =
    expect
      .same(name -> built, name -> decoded)
      .and(expect.same(name -> built.nodes, name -> decoded.nodes))
      .and(expect.same(name -> built.weight, name -> decoded.weight))
}
