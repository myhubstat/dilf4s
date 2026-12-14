package xyz.kd5ujc.core.canonical

import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicReference

import scodec.bits.ByteVector

/**
 * What absorbing a source passes on, for tests: its bytes, in order, and the length of each call the absorber took. A
 * call's collector is its own, created and read within it.
 */
final case class Absorbed(bytes: ByteVector, calls: Vector[Int])

object Absorbed {

  /** What `run` passes to the absorber it is given, collected. */
  private def collected(run: Absorber => Unit): Absorbed = {
    val bytes = new ByteArrayOutputStream()
    val calls = new AtomicReference(Vector.empty[Int])
    run { (w, n) =>
      val _ = calls.updateAndGet(_ :+ n)
      bytes.write(w, 0, n)
    }
    Absorbed(ByteVector.view(bytes.toByteArray), calls.get)
  }

  /** `source` absorbed through a window of `window` bytes, as a hash absorbs it (`ByteSource.absorbedBy`). */
  def of(source: ByteSource, window: Int): Absorbed = collected(source.absorbedBy(_, window))

  /** What `write` absorbs through a window of `window` bytes. */
  def written(window: Int)(write: Filling[Unit] => Filling[Unit]): Absorbed = collected(into => write(Filling.absorbed(into, window)).ended)

  /** `value`'s encoding absorbed through a window of `window` bytes, as `Cbor.source` gives it to a hash. */
  def encoding(value: CanonicalValue, window: Int): Absorbed = of(ByteSource.encoding(value), window)

  /** What absorbing `bytes` through a window of `window` bytes passes on: every window full but the last, none empty. */
  def expected(bytes: ByteVector, window: Int): Absorbed =
    Absorbed(bytes, Vector.fill((bytes.size / window).toInt)(window) ++ Option.when(bytes.size % window != 0)((bytes.size % window).toInt))
}
