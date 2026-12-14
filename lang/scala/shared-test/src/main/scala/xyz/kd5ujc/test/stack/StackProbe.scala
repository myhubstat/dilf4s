package xyz.kd5ujc.test.stack

import cats.effect.IO

import weaver.Expectations

/**
 * Runs a read on a thread with a stack of its own size, so that a `StackOverflowError` fails the test with that error
 * as its cause, not a crashed test JVM. Suites named `*StackSuite` use it, alone in a cold JVM (lang/scala/build.sbt), so the code is read before
 * the JIT has compiled it, when its frames are largest.
 */
object StackProbe {

  /** Half of a normal JVM stack (1 MiB): what each of the deepest reads must fit in. */
  val Bytes: Long = 512L * 1024

  /** `f` on a new thread of `bytes` of stack ([[Bytes]] unless given): its result, or what it threw. */
  def run[A](f: => A, bytes: Long = Bytes): IO[Either[Throwable, A]] =
    IO.async_[Either[Throwable, A]] { cb =>
      Thread
        .ofPlatform()
        .name("stack-probe")
        .stackSize(bytes)
        .uncaughtExceptionHandler((_, e) => cb(Right(Left(e))))
        .start(() => cb(Right(Right(f))))
      ()
    }

  /** What a read threw on the probe's stack: `cause` is the throwable itself; `what` names the read for the report. */
  final case class Threw(what: String, stackBytes: Long, cause: Throwable)
      extends RuntimeException(s"$what: ${cause.getClass.getName} on a ${stackBytes / 1024} KiB stack", cause)

  /** [[run]], then `check` of the result; what was thrown fails the test as [[Threw]], keeping it as the cause. */
  def fits[A](what: String)(f: => A)(check: A => Expectations): IO[Expectations] =
    fitsIn(Bytes, what)(f)(check)

  /** [[fits]] on a stack of `bytes`: for a read that must take constant stack, given far less than [[Bytes]]. */
  def fitsIn[A](bytes: Long, what: String)(f: => A)(check: A => Expectations): IO[Expectations] =
    run(f, bytes).flatMap(_.fold(e => IO.raiseError(Threw(what, bytes, e)), a => IO.pure(check(a))))
}
