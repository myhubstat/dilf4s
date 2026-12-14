package xyz.kd5ujc.core.canonical

import scala.annotation.tailrec

/**
 * A `.regexp` pattern of the profile (`profile-pattern` of `shared/schemas/codec-errors.cddl`): the only patterns a
 * generated codec matches, so a refusal names one by its case, never by its text (the Rust SDK's `TextPattern`).
 *
 * Each is a named validator, as in every SDK (shared/schemas/README.md), never a regular expression: it reads the text
 * once, in constant stack, whatever its length. `java.util.regex` recurses once per repetition of a group of variable
 * width, so the state-key pattern overflowed a 1 MiB stack on a key of about 1,200 one-character segments (a few
 * thousand once the JIT had compiled the matcher; JDK 21).
 */
enum TextPattern(val source: String) {

  /** `([0-9a-f]{2})*`: lowercase hex of whole bytes. */
  case Hex extends TextPattern("([0-9a-f]{2})*")

  /** `0x([0-9a-f]{2})*`: the same, `0x`-prefixed. */
  case Hex0x extends TextPattern("0x([0-9a-f]{2})*")

  /** `0|[1-9][0-9]*`: a non-negative decimal without leading zeros. */
  case Decimal extends TextPattern("0|[1-9][0-9]*")

  /** The versioned trie's state-key grammar (versioned-trie.md section 2), without its length limits. */
  case StateKey extends TextPattern("[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*")

  /** Whether `text` matches the whole pattern: one pass over it, in constant stack. */
  def matches(text: String): Boolean = this match {
    case Hex      => TextPattern.lowerHex(text, 0)
    case Hex0x    => text.startsWith("0x") && TextPattern.lowerHex(text, 2)
    case Decimal  => text == "0" || (text.nonEmpty && text.charAt(0) != '0' && TextPattern.digits(text, 0))
    case StateKey => TextPattern.stateKey(text, 0, 0)
  }
}

object TextPattern {

  private def digit(c:      Char): Boolean = c >= '0' && c <= '9'
  private def lowerDigit(c: Char): Boolean = digit(c) || (c >= 'a' && c <= 'z')

  /** Whether `s` from `i` is lowercase hex of whole bytes. */
  private def lowerHex(s: String, i: Int): Boolean = (s.length - i) % 2 == 0 && hexDigits(s, i)

  @tailrec
  private def hexDigits(s: String, i: Int): Boolean =
    if (i >= s.length) true
    else {
      val c = s.charAt(i)
      if (digit(c) || (c >= 'a' && c <= 'f')) hexDigits(s, i + 1) else false
    }

  @tailrec
  private def digits(s: String, i: Int): Boolean =
    if (i >= s.length) true else if (digit(s.charAt(i))) digits(s, i + 1) else false

  /**
   * Whether `s` from `i` completes a state key, `start` being where the segment holding `i` begins: every segment is
   * non-empty, begins with `[a-z0-9]` and continues with `[a-z0-9._-]`.
   */
  @tailrec
  private def stateKey(s: String, i: Int, start: Int): Boolean =
    if (i >= s.length) i > start
    else {
      val c = s.charAt(i)
      if (c == '/') { if (i > start) stateKey(s, i + 1, i + 1) else false }
      else if (lowerDigit(c) || (i > start && (c == '.' || c == '_' || c == '-'))) stateKey(s, i + 1, start)
      else false
    }
}
