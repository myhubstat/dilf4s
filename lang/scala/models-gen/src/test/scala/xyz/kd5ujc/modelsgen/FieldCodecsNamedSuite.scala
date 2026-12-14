package xyz.kd5ujc.modelsgen

import cats.effect.IO
import cats.syntax.all._

import weaver.SimpleIOSuite

/**
 * No generated record or error kind builds a field codec for each value it encodes or decodes, in any module: each built
 * codec is named once in its companion (`field_*`), so its misuse walk runs once (CanonicalEmitter.codecOf).
 */
object FieldCodecsNamedSuite extends SimpleIOSuite {

  /** The codecs the core holds as values, which a generated field may name inline. */
  private val held = Set("Codec.text", "Codec.any", "Codec.uint", "Codec.int", "Codec.nint", "Codec.bytes", "Codec.bool", "Codec.preview")

  /** The codec a generated field's encoder (`Codec.field`, `optionalField`) or decoder (`using ...decoder`) names first. */
  private val fieldCodec = raw"""(?:Codec\.(?:field|optionalField)\("[^"]*", |\(using )([\w.]+)""".r

  test("every generated record and error kind of shared/schemas names its built field codecs in its companion") {
    SdkSources
      .readSchemas(java.nio.file.Paths.get("shared", "schemas"))
      .flatMap(s => IO.fromEither(Main.generate(s, "xyz.kd5ujc.models").leftMap(GenError.Failure(_))))
      .map { modules =>
        val named = modules.flatMap((m, src) => fieldCodec.findAllMatchIn(src).map(x => m -> x.group(1).stripSuffix(".decoder")))
        val built = named.filterNot((_, c) => c.startsWith("field_") || held(c))
        expect
          .same(3175, named.size)
          .and(expect.same(Vector.empty[(String, String)], built.distinct))
      }
  }
}
