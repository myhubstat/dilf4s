package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}

import cats.effect.{IO, Resource}
import cats.syntax.all._

import weaver.IOSuite

/**
 * Each committed input file of `JlvmVectorGen` is exactly what its generator writes now: a regeneration changes no byte,
 * so a row changes only when its generator does.
 */
object GeneratedInputsSuite extends IOSuite {

  type Res = Jlvm
  def sharedResource: Resource[IO, Res] = Resource.eval(Jlvm.reference[IO])

  private def committed(path: Path): IO[String] = IO.blocking(new String(Files.readAllBytes(path), UTF_8))

  private def stale(path: Path, generator: String): String =
    s"$path is not what $generator writes; regenerate with: tools/sbt \"jlvm/Test/runMain xyz.kd5ujc.jlvm.$generator\", then JlvmVectorGen"

  test("jlvm_contract_cases.json is ContractVectorCases' output, its Sigma proofs made under their fixed seeds") { jlvm =>
    (committed(ContractVectorCases.path), ContractVectorCases.rendered(jlvm)).mapN { (file, generated) =>
      expect(file == generated, stale(ContractVectorCases.path, "ContractVectorCases"))
    }
  }

  test("jlvm_op_cases.json is OpCoverageCases' output") {
    (committed(OpCoverageCases.path), OpCoverageCases.rendered).mapN { (file, generated) =>
      expect(file == generated, stale(OpCoverageCases.path, "OpCoverageCases"))
    }
  }

  test("jlvm_gas_cases.json is GasVectorCases' output") { jlvm =>
    committed(GasVectorCases.path).map(file => expect(file == GasVectorCases.rendered(jlvm), stale(GasVectorCases.path, "GasVectorCases")))
  }
}
