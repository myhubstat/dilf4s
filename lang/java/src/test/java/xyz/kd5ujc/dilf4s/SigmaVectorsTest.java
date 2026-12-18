package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import xyz.kd5ujc.dilf4s.error.SigmaError;

/**
 * The sigma vectors ({@code docs/specs/sigma.md}) through the Java API: every case of the two files Ergo's verifier
 * checked, {@code sigma_v1.json} (Ergo's proofs) and {@code sigma_dilf4s_v2.json} (the reference prover's), held to the
 * outcome its kind implies beside Ergo's verdict and to the outcome {@code sigma_refusals_v3.json} records for it
 * ({@code ergoCases}, {@code dilf4sCases}); and that file's {@code cases}, each refusal whole. The binding has no
 * prover, so the valid proofs are not re-proved from their seeds as the Scala, Rust, TypeScript and Python suites do.
 */
public class SigmaVectorsTest {

  /** A file of cases Ergo's verifier checked, and the key under which {@code sigma_refusals_v3.json} records ours. */
  private enum Checked {
    ERGO("sigma_v1.json", "ergoCases"),
    DILF4S("sigma_dilf4s_v2.json", "dilf4sCases");

    final String file;
    final String outcomes;

    Checked(String file, String outcomes) {
      this.file = file;
      this.outcomes = outcomes;
    }

    List<Value.Map> cases() throws IOException {
      return rows(V.file(file), "cases");
    }
  }

  private static final V.Kinds<SigmaError.PropositionType> PROPOSITION_TYPES =
    new V.Kinds<>(SigmaError.PropositionType.values(), SigmaError.PropositionType::wire);

  @Test
  void ergoChecked() {
    assertAll(Stream.of(Checked.values()).map(f -> () -> {
      final List<Value.Map> cases = f.cases();
      assertEquals(120, cases.size(), f.file + ": the cases");
      assertEquals(
        Map.of(Labels.SigmaCase.VALID, 20L, Labels.SigmaCase.OTHER_MESSAGE, 20L, Labels.SigmaCase.FLIPPED_RESPONSE, 20L,
          Labels.SigmaCase.FLIPPED_CHALLENGE, 20L, Labels.SigmaCase.TRAILING_BYTE, 20L, Labels.SigmaCase.TRUNCATED, 20L),
        cases.stream().collect(Collectors.groupingBy(SigmaVectorsTest::sigmaCase, Collectors.counting())),
        f.file + ": the cases of each kind"
      );
      assertAll(cases.stream().map(c -> () -> agrees(f, c)));
    }));
  }

  /**
   * A case's outcome: Ergo's verdict, but for a proof one byte too long or too short, which we refuse with the length
   * {@link Sigma#proofLength} gives and the proof's (Ergo accepts the trailing byte). A {@code dlog} leaf's outcome is
   * the same through {@link Sigma#schnorrVerify}.
   */
  private static void agrees(Checked f, Value.Map c) {
    final String what = f.file + " " + str(c, "name") + " (" + str(c, "kind") + ")";
    final Value proposition = proposition(c);
    final byte[] proof = hexAt(c, "proof");
    final byte[] message = hexAt(c, "message");
    final long length = ok(Sigma.proofLength(proposition), what + ": the proof length");
    final Result<Boolean, SigmaError> got = Sigma.verify(proposition, proof, message);
    // every flipped response here stays a scalar of the group, so none is ResponseOutOfRange
    final Result<Boolean, SigmaError> expected = switch (sigmaCase(c)) {
      case VALID -> Result.ok(true);
      case OTHER_MESSAGE, FLIPPED_RESPONSE, FLIPPED_CHALLENGE -> Result.ok(false);
      case TRAILING_BYTE -> Result.err(new SigmaError.ProofLength(length, length + 1));
      case TRUNCATED -> Result.err(new SigmaError.ProofLength(length, length - 1));
    };
    final long proofBytes = switch (sigmaCase(c)) {
      case VALID, OTHER_MESSAGE, FLIPPED_RESPONSE, FLIPPED_CHALLENGE -> length;
      case TRAILING_BYTE -> length + 1;
      case TRUNCATED -> length - 1;
    };
    final boolean ergo = switch (sigmaCase(c)) {
      case VALID, TRAILING_BYTE -> true;
      case OTHER_MESSAGE, FLIPPED_RESPONSE, FLIPPED_CHALLENGE, TRUNCATED -> false;
    };
    assertEquals(expected, got, what);
    assertEquals(proofBytes, proof.length, what + ": the proof's length");
    assertEquals(ergo, bool(c, "ergo"), what + ": Ergo's verdict");
    final Value.Map leaf = map(get(c, "proposition"));
    final boolean singleKey = switch (kind(PROPOSITION_TYPES, str(leaf, "type"))) {
      case DLOG -> true;
      case DHTUPLE, AND, OR, THRESHOLD -> false;
    };
    if (singleKey) {
      assertEquals(got, Sigma.schnorrVerify(hexAt(leaf, "pk"), message, proof), what + ": through schnorrVerify");
    }
  }

  @Test
  void recordedOutcomes() throws IOException {
    final Value.Map refusals = file("sigma_refusals_v3.json");
    assertAll(Stream.of(Checked.values()).map(f -> () -> {
      final List<Value.Map> cases = f.cases();
      final List<Value> outcomes = items(get(refusals, f.outcomes));
      assertEquals(120, outcomes.size(), f.outcomes + ": the outcomes");
      assertEquals(cases.size(), outcomes.size(), f.outcomes + ": one outcome for each case of " + f.file);
      assertAll(IntStream.range(0, cases.size()).mapToObj(i -> (Executable) () -> {
        final Value.Map c = cases.get(i);
        final Result<Boolean, SigmaError> got = Sigma.verify(proposition(c), hexAt(c, "proof"), hexAt(c, "message"));
        assertEquals(ErrorWire.plain(outcomes.get(i)), outcome(got), f.outcomes + " " + i + ": " + str(c, "name") + " (" + str(c, "kind") + ")");
      }));
    }));
  }

  @Test
  void refusals() throws IOException {
    final List<Value.Map> rows = rows(file("sigma_refusals_v3.json"), "cases");
    assertEquals(21, rows.size());
    final Map<String, Result<Boolean, SigmaError>> got = rows.stream().collect(Collectors.toMap(
      r -> str(r, "name"), r -> Sigma.verify(cbor(str(r, "proposition")), hexAt(r, "proof"), hexAt(r, "message"))));
    assertAll(rows.stream().map(r -> () -> assertEquals(ErrorWire.row(r, "outcome"), outcome(got.get(str(r, "name"))), str(r, "name"))));
    // the wire writes a ForeignPoint as NotOnCurve, and no cause: the rows' NotOnCurve is the decoder's, its refusal kept
    final Map<String, SigmaError.GroupDecodeReason.NotOnCurve> offCurve = got.entrySet().stream()
      .flatMap(e -> notOnCurve(e.getValue()).map(n -> Map.entry(e.getKey(), n)).stream())
      .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    assertEquals(Set.of("pk-off-curve", "bad-point-and-short-proof"), offCurve.keySet(), "the rows a public key off the curve refuses");
    assertAll(offCurve.entrySet().stream().map(e -> () -> assertEquals(Optional.of(IllegalArgumentException.class),
      Optional.ofNullable(e.getValue().cause()).map(Object::getClass), e.getKey() + ": BouncyCastle's decompression refusal, kept")));
  }

  /** The reason, if {@code r} refuses a point as off the curve; a foreign point, which bytes never decode to, fails. */
  private static Optional<SigmaError.GroupDecodeReason.NotOnCurve> notOnCurve(Result<Boolean, SigmaError> r) {
    return switch (r) {
      case Result.Ok<Boolean, SigmaError> o -> Optional.empty();
      case Result.Err<Boolean, SigmaError> e -> switch (e.error()) {
        case SigmaError.InvalidPoint p -> switch (p.reason()) {
          case SigmaError.GroupDecodeReason.NotOnCurve n -> Optional.of(n);
          case SigmaError.GroupDecodeReason.ForeignPoint f -> fail("bytes never decode to a foreign point: " + p);
          case SigmaError.GroupDecodeReason.Width w -> Optional.empty();
          case SigmaError.GroupDecodeReason.InvalidPrefix x -> Optional.empty();
          case SigmaError.GroupDecodeReason.CoordinateRange x -> Optional.empty();
          case SigmaError.GroupDecodeReason.NonCanonicalEncoding x -> Optional.empty();
        };
        case SigmaError.InvalidProposition x -> Optional.empty();
        case SigmaError.ProofLength x -> Optional.empty();
        case SigmaError.ResponseOutOfRange x -> Optional.empty();
        case SigmaError.TypeMismatch x -> Optional.empty();
      };
    };
  }

  /** An outcome as the refusal vectors write it: the verdict's word, or the whole refusal. */
  private static Object outcome(Result<Boolean, SigmaError> r) {
    return switch (r) {
      case Result.Ok<Boolean, SigmaError> o -> (o.value() ? Labels.SigmaVerdict.ACCEPTED : Labels.SigmaVerdict.REJECTED).wire();
      case Result.Err<Boolean, SigmaError> e -> Map.of("error", ErrorWire.sigma(e.error()));
    };
  }

  private static Labels.SigmaCase sigmaCase(Value.Map c) {
    return label(Labels.SigmaCase.values(), str(c, "kind"));
  }

  /** A case's proposition in its tagged-map form: its JSON, with each {@code 0x} point read as bytes. */
  private static Value proposition(Value.Map c) {
    return ok(Jlvm.parseValue(ok(Json.render(get(c, "proposition")), "the proposition's JSON")), "proposition");
  }
}
