package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.fail;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Function;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.CryptoCause;
import xyz.kd5ujc.dilf4s.error.DecodeFailure;
import xyz.kd5ujc.dilf4s.error.DecodeReason;
import xyz.kd5ujc.dilf4s.error.EncodeError;
import xyz.kd5ujc.dilf4s.error.Groth16Error;
import xyz.kd5ujc.dilf4s.error.JlvmError;
import xyz.kd5ujc.dilf4s.error.KesError;
import xyz.kd5ujc.dilf4s.error.NumberBound;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.RenderError;
import xyz.kd5ujc.dilf4s.error.SchemaReason;
import xyz.kd5ujc.dilf4s.error.PathSegment;
import xyz.kd5ujc.dilf4s.error.SigmaError;
import xyz.kd5ujc.dilf4s.error.TrieError;
import xyz.kd5ujc.dilf4s.error.UnsupportedItem;
import xyz.kd5ujc.dilf4s.error.VrfError;
import xyz.kd5ujc.dilf4s.error.ZkError;

/**
 * The binding's typed refusals as the shared vectors write them (conformance.md section 2): a map of the kind and each
 * field under its schema key, a nested reason the same way, an absent optional field left out. A vector row read
 * through {@link #plain} compares with it whole, so every field of a pinned refusal is checked. The codec families are
 * written as canonical values ({@link #canonical}, {@link #encode}, {@link #render}) and compared with the row's value.
 * A family's own {@code TypeMismatch} (a null argument, no kind of its family's schema) is written as each SDK's
 * refusal of an argument not of its host type is: {@code canonical-error}'s {@code TypeMismatch} holding the
 * {@code ArgumentType} ({@link #argumentMismatch}), which no row holds.
 */
final class ErrorWire {
  private ErrorWire() {}

  /** A vector's JSON value as plain Java: maps, lists, texts, booleans, and longs (a {@code BigInteger} past 64 bits). */
  static Object plain(Value v) {
    return switch (v) {
      case Value.Map m -> plainMap(m);
      case Value.Array a -> a.items().stream().map(ErrorWire::plain).toList();
      case Value.Text t -> t.value();
      case Value.Int i -> ProofErrorWire.integer(i.value());
      case Value.Bool b -> b.value();
      case Value.Null n -> throw new AssertionError("a refusal holds no null");
      case Value.Rational r -> throw new AssertionError("a refusal holds no rational: " + r);
      case Value.Bytes b -> throw new AssertionError("a refusal holds no bytes");
    };
  }

  /** A vector's map as plain Java. */
  static Map<String, Object> plainMap(Value.Map m) {
    final Map<String, Object> out = new TreeMap<>();
    m.entries().forEach((k, x) -> out.put(k, plain(x)));
    return out;
  }

  /** A call's outcome as a row writes it: {@code success}, or {@code {"error": <the refusal>}}. */
  static <T, E> Object outcome(Result<T, E> r, Object success, Function<E, Map<String, Object>> wire) {
    return switch (r) {
      case Result.Ok<T, E> o -> success;
      case Result.Err<T, E> e -> Map.of("error", wire.apply(e.error()));
    };
  }

  /** A refusal's kind and fields, in the schema's order. */
  private static Map<String, Object> kind(String kind, Object... fields) {
    final Map<String, Object> out = new LinkedHashMap<>();
    out.put("kind", kind);
    for (int i = 0; i < fields.length; i += 2) {
      out.put((String) fields[i], fields[i + 1]);
    }
    return out;
  }

  static Map<String, Object> vrf(VrfError e) {
    return switch (e) {
      case VrfError.Malformed m -> kind("Malformed", "subject", m.subject().wire(), "expected", m.expected(), "actual", m.actual());
      case VrfError.InvalidPublicKey x -> kind("InvalidPublicKey");
      case VrfError.SmallOrderPublicKey x -> kind("SmallOrderPublicKey");
      case VrfError.InvalidGamma x -> kind("InvalidGamma");
      case VrfError.NonCanonicalScalar x -> kind("NonCanonicalScalar");
      case VrfError.ChallengeMismatch x -> kind("ChallengeMismatch");
      case VrfError.KeyMismatch x -> kind("KeyMismatch");
      case VrfError.HashToCurveFailed h -> kind("HashToCurveFailed", "reason", switch (h.reason()) {
        case VrfError.HashToCurveReason.CountersExhausted c -> "countersExhausted";
        case VrfError.HashToCurveReason.Elligator2NoPoint n -> "elligator2NoPoint";
        case VrfError.HashToCurveReason.PointDecode d -> "pointDecode";
      });
      case VrfError.ZeroNonce x -> kind("ZeroNonce");
      case VrfError.TypeMismatch t -> plainMap(argumentMismatch(t.reason()));
    };
  }

  private static String kesSubject(KesError.Subject s) {
    return switch (s) {
      case SEED -> "seed";
      case SIGNING_KEY -> "signingKey";
      case VERIFYING_KEY -> "verifyingKey";
      case SIGNATURE -> "signature";
    };
  }

  private static String kesTree(KesError.TreeRole t) {
    return switch (t) {
      case SUM -> "sum";
      case SUPER -> "super";
      case SUB -> "sub";
    };
  }

  static Map<String, Object> kes(KesError e) {
    return switch (e) {
      case KesError.Malformed m -> kind("Malformed", "reason", switch (m.reason()) {
        case KesError.MalformedReason.Width w ->
          kind("Width", "subject", kesSubject(w.subject()), "expected", w.expected(), "actual", w.actual());
        case KesError.MalformedReason.Depth d -> kind("Depth", "actual", (long) d.actual(), "max", (long) d.max());
        case KesError.MalformedReason.Height h -> kind("Height", "actual", (long) h.actual(), "max", (long) h.max());
        case KesError.MalformedReason.Heights h ->
          kind("Heights", "superHeight", (long) h.superHeight(), "subHeight", (long) h.subHeight(), "max", (long) h.max());
        case KesError.MalformedReason.HashOutput h -> kind("HashOutput", "outputSize", h.outputSize(), "minimum", h.minimum());
      });
      case KesError.PeriodOutOfRange p -> kind("PeriodOutOfRange", "period", p.period(), "first", p.first(), "total", p.total());
      case KesError.Exhausted x -> kind("Exhausted", "period", x.period());
      case KesError.InconsistentKey i -> kind("InconsistentKey", "reason", switch (i.reason()) {
        case KesError.Inconsistency.RightSeed r -> kind("RightSeed", "height", (long) r.height());
        case KesError.Inconsistency.RightSeedState r -> kind("RightSeedState", "period", r.period(), "height", (long) r.height());
        case KesError.Inconsistency.ActiveSubtree a -> kind("ActiveSubtree", "height", (long) a.height());
        case KesError.Inconsistency.LeafKey l -> kind("LeafKey");
        case KesError.Inconsistency.LeafNotErased l -> kind("LeafNotErased", "tree", kesTree(l.tree()));
        case KesError.Inconsistency.ErasedLeaf l -> kind("ErasedLeaf", "tree", kesTree(l.tree()));
        case KesError.Inconsistency.UncertifiedSubtree u -> kind("UncertifiedSubtree");
      });
      case KesError.LeafRefused l -> plainMap(WireViews.of(l.refusal()));
      case KesError.TypeMismatch t -> plainMap(argumentMismatch(t.reason()));
    };
  }

  static Map<String, Object> sigma(SigmaError e) {
    return switch (e) {
      case SigmaError.InvalidProposition p -> kind("InvalidProposition", "reason", switch (p.reason()) {
        case SigmaError.PropositionReason.Identity i -> kind("Identity", "role", i.role().wire());
        case SigmaError.PropositionReason.Depth d -> kind("Depth", "max", d.max());
        case SigmaError.PropositionReason.Leaves l -> kind("Leaves", "max", l.max());
        case SigmaError.PropositionReason.Threshold t -> kind("Threshold", "k", t.k(), "children", t.children());
        case SigmaError.PropositionReason.EmptyChildren c -> kind("EmptyChildren");
        case SigmaError.PropositionReason.Children c -> kind("Children", "max", c.max());
        case SigmaError.PropositionReason.Weight w -> kind("Weight", "max", w.max());
        case SigmaError.PropositionReason.PointBytes b -> b.actual()
          .map(a -> kind("PointBytes", "role", b.role().wire(), "actual", a.wire()))
          .orElseGet(() -> kind("PointBytes", "role", b.role().wire()));
        case SigmaError.PropositionReason.ChildrenArray c -> kind("ChildrenArray");
        case SigmaError.PropositionReason.ThresholdInteger t -> kind("ThresholdInteger");
        case SigmaError.PropositionReason.UnknownType u -> kind("UnknownType");
        case SigmaError.PropositionReason.ExpectedObject o -> kind("ExpectedObject");
        case SigmaError.PropositionReason.Fields f -> kind("Fields", "proposition", f.proposition().wire(), "count", f.count());
      });
      case SigmaError.InvalidPoint p -> kind("InvalidPoint", "role", p.role().wire(), "reason", switch (p.reason()) {
        case SigmaError.GroupDecodeReason.Width w -> kind("Width", "expected", w.expected(), "actual", w.actual());
        case SigmaError.GroupDecodeReason.InvalidPrefix x -> kind("InvalidPrefix", "actual", (long) x.actual());
        case SigmaError.GroupDecodeReason.CoordinateRange c -> kind("CoordinateRange");
        case SigmaError.GroupDecodeReason.NotOnCurve n -> kind("NotOnCurve");
        case SigmaError.GroupDecodeReason.ForeignPoint f -> kind("NotOnCurve");
        case SigmaError.GroupDecodeReason.NonCanonicalEncoding n -> kind("NonCanonicalEncoding");
      });
      case SigmaError.ProofLength l -> kind("ProofLength", "expected", l.expected(), "actual", l.actual());
      case SigmaError.ResponseOutOfRange r -> kind("ResponseOutOfRange");
      case SigmaError.TypeMismatch t -> plainMap(argumentMismatch(t.reason()));
    };
  }

  private static Map<String, Object> zkMalformed(ZkError.MalformedReason r) {
    return switch (r) {
      case ZkError.MalformedReason.Width w -> kind("Width", "encoding", w.encoding().wire(), "expected", w.expected(), "actual", w.actual());
      case ZkError.MalformedReason.PairingInputWidth p -> kind("PairingInputWidth", "actual", p.actual());
      case ZkError.MalformedReason.NonCanonical n -> kind("NonCanonical", "coordinate", n.coordinate().wire());
      case ZkError.MalformedReason.Backend b ->
        kind("Backend", "operation", b.operation().wire(), "status", (long) b.status(), "inputWidth", b.inputWidth());
      case ZkError.MalformedReason.BackendFailure f -> kind("BackendFailure", "operation", f.operation().wire(), "inputWidth", f.inputWidth());
    };
  }

  private static Map<String, Object> zkPoint(ZkError.PointReason r) {
    return switch (r) {
      case ZkError.PointReason.NotOnCurve n -> kind("NotOnCurve", "group", n.group().wire());
      case ZkError.PointReason.NotInSubgroup n -> kind("NotInSubgroup");
      case ZkError.PointReason.Backend b ->
        kind("Backend", "operation", b.operation().wire(), "status", (long) b.status(), "inputWidth", b.inputWidth());
    };
  }

  static Map<String, Object> zk(ZkError e) {
    return switch (e) {
      case ZkError.Malformed m -> kind("Malformed", "reason", zkMalformed(m.reason()));
      case ZkError.InvalidPoint p -> kind("InvalidPoint", "reason", zkPoint(p.reason()));
      case ZkError.TypeMismatch t -> plainMap(argumentMismatch(t.reason()));
    };
  }

  static Map<String, Object> groth16(Groth16Error e) {
    return switch (e) {
      case Groth16Error.Malformed m -> kind("Malformed", "reason", switch (m.reason()) {
        case Groth16Error.MalformedReason.Width w -> kind("Width", "subject", w.subject().wire(), "expected", w.expected(), "actual", w.actual());
        case Groth16Error.MalformedReason.EmptyIc x -> kind("EmptyIc");
        case Groth16Error.MalformedReason.NonCanonical n -> kind("NonCanonical", "coordinate", n.coordinate().wire());
        case Groth16Error.MalformedReason.InputCount c -> kind("InputCount", "expected", c.expected(), "actual", c.actual());
        case Groth16Error.MalformedReason.Curve c -> kind("Curve", "reason", zkMalformed(c.reason()));
      });
      case Groth16Error.InvalidProof p -> kind("InvalidProof", "reason", switch (p.reason()) {
        case Groth16Error.InvalidReason.Identity i -> kind("Identity", "point", i.point().wire());
        case Groth16Error.InvalidReason.InputNotInField n -> kind("InputNotInField", "index", n.index());
        case Groth16Error.InvalidReason.Curve c -> kind("Curve", "reason", zkPoint(c.reason()));
      });
      case Groth16Error.PairingCheckFailed f -> kind("PairingCheckFailed");
      case Groth16Error.Rejected r -> kind("Rejected", "framing", r.framing().wire());
      case Groth16Error.TypeMismatch t -> plainMap(argumentMismatch(t.reason()));
    };
  }

  /** A row's outcome, read: its literal, or its refusal. */
  static Object row(Value.Map row, String key) {
    return plain(V.get(row, key));
  }

  /** Every element of a list, read. */
  static List<Object> plains(List<Value> values) {
    return values.stream().map(ErrorWire::plain).toList();
  }

  // ---------------------------------------------------------------------------------------------- the codec families

  private static final class Fields {
    private final Map<String, Value> fields = new LinkedHashMap<>();

    Fields(String kind) {
      fields.put("kind", text(kind));
    }

    Fields put(String key, Value v) {
      fields.put(key, v);
      return this;
    }

    Fields put(String key, long n) {
      return put(key, Value.integer(n));
    }

    Fields optional(String key, java.util.OptionalLong n) {
      n.ifPresent(x -> put(key, x));
      return this;
    }

    Fields optional(String key, java.util.OptionalInt n) {
      n.ifPresent(x -> put(key, x));
      return this;
    }

    Value.Map value() {
      return V.ok(Value.map(fields), "a family's map");
    }
  }

  private static Value text(String s) {
    return V.ok(Value.text(s), "a family's text");
  }

  static Value preview(Preview p) {
    return V.ok(Value.map(Map.of("head", text(p.head()), "length", Value.integer(p.length()))), "a preview");
  }

  static Value canonical(CanonicalError e) {
    return switch (e) {
      case CanonicalError.UnpairedSurrogate x -> new Fields("UnpairedSurrogate").value();
      case CanonicalError.DuplicateKey x -> new Fields("DuplicateKey").put("key", preview(x.key())).value();
      case CanonicalError.RationalTooWide x -> new Fields("RationalTooWide").put("limit", x.limit()).value();
      case CanonicalError.IntegerTooWide x -> new Fields("IntegerTooWide").put("limit", x.limit()).value();
      case CanonicalError.JsonSyntax x -> new Fields("JsonSyntax").put("offset", x.offset()).put("reason", text(x.reason().wire())).value();
      case CanonicalError.InvalidNumber x -> {
        final Fields f = new Fields("InvalidNumber").optional("length", x.length()).optional("offset", x.offset());
        x.bound().ifPresent(b -> f.put("bound", numberBound(b)));
        yield f.value();
      }
      case CanonicalError.NotJsonRepresentable x -> new Fields("NotJsonRepresentable").put("what", text(x.what().wire())).value();
      case CanonicalError.TypeMismatch x -> new Fields("TypeMismatch").put("reason", schemaReason(x.reason())).value();
      case CanonicalError.UnexpectedEnd x -> new Fields("UnexpectedEnd").put("offset", x.offset()).value();
      case CanonicalError.TrailingBytes x -> new Fields("TrailingBytes").put("offset", x.offset()).value();
      case CanonicalError.DepthExceeded x -> new Fields("DepthExceeded").put("limit", x.limit()).value();
      case CanonicalError.NonCanonical x -> new Fields("NonCanonical").put("offset", x.offset()).put("reason", text(x.reason().wire())).value();
      case CanonicalError.Unsupported x -> new Fields("Unsupported").put("offset", x.offset()).put("item", unsupportedItem(x.item())).value();
      case CanonicalError.InvalidUtf8 x -> new Fields("InvalidUtf8").put("offset", x.offset()).value();
    };
  }

  static Value numberBound(NumberBound b) {
    return switch (b) {
      case NumberBound.Digits d -> new Fields("Digits").put("digits", d.digits()).put("limit", d.limit()).value();
      case NumberBound.Scale s -> new Fields("Scale").put("scale", s.scale()).put("limit", s.limit()).value();
      case NumberBound.Exponents x -> new Fields("Exponents").put("exponents", x.exponents()).put("limit", x.limit()).value();
    };
  }

  static Value unsupportedItem(UnsupportedItem i) {
    return switch (i) {
      case UnsupportedItem.FloatOrSimple x -> new Fields("FloatOrSimple").put("info", x.info()).value();
      case UnsupportedItem.SimpleValue x -> new Fields("SimpleValue").put("value", x.value()).value();
      case UnsupportedItem.IndefiniteLength x -> new Fields("IndefiniteLength").value();
      case UnsupportedItem.ReservedInfo x -> new Fields("ReservedInfo").put("info", x.info()).value();
      case UnsupportedItem.Tag x -> new Fields("Tag").put("tag", V.ok(Value.integer(x.tag()), "a tag")).value();
      case UnsupportedItem.NonTextKey x -> new Fields("NonTextKey").value();
    };
  }

  /** A schema reason's canonical value. */
  static Value schemaReason(SchemaReason r) {
    return switch (r) {
      case SchemaReason.ScaleBound x -> new Fields("ScaleBound").put("actual", x.actual()).put("maximum", x.maximum()).value();
      case SchemaReason.JsonDecoderRefusal x -> fail("no vector holds a JSON decoder's refusal: " + x);
      case SchemaReason.IntegerRange x -> {
        final Fields f = new Fields("IntegerRange").put("negative", Value.bool(x.negative())).put("bits", x.bits());
        x.lower().ifPresent(b -> f.put("lower", integerBound(b)));
        x.upper().ifPresent(b -> f.put("upper", integerBound(b)));
        yield f.value();
      }
      case SchemaReason.ByteLength x -> new Fields("ByteLength").put("actual", x.actual()).put("lower", x.lower()).optional("upper", x.upper()).value();
      case SchemaReason.TextLength x -> new Fields("TextLength").put("actual", x.actual()).put("lower", x.lower()).optional("upper", x.upper()).value();
      case SchemaReason.ArrayLength x -> new Fields("ArrayLength").put("actual", x.actual()).put("lower", x.lower()).optional("upper", x.upper()).value();
      case SchemaReason.PatternMismatch x -> new Fields("PatternMismatch").put("pattern", text(x.pattern().wire())).put("actual", preview(x.actual())).value();
      case SchemaReason.Misuse x -> new Fields("Misuse").put("misuse", text(x.misuse().wire())).value();
      case SchemaReason.ArgumentType x -> new Fields("ArgumentType")
        .put("expected", text(x.expected().wire()))
        .put("position", x.position())
        .optional("element", x.element())
        .value();
    };
  }

  static Value integerBound(SchemaReason.IntegerBound b) {
    return switch (b) {
      case SchemaReason.IntegerBound.Exact x -> new Fields("Exact").put("value", V.ok(Value.integer(x.value()), "an end")).value();
      case SchemaReason.IntegerBound.Wide x -> new Fields("Wide").put("negative", Value.bool(x.negative())).put("bits", x.bits()).value();
    };
  }

  /**
   * A family's own {@code TypeMismatch} as its wire form: {@code canonical-error}'s {@code TypeMismatch} holding the
   * schema's {@code ArgumentType}, as every SDK refuses an argument not of its host type.
   */
  static Value.Map argumentMismatch(SchemaReason.ArgumentType reason) {
    return new Fields("TypeMismatch").put("reason", schemaReason(reason)).value();
  }

  static Value encode(EncodeError e) {
    return switch (e) {
      case EncodeError.TooLarge x -> new Fields("TooLarge").put("limit", x.limit()).value();
      case EncodeError.TypeMismatch x -> new Fields("TypeMismatch").put("reason", schemaReason(x.reason())).value();
    };
  }

  static Value render(RenderError e) {
    return switch (e) {
      case RenderError.Canonical x -> new Fields("Canonical").put("cause", canonical(x.error())).value();
      case RenderError.TooLarge x -> new Fields("TooLarge").put("limit", x.limit()).value();
    };
  }

  static Value decodeReason(DecodeReason r) {
    return switch (r) {
      case DecodeReason.ExpectedType x -> new Fields("ExpectedType").put("expected", kinds(x.expected())).put("actual", valueKind(x.actual())).value();
      case DecodeReason.IntegerRange x -> {
        final Fields f = new Fields("IntegerRange").put("negative", Value.bool(x.negative())).put("bits", x.bits());
        x.lower().ifPresent(b -> f.put("lower", integerBound(b)));
        x.upper().ifPresent(b -> f.put("upper", integerBound(b)));
        yield f.value();
      }
      case DecodeReason.ByteLength x -> new Fields("ByteLength").put("actual", x.actual()).put("lower", x.lower()).optional("upper", x.upper()).value();
      case DecodeReason.TextLength x -> {
        final Fields f = new Fields("TextLength").put("actual", x.actual()).put("lower", x.lower());
        x.upper().ifPresent(u -> f.put("upper", u));
        yield f.value();
      }
      case DecodeReason.ArrayLength x -> {
        final Fields f = new Fields("ArrayLength").put("actual", x.actual()).put("lower", x.lower());
        x.upper().ifPresent(u -> f.put("upper", u));
        yield f.value();
      }
      case DecodeReason.MissingKey x -> new Fields("MissingKey").put("key", preview(x.key())).value();
      case DecodeReason.UnknownKeys x -> new Fields("UnknownKeys").put("count", x.count()).put("first", preview(x.first())).value();
      case DecodeReason.IntegerLiteral x -> new Fields("IntegerLiteral")
        .put("expected", new Fields("Exact").put("value", x.expected()).value())
        .put("negative", Value.bool(x.negative()))
        .put("actualBits", x.actualBits())
        .value();
      case DecodeReason.TextLiteral x -> new Fields("TextLiteral").put("expected", preview(x.expected())).put("actual", preview(x.actual())).value();
      case DecodeReason.PatternMismatch x -> new Fields("PatternMismatch").put("pattern", text(x.pattern().wire())).put("actual", preview(x.actual())).value();
      case DecodeReason.UnknownTextAlternative x -> new Fields("UnknownTextAlternative").put("actual", preview(x.actual())).value();
      case DecodeReason.NoMapAlternative x -> new Fields("NoMapAlternative").put("keys", x.keys()).value();
      case DecodeReason.UnknownEnumInteger x -> new Fields("UnknownEnumInteger")
        .put("enumName", preview(x.enumName()))
        .put("negative", Value.bool(x.negative()))
        .put("actualBits", x.actualBits())
        .value();
      case DecodeReason.InvalidPreview x -> new Fields("InvalidPreview").put("refusal", text(x.refusal().wire())).value();
      case DecodeReason.Canonical x -> new Fields("Canonical").put("cause", canonical(x.cause())).value();
      case DecodeReason.Misuse x -> fail("no vector holds a codec's misuse: " + x);
    };
  }

  private static Value valueKind(DecodeReason.ValueKind k) {
    return text(k.label());
  }

  private static Value kinds(List<DecodeReason.ValueKind> ks) {
    return V.ok(Value.array(ks.stream().map(ErrorWire::valueKind).toList()), "kinds");
  }

  private static Value pathSegment(PathSegment s) {
    return switch (s) {
      case PathSegment.Key k -> new Fields("Key").put("key", preview(k.key())).value();
      case PathSegment.Index i -> new Fields("Index").put("index", i.index()).value();
    };
  }

  /** A decode failure as the schemas hold one: its reason, its path's first 16 steps, and the whole path's depth. */
  private static Fields decodeFailure(Fields f, DecodeFailure d) {
    return f.put("reason", decodeReason(d.reason()))
      .put("path", V.ok(Value.array(d.path().stream().limit(16).map(ErrorWire::pathSegment).toList()), "a path"))
      .put("depth", d.path().size());
  }

  static Value trieKeyReason(TrieError.KeyReason r) {
    return switch (r) {
      case TrieError.KeyReason.FixedLength x -> new Fields("FixedLength").put("bytes", x.bytes()).put("actual", x.actual()).value();
      case TrieError.KeyReason.VariableLength x -> new Fields("VariableLength").put("maxBytes", x.maxBytes()).put("actual", x.actual()).value();
      case TrieError.KeyReason.FixedWidth x -> new Fields("FixedWidth").put("maximum", x.maximum()).value();
      case TrieError.KeyReason.VariableWidth x -> new Fields("VariableWidth").put("maximum", x.maximum()).value();
      case TrieError.KeyReason.StoreMode x -> fail("no JLVM vector holds a store's mode: " + x);
    };
  }

  // ---------------------------------------------------------------------------------------------- the JLVM

  /**
   * A JLVM error as {@code jlvm-errors.cddl} writes it, whole, as plain Java ({@link #plain}): a {@code Crypto} error's
   * cause is its family's whole refusal; {@link JlvmError.TypeMismatch} (a null argument) is {@link #argumentMismatch}.
   */
  static Map<String, Object> jlvmWhole(JlvmError e) {
    final Map<String, Object> out = plainMap(jlvm(e));
    final Optional<CryptoCause> cause = e instanceof JlvmError.Crypto c ? c.cause() : Optional.empty();
    cause.ifPresent(x -> out.put("cause", cryptoCause(x)));
    return out;
  }

  /** A {@code Crypto} error's cause as {@code jlvm-crypto-cause} writes it: the family, and its refusal whole. */
  static Map<String, Object> cryptoCause(CryptoCause c) {
    return switch (c) {
      case CryptoCause.Signing x -> kind("Signing", "error", plainMap(WireViews.of(x.error())));
      case CryptoCause.Sigma x -> kind("Sigma", "error", sigma(x.error()));
      case CryptoCause.Zk x -> kind("Zk", "error", zk(x.error()));
      case CryptoCause.Groth16 x -> kind("Groth16", "error", groth16(x.error()));
      case CryptoCause.Vrf x -> kind("Vrf", "error", vrf(x.error()));
      case CryptoCause.Hash x -> kind("Hash", "error", ProofErrorWire.hash(x.error()));
      case CryptoCause.Merkle x -> kind("Merkle", "error", ProofErrorWire.merkle(x.error()));
      case CryptoCause.Trie x -> kind("Trie", "error", ProofErrorWire.trie(x.error()));
      case CryptoCause.Poseidon x -> kind("Poseidon", "error", ProofErrorWire.poseidon(x.error()));
      case CryptoCause.PoseidonMerkle x -> kind("PoseidonMerkle", "error", ProofErrorWire.poseidonMerkle(x.error()));
    };
  }

  /** A JLVM warning as {@code jlvm-errors.cddl}'s {@code jlvm-warning} writes it, as plain Java ({@link #plain}). */
  static Map<String, Object> jlvmWarning(Jlvm.Warning w) {
    return switch (w) {
      case Jlvm.Warning.AmbiguousPath x -> plainMap(new Fields("AmbiguousPath").put("path", preview(x.path())).value());
    };
  }

  /** A JLVM error as {@code jlvm-errors.cddl} writes it, but for a {@code Crypto} error's cause ({@link #jlvmWhole}). */
  static Value.Map jlvm(JlvmError e) {
    return switch (e) {
      case JlvmError.Malformed x -> new Fields("Malformed").put("reason", jlvmMalformed(x.reason())).value();
      case JlvmError.Type x -> new Fields("Type").put("op", text(x.op().wire())).put("reason", jlvmType(x.reason())).value();
      case JlvmError.Arity x -> new Fields("Arity").put("op", text(x.op().wire())).put("expected", argumentCount(x.expected())).put("actual", x.actual()).value();
      case JlvmError.Arithmetic x -> new Fields("Arithmetic").put("op", text(x.op().wire())).put("reason", jlvmArithmetic(x.reason())).value();
      case JlvmError.Domain x -> new Fields("Domain").put("op", text(x.op().wire())).put("reason", jlvmDomain(x.reason())).value();
      case JlvmError.Crypto x -> new Fields("Crypto").put("op", text(x.op().wire())).put("reason", jlvmCrypto(x.reason())).value();
      case JlvmError.Limit x -> new Fields("Limit").put("reason", jlvmLimit(x.reason())).value();
      case JlvmError.OutOfGas x -> new Fields("OutOfGas").put("available", x.available()).value();
      case JlvmError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  private static Value argumentCount(JlvmError.ArgumentCount c) {
    return switch (c) {
      case JlvmError.ArgumentCount.Exactly x -> new Fields("Exactly").put("count", x.count()).value();
      case JlvmError.ArgumentCount.Between x -> new Fields("Between").put("min", x.min()).put("max", x.max()).value();
      case JlvmError.ArgumentCount.AtLeast x -> new Fields("AtLeast").put("min", x.min()).value();
    };
  }

  private static Value pathRefusal(JlvmError.PathRefusal r) {
    return switch (r) {
      case JlvmError.PathRefusal.EmptyPathSegment x -> new Fields("EmptyPathSegment").put("path", preview(x.path())).value();
      case JlvmError.PathRefusal.EmptyBindingName x -> new Fields("EmptyBindingName").put("path", preview(x.path())).value();
    };
  }

  private static Value callName(JlvmError.CallName c) {
    return switch (c) {
      case JlvmError.CallName.Operation x -> new Fields("Operation").put("op", text(x.op().wire())).put("name", preview(x.name())).value();
      case JlvmError.CallName.Variable x -> new Fields("Variable").value();
      case JlvmError.CallName.Removed x -> new Fields("Removed").put("op", text(x.op().wire())).value();
    };
  }

  private static Value jlvmMalformed(JlvmError.MalformedReason r) {
    return switch (r) {
      case JlvmError.MalformedReason.Canonical x -> new Fields("Canonical").put("cause", canonical(x.cause())).value();
      case JlvmError.MalformedReason.Data x -> new Fields("Data").put("cause", canonical(x.cause())).value();
      case JlvmError.MalformedReason.Render x -> new Fields("Render").put("cause", render(x.cause())).value();
      case JlvmError.MalformedReason.Decode x -> decodeFailure(new Fields("Decode"), x.failure()).value();
      case JlvmError.MalformedReason.NotJson x -> new Fields("NotJson").value();
      case JlvmError.MalformedReason.HexTextSurface x -> new Fields("HexTextSurface").value();
      case JlvmError.MalformedReason.MissingSubexpression x -> new Fields("MissingSubexpression").value();
      case JlvmError.MalformedReason.ObjectShape x -> new Fields("ObjectShape").value();
      case JlvmError.MalformedReason.VarPathShape x -> new Fields("VarPathShape").value();
      case JlvmError.MalformedReason.VarArguments x -> new Fields("VarArguments").value();
      case JlvmError.MalformedReason.UnquotedDefault x -> new Fields("UnquotedDefault").value();
      case JlvmError.MalformedReason.VarPath x -> new Fields("VarPath").put("refusal", pathRefusal(x.refusal())).value();
      case JlvmError.MalformedReason.UnspellablePath x -> new Fields("UnspellablePath").put("path", preview(x.path())).value();
      case JlvmError.MalformedReason.NullDefault x -> new Fields("NullDefault").value();
      case JlvmError.MalformedReason.SpreadUnsupported x -> new Fields("SpreadUnsupported").put("op", text(x.op().wire())).value();
      case JlvmError.MalformedReason.SpreadArgumentList x -> new Fields("SpreadArgumentList").put("op", text(x.op().wire())).value();
      case JlvmError.MalformedReason.SpreadKind x -> new Fields("SpreadKind").put("op", text(x.op().wire())).put("actual", valueKind(x.actual())).value();
      case JlvmError.MalformedReason.BindingShadow x -> new Fields("BindingShadow").put("path", preview(x.path())).put("name", preview(x.name())).value();
      case JlvmError.MalformedReason.ObjectKey x -> new Fields("ObjectKey").put("cause", canonical(x.cause())).value();
      case JlvmError.MalformedReason.FormArguments x ->
        new Fields("FormArguments").put("op", text(x.op().wire())).put("expected", argumentCount(x.expected())).put("actual", x.actual()).value();
      case JlvmError.MalformedReason.BindingName x -> new Fields("BindingName").put("name", preview(x.name())).value();
      case JlvmError.MalformedReason.BindingShape x -> new Fields("BindingShape").value();
      case JlvmError.MalformedReason.BindingsShape x -> new Fields("BindingsShape").value();
      case JlvmError.MalformedReason.DuplicateBinding x -> new Fields("DuplicateBinding").value();
      case JlvmError.MalformedReason.UnboundBinding x -> new Fields("UnboundBinding").put("name", preview(x.name())).value();
      case JlvmError.MalformedReason.UnsupportedOperation x ->
        new Fields("UnsupportedOperation").put("op", text(x.op().wire())).put("form", text(x.form().wire())).value();
      case JlvmError.MalformedReason.ArrayCall x -> new Fields("ArrayCall").put("call", callName(x.call())).value();
      case JlvmError.MalformedReason.RemovedOperation x -> new Fields("RemovedOperation").put("op", text(x.op().wire())).value();
      case JlvmError.MalformedReason.UnknownOperation x -> new Fields("UnknownOperation").put("name", preview(x.name())).value();
    };
  }

  private static Value role(JlvmError.Role r) {
    return switch (r) {
      case JlvmError.Role.Argument x -> new Fields("Argument").value();
      case JlvmError.Role.Key x -> new Fields("Key").value();
      case JlvmError.Role.Keys x -> new Fields("Keys").value();
      case JlvmError.Role.Mode x -> new Fields("Mode").value();
      case JlvmError.Role.Entries x -> new Fields("Entries").value();
      case JlvmError.Role.Prefix x -> new Fields("Prefix").value();
      case JlvmError.Role.From x -> new Fields("From").value();
      case JlvmError.Role.Until x -> new Fields("Until").value();
      case JlvmError.Role.Root x -> new Fields("Root").value();
      case JlvmError.Role.Leaf x -> new Fields("Leaf").value();
      case JlvmError.Role.Rfc6962Leaf x -> new Fields("Rfc6962Leaf").value();
      case JlvmError.Role.HeadRoot x -> new Fields("HeadRoot").put("head", text(x.head().wire())).value();
      case JlvmError.Role.Index x -> new Fields("Index").value();
      case JlvmError.Role.Siblings x -> new Fields("Siblings").value();
      case JlvmError.Role.Depth x -> new Fields("Depth").value();
      case JlvmError.Role.Vkey x -> new Fields("Vkey").value();
      case JlvmError.Role.PublicValues x -> new Fields("PublicValues").value();
      case JlvmError.Role.Proof x -> new Fields("Proof").value();
      case JlvmError.Role.PublicKey x -> new Fields("PublicKey").value();
      case JlvmError.Role.Alpha x -> new Fields("Alpha").value();
      case JlvmError.Role.A x -> new Fields("A").value();
      case JlvmError.Role.B x -> new Fields("B").value();
      case JlvmError.Role.Point x -> new Fields("Point").value();
      case JlvmError.Role.Scalar x -> new Fields("Scalar").value();
      case JlvmError.Role.Sum x -> new Fields("Sum").value();
      case JlvmError.Role.Pairing x -> new Fields("Pairing").value();
      case JlvmError.Role.Input x -> new Fields("Input").put("index", x.index()).value();
      case JlvmError.Role.Sibling x -> new Fields("Sibling").put("index", x.index()).value();
      case JlvmError.Role.Pair x -> new Fields("Pair").put("index", x.index()).value();
      case JlvmError.Role.PairG1 x -> new Fields("PairG1").put("index", x.index()).value();
      case JlvmError.Role.PairG2 x -> new Fields("PairG2").put("index", x.index()).value();
      case JlvmError.Role.Path x -> new Fields("Path").value();
      case JlvmError.Role.Segment x -> new Fields("Segment").value();
      case JlvmError.Role.Spread x -> new Fields("Spread").value();
    };
  }

  private static Value jlvmType(JlvmError.TypeReason r) {
    return switch (r) {
      case JlvmError.TypeReason.Expected x -> new Fields("Expected").put("expected", kinds(x.expected())).put("actual", valueKind(x.actual())).put("role", role(x.role())).value();
      case JlvmError.TypeReason.Ordering x -> new Fields("Ordering").put("left", valueKind(x.left())).put("right", valueKind(x.right())).value();
      case JlvmError.TypeReason.Length x -> new Fields("Length").put("actual", valueKind(x.actual())).value();
      case JlvmError.TypeReason.TextRendering x -> new Fields("TextRendering").put("actual", valueKind(x.actual())).value();
      case JlvmError.TypeReason.Membership x -> new Fields("Membership").put("needle", valueKind(x.needle())).put("haystack", valueKind(x.haystack())).value();
      case JlvmError.TypeReason.ResultText x -> new Fields("ResultText").put("cause", canonical(x.cause())).value();
      case JlvmError.TypeReason.Entry x -> new Fields("Entry").value();
    };
  }

  private static Value jlvmArithmetic(JlvmError.ArithmeticReason r) {
    return switch (r) {
      case JlvmError.ArithmeticReason.DivisionByZero x -> new Fields("DivisionByZero").value();
      case JlvmError.ArithmeticReason.ExponentRange x -> new Fields("ExponentRange").put("limit", x.limit()).value();
      case JlvmError.ArithmeticReason.NonTerminatingDecimal x ->
        new Fields("NonTerminatingDecimal")
          .put("negative", Value.bool(x.negative()))
          .put("numeratorBits", x.numeratorBits())
          .put("denominatorBits", x.denominatorBits())
          .value();
    };
  }

  private static Value jlvmDomain(JlvmError.DomainReason r) {
    return switch (r) {
      case JlvmError.DomainReason.EmptySeparator x -> new Fields("EmptySeparator").value();
      case JlvmError.DomainReason.InvalidHex x -> new Fields("InvalidHex").value();
      case JlvmError.DomainReason.NegativeInteger x -> new Fields("NegativeInteger").value();
      case JlvmError.DomainReason.PathSegmentWidth x -> new Fields("PathSegmentWidth").value();
      case JlvmError.DomainReason.MerkleProfile x -> new Fields("MerkleProfile").value();
      case JlvmError.DomainReason.TrieModeShape x -> new Fields("TrieModeShape").value();
      case JlvmError.DomainReason.TrieMode x -> new Fields("TrieMode").put("reason", trieKeyReason(x.reason())).value();
      case JlvmError.DomainReason.IntegerWidth x -> new Fields("IntegerWidth").put("max", x.max()).value();
      case JlvmError.DomainReason.IntegerDoesNotFit x -> new Fields("IntegerDoesNotFit").put("width", x.width()).value();
      case JlvmError.DomainReason.ComputedPath x -> new Fields("ComputedPath").put("refusal", pathRefusal(x.refusal())).value();
    };
  }

  private static Value jlvmCrypto(JlvmError.CryptoReason r) {
    return switch (r) {
      case JlvmError.CryptoReason.Refused x -> new Fields("Refused").put("role", role(x.role())).value();
      case JlvmError.CryptoReason.Unavailable x -> new Fields("Unavailable").value();
      case JlvmError.CryptoReason.NoRecoveredKey x -> new Fields("NoRecoveredKey").value();
      case JlvmError.CryptoReason.ByteWidth x -> new Fields("ByteWidth").put("role", role(x.role())).put("expected", x.expected()).put("actual", x.actual()).value();
      case JlvmError.CryptoReason.PairCount x -> new Fields("PairCount").put("max", x.max()).put("actual", x.actual()).value();
      case JlvmError.CryptoReason.PairWidth x -> new Fields("PairWidth").put("index", x.index()).put("actual", x.actual()).value();
      case JlvmError.CryptoReason.TreeSize x -> new Fields("TreeSize").put("head", text(x.head().wire())).value();
      case JlvmError.CryptoReason.TreeHead x -> new Fields("TreeHead").put("head", text(x.head().wire())).value();
    };
  }

  private static Value construct(JlvmError.Construct c) {
    return switch (c) {
      case JlvmError.Construct.Operation x -> new Fields("Operation").put("op", text(x.op().wire())).value();
      case JlvmError.Construct.ArrayLiteral x -> new Fields("ArrayLiteral").value();
      case JlvmError.Construct.ObjectLiteral x -> new Fields("ObjectLiteral").value();
    };
  }

  private static Value jlvmLimit(JlvmError.LimitReason r) {
    return switch (r) {
      case JlvmError.LimitReason.NumberBits x -> new Fields("NumberBits").put("op", text(x.op().wire())).put("max", x.max()).value();
      case JlvmError.LimitReason.ValueWeight x -> new Fields("ValueWeight").put("construct", construct(x.construct())).put("max", x.max()).value();
      case JlvmError.LimitReason.Canonical x -> new Fields("Canonical").put("construct", construct(x.construct())).put("cause", canonical(x.cause())).value();
      case JlvmError.LimitReason.ValueEncoding x -> new Fields("ValueEncoding").put("op", text(x.op().wire())).put("max", x.max()).value();
      case JlvmError.LimitReason.DedupElements x -> new Fields("DedupElements").put("op", text(x.op().wire())).put("max", x.max()).value();
      case JlvmError.LimitReason.NegativeGas x -> new Fields("NegativeGas").value();
      case JlvmError.LimitReason.GasRange x -> new Fields("GasRange").put("bits", x.bits()).put("max", x.max()).value();
      case JlvmError.LimitReason.SurfaceDepth x -> new Fields("SurfaceDepth").put("actual", x.actual()).put("max", x.max()).value();
      case JlvmError.LimitReason.ProgramSize x -> new Fields("ProgramSize").put("max", x.max()).value();
      case JlvmError.LimitReason.ProgramDepth x -> new Fields("ProgramDepth").put("max", x.max()).value();
      case JlvmError.LimitReason.CanonicalDepth x -> new Fields("CanonicalDepth").put("max", x.max()).value();
      case JlvmError.LimitReason.CanonicalWeight x -> new Fields("CanonicalWeight").put("max", x.max()).value();
      case JlvmError.LimitReason.ProgramEncoding x -> new Fields("ProgramEncoding").put("max", x.max()).value();
    };
  }
}
