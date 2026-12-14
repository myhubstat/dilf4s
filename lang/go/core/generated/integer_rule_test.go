package generated_test

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"testing"

	"github.com/scasplte2/dilf4s/lang/go/core"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/bloomerrors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/cryptoerrors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/jlvmerrors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/proofserrors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/storeerrors"
)

// p53 is 2^53, one past Number.MAX_SAFE_INTEGER: a TypeScript number holds it, but as it holds 2^53 + 1.
const p53 = uint64(1) << 53

// holdsExactly checks x reads back from its canonical value, its CBOR and its JSON, field for field, and names its type.
func holdsExactly[T any](t *testing.T, x T, c core.Codec[T]) string {
	t.Helper()
	v, err := c.Encode(x, core.Encoding{})
	if err != nil {
		t.Fatalf("%#v does not encode: %v", x, err)
	}
	if back, err := c.Decode(v); err != nil || !reflect.DeepEqual(back, x) {
		t.Errorf("%#v decodes back as %#v, %v", x, back, err)
	}
	b, err := core.ToCBOR(x, c)
	if err != nil {
		t.Fatalf("%#v: %v", x, err)
	}
	if back, err := core.FromCBOR(b, c); err != nil || !reflect.DeepEqual(back, x) {
		t.Errorf("%#v through CBOR: %#v, %v", x, back, err)
	}
	text, err := core.RenderJSONWithin(v, core.MaxEncodedBytes)
	if err != nil {
		t.Fatalf("%#v does not render: %v", x, err)
	}
	if back, err := core.FromJSON(text, c); err != nil || !reflect.DeepEqual(back, x) {
		t.Errorf("%s through JSON: %#v, %v", text, back, err)
	}
	return fmt.Sprintf("%T", x)
}

// The integer rule (conformance.md section 6): a field a caller's 64-bit value can reach holds 2^53 exactly, in each
// family that has one.
func TestTheIntegerRuleA64BitFieldHolds2To53(t *testing.T) {
	signed := int64(p53)
	families := []string{
		holdsExactly(t, core.BuildError(core.BuildErrorTooManyCopies{Copies: p53, Limit: p53}), core.BuildErrorCodec{}),
		holdsExactly(t, core.CanonicalError(core.CanonicalErrorUnexpectedEnd{Offset: p53}), core.CanonicalErrorCodec{}),
		holdsExactly(t, core.DecodeReason(core.DecodeReasonByteLength{Actual: p53, Lower: 0, Upper: core.Some(uint32(core.MaxEncodedBytes))}), core.DecodeReasonCodec{}),
		holdsExactly(t, core.SchemaReason(core.SchemaReasonArrayLength{Actual: p53, Lower: 0, Upper: core.Some(uint32(core.MaxEncodedBytes))}), core.SchemaReasonCodec{}),
		holdsExactly(t, core.HashError(core.HashErrorInvalidLength{Algorithm: core.HashAlgorithmSha256, Expected: 32, Actual: p53}), core.HashErrorCodec{}),
		holdsExactly(t, bloomerrors.BloomError(bloomerrors.BloomErrorByteLength{Expected: 16, Actual: p53}), bloomerrors.BloomErrorCodec{}),
		holdsExactly(t, cryptoerrors.CryptoEncodingReason(cryptoerrors.CryptoEncodingReasonWidth{Expected: p53, Actual: p53 + 1}), cryptoerrors.CryptoEncodingReasonCodec{}),
		holdsExactly(t, cryptoerrors.CryptoKeyReason(cryptoerrors.CryptoKeyReasonEip2333SeedLength{Actual: p53}), cryptoerrors.CryptoKeyReasonCodec{}),
		holdsExactly(t, cryptoerrors.DerivationReason(cryptoerrors.DerivationReasonSeedLength{Actual: p53}), cryptoerrors.DerivationReasonCodec{}),
		holdsExactly(t, cryptoerrors.EcrecoverError(cryptoerrors.EcrecoverErrorDigestLength{Actual: p53}), cryptoerrors.EcrecoverErrorCodec{}),
		holdsExactly(t, cryptoerrors.EcrecoverKeyFault(cryptoerrors.EcrecoverKeyFaultLength{Actual: p53}), cryptoerrors.EcrecoverKeyFaultCodec{}),
		holdsExactly(t, cryptoerrors.Groth16MalformedReason(cryptoerrors.Groth16MalformedReasonWidth{Subject: cryptoerrors.Groth16SubjectProof, Expected: p53, Actual: p53}), cryptoerrors.Groth16MalformedReasonCodec{}),
		holdsExactly(t, cryptoerrors.GroupDecodeReason(cryptoerrors.GroupDecodeReasonWidth{Expected: 33, Actual: p53}), cryptoerrors.GroupDecodeReasonCodec{}),
		holdsExactly(t, cryptoerrors.KesError(cryptoerrors.KesErrorPeriodOutOfRange{Period: signed, First: 0, Total: 64}), cryptoerrors.KesErrorCodec{}),
		holdsExactly(t, cryptoerrors.KesMalformedReason(cryptoerrors.KesMalformedReasonWidth{Subject: cryptoerrors.KesSubjectSignature, Expected: p53, Actual: p53}), cryptoerrors.KesMalformedReasonCodec{}),
		holdsExactly(t, cryptoerrors.KeyError(cryptoerrors.KeyErrorInvalidEntropy{Actual: core.Some(p53)}), cryptoerrors.KeyErrorCodec{}),
		holdsExactly(t, cryptoerrors.SigmaError(cryptoerrors.SigmaErrorProofLength{Expected: 56, Actual: p53}), cryptoerrors.SigmaErrorCodec{}),
		holdsExactly(t, cryptoerrors.SigmaPropositionReason(cryptoerrors.SigmaPropositionReasonThreshold{K: signed, Children: 2}), cryptoerrors.SigmaPropositionReasonCodec{}),
		holdsExactly(t, cryptoerrors.SigmaProverError(cryptoerrors.SigmaProverErrorInvalidChallengeLength{Expected: 24, Actual: p53}), cryptoerrors.SigmaProverErrorCodec{}),
		holdsExactly(t, cryptoerrors.VrfError(cryptoerrors.VrfErrorMalformed{Subject: cryptoerrors.VrfSubjectProof, Expected: 80, Actual: p53}), cryptoerrors.VrfErrorCodec{}),
		holdsExactly(t, cryptoerrors.ZkMalformedReason(cryptoerrors.ZkMalformedReasonPairingInputWidth{Actual: p53}), cryptoerrors.ZkMalformedReasonCodec{}),
		holdsExactly(t, cryptoerrors.ZkPointReason(cryptoerrors.ZkPointReasonBackend{Operation: cryptoerrors.ZkOperationPairing, Status: -1, InputWidth: p53}), cryptoerrors.ZkPointReasonCodec{}),
		holdsExactly(t, proofserrors.MerkleError(proofserrors.MerkleErrorIndexOutOfRange{Index: core.IntOf(signed), Size: core.IntOf(signed)}), proofserrors.MerkleErrorCodec{}),
		holdsExactly(t, proofserrors.PoseidonMerkleError(proofserrors.PoseidonMerkleErrorDepthMismatch{Expected: 4, Actual: p53}), proofserrors.PoseidonMerkleErrorCodec{}),
		holdsExactly(t, proofserrors.TrieEncodingReason(proofserrors.TrieEncodingReasonSegmentLength{Bits: p53, Bytes: p53}), proofserrors.TrieEncodingReasonCodec{}),
		holdsExactly(t, proofserrors.TrieKeyReason(proofserrors.TrieKeyReasonFixedLength{Bytes: 2, Actual: p53}), proofserrors.TrieKeyReasonCodec{}),
		holdsExactly(t, proofserrors.VersionRefusal(proofserrors.VersionRefusalEncodedWidth{Expected: 8, Actual: p53}), proofserrors.VersionRefusalCodec{}),
		holdsExactly(t, storeerrors.StoreConfigReason(storeerrors.StoreConfigReasonBlockCacheBytes{Actual: signed, Minimum: signed}), storeerrors.StoreConfigReasonCodec{}),
		holdsExactly(t, storeerrors.StoreCorruptionReason(storeerrors.StoreCorruptionReasonMissingPerfectNode{Level: 1, Index: p53}), storeerrors.StoreCorruptionReasonCodec{}),
		holdsExactly(t, storeerrors.StoreEncodingReason(storeerrors.StoreEncodingReasonFixedWidth{Expected: p53, Actual: p53}), storeerrors.StoreEncodingReasonCodec{}),
		holdsExactly(t, storeerrors.StoreError(storeerrors.StoreErrorNotFound{KeyBytes: p53, Prefix: core.PreviewOf("00")}), storeerrors.StoreErrorCodec{}),
		holdsExactly(t, jlvmerrors.JlvmCryptoReason(jlvmerrors.JlvmCryptoReasonByteWidth{Role: jlvmerrors.JlvmRoleArgument{}, Expected: 32, Actual: p53}), jlvmerrors.JlvmCryptoReasonCodec{}),
	}
	if len(families) != 32 {
		t.Errorf("%d families with a 64-bit field, want 32", len(families))
	}
}

// ruleRefusal checks err is a decode failure at the key field for a non-negative integer of bits bits outside 0..upper.
func ruleRefusal(t *testing.T, what string, err error, field string, bits uint64, upper uint64) {
	t.Helper()
	var f core.DecodeFailure
	if !errors.As(err, &f) {
		t.Fatalf("%s: not a DecodeFailure: %#v", what, err)
	}
	want := core.DecodeReasonIntegerRange{
		Negative: false,
		Bits:     bits,
		Lower:    core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(0)}),
		Upper:    core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.UintOf(upper)}),
	}
	if path := f.Path(); len(path) != 1 || path[0] != core.PathSegment(core.PathSegmentKey{Key: core.PreviewOf(field)}) || !reflect.DeepEqual(f.Reason(), core.DecodeReason(want)) {
		t.Errorf("%s: %#v at %#v, want %#v at %q", what, f.Reason(), f.Path(), want, field)
	}
}

// encodeRefusal checks err is the encoder's TypeMismatch for a non-negative integer of bits bits outside 0..upper.
func encodeRefusal(t *testing.T, what string, err error, bits uint64, upper uint64) {
	t.Helper()
	want := core.SchemaReasonIntegerRange{
		Negative: false,
		Bits:     bits,
		Lower:    core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(0)}),
		Upper:    core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.UintOf(upper)}),
	}
	var m core.CanonicalErrorTypeMismatch
	if !errors.As(err, &m) || !reflect.DeepEqual(m.Reason, core.SchemaReason(want)) {
		t.Errorf("%s: %#v, want %#v", what, err, want)
	}
}

// A 64-bit field holds 2^63 - 1 and refuses 2^63; a size bounded by the rule holds 2^53 - 1 and refuses 2^53; each in
// both directions, typed, never wrapped or saturated.
func TestTheIntegerRuleRefusesPastEachRange(t *testing.T) {
	holdsExactly(t, core.CanonicalError(core.CanonicalErrorUnexpectedEnd{Offset: math.MaxInt64}), core.CanonicalErrorCodec{})
	_, err := core.FromJSON(`{"kind":"UnexpectedEnd","offset":9223372036854775808}`, core.CanonicalErrorCodec{})
	ruleRefusal(t, "2^63 offset", err, "offset", 64, math.MaxInt64)
	_, err = core.EncodeCanonicalError(core.CanonicalErrorUnexpectedEnd{Offset: 1 << 63}, core.Encoding{})
	encodeRefusal(t, "2^63 offset encoded", err, 64, math.MaxInt64)

	holdsExactly(t, core.HashError(core.HashErrorInvalidLength{Algorithm: core.HashAlgorithmSha256, Expected: p53 - 1, Actual: 1}), core.HashErrorCodec{})
	_, err = core.FromJSON(`{"kind":"InvalidLength","algorithm":"SHA-256","expected":9007199254740992,"actual":1}`, core.HashErrorCodec{})
	ruleRefusal(t, "2^53 expected", err, "expected", 54, p53-1)
	_, err = core.EncodeHashError(core.HashErrorInvalidLength{Algorithm: core.HashAlgorithmSha256, Expected: p53, Actual: 1}, core.Encoding{})
	encodeRefusal(t, "2^53 expected encoded", err, 54, p53-1)

	// an array decoded is held in memory, so its length is bounded; one encoded may hold no memory, so is 64-bit
	_, err = core.FromJSON(`{"kind":"ArrayLength","actual":9007199254740992,"lower":0}`, core.DecodeReasonCodec{})
	ruleRefusal(t, "2^53 decoded array length", err, "actual", 54, p53-1)
	_, err = core.EncodeDecodeReason(core.DecodeReasonArrayLength{Actual: p53}, core.Encoding{})
	encodeRefusal(t, "2^53 decoded array length encoded", err, 54, p53-1)
}

// A size bound and a byte limit hold their ceiling (limits.cddl) and refuse one past it, both ways, typed: a bound is
// within the encoding ceiling, a rendering's limit within the rendering ceiling.
func TestTheIntegerRuleBoundsSizesAndLimitsByTheCeiling(t *testing.T) {
	const encoding, rendering = uint64(core.MaxEncodedBytes), uint64(core.MaxRenderBytes)
	holdsExactly(t, core.EncodeError(core.EncodeErrorTooLarge{Limit: uint32(encoding)}), core.EncodeErrorCodec{})
	holdsExactly(t, core.RenderError(core.RenderErrorTooLarge{Limit: uint32(rendering)}), core.RenderErrorCodec{})
	holdsExactly(t, core.SchemaReason(core.SchemaReasonTextLength{Actual: 0, Lower: uint32(encoding), Upper: core.Some(uint32(encoding))}), core.SchemaReasonCodec{})
	_, err := core.FromJSON(`{"kind":"TooLarge","limit":2147483640}`, core.EncodeErrorCodec{})
	ruleRefusal(t, "an encoding limit one past the ceiling", err, "limit", 31, encoding)
	_, err = core.FromJSON(`{"kind":"TooLarge","limit":536870889}`, core.RenderErrorCodec{})
	ruleRefusal(t, "a rendering limit one past the ceiling", err, "limit", 29, rendering)
	_, err = core.FromJSON(`{"kind":"ByteLength","actual":0,"lower":2147483640}`, core.DecodeReasonCodec{})
	ruleRefusal(t, "a lower bound one past the ceiling", err, "lower", 31, encoding)
	_, err = core.EncodeEncodeError(core.EncodeErrorTooLarge{Limit: uint32(encoding) + 1}, core.Encoding{})
	encodeRefusal(t, "an encoding limit one past the ceiling, encoded", err, 31, encoding)
	_, err = core.EncodeRenderError(core.RenderErrorTooLarge{Limit: uint32(rendering) + 1}, core.Encoding{})
	encodeRefusal(t, "a rendering limit one past the ceiling, encoded", err, 29, rendering)
}

// An array of a zero-sized type takes no memory, so a caller's may have any length an int holds: its refusal holds that
// length exactly (schema-reason's ArrayLength is 64-bit).
func TestAnArrayOfAZeroSizedTypeIsReportedAtAnyLength(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("an int holds no length of 2^53")
	}
	length := p53
	unit := core.VecOf[struct{}]{
		Lo: 0,
		Hi: core.Some(1),
		Elem: core.Funcs[struct{}]{
			Enc: func(struct{}, core.Encoding) (core.Value, error) { return core.Null(), nil },
			Dec: func(core.Value) (struct{}, error) { return struct{}{}, nil },
		},
	}
	_, err := unit.Encode(make([]struct{}, int(length)), core.Encoding{})
	want := core.CanonicalError(core.CanonicalErrorTypeMismatch{
		Reason: core.SchemaReasonArrayLength{Actual: p53, Lower: 0, Upper: core.Some(uint32(1))},
	})
	if !reflect.DeepEqual(err, want) {
		t.Fatalf("an array of 2^53 zero-sized elements: %#v, want %#v", err, want)
	}
	holdsExactly(t, want, core.CanonicalErrorCodec{})
}
