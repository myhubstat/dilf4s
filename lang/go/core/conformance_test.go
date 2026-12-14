package core_test

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/scasplte2/dilf4s/lang/go/core"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/canonicalvectors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/diagnosticvectors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/merklevectors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/versionedtrie"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/versionedtrievectors"
)

// vectorsDir is the repository's shared/vectors.
const vectorsDir = "../../../shared/vectors"

func readVectors(t testing.TB, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorsDir, file))
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return string(b)
}

// load is a vector file parsed with this SDK's JSON parser and decoded into its generated type.
func load[T any](t testing.TB, file string, c core.Codec[T]) T {
	t.Helper()
	x, err := core.FromJSON(readVectors(t, file), c)
	if err != nil {
		t.Fatalf("%s does not load: %v", file, err)
	}
	return x
}

func fromHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := core.FromHex(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// same reports whether got is exactly want, the whole error a vector row records (conformance.md section 2): got of
// want's type, and the two equal as the generated codec enc writes them, every field compared (a big integer by its
// value, never by its representation).
func same[E any](got any, want E, enc func(E, core.Encoding) (core.Value, error)) bool {
	g, ok := got.(E)
	if !ok {
		return false
	}
	gv, gerr := enc(g, core.Encoding{})
	wv, werr := enc(want, core.Encoding{})
	return gerr == nil && werr == nil && gv.Equal(wv)
}

func canonical(t testing.TB) canonicalvectors.CanonicalVectors {
	return load(t, "canonical_encoding_v3.json", canonicalvectors.CanonicalVectorsCodec{})
}

func knownAlgorithm(t testing.TB, name string) core.HashAlgorithm {
	t.Helper()
	a, err := core.ParseHashAlgorithm(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return a
}

func TestCanonicalJSONCases(t *testing.T) {
	vectors := canonical(t)
	tag, err := core.NewDomainTag(vectors.ContentHashTag)
	if err != nil {
		t.Fatal(err)
	}
	algorithm := knownAlgorithm(t, vectors.ContentHashAlgorithm)
	accepted, rejected := 0, 0
	for _, c := range vectors.Json {
		switch c := c.(type) {
		case canonicalvectors.CanonicalJsonAccepted:
			accepted++
			value, err := core.ParseJSON(c.Json)
			if err != nil {
				t.Errorf("%.60q: %v", c.Json, err)
				continue
			}
			b, err := core.Encode(value)
			if err != nil || hexOf(b) != c.Cbor {
				t.Errorf("%.60q: canonical CBOR %x, %v", c.Json, b, err)
			}
			h, err := core.ContentHash(algorithm, tag, value)
			if err != nil || hexOf(h) != c.ContentHash {
				t.Errorf("%.60q: content hash %x, %v", c.Json, h, err)
			}
			if r, err := core.RenderJSONWithin(value, core.MaxRenderBytes); err != nil || r != c.Render {
				t.Errorf("%.60q: renders as %.60q, %v", c.Json, r, err)
			}
			decoded, err := core.Decode(fromHex(t, c.Cbor))
			if err != nil || !decoded.Equal(value) {
				t.Errorf("%.60q: the CBOR decodes as %v, %v", c.Json, decoded, err)
			}
			if again, _ := core.Encode(decoded); hexOf(again) != c.Cbor {
				t.Errorf("%.60q: decode then encode is not the identity", c.Json)
			}
		case canonicalvectors.CanonicalJsonRejected:
			rejected++
			if _, err := core.ParseJSON(c.Json); !same(err, c.Error, core.EncodeCanonicalError) {
				t.Errorf("%.60q: %#v, want %#v", c.Json, err, c.Error)
			}
		}
	}
	if accepted != 71 || rejected != 67 {
		t.Fatalf("%d accepted and %d rejected cases, want exactly 71 and 67", accepted, rejected)
	}
}

func TestTheByteOrderMarkRowsReachTheParserWithTheirMark(t *testing.T) {
	var marked []string
	for _, c := range canonical(t).Json {
		if r, ok := c.(canonicalvectors.CanonicalJsonRejected); ok && len(r.Json) >= 3 && r.Json[:3] == "\xef\xbb\xbf" {
			marked = append(marked, r.Json)
			if r.Error.Kind() != core.CanonicalErrorKindJsonSyntax {
				t.Errorf("%q is %#v", r.Json, r.Error)
			}
		}
	}
	if !slices.Equal(marked, []string{"\xef\xbb\xbf1", "\xef\xbb\xbf{}"}) {
		t.Fatalf("marked rows %q", marked)
	}
}

func TestCanonicalModelCases(t *testing.T) {
	vectors := canonical(t)
	tag, _ := core.NewDomainTag(vectors.ContentHashTag)
	algorithm := knownAlgorithm(t, vectors.ContentHashAlgorithm)
	for _, c := range vectors.Model {
		value, err := core.Decode(fromHex(t, c.Cbor))
		if err != nil {
			t.Errorf("%s: %v", c.Value, err)
			continue
		}
		if b, _ := core.Encode(value); hexOf(b) != c.Cbor {
			t.Errorf("%s: re-encodes as %x", c.Value, b)
		}
		if h, err := core.ContentHash(algorithm, tag, value); err != nil || hexOf(h) != c.ContentHash {
			t.Errorf("%s: content hash %x, %v", c.Value, h, err)
		}
	}
}

// limitValue is a limit row's value: its leaf, then each wrap, built with shared parts (a value past the ceiling is a
// few nodes in memory).
func limitValue(t *testing.T, name string, leaf string, steps []core.BuildStep) core.Value {
	t.Helper()
	value, err := core.Build(fromHex(t, leaf), steps)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return value
}

// encodeOutcome is an encoder's outcome as a limit row holds it: accepted, or its whole TooLarge.
func encodeOutcome(t *testing.T, name string, err error) (canonicalvectors.CanonicalLimitOutcome, bool) {
	t.Helper()
	var tooLarge core.TooLarge
	switch {
	case err == nil:
		return canonicalvectors.CanonicalLimitOutcomeAccepted{}, true
	case errors.As(err, &tooLarge):
		return canonicalvectors.CanonicalLimitEncodeRefusal{EncodeError: tooLarge.EncodeError()}, false
	default:
		t.Fatalf("%s: %#v", name, err)
		return nil, false
	}
}

// Each limit row (canonical-encoding.md sections 2, 3 and 4): EncodeWithin, RenderJSONWithin or the content hash
// within the row's limit gives its outcome and output; where the limit is past the ceiling, so does the form without
// one. CBOR length measurement gives the same refusal or the output's length.
func TestCanonicalLimitCases(t *testing.T) {
	vectors := canonical(t)
	rows := vectors.Limits
	if len(rows) != 28 {
		t.Fatalf("limits cases: got %d, want 28", len(rows))
	}
	tag, err := core.NewDomainTag(vectors.ContentHashTag)
	if err != nil {
		t.Fatal(err)
	}
	algorithm, err := core.ParseHashAlgorithm(vectors.ContentHashAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	contentHash, err := core.NewTaggedHash(algorithm, tag)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[canonicalvectors.CanonicalLimitEncoding]int{}
	for _, c := range rows {
		counts[c.Encoding]++
		var steps []core.BuildStep
		for _, w := range c.Steps.OrElse(nil) {
			steps = append(steps, core.BuildStep{Template: fromHex(t, w.Template), Times: w.Times})
		}
		value := limitValue(t, c.Name, c.Value, steps)
		limit := int(min(c.MaxBytes, math.MaxInt)) // a limit past int is past the ceiling, which it is then
		past := c.MaxBytes >= core.MaxEncodedBytes
		var output string
		var got canonicalvectors.CanonicalLimitOutcome
		var accepted bool
		switch c.Encoding {
		case canonicalvectors.CanonicalLimitEncodingCbor:
			b, err := core.EncodeWithin(value, limit)
			if n, lerr := core.EncodedLengthWithin(value, limit); !reflect.DeepEqual(lerr, err) || (err == nil && n != len(b)) {
				t.Errorf("%s within %d: measured %d, %v; want %d, %v", c.Name, limit, n, lerr, len(b), err)
			}
			// the form without a limit only where the limit is past the ceiling: elsewhere it could expand a shared value
			if past {
				if whole, werr := core.Encode(value); !reflect.DeepEqual(werr, err) || !bytes.Equal(whole, b) {
					t.Errorf("%s: without a limit %x, %v; want %x, %v", c.Name, whole, werr, b, err)
				}
			}
			got, accepted = encodeOutcome(t, c.Name, err)
			output = hexOf(b)
		case canonicalvectors.CanonicalLimitEncodingContentHash:
			h, err := contentHash.ContentWithin(value, limit)
			if past {
				if whole, werr := contentHash.Content(value); !reflect.DeepEqual(werr, err) || !bytes.Equal(whole, h) {
					t.Errorf("%s: without a limit %x, %v; want %x, %v", c.Name, whole, werr, h, err)
				}
			}
			got, accepted = encodeOutcome(t, c.Name, err)
			output = hexOf(h)
		case canonicalvectors.CanonicalLimitEncodingJson:
			text, rerr := core.RenderJSONWithin(value, limit)
			got, accepted, output = canonicalvectors.CanonicalLimitOutcomeAccepted{}, rerr == nil, text
			if rerr != nil {
				got = canonicalvectors.CanonicalLimitRenderRefusal{RenderError: rerr}
			}
		default:
			t.Fatalf("%s: encoding %q", c.Name, c.Encoding)
		}
		if !same(got, c.Outcome, canonicalvectors.EncodeCanonicalLimitOutcome) {
			t.Errorf("%s within %d: %#v, want %#v", c.Name, limit, got, c.Outcome)
		}
		want, wanted := c.Output.Get()
		if wanted != accepted || (accepted && output != want) {
			t.Errorf("%s within %d: output %q, want %q", c.Name, limit, output, want)
		}
	}
	want := map[canonicalvectors.CanonicalLimitEncoding]int{
		canonicalvectors.CanonicalLimitEncodingCbor:        11,
		canonicalvectors.CanonicalLimitEncodingJson:        12,
		canonicalvectors.CanonicalLimitEncodingContentHash: 5,
	}
	if !reflect.DeepEqual(counts, want) {
		t.Errorf("rows by encoding: got %v, want %v", counts, want)
	}
}

// typedMapOutcome is a typed map row's outcome and output for a typed encoder's v and err: the refusal whole, or the
// encoding's hex.
func typedMapOutcome(t *testing.T, name string, v core.Value, err error) (canonicalvectors.CanonicalTypedMapOutcome, string) {
	t.Helper()
	var tooLarge core.TooLarge
	var refusal core.CanonicalError
	switch {
	case err == nil:
		b, eerr := core.Encode(v)
		if eerr != nil {
			t.Fatalf("%s: %v", name, eerr)
		}
		return canonicalvectors.CanonicalTypedMapOutcomeAccepted{}, hexOf(b)
	case errors.As(err, &tooLarge):
		return canonicalvectors.CanonicalLimitEncodeRefusal{EncodeError: tooLarge.EncodeError()}, ""
	case errors.As(err, &refusal):
		return canonicalvectors.CanonicalTypedMapRefusal{Error: refusal}, ""
	default:
		t.Fatalf("%s: %#v", name, err)
		return nil, ""
	}
}

// Each typed map row (canonical-encoding.md section 2), of integers in 0..0 or of maps of nulls: its entries, as
// TextMaps (which hold them in the canonical order of the encoded keys, whatever order the row gives them in), encoded
// within the row's budget, give the row's outcome, the refusal of a map's count as it opens or the first refusal in
// that order, whole, or its encoding exactly.
func TestCanonicalTypedMapCases(t *testing.T) {
	rows := canonical(t).TypedMaps
	zeros := core.TextMapCodec[uint64]{Value: core.Uint64In{Lo: 0, Hi: 0}}
	nullMaps := core.TextMapCodec[core.TextMap[core.Value]]{Value: core.TextMapCodec[core.Value]{Value: core.AnyCodec{}}}
	integers, nulls, accepted := 0, 0, 0
	for _, row := range rows {
		var name string
		var v core.Value
		var err error
		var outcome canonicalvectors.CanonicalTypedMapOutcome
		var output core.Optional[string]
		switch c := row.(type) {
		case canonicalvectors.CanonicalTypedMapCase:
			integers++
			name, outcome, output = c.Name, c.Outcome, c.Output
			entries := make([]core.TextEntry[uint64], 0, len(c.Entries))
			for _, e := range c.Entries {
				entries = append(entries, core.TextEntry[uint64]{Key: e.Key, Value: e.Value})
			}
			m, merr := core.NewTextMap(entries...)
			if merr != nil {
				t.Fatalf("%s: %v", c.Name, merr)
			}
			v, err = zeros.Encode(m, core.EncodingWithin(c.Budget))
		case canonicalvectors.CanonicalTypedNullMapsCase:
			nulls++
			name, outcome, output = c.Name, c.Outcome, c.Output
			maps := make([]core.TextEntry[core.TextMap[core.Value]], 0, len(c.Maps))
			for _, m := range c.Maps {
				inner := make([]core.TextEntry[core.Value], 0, len(m.Nulls))
				for _, k := range m.Nulls {
					inner = append(inner, core.TextEntry[core.Value]{Key: strings.Repeat(k.Text, int(k.Times)), Value: core.Null()})
				}
				im, merr := core.NewTextMap(inner...)
				if merr != nil {
					t.Fatalf("%s: %v", c.Name, merr)
				}
				maps = append(maps, core.TextEntry[core.TextMap[core.Value]]{Key: m.Key, Value: im})
			}
			m, merr := core.NewTextMap(maps...)
			if merr != nil {
				t.Fatalf("%s: %v", c.Name, merr)
			}
			v, err = nullMaps.Encode(m, core.EncodingWithin(c.Budget))
		default:
			t.Fatalf("a typed map row of no known kind: %#v", row)
		}
		got, hex := typedMapOutcome(t, name, v, err)
		if err == nil {
			accepted++
		}
		if !same(got, outcome, canonicalvectors.EncodeCanonicalTypedMapOutcome) {
			t.Errorf("%s: %#v, want %#v", name, got, outcome)
		}
		want, wanted := output.Get()
		if wanted != (err == nil) || (err == nil && hex != want) {
			t.Errorf("%s: output %q, want %q", name, hex, want)
		}
	}
	if len(rows) != 14 || integers != 11 || nulls != 3 || accepted != 2 {
		t.Errorf("typedMaps cases: got %d (%d of integers, %d of nulls), %d accepted; want 14 (11, 3), 2 accepted",
			len(rows), integers, nulls, accepted)
	}
}

// Each commitment limit row (merkle.md section 2): ValueCommitmentWithin gives its outcome and commitment, its tag and
// a byte string's raw bytes or any other value's encoding counted; where the limit is past the ceiling, so does
// ValueCommitment.
func TestCommitmentLimits(t *testing.T) {
	rows := load(t, "merkle_v3.json", merklevectors.MerkleVectorsCodec{}).CommitmentLimits
	if len(rows) != 8 {
		t.Fatalf("commitmentLimits cases: got %d, want 8", len(rows))
	}
	for _, c := range rows {
		var steps []core.BuildStep
		for _, w := range c.Steps.OrElse(nil) {
			steps = append(steps, core.BuildStep{Template: fromHex(t, w.Template), Times: w.Times})
		}
		value := limitValue(t, c.Name, c.Value, steps)
		limit := int(min(c.MaxBytes, math.MaxInt))
		b, err := core.ValueCommitmentWithin(value, limit)
		// the form without a limit only where the limit is past the ceiling: elsewhere it could expand a shared value
		if c.MaxBytes >= core.MaxEncodedBytes {
			if whole, werr := core.ValueCommitment(value); !reflect.DeepEqual(werr, err) || !bytes.Equal(whole, b) {
				t.Errorf("%s: without a limit %x, %v; want %x, %v", c.Name, whole, werr, b, err)
			}
		}
		var got merklevectors.MerkleCommitmentOutcome = merklevectors.MerkleCommitmentOutcomeAccepted{}
		var tooLarge core.TooLarge
		switch {
		case err == nil:
		case errors.As(err, &tooLarge):
			got = merklevectors.MerkleCommitmentRefusal{EncodeError: tooLarge.EncodeError()}
		default:
			t.Fatalf("%s: %#v", c.Name, err)
		}
		if !same(got, c.Outcome, merklevectors.EncodeMerkleCommitmentOutcome) {
			t.Errorf("%s within %d: %#v, want %#v", c.Name, limit, got, c.Outcome)
		}
		want, wanted := c.Commitment.Get()
		if wanted != (err == nil) || (wanted && hexOf(b) != string(want)) {
			t.Errorf("%s within %d: commitment %x, want %q", c.Name, limit, b, want)
		}
	}
}

func TestCanonicalRenderAndCBORRejections(t *testing.T) {
	vectors := canonical(t)
	if len(vectors.RenderRejections) != 3 || len(vectors.CborRejections) != 80 {
		t.Fatalf("%d render and %d CBOR rejections, want exactly 3 and 80", len(vectors.RenderRejections), len(vectors.CborRejections))
	}
	for _, c := range vectors.RenderRejections {
		value, err := core.Decode(fromHex(t, c.Cbor))
		if err != nil {
			t.Fatalf("%.40s: %v", c.Cbor, err)
		}
		if _, rerr := core.RenderJSONWithin(value, core.MaxRenderBytes); !same[core.RenderError](rerr, c.Error, core.EncodeRenderError) {
			t.Errorf("%.40s: %#v, want %#v", c.Cbor, rerr, c.Error)
		}
	}
	for _, c := range vectors.CborRejections {
		if _, err := core.Decode(fromHex(t, c.Cbor)); !same(err, c.Error, core.EncodeCanonicalError) {
			t.Errorf("%.40s: %#v, want %#v", c.Cbor, err, c.Error)
		}
	}
}

// Coverage (conformance.md section 6): every CanonicalError kind has a row, AllCanonicalErrorKind listing the
// generated kinds.
func TestEveryCanonicalErrorKindHasARow(t *testing.T) {
	vectors := canonical(t)
	stateKeys := load(t, "versioned_trie_v3.json", versionedtrievectors.VersionedTrieVectorsCodec{})
	if missing := uncoveredCanonical(vectors, stateKeys); len(missing) > 0 {
		t.Errorf("no row for %v", missing)
	}
	// the gate fails on a planted gap: every row of one kind removed
	planted := vectors
	planted.CborRejections = slices.DeleteFunc(slices.Clone(planted.CborRejections), func(c canonicalvectors.CanonicalCborRejection) bool {
		return c.Error.Kind() == core.CanonicalErrorKindInvalidUtf8
	})
	if missing := uncoveredCanonical(planted, stateKeys); !slices.Equal(missing, []core.CanonicalErrorKind{core.CanonicalErrorKindInvalidUtf8}) {
		t.Errorf("a planted gap is reported as %v", missing)
	}
}

// uncoveredCanonical is every kind of CanonicalError (over the generated kind list) that no row pins.
func uncoveredCanonical(vectors canonicalvectors.CanonicalVectors, stateKeys versionedtrievectors.VersionedTrieVectors) []core.CanonicalErrorKind {
	var pinned []core.CanonicalErrorKind
	for _, c := range vectors.Json {
		if r, ok := c.(canonicalvectors.CanonicalJsonRejected); ok {
			pinned = append(pinned, r.Error.Kind())
		}
	}
	for _, c := range vectors.RenderRejections {
		if r, ok := c.Error.(core.RenderErrorCanonical); ok {
			pinned = append(pinned, r.Cause.Kind())
		}
	}
	for _, c := range vectors.CborRejections {
		pinned = append(pinned, c.Error.Kind())
	}
	for _, c := range stateKeys.StateKeys {
		if r, ok := c.Schema.(versionedtrievectors.VtSchemaRefusal); ok {
			pinned = append(pinned, r.Error.Kind())
		}
	}
	var missing []core.CanonicalErrorKind
	for _, k := range core.AllCanonicalErrorKind() {
		if !slices.Contains(pinned, k) {
			missing = append(missing, k)
		}
	}
	return missing
}

func TestTaggedHashesAndDigests(t *testing.T) {
	vectors := canonical(t)
	for _, c := range vectors.TaggedHash {
		tag, err := core.NewDomainTag(c.Tag)
		if err != nil {
			t.Fatalf("%s: %v", c.Tag, err)
		}
		if h, err := core.TaggedHashOf(knownAlgorithm(t, c.Algorithm), tag, fromHex(t, c.Message)); err != nil || hexOf(h) != c.Digest {
			t.Errorf("tagged %s of %s: %x, %v", c.Algorithm, c.Message, h, err)
		}
	}
	for _, c := range vectors.Digests {
		if d, err := core.Digest(knownAlgorithm(t, c.Algorithm), fromHex(t, c.Message)); err != nil || hexOf(d) != c.Digest {
			t.Errorf("%s of %d bytes: %x, %v", c.Algorithm, len(c.Message)/2, d, err)
		}
	}
}

// hashOutcome is a hash call's outcome as a row records it: accepted, or the kind.
func hashOutcome(t testing.TB, err error) canonicalvectors.HashOutcome {
	t.Helper()
	if err == nil {
		return canonicalvectors.HashOutcomeAccepted{}
	}
	var he core.HashError
	if !errors.As(err, &he) {
		t.Fatalf("not a HashError: %v", err)
	}
	return canonicalvectors.HashOutcomeHashErrorKind{Value: he.Kind()}
}

func TestHashOutcomes(t *testing.T) {
	vectors := canonical(t)
	for _, c := range vectors.DomainTags {
		_, err := core.NewDomainTag(c.Tag)
		if got := hashOutcome(t, err); got != c.Outcome {
			t.Errorf("domain tag %q: %v, want %v", c.Tag, got, c.Outcome)
		}
	}
	for _, c := range vectors.Algorithms {
		a, err := core.ParseHashAlgorithm(c.Name)
		if got := hashOutcome(t, err); got != c.Outcome {
			t.Errorf("hash function name %q: %v, want %v", c.Name, got, c.Outcome)
		}
		if err == nil && string(a) != c.Name {
			t.Errorf("%q parses as %s", c.Name, a)
		}
	}
	for _, c := range vectors.DigestHex {
		d, err := core.DigestFromHex(knownAlgorithm(t, c.Algorithm), c.Hex)
		if got := hashOutcome(t, err); got != c.Outcome {
			t.Errorf("%s digest from hex %.40q: %v, want %v", c.Algorithm, c.Hex, got, c.Outcome)
		}
		var invalid core.HashErrorInvalidHex
		offset := core.None[uint64]()
		if errors.As(err, &invalid) {
			offset = core.Some(invalid.Offset)
		}
		if offset != c.Offset {
			t.Errorf("%s digest from hex %.40q: offset %v, want %v", c.Algorithm, c.Hex, offset, c.Offset)
		}
		if err == nil {
			want := c.Hex
			if len(want) >= 2 && want[:2] == "0x" {
				want = want[2:]
			}
			if hexOf(d) != toLower(want) {
				t.Errorf("%s digest from hex %q: %x", c.Algorithm, c.Hex, d)
			}
		}
	}
	for _, c := range vectors.Expansions {
		out, err := core.ExpandMessageXmd(knownAlgorithm(t, c.Algorithm), [][]byte{fromHex(t, c.Message)}, fromHex(t, c.Dst), c.Length)
		if got := hashOutcome(t, err); got != c.Outcome {
			t.Errorf("%s expand_message_xmd to %d: %v, want %v", c.Algorithm, c.Length, got, c.Outcome)
		}
		var invalid core.HashErrorInvalidExpansion
		refusal := core.None[core.ExpansionRefusal]()
		if errors.As(err, &invalid) {
			refusal = core.Some(invalid.Refusal)
		}
		if refusal != c.Refusal {
			t.Errorf("%s expand_message_xmd to %d: refusal %v, want %v", c.Algorithm, c.Length, refusal, c.Refusal)
		}
		want, accepted := c.Output.Get()
		if accepted != (err == nil) || (accepted && hexOf(out) != want) {
			t.Errorf("%s expand_message_xmd to %d: output %x, want %s", c.Algorithm, c.Length, out, want)
		}
	}
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Coverage (conformance.md section 6): every HashError kind has a row, and every expansion refusal.
func TestEveryHashErrorKindHasARow(t *testing.T) {
	vectors := canonical(t)
	pinned := map[core.HashErrorKind]bool{}
	note := func(o canonicalvectors.HashOutcome) {
		if k, ok := o.(canonicalvectors.HashOutcomeHashErrorKind); ok {
			pinned[k.Value] = true
		}
	}
	for _, c := range vectors.DomainTags {
		note(c.Outcome)
	}
	for _, c := range vectors.Algorithms {
		note(c.Outcome)
	}
	for _, c := range vectors.DigestHex {
		note(c.Outcome)
	}
	refused := map[core.ExpansionRefusal]bool{}
	for _, c := range vectors.Expansions {
		note(c.Outcome)
		if r, ok := c.Refusal.Get(); ok {
			refused[r] = true
		}
	}
	for _, k := range core.AllHashErrorKind() {
		if !pinned[k] {
			t.Errorf("no row for %s", k)
		}
	}
	for _, r := range core.AllExpansionRefusal() {
		if !refused[r] {
			t.Errorf("no row for the expansion refusal %s", r)
		}
	}
}

// versioned_trie_v3.json's state keys: the schema pattern decides, and the encoder agrees, refusing with the row's
// whole CanonicalError (a TypeMismatch).
func TestStateKeysMatchTheSchema(t *testing.T) {
	vectors := load(t, "versioned_trie_v3.json", versionedtrievectors.VersionedTrieVectorsCodec{})
	refused, bySize := 0, 0
	for _, c := range vectors.StateKeys {
		text, err := core.Text(c.Key)
		if err != nil {
			t.Fatalf("%.40q: %v", c.Key, err)
		}
		_, derr := versionedtrie.DecodeStateKey(text)
		if _, accepted := c.Schema.(versionedtrievectors.VtSchemaOutcomeAccepted); (derr == nil) != accepted {
			t.Errorf("%.40q decodes: %v, want %#v", c.Key, derr, c.Schema)
		}
		// the decoder refuses a refused row's text with the encoder's reason: the key's size, else its pattern and preview
		if r, ok := c.Schema.(versionedtrievectors.VtSchemaRefusal); ok {
			refused++
			var f core.DecodeFailure
			mismatch, isMismatch := r.Error.(core.CanonicalErrorTypeMismatch)
			var want core.DecodeReason
			switch reason := mismatch.Reason.(type) {
			case core.SchemaReasonTextLength:
				bySize++
				want = core.DecodeReasonTextLength(reason)
			case core.SchemaReasonPatternMismatch:
				want = core.DecodeReasonPatternMismatch(reason)
			}
			if !isMismatch || want == nil || !errors.As(derr, &f) || len(f.Path()) != 0 || f.Reason() != want {
				t.Errorf("%.40q decodes: %#v, want the row's %#v", c.Key, derr, r.Error)
			}
		}
		_, eerr := versionedtrie.EncodeStateKey(c.Key, core.Encoding{})
		var got versionedtrievectors.VtSchemaOutcome = versionedtrievectors.VtSchemaOutcomeAccepted{}
		var ce core.CanonicalError
		switch {
		case eerr == nil:
		case errors.As(eerr, &ce):
			got = versionedtrievectors.VtSchemaRefusal{Error: ce}
		default:
			t.Fatalf("%.40q encodes: %#v", c.Key, eerr)
		}
		if !same(got, c.Schema, versionedtrievectors.EncodeVtSchemaOutcome) {
			t.Errorf("%.40q encodes: %#v, want %#v", c.Key, got, c.Schema)
		}
	}
	if len(vectors.StateKeys) != 34 || refused != 23 || bySize != 4 {
		t.Errorf("%d state-key rows, %d refused by the schema, %d by size; want exactly 34, 23 and 4", len(vectors.StateKeys), refused, bySize)
	}
}

// merkle_v3.json's value commitments, built and streamed alike.
func TestValueCommitments(t *testing.T) {
	vectors := load(t, "merkle_v3.json", merklevectors.MerkleVectorsCodec{})
	leafTag, _ := core.NewDomainTag("dilf4s/merkle/leaf/v1")
	leaf, _ := core.NewTaggedHash(core.SHA256, leafTag)
	for _, c := range vectors.ValueCommitments {
		value, err := core.Decode(fromHex(t, c.Cbor))
		if err != nil {
			t.Fatalf("%s: %v", c.Cbor, err)
		}
		commitment, err := core.ValueCommitment(value)
		if err != nil || hexOf(commitment) != c.Commitment {
			t.Errorf("%s commits as %x, %v", c.Cbor, commitment, err)
		}
		if h, err := leaf.Hash(commitment); err != nil || hexOf(h) != c.LeafHash {
			t.Errorf("%s: leaf hash %x, %v", c.Cbor, h, err)
		}
		tagHash, _ := core.Digest(core.SHA256, []byte("dilf4s/merkle/leaf/v1"))
		if h, err := core.HashCommitment(core.SHA256, [][]byte{tagHash, tagHash}, value); err != nil || hexOf(h) != c.LeafHash {
			t.Errorf("%s: streamed leaf hash %x, %v", c.Cbor, h, err)
		}
	}
}

// diagnostics_v1.json (conformance.md section 8): each repeated member name is refused as DuplicateKey with this
// preview.
func TestDiagnosticPreviews(t *testing.T) {
	vectors := load(t, "diagnostics_v1.json", diagnosticvectors.DiagnosticVectorsCodec{})
	if len(vectors.Previews) == 0 {
		t.Fatal("no previews")
	}
	for _, c := range vectors.Previews {
		_, err := core.ParseJSON(c.Json)
		var dup core.CanonicalErrorDuplicateKey
		if !errors.As(err, &dup) {
			t.Errorf("%.40q: %v", c.Json, err)
			continue
		}
		p := dup.Key
		if p.Head() != c.Head || uint64(p.Length()) != c.Length || p.Truncated() != c.Truncated {
			t.Errorf("%.40q: preview %q %d %v, want %q %d %v", c.Json, p.Head(), p.Length(), p.Truncated(), c.Head, c.Length, c.Truncated)
		}
	}
}

// hexOf is the lowercase hex of bytes a test knows are short.
func hexOf(b []byte) string {
	s, _ := core.ToHex(b)
	return s
}

// A state key of a million characters ("a", then 500,000 times "/a") is refused by the schema's size before its pattern
// reads it: on encode and decode, and in a delta or snapshot chunk, whose decoder is the untrusted path, at that key.
func TestAnOverLongStateKeyIsRefusedByItsSize(t *testing.T) {
	many := "a" + strings.Repeat("/a", 500_000)
	badEnd := many[:len(many)-1] + "A"
	must := func(v core.Value, err error) core.Value {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	bySize := func(key string) core.DecodeReason {
		return core.DecodeReasonTextLength{Actual: uint64(len(key)), Lower: 1, Upper: core.Some[uint32](256)}
	}
	refused := func(what string, err error, want core.DecodeFailure) {
		t.Helper()
		var f core.DecodeFailure
		if !errors.As(err, &f) || !reflect.DeepEqual(f.Refusal(), want.Refusal()) {
			t.Errorf("%s: %#v, want %#v", what, err, want)
		}
	}
	for _, key := range []string{many, badEnd} {
		_, err := versionedtrie.EncodeStateKey(key, core.Encoding{})
		want := core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonTextLength{Actual: uint64(len(key)), Lower: 1, Upper: core.Some[uint32](256)}}
		var ce core.CanonicalError
		if !errors.As(err, &ce) || ce != core.CanonicalError(want) {
			t.Errorf("%d characters, encoded: %#v, want %#v", len(key), err, want)
		}
		_, err = versionedtrie.DecodeStateKey(must(core.Text(key)))
		refused(fmt.Sprintf("%d characters, decoded", len(key)), err, core.Failure(bySize(key)))
	}
	head := must(core.Map(
		core.Entry{Key: "v", Value: core.Bytes(make([]byte, 8))},
		core.Entry{Key: "s", Value: core.Bytes(make([]byte, 32))},
		core.Entry{Key: "h", Value: core.Bytes(make([]byte, 32))},
	))
	upsert := must(core.Map(core.Entry{Key: "k", Value: must(core.Text(badEnd))}, core.Entry{Key: "v", Value: core.Int64(1)}))
	none := must(core.Array())
	upserting := must(core.Map(
		core.Entry{Key: "head", Value: head},
		core.Entry{Key: "upserts", Value: must(core.Array(upsert))},
		core.Entry{Key: "removes", Value: none},
	))
	removing := must(core.Map(
		core.Entry{Key: "head", Value: head},
		core.Entry{Key: "upserts", Value: none},
		core.Entry{Key: "removes", Value: must(core.Array(must(core.Text(many))))},
	))
	_, err := versionedtrie.DecodeVersionedTrieDelta(upserting)
	refused("a delta upserting it", err, core.Failure(bySize(badEnd)).AtKey("k").AtIndex(0).AtKey("upserts"))
	_, err = versionedtrie.DecodeVersionedTrieDelta(removing)
	refused("a delta removing it", err, core.Failure(bySize(many)).AtIndex(0).AtKey("removes"))
	_, err = versionedtrie.DecodeVersionedTrieSnapshotChunk(must(core.Map(core.Entry{Key: "state", Value: must(core.Array(upsert))})))
	refused("a snapshot state chunk holding it", err, core.Failure(bySize(badEnd)).AtKey("k").AtIndex(0).AtKey("state"))
}
