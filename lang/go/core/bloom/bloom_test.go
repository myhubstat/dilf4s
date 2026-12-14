package bloom_test

import (
	"errors"
	"os"
	"runtime"
	"slices"
	"testing"

	"github.com/scasplte2/dilf4s/lang/go/core"
	"github.com/scasplte2/dilf4s/lang/go/core/bloom"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/bloomerrors"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/bloomvectors"
)

// vectors is shared/vectors/bloom_v1.json, parsed with this SDK's JSON parser and decoded into its generated type.
func vectors(t *testing.T) bloomvectors.BloomVectors {
	t.Helper()
	text, err := os.ReadFile("../../../../shared/vectors/bloom_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := core.FromJSON(string(text), bloomvectors.BloomVectorsCodec{})
	if err != nil {
		t.Fatalf("bloom_v1.json does not load: %v", err)
	}
	return v
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := core.FromHex(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func hexOf(t *testing.T, b []byte) string {
	t.Helper()
	s, err := core.ToHex(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func decodeCBOR(t *testing.T, h string) core.Value {
	t.Helper()
	v, err := core.Decode(fromHex(t, h))
	if err != nil {
		t.Fatalf("%s: %v", h, err)
	}
	return v
}

// encoded is the hex of a filter's canonical value, encoded.
func encoded(t *testing.T, f bloom.Filter) string {
	t.Helper()
	v, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := core.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return hexOf(t, b)
}

// decoded is a filter from its canonical CBOR, which must decode and be accepted.
func decoded(t *testing.T, h string) bloom.Filter {
	t.Helper()
	f, err := bloom.Decode(decodeCBOR(t, h))
	if err != nil {
		t.Fatalf("%s: %v", h, err)
	}
	return f
}

// refusal is err as the generated BloomError, which it must be.
func refusal(t *testing.T, err error) bloomerrors.BloomError {
	t.Helper()
	var e bloomerrors.BloomError
	if !errors.As(err, &e) {
		t.Fatalf("not a BloomError: %#v", err)
	}
	return e
}

func outcome(t *testing.T, err error) bloomvectors.BloomOutcome {
	t.Helper()
	if err == nil {
		return bloomvectors.BloomOutcomeAccepted{}
	}
	return bloomvectors.BloomRefused{Error: refusal(t, err)}
}

func params(t *testing.T, m, k uint64) bloom.Params {
	t.Helper()
	p, err := bloom.NewParams(int32(m), int32(k))
	if err != nil {
		t.Fatalf("m %d k %d: %v", m, k, err)
	}
	return p
}

func TestIndicesAreTheDoubleHashesOfTheTaggedDigest(t *testing.T) {
	v := vectors(t)
	if len(v.Indices) != 6 {
		t.Fatalf("%d index rows, want 6", len(v.Indices))
	}
	for _, row := range v.Indices {
		item := fromHex(t, row.Item)
		d, err := bloom.Digest(item)
		if err != nil || hexOf(t, d) != row.Digest {
			t.Errorf("%s: digest %x, %v; want %s", row.Item, d, err, row.Digest)
		}
		got, err := params(t, row.M, row.K).Indices(item)
		if err != nil || !slices.Equal(got, row.Indices) {
			t.Errorf("%s in %d bits, %d hashes: %v, %v; want %v", row.Item, row.M, row.K, got, err, row.Indices)
		}
	}
}

func TestTheDigestIsTheCoreTaggedHash(t *testing.T) {
	tag, err := core.NewDomainTag(bloom.Tag)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range [][]byte{{}, []byte("abc"), make([]byte, 100)} {
		want, err := core.TaggedHashOf(core.SHA256, tag, item)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := bloom.Digest(item); err != nil || !slices.Equal(got, want) {
			t.Errorf("%x: %x, %v; want %x", item, got, err, want)
		}
	}
}

func TestFiltersEncodeCountAndAnswerTheirQueries(t *testing.T) {
	v := vectors(t)
	var names []string
	for _, row := range v.Filters {
		names = append(names, row.Name)
	}
	want := []string{
		"an empty ledger filter",
		"a ledger filter of three items",
		"the least filter, 64 bits and one hash, of 40 items: false positives",
		"a ledger filter of typed values",
		"4096 bits and 32 hashes, of one item",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("filter rows %q, want %q", names, want)
	}
	for _, row := range v.Filters {
		f, err := bloom.Empty(params(t, row.M, row.K))
		if err != nil {
			t.Fatalf("%s: %v", row.Name, err)
		}
		if empty, err := f.IsEmpty(); err != nil || !empty {
			t.Fatalf("%s: empty %v, %v", row.Name, empty, err)
		}
		for _, item := range row.Items {
			if f, err = f.Add(fromHex(t, item)); err != nil {
				t.Fatalf("%s: %v", row.Name, err)
			}
		}
		for _, value := range row.Values {
			if f, err = f.AddValues(decodeCBOR(t, value)); err != nil {
				t.Fatalf("%s: %v", row.Name, err)
			}
		}
		if got := encoded(t, f); got != row.Cbor {
			t.Errorf("%s: cbor %s, want %s", row.Name, got, row.Cbor)
		}
		set, setErr := f.SetBits()
		empty, emptyErr := f.IsEmpty()
		if setErr != nil || emptyErr != nil || uint64(set) != row.SetBits || empty != (row.SetBits == 0) {
			t.Errorf("%s: %d bits set (%v), empty %v (%v); want %d", row.Name, set, setErr, empty, emptyErr, row.SetBits)
		}
		for _, q := range row.ItemQueries {
			if got, err := f.Contains(fromHex(t, q.Item)); err != nil || got != q.Contains {
				t.Errorf("%s: item %s: %v, %v; want %v", row.Name, q.Item, got, err, q.Contains)
			}
		}
		for _, q := range row.ValueQueries {
			if got, err := f.ContainsValue(decodeCBOR(t, q.Value)); err != nil || got != q.Contains {
				t.Errorf("%s: value %s: %v, %v; want %v", row.Name, q.Value, got, err, q.Contains)
			}
		}
	}
}

func TestCombinationsAreTheUnionAndIntersectionOrOneMismatch(t *testing.T) {
	v := vectors(t)
	var names []string
	for _, row := range v.Combinations {
		names = append(names, row.Name)
	}
	want := []string{
		"two ledger filters sharing an item",
		"an empty ledger filter and one of an item",
		"filters of 2048 and 1024 bits: refused",
		"filters of 4 and 3 hashes: refused",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("combination rows %q, want %q", names, want)
	}
	for _, row := range v.Combinations {
		left, right := decoded(t, row.Left), decoded(t, row.Right)
		union, uErr := left.Union(right)
		intersect, iErr := left.Intersect(right)
		var got bloomvectors.BloomCombinationOutcome
		switch {
		case uErr == nil && iErr == nil:
			got = bloomvectors.BloomCombined{Union: encoded(t, union), Intersect: encoded(t, intersect)}
		case uErr != nil && iErr != nil:
			u, i := refusal(t, uErr), refusal(t, iErr)
			if u != i {
				t.Errorf("%s: union refused %#v, intersection %#v", row.Name, u, i)
			}
			got = bloomvectors.BloomRefused{Error: u}
		default:
			t.Fatalf("%s: one refused, the other not: %v, %v", row.Name, uErr, iErr)
		}
		if got != row.Outcome {
			t.Errorf("%s: %#v, want %#v", row.Name, got, row.Outcome)
		}
	}
}

func TestParamsAreAcceptedOrRefusedBitsFirst(t *testing.T) {
	v := vectors(t)
	if len(v.Params) != 16 {
		t.Fatalf("%d params rows, want 16", len(v.Params))
	}
	for _, row := range v.Params {
		p, err := bloom.NewParams(row.M, row.K)
		if got := outcome(t, err); got != row.Outcome {
			t.Errorf("m %d k %d: %#v, want %#v", row.M, row.K, got, row.Outcome)
		}
		if err == nil && (int64(p.Bits()) != int64(row.M) || int64(p.Hashes()) != int64(row.K)) {
			t.Errorf("m %d k %d: params %d, %d", row.M, row.K, p.Bits(), p.Hashes())
		}
	}
}

// The coverage gate of conformance.md §6: every kind of BloomError has a row that records it.
func TestEveryBloomErrorKindHasARow(t *testing.T) {
	v := vectors(t)
	refused := map[bloomerrors.BloomErrorKind]bool{}
	for _, o := range slices.Concat(paramsOutcomes(v), decodingOutcomes(v)) {
		if r, ok := o.(bloomvectors.BloomRefused); ok {
			refused[r.Error.Kind()] = true
		}
	}
	for _, row := range v.Combinations {
		if r, ok := row.Outcome.(bloomvectors.BloomRefused); ok {
			refused[r.Error.Kind()] = true
		}
	}
	for _, k := range bloomerrors.AllBloomErrorKind() {
		if !refused[k] {
			t.Errorf("no row pins %v", k)
		}
	}
}

func paramsOutcomes(v bloomvectors.BloomVectors) []bloomvectors.BloomOutcome {
	out := make([]bloomvectors.BloomOutcome, 0, len(v.Params))
	for _, r := range v.Params {
		out = append(out, r.Outcome)
	}
	return out
}

func decodingOutcomes(v bloomvectors.BloomVectors) []bloomvectors.BloomOutcome {
	out := make([]bloomvectors.BloomOutcome, 0, len(v.Decodings))
	for _, r := range v.Decodings {
		out = append(out, r.Outcome)
	}
	return out
}

func TestDecodingsRefuseShapeFieldsBitsHashesThenLength(t *testing.T) {
	v := vectors(t)
	var names []string
	for _, row := range v.Decodings {
		names = append(names, row.Name)
	}
	want := []string{
		"a ledger filter of two items",
		"the least filter, empty",
		"an array: not a map",
		"null: not a map",
		"a map without b",
		"a map with a fourth key",
		"a map of m, k and c",
		"precedence: a map without b, whose m is text: the shape first",
		"an m that is text",
		"a k that is bytes",
		"a b that is text",
		"an m of 2^31, past 32 bits",
		"a k of -2^31 - 1, past 32 bits",
		"an m of -2^31, within 32 bits",
		"precedence: an m of 100, and a b that is text: the fields first",
		"an m of 100, not a power of two",
		"an m of 2^25, over the most bits",
		"precedence: an m of 100, and a k of 0: the bits first",
		"a k of 0",
		"a k of 33",
		"precedence: a k of 0, and an empty b: the hashes first",
		"a b one byte short",
		"a b one byte long",
		"an empty b for 2048 bits",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("decoding rows %q, want %q", names, want)
	}
	for _, row := range v.Decodings {
		f, err := bloom.Decode(decodeCBOR(t, row.Cbor))
		if got := outcome(t, err); got != row.Outcome {
			t.Errorf("%s: %#v, want %#v", row.Name, got, row.Outcome)
		}
		if err == nil && encoded(t, f) != row.Cbor {
			t.Errorf("%s: re-encodes to %s", row.Name, encoded(t, f))
		}
	}
}

func TestTheZeroFilterIsRefusedAsZeroBits(t *testing.T) {
	zeroBits := bloomerrors.BloomErrorInvalidBits{Actual: 0, Minimum: core.BloomMinBits, Maximum: core.BloomMaxBits}
	var zero bloom.Filter
	ledger, err := bloom.Empty(bloom.Ledger())
	if err != nil {
		t.Fatal(err)
	}
	_, emptyErr := bloom.Empty(bloom.Params{})
	_, indicesErr := bloom.Params{}.Indices(nil)
	_, addErr := zero.Add([]byte("a"))
	_, addValuesErr := zero.AddValues(core.Null())
	_, containsErr := zero.Contains(nil)
	_, containsValueErr := zero.ContainsValue(core.Null())
	_, unionErr := zero.Union(ledger)
	_, intersectErr := ledger.Intersect(zero)
	_, encodeErr := zero.Encode()
	_, bytesErr := zero.Bytes()
	_, setBitsErr := zero.SetBits()
	_, isEmptyErr := zero.IsEmpty()
	for name, err := range map[string]error{
		"Empty": emptyErr, "Indices": indicesErr, "Add": addErr, "AddValues": addValuesErr, "Contains": containsErr,
		"ContainsValue": containsValueErr, "Union": unionErr, "Intersect": intersectErr, "Encode": encodeErr,
		"Bytes": bytesErr, "SetBits": setBitsErr, "IsEmpty": isEmptyErr,
	} {
		if got := refusal(t, err); got != bloomerrors.BloomError(zeroBits) {
			t.Errorf("%s: %#v, want %#v", name, got, zeroBits)
		}
	}
}

func TestAddingGivesANewFilter(t *testing.T) {
	empty, err := bloom.Empty(bloom.Ledger())
	if err != nil {
		t.Fatal(err)
	}
	one, err := empty.Add([]byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	wasEmpty, emptyErr := empty.IsEmpty()
	set, setErr := one.SetBits()
	if emptyErr != nil || setErr != nil || !wasEmpty || set != 4 {
		t.Errorf("empty %v (%v), one has %d bits set (%v)", wasEmpty, emptyErr, set, setErr)
	}
	b, err := one.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	clear(b)
	if set, err := one.SetBits(); err != nil || set != 4 {
		t.Errorf("a caller's copy of the bytes changed the filter: %d bits set (%v)", set, err)
	}
}

// A value past core.MaxEncodedBytes is refused, by its cached weight, before the filter's bits are copied: adding a
// structurally shared array of 2 GiB to a 2^24-bit (2 MiB) filter allocates neither.
func TestAddValuesRefusesAValueBeforeCopyingTheFilter(t *testing.T) {
	widest, err := bloom.NewParams(1<<24, 4)
	if err != nil {
		t.Fatal(err)
	}
	f, err := bloom.Empty(widest)
	if err != nil {
		t.Fatal(err)
	}
	chunk := core.Bytes(make([]byte, 1<<20))
	shared := make([]core.Value, 2048)
	for i := range shared {
		shared[i] = chunk
	}
	heavy, err := core.Array(shared...)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, addErr := f.AddValues(core.Null(), heavy)
	runtime.ReadMemStats(&after)
	if want := (core.TooLarge{Limit: core.MaxEncodedBytes}); addErr != want {
		t.Errorf("AddValues: %v, want %v", addErr, want)
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown >= 1<<20 {
		t.Errorf("AddValues allocated %d bytes before refusing", grown)
	}
}

// A long batch with a value past core.MaxEncodedBytes is refused, by its cached weight, before any value is hashed or
// room made for the batch's digests: first, where it is the first refusal, and last, after every valid value.
func TestAddValuesRefusesALongBatchBeforeHashingIt(t *testing.T) {
	f, err := bloom.Empty(bloom.Ledger())
	if err != nil {
		t.Fatal(err)
	}
	chunk := core.Bytes(make([]byte, 1<<20))
	shared := make([]core.Value, 2048)
	for i := range shared {
		shared[i] = chunk
	}
	heavy, err := core.Array(shared...)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []struct {
		name  string
		index int
	}{{"first", 0}, {"last", 1<<16 - 1}} {
		batch := make([]core.Value, 1<<16)
		for i := range batch {
			batch[i] = core.Null()
		}
		batch[at.index] = heavy
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, addErr := f.AddValues(batch...)
		runtime.ReadMemStats(&after)
		if want := (core.TooLarge{Limit: core.MaxEncodedBytes}); addErr != want {
			t.Errorf("%s: AddValues: %v, want %v", at.name, addErr, want)
		}
		if grown := after.TotalAlloc - before.TotalAlloc; grown >= 1<<16 {
			t.Errorf("%s: AddValues allocated %d bytes before refusing", at.name, grown)
		}
	}
}

// A value past core.MaxEncodedBytes is refused before the tagged hash is built, so the tag is not hashed either: a
// membership query allocates no more than measuring the value does, and a batch, refused from the value's weight,
// allocates nothing, where building the tagged hash would allocate the tag's digest.
func TestAValuePastTheCeilingIsRefusedBeforeTheTagIsHashed(t *testing.T) {
	f, err := bloom.Empty(bloom.Ledger())
	if err != nil {
		t.Fatal(err)
	}
	chunk := core.Bytes(make([]byte, 1<<20))
	shared := make([]core.Value, 2048)
	for i := range shared {
		shared[i] = chunk
	}
	heavy, err := core.Array(shared...)
	if err != nil {
		t.Fatal(err)
	}
	batch := []core.Value{core.Null(), heavy}
	want := core.TooLarge{Limit: core.MaxEncodedBytes}
	if _, err := f.ContainsValue(heavy); err != want {
		t.Errorf("ContainsValue: %v, want %v", err, want)
	}
	if _, err := f.AddValues(batch...); err != want {
		t.Errorf("AddValues: %v, want %v", err, want)
	}
	measured := testing.AllocsPerRun(10, func() { _, _ = core.EncodedLengthWithin(heavy, core.MaxEncodedBytes) })
	if queried := testing.AllocsPerRun(10, func() { _, _ = f.ContainsValue(heavy) }); queried != measured {
		t.Errorf("ContainsValue made %v allocations before refusing, measuring makes %v", queried, measured)
	}
	if added := testing.AllocsPerRun(10, func() { _, _ = f.AddValues(batch...) }); added != 0 {
		t.Errorf("AddValues made %v allocations before refusing", added)
	}
}
