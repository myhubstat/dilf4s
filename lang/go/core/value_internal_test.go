package core

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// doubled is [leaf, leaf] nested k deep: 2^k leaves in k arrays.
func doubled(t *testing.T, leaf Value, k int) Value {
	v := leaf
	for range k {
		v = must(t)(Array(v, v))
	}
	return v
}

// Equality never expands shared parts: two values of 2^40 leaves, built apart, compare in O(their distinct parts).
func TestEqualityCostsTheDistinctPairsNotTheWeight(t *testing.T) {
	big1 := must(t)(Text(strings.Repeat("x", 100)))
	big2 := must(t)(Text(strings.Repeat("x", 100)))
	a, b := doubled(t, big1, 40), doubled(t, big2, 40)
	var c comparison
	if !c.equal(a, b) {
		t.Fatal("equal values compare unequal")
	}
	if c.steps > 4*40 {
		t.Fatalf("%d steps for 2^40 leaves", c.steps)
	}
	different := doubled(t, must(t)(Text(strings.Repeat("y", 100))), 40)
	var d comparison
	if d.equal(a, different) || d.steps > 4*40 {
		t.Fatalf("unequal values: %d steps", d.steps)
	}
	// the same node is the same value at once
	var e comparison
	if !e.equal(a, a) || e.steps != 1 {
		t.Fatalf("a value with itself: %d steps", e.steps)
	}
	if !Null().Equal(Value{}) || Null().Equal(Bool(false)) || !Int64(5).Equal(Uint64(5)) {
		t.Fatal("scalars")
	}
}

// Every zero value is usable without a panic: the zero Value is null, and any other zero value stands for nothing and
// is refused where it is used.
func TestZeroValuesAreRefusedNotPanickedOn(t *testing.T) {
	var v Value
	if v.Kind() != KindNull || v.Weight() != 1 || v.Depth() != 0 || v.Len() != 0 || v.String() != "null" {
		t.Fatal("the zero Value is null")
	}
	if _, ok := v.Get("k"); ok {
		t.Fatal("null has no entries")
	}
	if _, ok := v.Index(0); ok {
		t.Fatal("null has no elements")
	}
	for range v.Entries() {
		t.Fatal("null has no entries")
	}
	if b, err := Encode(v); err != nil || string(b) != "\xf6" {
		t.Fatalf("null encodes as %x, %v", b, err)
	}
	var i Int
	if i.Sign() != 0 || i.String() != "0" || i.BitLength() != 0 || !i.Equal(IntOf(0)) {
		t.Fatal("the zero Int is 0")
	}
	var tag DomainTag
	if _, err := NewTaggedHash(SHA256, tag); !isHashKind(err, HashErrorKindInvalidDomainTag) {
		t.Errorf("the zero DomainTag: %v", err)
	}
	if _, err := TaggedHashOf(SHA256, tag, nil); !isHashKind(err, HashErrorKindInvalidDomainTag) {
		t.Errorf("the zero DomainTag: %v", err)
	}
	var th TaggedHash
	notMade := mismatchOf(SchemaReasonReceiverType{Expected: HostTypeTaggedHash})
	if _, err := th.Hash([]byte("m")); err != notMade {
		t.Errorf("the zero TaggedHash: %#v", err)
	}
	if _, err := th.Content(v); err != notMade {
		t.Errorf("the zero TaggedHash: %#v", err)
	}
	if _, err := th.ContentWithin(v, 0); err != notMade {
		t.Errorf("the zero TaggedHash, before the limit: %#v", err)
	}
	if _, err := th.Start(); err != notMade {
		t.Errorf("the zero TaggedHash: %#v", err)
	}
	for _, a := range []HashAlgorithm{"", "sha-256", HashAlgorithm(strings.Repeat("x", 1000))} {
		if _, err := Digest(a, nil); !isHashKind(err, HashErrorKindUnknownAlgorithm) {
			t.Errorf("algorithm %.10q: %v", a, err)
		}
		if _, err := a.OutputSize(); !isHashKind(err, HashErrorKindUnknownAlgorithm) {
			t.Errorf("algorithm %.10q: %v", a, err)
		}
		if _, err := ExpandMessageXmd(a, nil, []byte("d"), 1); !isHashKind(err, HashErrorKindUnknownAlgorithm) {
			t.Errorf("algorithm %.10q: %v", a, err)
		}
		if _, err := HashCommitment(a, nil, v); !isHashKind(err, HashErrorKindUnknownAlgorithm) {
			t.Errorf("algorithm %.10q: %v", a, err)
		}
	}
	noHash := mismatchOf(SchemaReasonArgumentType{Expected: HostTypeHashState, Position: 0})
	if err := WriteValue(nil, v, 10); err != noHash {
		t.Errorf("a nil hash: %#v", err)
	}
	if err := WriteCommitment(nil, v, 10); err != noHash {
		t.Errorf("a nil hash: %#v", err)
	}
	var r Rational
	if r.Numerator().Sign() != 0 || r.Denominator().Sign() != 0 {
		t.Error("the zero Rational holds nothing")
	}
	var p Preview
	if p.Head() != "" || p.Length() != 0 || p.Truncated() {
		t.Error("the zero Preview is the preview of empty text")
	}
	var f DecodeFailure
	if f.Error() != "<root>: " {
		t.Errorf("the zero DecodeFailure: %q", f.Error())
	}
	var o Optional[Value]
	if o.IsSome() || o.String() != "none" {
		t.Error("the zero Optional is absent")
	}
	if _, err := (Pointer[uint64]{Elem: UintCodec{}}).Encode(nil, Encoding{}); err != mismatchOf(SchemaReasonValueType{Expected: HostTypeRecord}) {
		t.Errorf("a nil pointer: %#v", err)
	}
	if _, ok := RationalOf(nil, big.NewInt(3)); ok {
		t.Error("a nil numerator")
	}
	if n, err := IntFromBig(nil); err != nil || n.Sign() != 0 {
		t.Error("a nil integer is 0")
	}
	if (TextPattern(0)).Matches("") || (TextPattern(9)).Source() != "<no pattern>" {
		t.Error("a value that is no pattern matches nothing")
	}
}

func isHashKind(err error, kind HashErrorKind) bool {
	var he HashError
	return errors.As(err, &he) && he.Kind() == kind
}

// Nothing is shared with a caller: what is passed in is copied before it is kept, and what is handed out is a copy.
func TestNothingIsSharedWithTheCaller(t *testing.T) {
	b := []byte{1, 2, 3}
	v := Bytes(b)
	b[0] = 9
	out, _ := v.AsBytes()
	if out[0] != 1 {
		t.Fatal("Bytes kept the caller's slice")
	}
	out[1] = 9
	if again, _ := v.AsBytes(); again[1] != 2 {
		t.Fatal("AsBytes handed out the value's own bytes")
	}
	n := big.NewInt(42)
	i, _ := IntFromBig(n)
	n.SetInt64(7)
	if i.String() != "42" {
		t.Fatal("IntFromBig kept the caller's integer")
	}
	i.Big().SetInt64(7)
	if i.String() != "42" {
		t.Fatal("Big handed out the integer itself")
	}
	r, _ := must(t)(Number(big.NewInt(1), big.NewInt(3))).AsRational()
	r.Numerator().SetInt64(5)
	r.Denominator().SetInt64(7)
	if r.Numerator().Int64() != 1 || r.Denominator().Int64() != 3 {
		t.Fatal("a rational handed out its parts")
	}
	items := []Value{Int64(1), Int64(2)}
	a := must(t)(Array(items...))
	items[0] = Int64(9)
	got := a.Items()
	if first, _ := a.Index(0); !first.Equal(Int64(1)) {
		t.Fatal("Array kept the caller's slice")
	}
	got[1] = Int64(9)
	if second, _ := a.Index(1); !second.Equal(Int64(2)) {
		t.Fatal("Items handed out the array's own slice")
	}
	m := must(t)(Map(Entry{Key: "a", Value: Int64(1)}))
	keys := m.Keys()
	keys[0] = "z"
	if _, ok := m.Get("a"); !ok {
		t.Fatal("Keys handed out the map's own slice")
	}
	dst := []byte("dst")
	expanded, _ := ExpandMessageXmd(SHA256, [][]byte{[]byte("m")}, dst, 32)
	again, _ := ExpandMessageXmd(SHA256, [][]byte{[]byte("m")}, []byte("dst"), 32)
	if string(expanded) != string(again) {
		t.Fatal("expand_message_xmd differs")
	}
	digest := make([]byte, 32)
	d, _ := DigestFromBytes(SHA256, digest)
	digest[0] = 1
	if d[0] != 0 {
		t.Fatal("DigestFromBytes kept the caller's slice")
	}
}

// A map drops null values, refuses a repeated key (even with a null value) at its first repeat with a preview, and
// orders its keys canonically.
func TestMapConstruction(t *testing.T) {
	m := must(t)(Map(Entry{Key: "bb", Value: Int64(1)}, Entry{Key: "a", Value: Null()}, Entry{Key: "c", Value: Int64(3)}))
	if m.Len() != 2 || strings.Join(m.Keys(), ",") != "c,bb" {
		t.Fatalf("keys %v", m.Keys())
	}
	if m.Weight() != 1+(1+1+1)+(1+2+1) {
		t.Fatalf("weight %d", m.Weight())
	}
	var dup CanonicalErrorDuplicateKey
	long := strings.Repeat("k", 100)
	if _, err := Map(Entry{Key: long, Value: Null()}, Entry{Key: "x", Value: Int64(1)}, Entry{Key: long, Value: Int64(2)}); !errors.As(err, &dup) {
		t.Fatalf("a repeat: %v", err)
	}
	if dup.Key.Length() != 100 || !dup.Key.Truncated() || len([]rune(dup.Key.Head())) != MaxPreviewCodePoints {
		t.Fatalf("the preview %v", dup.Key)
	}
	deep := Null()
	for range MaxDepth {
		deep = must(t)(Array(deep))
	}
	if _, err := Map(Entry{Key: "k", Value: deep}); !isKind(err, CanonicalErrorKindDepthExceeded) {
		t.Fatalf("past the depth: %v", err)
	}
}

// A recipe's work is bounded however many times its steps repeat, and copies are bounded.
func TestBuildingIsBoundedWhateverTheRecipe(t *testing.T) {
	null, _ := Encode(Null())
	dollar, _ := Encode(must(t)(Text("$")))
	pair, _ := Encode(must(t)(Array(must(t)(Text("$")), must(t)(Text("$")))))
	inMap, _ := Encode(must(t)(Map(Entry{Key: "k", Value: must(t)(Text("$"))})))
	constant, _ := Encode(Int64(7))
	if v, err := Build(null, []BuildStep{{Template: pair, Times: 40}}); err != nil || v.Weight() != 1<<41-1 {
		t.Fatalf("doubling: %v", err)
	}
	// a null placed in a map is dropped once; the map placed next is not, so the depth limit ends it
	tooDeep := BuildError(BuildErrorCanonical{Cause: CanonicalErrorDepthExceeded{Limit: MaxDepth}})
	if v, err := Build(null, []BuildStep{{Template: inMap, Times: 1<<64 - 1}}); err != tooDeep {
		t.Fatalf("null wrapped in a map: %v, %#v", v, err)
	}
	if v, err := Build(constant, []BuildStep{{Template: dollar, Times: 1<<64 - 1}}); err != nil || !v.Equal(Int64(7)) {
		t.Fatalf("the template $: %v", err)
	}
	if v, err := Build(null, []BuildStep{{Template: constant, Times: 1<<64 - 1}}); err != nil || !v.Equal(Int64(7)) {
		t.Fatalf("a template without $: %v", err)
	}
	if _, err := Build(null, []BuildStep{{Template: pair, Times: 1<<64 - 1}}); err != tooDeep {
		t.Fatalf("an unbounded wrap: %#v", err)
	}
	for _, n := range []uint64{MaxCopies + 1, 1<<64 - 1} {
		if _, err := Build(null, []BuildStep{{Copies: Some(n)}}); err != BuildError(BuildErrorTooManyCopies{Copies: n, Limit: MaxCopies}) {
			t.Fatalf("%d copies: %#v", n, err)
		}
	}
	// a leaf or a template that is not canonical CBOR is its CanonicalError, the template's only when its step comes
	if _, err := Build(nil, nil); err != BuildError(BuildErrorCanonical{Cause: CanonicalErrorUnexpectedEnd{Offset: 0}}) {
		t.Fatalf("an empty leaf: %#v", err)
	}
	nonShortest := BuildError(BuildErrorCanonical{Cause: CanonicalErrorNonCanonical{Offset: 0, Reason: NonCanonicalReasonNonShortestArgument}})
	if _, err := Build(null, []BuildStep{{Template: []byte{0x18, 0x01}, Times: 1}}); err != nonShortest {
		t.Fatalf("a template of a non-shortest argument: %#v", err)
	}
	if _, err := Build(null, []BuildStep{{Copies: Some(uint64(MaxCopies + 1))}, {Template: []byte{0x18, 0x01}, Times: 1}}); err != BuildError(BuildErrorTooManyCopies{Copies: MaxCopies + 1, Limit: MaxCopies}) {
		t.Fatalf("steps in order: %#v", err)
	}
	if v, err := Build(constant, []BuildStep{{Template: inMap, Times: 1}, {Copies: Some(uint64(3))}}); err != nil || v.Len() != 3 {
		t.Fatalf("a wrap then copies: %v", err)
	}
}

// A diagnostic rendering is bounded however heavy the value (a few bytes per unit of DebugBudget), and shows a wide
// number by its bit length.
func TestStringIsBounded(t *testing.T) {
	v := doubled(t, must(t)(Text(strings.Repeat("é", 50))), 60)
	s := v.String()
	if len(s) > 16*DebugBudget || !strings.Contains(s, "…") {
		t.Fatalf("%d bytes", len(s))
	}
	wide := must(t)(Integer(new(big.Int).Lsh(big.NewInt(1), 10_000)))
	if s := wide.String(); strings.Contains(s, "1995") || !strings.Contains(s, "10001 bits") {
		t.Fatalf("a wide integer shows as %.60s", s)
	}
}

// The hash functions are the ones named: each streams what it is given, a part at a time.
func TestStreamingMatchesTheBuiltEncoding(t *testing.T) {
	v := must(t)(ParseJSON(`{"a":[1,2,{"b":"` + strings.Repeat("z", 5000) + `"}],"n":-18446744073709551617}`))
	b, _ := Encode(v)
	tag, _ := NewDomainTag("dilf4s/test/v1")
	th, _ := NewTaggedHash(SHA256, tag)
	built, _ := th.Hash(b)
	streamed, err := th.Content(v)
	if err != nil || string(built) != string(streamed) {
		t.Fatalf("streamed %x, built %x, %v", streamed, built, err)
	}
	h := sha256.New()
	if err := WriteValue(h, v, MaxEncodedBytes); err != nil {
		t.Fatal(err)
	}
	direct := sha256.Sum256(b)
	if string(h.Sum(nil)) != string(direct[:]) {
		t.Fatal("WriteValue differs from hashing the encoding")
	}
	if _, err := th.ContentWithin(v, len(b)-1); !errors.As(err, new(TooLarge)) {
		t.Fatalf("within one byte under: %v", err)
	}
	commitment, _ := ValueCommitment(v)
	h.Reset()
	if err := WriteCommitment(h, v, len(commitment)); err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(commitment); string(h.Sum(nil)) != string(want[:]) {
		t.Fatal("WriteCommitment differs from hashing the commitment")
	}
	if _, err := ValueCommitmentWithin(v, len(commitment)-1); !errors.As(err, new(TooLarge)) {
		t.Fatalf("a commitment within one byte under: %v", err)
	}
	if _, err := ValueCommitmentWithin(Bytes([]byte{1, 2}), 2); !errors.As(err, new(TooLarge)) {
		t.Fatalf("a byte string's commitment is one byte longer: %v", err)
	}
}

// An array's length is checked against the budget before anything is allocated: a slice of a zero-size type may be
// any length in no memory, and its slots are never made past the budget.
func TestAnArrayIsRefusedByItsLengthBeforeItsSlots(t *testing.T) {
	empty := func(struct{}, Encoding) (Value, error) { return Bool(true), nil }
	vec := VecOf[struct{}]{Lo: 0, Hi: None[int](), Elem: encodingBy(empty)}
	for _, at := range []Encoding{EncodingWithin(1), EncodingWithin(1000), {}} {
		var tooLarge TooLarge
		if _, err := vec.Encode(make([]struct{}, math.MaxInt), at); !errors.As(err, &tooLarge) {
			t.Errorf("within %d: %v", at.budget(), err)
		}
	}
	if v, err := vec.Encode(make([]struct{}, 999), EncodingWithin(1000)); err != nil || v.Len() != 999 {
		t.Errorf("an array within its budget: %v", err)
	}
	if _, err := vec.Encode(make([]struct{}, 1000), EncodingWithin(1000)); !errors.As(err, new(TooLarge)) {
		t.Errorf("one element past its budget: %v", err)
	}
}

// A budget past the encoding ceiling is applied as the ceiling, as no value is heavier than its encoding is long: a
// value whose weight saturates is refused under every budget, and an array the ceiling holds by weight but no encoding
// within it does (its five-byte head, then a byte for each element at least) is refused by the ceiling before any
// element is encoded.
func TestABudgetPastTheCeilingIsTheCeiling(t *testing.T) {
	all := EncodingWithin(math.MaxUint64)
	ceiling := TooLarge{Limit: MaxEncodedBytes}
	if got := all.budget(); got != uint64(MaxEncodedBytes) {
		t.Errorf("the budget as applied: %d", got)
	}
	// 64 levels of pairs over one byte string weigh past 2^63 - 1, saturating there
	shared := Bytes([]byte{0})
	for range 64 {
		shared = must(t)(Array(shared, shared))
	}
	if shared.Weight() != MaxWeight {
		t.Fatalf("saturated: %d", shared.Weight())
	}
	if _, err := EncodeAny(shared, all); err != error(ceiling) {
		t.Errorf("a saturated value alone: %#v", err)
	}
	if _, err := (VecOf[Value]{Lo: 0, Hi: None[int](), Elem: AnyCodec{}}).Encode([]Value{shared}, all); err != error(ceiling) {
		t.Errorf("a saturated value in an array: %#v", err)
	}
	refused := TooLarge{Limit: 7}
	vec := VecOf[struct{}]{Lo: 0, Hi: None[int](), Elem: encodingBy(func(struct{}, Encoding) (Value, error) { return Value{}, refused })}
	for _, c := range []struct {
		name string
		n    int
		want error
	}{
		{"one more than an encoding within the ceiling holds", MaxEncodedBytes - 4, ceiling},
		{"the most the ceiling holds by weight", MaxEncodedBytes - 1, ceiling},
		{"past it by weight", MaxEncodedBytes, ceiling},
		{"the most an encoding within the ceiling holds, its first element refused", MaxEncodedBytes - 5, refused},
	} {
		if _, err := vec.Encode(make([]struct{}, c.n), all); err != c.want {
			t.Errorf("%s: %#v, want %#v", c.name, err, c.want)
		}
	}
}

// A budget of 0 is 0, as in Rust and TypeScript: no value fits it, a null at the root (which a container would charge)
// included. The default is the zero Encoding, or EncodingWithin(DefaultEncodingWeight).
func TestABudgetOf0Is0(t *testing.T) {
	none, one, zero := EncodingWithin(0), EncodingWithin(1), TooLarge{Limit: 0}
	if got := none.budget(); got != 0 {
		t.Errorf("the budget as applied: %d", got)
	}
	if _, err := EncodeUint(1, none); err != error(zero) {
		t.Errorf("an integer: %#v", err)
	}
	if _, err := EncodeAny(Null(), none); err != error(zero) {
		t.Errorf("a null at the root: %#v", err)
	}
	if v, err := EncodeAny(Null(), one); err != nil || !v.IsNull() {
		t.Errorf("a null at the root within its weight: %v, %v", v, err)
	}
	empty := VecOf[uint64]{Lo: 0, Hi: None[int](), Elem: UintCodec{}}
	if _, err := empty.Encode(nil, none); err != error(zero) {
		t.Errorf("an empty array: %#v", err)
	}
	// a null in an array is charged by the array, once
	nulls := VecOf[Value]{Lo: 0, Hi: None[int](), Elem: AnyCodec{}}
	if v, err := nulls.Encode([]Value{Null()}, EncodingWithin(2)); err != nil || v.Weight() != 2 {
		t.Errorf("an array of a null within its weight: %v, %v", v, err)
	}
	if _, err := nulls.Encode([]Value{Null()}, one); err != error(TooLarge{Limit: 1}) {
		t.Errorf("an array of a null past it: %#v", err)
	}
	for name, at := range map[string]Encoding{"the zero Encoding": {}, "EncodingWithin(DefaultEncodingWeight)": EncodingWithin(DefaultEncodingWeight)} {
		if got := at.budget(); got != DefaultEncodingWeight {
			t.Errorf("%s: %d", name, got)
		}
		if v, err := EncodeBytes(make([]byte, DefaultEncodingWeight-1), at); err != nil || v.Weight() != DefaultEncodingWeight {
			t.Errorf("%s, a value at the default: %v", name, err)
		}
	}
}

// allocatedBy is the bytes f allocates.
func allocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// refusedAtTheFirst checks that an array and a map of n nulls, decoded as T (which no null is), are refused at their
// first element having allocated at most bound bytes, never panicking.
func refusedAtTheFirst[T any](t *testing.T, n int, bound uint64) {
	t.Helper()
	refuse := func(v Value) (T, error) {
		var zero T
		return zero, expected(v, ValueKindBool, ValueKindInt, ValueKindRational, ValueKindText, ValueKindBytes, ValueKindArray, ValueKindMap)
	}
	nulls := must(t)(arrayOf(make([]Value, n)))
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("%05d", i)
	}
	nullMap := must(t)(mapOfSorted(keys, make([]Value, n)))
	var vecErr, mapErr error
	if used := allocatedBy(func() { _, vecErr = (VecOf[T]{Lo: 0, Hi: None[int](), Elem: decodingBy(refuse)}).Decode(nulls) }); used > bound {
		t.Errorf("an array refused at its first element allocated %d bytes", used)
	}
	if used := allocatedBy(func() { _, mapErr = (TextMapCodec[T]{Value: decodingBy(refuse)}).Decode(nullMap) }); used > bound {
		t.Errorf("a map refused at its first value allocated %d bytes", used)
	}
	var failure DecodeFailure
	if !errors.As(vecErr, &failure) || !errors.As(mapErr, &failure) {
		t.Errorf("refused: %v, %v", vecErr, mapErr)
	}
}

// A decoded container grows from nothing as its elements decode: an element type far larger than the value it decodes
// from (a fixed byte array from a null) never has a slot made ahead of a refusal. 65,536 of 64 KiB, or 64 of 64 MiB,
// would be 2^32 bytes, which a 32-bit make cannot even ask for. The 64 MiB elements are tried on a 64-bit int only:
// Go returns a value on the stack, and a few of them pass a 32-bit goroutine's 250 MB stack in any function returning
// one. Each such element tried is 64 MiB, so that bound is wider.
func TestADecodedContainerGrowsAsItsElementsDecode(t *testing.T) {
	refusedAtTheFirst[[1 << 16]byte](t, 1<<16, 16<<20)
	if strconv.IntSize == 64 {
		refusedAtTheFirst[[1 << 26]byte](t, 64, 1<<30)
	}
	type wide = [1 << 16]byte
	dec := func(v Value) (wide, error) {
		var out wide
		b, ok := v.AsBytes()
		if !ok || len(b) != len(out) {
			return out, expected(v, ValueKindBytes)
		}
		copy(out[:], b)
		return out, nil
	}
	// what does decode is all there
	two := must(t)(Array(Bytes(make([]byte, 1<<16)), Bytes(append(make([]byte, 1<<16-1), 7))))
	if got, err := (VecOf[wide]{Lo: 0, Hi: None[int](), Elem: decodingBy(dec)}).Decode(two); err != nil || len(got) != 2 || got[1][1<<16-1] != 7 {
		t.Errorf("decoded: %d elements, %v", len(got), err)
	}
	if got, err := (VecOf[wide]{Lo: 0, Hi: None[int](), Elem: decodingBy(dec)}).Decode(must(t)(Array())); err != nil || got == nil || len(got) != 0 {
		t.Errorf("an empty array: %v, %v", got == nil, err)
	}
}

// matchesStateKey is the state-key grammar written out the obvious way, splitting the key into its segments.
func matchesStateKey(text string) bool {
	for _, segment := range strings.Split(text, "/") {
		if segment == "" {
			return false
		}
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			lowerDigit := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if !lowerDigit && (i == 0 || (c != '.' && c != '_' && c != '-')) {
				return false
			}
		}
	}
	return true
}

// A state key is matched in one pass that allocates nothing, agreeing with the grammar on every key of up to six
// bytes over an alphabet of each kind of byte.
func TestAStateKeyIsMatchedInOnePass(t *testing.T) {
	alphabet := []byte("a0._-/A\xc3")
	keys := []string{""}
	for frontier := []string{""}; len(frontier[0]) < 6; {
		var next []string
		for _, k := range frontier {
			for _, c := range alphabet {
				next = append(next, k+string(c))
			}
		}
		keys, frontier = append(keys, next...), next
	}
	for _, k := range keys {
		if got, want := PatternStateKey.Matches(k), matchesStateKey(k); got != want {
			t.Errorf("%q: matched %v, the grammar says %v", k, got, want)
		}
	}
	long := strings.Repeat("a/", 1<<16) + "a"
	if allocs := testing.AllocsPerRun(10, func() { PatternStateKey.Matches(long) }); allocs != 0 {
		t.Errorf("matching allocated %v times", allocs)
	}
}

// A caller's text is refused by its length against the budget before it is validated or matched.
func TestATextIsRefusedByItsLengthBeforeItIsChecked(t *testing.T) {
	key := strings.Repeat("a/", 8<<20) + "a"
	encoders := map[string]func(string, Encoding) (Value, error){
		"text":            EncodeText,
		"sized":           SizedText{Lo: 0, Hi: None[int]()}.Encode,
		"state key":       Matching{Pattern: PatternStateKey}.Encode,
		"sized state key": SizedMatching{Pattern: PatternStateKey, Lo: 0, Hi: None[int]()}.Encode,
	}
	for name, enc := range encoders {
		var err error
		if used := allocatedBy(func() { _, err = enc(key, EncodingWithin(1)) }); used > 1<<20 {
			t.Errorf("%s: refused after allocating %d bytes", name, used)
		}
		if !errors.As(err, new(TooLarge)) {
			t.Errorf("%s: %v", name, err)
		}
		// charged once, so a text exactly its budget fits (a sized pattern is one text, not a sized text and a match)
		if v, err := enc(key, EncodingWithin(uint64(len(key))+1)); err != nil || v.Weight() != uint64(len(key))+1 {
			t.Errorf("%s within its budget: %v", name, err)
		}
	}
}

// An encoding is charged what its value weighs: a map's null member, which the value leaves out, is charged apart with
// its key, so a model spelling a null is refused at a limit exactly when one leaving it out is. An array keeps its null
// elements, and is charged for them.
func TestAnEncodingIsChargedWhatItsValueWeighs(t *testing.T) {
	record := func(withNull bool) Codec[struct{}] {
		return encodingBy(func(_ struct{}, at Encoding) (Value, error) {
			inner, err := at.Nested()
			if err != nil {
				return Value{}, err
			}
			x, err := EncodeText("x", inner)
			if err != nil {
				return Value{}, err
			}
			null, err := EncodeAny(Null(), inner)
			if err != nil {
				return Value{}, err
			}
			return inner.Record(Req("var", x), Opt("default", Optional[Value]{value: null, ok: withNull}))
		})
	}
	for _, withNull := range []bool{false, true} {
		got, err := ToCBORWithin(struct{}{}, record(withNull), 7)
		if fmt.Sprintf("%x", got) != "a1637661726178" || err != nil {
			t.Errorf("with a null %v, within 7 bytes: %x, %v", withNull, got, err)
		}
		if _, err := ToCBORWithin(struct{}{}, record(withNull), 6); !errors.As(err, new(TooLarge)) {
			t.Errorf("with a null %v, within 6 bytes: %v", withNull, err)
		}
	}
	m, err := NewTextMap(TextEntry[Value]{Key: "a", Value: Null()}, TextEntry[Value]{Key: "b", Value: must(t)(Text("c"))})
	if err != nil {
		t.Fatal(err)
	}
	maps := TextMapCodec[Value]{Value: AnyCodec{}}
	if v, err := maps.Encode(m, EncodingWithin(5)); err != nil || v.Weight() != 5 {
		t.Errorf("a map dropping a null, within its weight: %v", err)
	}
	if _, err := maps.Encode(m, EncodingWithin(4)); !errors.As(err, new(TooLarge)) {
		t.Errorf("a map dropping a null, past its weight: %v", err)
	}
	nulls := VecOf[Value]{Lo: 0, Hi: None[int](), Elem: AnyCodec{}}
	if v, err := nulls.Encode([]Value{Null(), Null()}, EncodingWithin(3)); err != nil || v.Weight() != 3 {
		t.Errorf("an array keeping two nulls, within its weight: %v", err)
	}
	if _, err := nulls.Encode([]Value{Null(), Null()}, EncodingWithin(2)); !errors.As(err, new(TooLarge)) {
		t.Errorf("an array keeping two nulls, past its weight: %v", err)
	}
}

// What a map drops is bounded apart, by DefaultEncodingWeight or the budget if larger: a model sharing a map of nulls
// is refused once the nulls dropped (with their keys) weigh more, though the value it stands for is an array of empty
// maps. A map of 1024 nulls under four-byte keys drops 1024 * (5 + 1) = 6144; 2730 of them drop 16,773,120, within
// 2^24, and 2731 drop 16,779,264, past it.
func TestWhatAMapDropsIsBoundedApart(t *testing.T) {
	entries := make([]TextEntry[Value], 1024)
	for i := range entries {
		entries[i] = TextEntry[Value]{Key: fmt.Sprintf("%04d", i), Value: Null()}
	}
	m, err := NewTextMap(entries...)
	if err != nil {
		t.Fatal(err)
	}
	shared := func(k int) []TextMap[Value] {
		out := make([]TextMap[Value], k)
		for i := range out {
			out[i] = m
		}
		return out
	}
	vec := VecOf[TextMap[Value]]{Lo: 0, Hi: None[int](), Elem: TextMapCodec[Value]{Value: AnyCodec{}}}
	if v, err := vec.Encode(shared(2730), Encoding{}); err != nil || v.Weight() != 1+2730 {
		t.Errorf("2730 maps of nulls: %v", err)
	}
	var tooLarge TooLarge
	if _, err := vec.Encode(shared(2731), Encoding{}); !errors.As(err, &tooLarge) || tooLarge.Limit != DefaultEncodingWeight {
		t.Errorf("2731 maps of nulls: %v", err)
	}
	if _, err := vec.Encode(shared(2731), EncodingWithin(2*DefaultEncodingWeight)); err != nil {
		t.Errorf("2731 maps of nulls, within a larger budget: %v", err)
	}
	// ToCBORWithin refuses with the allowance as the limit, not the byte limit the value is well within
	if b, err := ToCBORWithin(shared(2730), vec, 4000); err != nil || len(b) != 3+2730 {
		t.Errorf("2730 maps of nulls within 4000 bytes: %d bytes, %v", len(b), err)
	}
	if _, err := ToCBORWithin(shared(2731), vec, 4000); !errors.As(err, &tooLarge) || tooLarge.Limit != DefaultEncodingWeight {
		t.Errorf("2731 maps of nulls within 4000 bytes: %v", err)
	}
}

// A map's key is charged by its length before it is checked as text, as a text is: a key past the budget is TooLarge
// however ill-formed (a kept key against the budget, a dropped one against the allowance), and one within it is
// InvalidUtf8 at its first ill-formed byte.
func TestAKeyIsRefusedByItsLengthBeforeItIsChecked(t *testing.T) {
	keyed := func(key string, value Value) TextMap[Value] {
		m, err := NewTextMap(TextEntry[Value]{Key: key, Value: value})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	maps := TextMapCodec[Value]{Value: AnyCodec{}}
	kept := keyed(strings.Repeat("a", 1<<20)+"\xff", must(t)(Text("v")))
	if _, err := maps.Encode(kept, EncodingWithin(1)); !errors.As(err, new(TooLarge)) {
		t.Errorf("a kept key past the budget: %v", err)
	}
	var invalid CanonicalErrorInvalidUtf8
	if _, err := maps.Encode(kept, Encoding{}); !errors.As(err, &invalid) || invalid.Offset != 1<<20 {
		t.Errorf("a kept key within the budget: %v", err)
	}
	dropped := keyed(strings.Repeat("a", DefaultEncodingWeight)+"\xff", Null())
	if _, err := maps.Encode(dropped, EncodingWithin(1)); !errors.As(err, new(TooLarge)) {
		t.Errorf("a dropped key past the allowance: %v", err)
	}
	if _, err := maps.Encode(dropped, EncodingWithin(2*DefaultEncodingWeight)); !errors.As(err, &invalid) || invalid.Offset != DefaultEncodingWeight {
		t.Errorf("a dropped key within the allowance: %v", err)
	}
}

// A canonical text's preview, read no further than its head, is the preview PreviewOf gives the same text.
func TestACanonicalTextsPreviewIsPreviewOfs(t *testing.T) {
	texts := []string{
		"", "a", "abc", "héllo", "\ufffd", "\U0001F600",
		strings.Repeat("a", 31), strings.Repeat("a", 32), strings.Repeat("a", 33),
		strings.Repeat("é", 40), strings.Repeat("\U0001F600", 33), strings.Repeat("a", 1<<20),
	}
	for _, s := range texts {
		if got, want := previewOfText(s), PreviewOf(s); got != want {
			t.Errorf("%.40q: %#v, want %#v", s, got, want)
		}
	}
}

// decodingBy is the codec decoding by dec, for a test that only decodes: its encoder refuses every value.
func decodingBy[T any](dec func(Value) (T, error)) Codec[T] {
	return Funcs[T]{Enc: func(T, Encoding) (Value, error) {
		return Value{}, typeMismatch(SchemaReasonValueType{Expected: HostTypeRecord})
	}, Dec: dec}
}

// encodingBy is the codec encoding by enc, for a test that only encodes: its decoder refuses every value.
func encodingBy[T any](enc func(T, Encoding) (Value, error)) Codec[T] {
	return Funcs[T]{Enc: enc, Dec: func(v Value) (T, error) {
		var zero T
		return zero, expected(v)
	}}
}

// A codec's misuse is known from how it was built, so each composite carries its part's and every entry point refuses
// it first, both ways, before it reads its input or checks a budget or a limit: a composite or an entry point given no
// codec is NotACodec, a function pair without one of its functions is its misuse (the encoder's first), and an empty
// array, an empty map or an absent value never hides a part's.
// callersCodec is a codec type of the caller's own passed by pointer, which implements NilCodec as Codec asks of one.
type callersCodec struct{ NoMisuse }

func (*callersCodec) Encode(x uint64, at Encoding) (Value, error) { return EncodeUint(x, at) }
func (*callersCodec) Decode(v Value) (uint64, error)              { return DecodeUint(v) }
func (c *callersCodec) IsNil() bool                               { return c == nil }

func TestAMisusedCodecIsRefusedFirstEverywhere(t *testing.T) {
	type misused struct {
		name   string
		misuse CodecMisuse
		encode func() error
		decode func() error
	}
	noDecoder := Funcs[uint64]{Enc: EncodeUint}
	noEncoder := Funcs[uint64]{Dec: DecodeUint}
	empty := must(t)(Array())
	emptyMap := must(t)(Map())
	cases := []misused{
		{"a function pair without its decoder", CodecMisuseNoDecoder,
			func() error { _, err := noDecoder.Encode(1, Encoding{}); return err },
			func() error { _, err := noDecoder.Decode(Uint64(1)); return err }},
		{"a function pair without either function", CodecMisuseNoEncoder,
			func() error { _, err := (Funcs[uint64]{}).Encode(1, Encoding{}); return err },
			func() error { _, err := (Funcs[uint64]{}).Decode(Uint64(1)); return err }},
		{"an empty array of a misused element", CodecMisuseNoDecoder,
			func() error {
				_, err := (VecOf[uint64]{Lo: 0, Hi: None[int](), Elem: noDecoder}).Encode(nil, Encoding{})
				return err
			},
			func() error {
				_, err := (VecOf[uint64]{Lo: 0, Hi: None[int](), Elem: noDecoder}).Decode(empty)
				return err
			}},
		{"an array's bounds before its element", CodecMisuseSchemaSizeBounds,
			func() error {
				_, err := (VecOf[uint64]{Lo: 2, Hi: Some(1), Elem: noDecoder}).Encode(nil, Encoding{})
				return err
			},
			func() error { _, err := (VecOf[uint64]{Lo: 2, Hi: Some(1), Elem: noDecoder}).Decode(empty); return err }},
		{"an array without an element codec", CodecMisuseNotACodec,
			func() error { _, err := (VecOf[uint64]{}).Encode(nil, Encoding{}); return err },
			func() error { _, err := (VecOf[uint64]{}).Decode(empty); return err }},
		{"an empty map of a misused value", CodecMisuseNoEncoder,
			func() error {
				_, err := (TextMapCodec[uint64]{Value: noEncoder}).Encode(TextMap[uint64]{}, Encoding{})
				return err
			},
			func() error { _, err := (TextMapCodec[uint64]{Value: noEncoder}).Decode(emptyMap); return err }},
		{"a pointer to a misused value", CodecMisuseNotACodec,
			func() error { _, err := (Pointer[uint64]{}).Encode(nil, Encoding{}); return err },
			func() error { _, err := (Pointer[uint64]{}).Decode(Uint64(1)); return err }},
		{"a nested part", CodecMisuseSchemaPattern,
			func() error {
				_, err := (VecOf[[]string]{Lo: 0, Hi: None[int](), Elem: VecOf[string]{Lo: 0, Hi: None[int](), Elem: Matching{Pattern: TextPattern(0)}}}).Encode(nil, Encoding{})
				return err
			},
			func() error {
				_, err := (VecOf[[]string]{Lo: 0, Hi: None[int](), Elem: VecOf[string]{Lo: 0, Hi: None[int](), Elem: Matching{Pattern: TextPattern(0)}}}).Decode(empty)
				return err
			}},
		{"a sized pattern's bounds before its pattern", CodecMisuseSchemaSizeBounds,
			func() error {
				_, err := (SizedMatching{Pattern: TextPattern(0), Lo: -1}).Encode("", Encoding{})
				return err
			},
			func() error {
				_, err := (SizedMatching{Pattern: TextPattern(0), Lo: -1}).Decode(must(t)(Text("")))
				return err
			}},
		// a nil pointer to a codec is no codec, never dereferenced: at an entry point, in an empty array, a generated
		// codec's, and beside an array's misused bounds (which come first, the element not asked)
		{"a nil pointer to a codec at an entry point", CodecMisuseNotACodec,
			func() error { _, err := ToCBOR[[]byte](nil, (*SizedBytes)(nil)); return err },
			func() error { _, err := FromCBOR[[]byte]([]byte{0xff}, (*SizedBytes)(nil)); return err }},
		{"an empty array of a nil pointer to a codec", CodecMisuseNotACodec,
			func() error {
				_, err := (VecOf[[]byte]{Lo: 0, Hi: None[int](), Elem: (*SizedBytes)(nil)}).Encode(nil, Encoding{})
				return err
			},
			func() error {
				_, err := (VecOf[[]byte]{Lo: 0, Hi: None[int](), Elem: (*SizedBytes)(nil)}).Decode(empty)
				return err
			}},
		{"a nil pointer to a generated codec", CodecMisuseNotACodec,
			func() error {
				_, err := ToCBORWithin[HashAlgorithm](HashAlgorithmSha256, (*HashAlgorithmCodec)(nil), 0)
				return err
			},
			func() error { _, err := DecodeWithin[HashAlgorithm](empty, 0, (*HashAlgorithmCodec)(nil)); return err }},
		{"a nil pointer to a caller's codec that implements NilCodec", CodecMisuseNotACodec,
			func() error { _, err := ToCBORWithin[uint64](1, (*callersCodec)(nil), 0); return err },
			func() error {
				_, err := (VecOf[uint64]{Lo: 0, Hi: None[int](), Elem: (*callersCodec)(nil)}).Decode(empty)
				return err
			}},
		{"an array's bounds beside a nil pointer to its element", CodecMisuseSchemaSizeBounds,
			func() error {
				_, err := (VecOf[[]byte]{Lo: 2, Hi: Some(1), Elem: (*SizedBytes)(nil)}).Encode(nil, Encoding{})
				return err
			},
			func() error {
				_, err := (VecOf[[]byte]{Lo: 2, Hi: Some(1), Elem: (*SizedBytes)(nil)}).Decode(empty)
				return err
			}},
		// the entry points, each given an input or a limit it would refuse on its own
		{"ToCBOR and FromCBOR", CodecMisuseNotACodec,
			func() error { _, err := ToCBOR[uint64](1, nil); return err },
			func() error { _, err := FromCBOR[uint64]([]byte{0xff}, nil); return err }},
		{"ToCBORWithin a limit of 0 and FromJSON", CodecMisuseNoDecoder,
			func() error { _, err := ToCBORWithin[uint64](1, noDecoder, 0); return err },
			func() error { _, err := FromJSON[uint64]("{", noDecoder); return err }},
		{"ToCBORWithin a negative limit and DecodeWithin a weight of 0", CodecMisuseSchemaSizeBounds,
			func() error {
				_, err := ToCBORWithin[[]uint64](nil, VecOf[uint64]{Lo: 1, Hi: Some(0), Elem: UintCodec{}}, -1)
				return err
			},
			func() error {
				_, err := DecodeWithin[[]uint64](empty, 0, VecOf[uint64]{Lo: 1, Hi: Some(0), Elem: UintCodec{}})
				return err
			}},
	}
	for _, c := range cases {
		if got, want := c.encode(), mismatchOf(SchemaReasonMisuse{Misuse: c.misuse}); got != want {
			t.Errorf("%s, encoding: %#v, want %#v", c.name, got, want)
		}
		if got, want := c.decode(), error(Failure(DecodeReasonMisuse{Misuse: c.misuse})); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, decoding: %#v, want %#v", c.name, got, want)
		}
	}
	// an absent field or value: a field's misuse is refused at its key
	if _, err := EncodeOptional(None[uint64](), Encoding{}, nil); err != mismatchOf(SchemaReasonMisuse{Misuse: CodecMisuseNotACodec}) {
		t.Errorf("an absent optional value: %#v", err)
	}
	if _, err := EncodeOptional(None[uint64](), Encoding{}, noEncoder); err != mismatchOf(SchemaReasonMisuse{Misuse: CodecMisuseNoEncoder}) {
		t.Errorf("an absent optional value, without an encoder: %#v", err)
	}
	if _, err := OptionalField[uint64](Fields{}, "k", nil); !reflect.DeepEqual(err, error(Failure(DecodeReasonMisuse{Misuse: CodecMisuseNotACodec}).AtKey("k"))) {
		t.Errorf("an absent optional field: %#v", err)
	}
	if _, err := Required[uint64](Fields{}, "k", noEncoder); !reflect.DeepEqual(err, error(Failure(DecodeReasonMisuse{Misuse: CodecMisuseNoEncoder}).AtKey("k"))) {
		t.Errorf("an absent required field: %#v", err)
	}
}
