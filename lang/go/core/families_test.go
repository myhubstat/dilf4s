package core_test

import (
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/scasplte2/dilf4s/lang/go/core"
)

// renderOf is the canonical JSON of x, encoded by enc.
func renderOf[T any](t *testing.T, x T, enc func(T, core.Encoding) (core.Value, error)) string {
	t.Helper()
	v, err := enc(x, core.Encoding{})
	if err != nil {
		t.Fatalf("%v does not encode: %v", x, err)
	}
	text, err := core.RenderJSONWithin(v, core.MaxEncodedBytes)
	if err != nil {
		t.Fatalf("%v does not render: %v", x, err)
	}
	return text
}

// roundTrip checks x encodes to the canonical JSON want, and that it and its CBOR decode back to x, field for field.
func roundTrip[T any](t *testing.T, x T, want string, c core.Codec[T]) {
	t.Helper()
	if got := renderOf(t, x, c.Encode); got != want {
		t.Errorf("%T renders as %s, want %s", x, got, want)
	}
	fromJSON, err := core.FromJSON(want, c)
	if err != nil || !reflect.DeepEqual(fromJSON, x) {
		t.Errorf("%s decodes from JSON as %#v, %v; want %#v", want, fromJSON, err, x)
	}
	b, err := core.ToCBOR(x, c)
	if err != nil {
		t.Fatalf("%v: %v", x, err)
	}
	fromCBOR, err := core.FromCBOR(b, c)
	if err != nil || !reflect.DeepEqual(fromCBOR, x) {
		t.Errorf("%x decodes from CBOR as %#v, %v; want %#v", b, fromCBOR, err, x)
	}
}

// refusal is err as a DecodeFailure, its path and its reason.
func refusal(t *testing.T, err error) ([]core.PathSegment, core.DecodeReason) {
	t.Helper()
	var f core.DecodeFailure
	if !errors.As(err, &f) {
		t.Fatalf("not a DecodeFailure: %T %v", err, err)
	}
	return f.Path(), f.Reason()
}

// keys is a path of map keys, each previewed.
func keys(ks ...string) []core.PathSegment {
	path := []core.PathSegment{}
	for _, k := range ks {
		path = append(path, core.PathSegmentKey{Key: core.PreviewOf(k)})
	}
	return path
}

// expectRefusal checks err is the DecodeFailure at exactly path with exactly reason.
func expectRefusal(t *testing.T, what string, err error, path []core.PathSegment, reason core.DecodeReason) {
	t.Helper()
	gotPath, gotReason := refusal(t, err)
	if !slices.Equal(gotPath, path) || !reflect.DeepEqual(gotReason, reason) {
		t.Errorf("%s: refused at %#v with %#v, want at %#v with %#v", what, gotPath, gotReason, path, reason)
	}
}

func mustJSON(t *testing.T, text string) core.Value {
	t.Helper()
	v, err := core.ParseJSON(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return v
}

// A family is a map of its "kind" and that kind's fields, in CBOR and JSON alike: a preview by its normative fields,
// a nested family as its own map, an absent optional field left out.
func TestAFamilyRoundTripsAsItsKindAndFields(t *testing.T) {
	roundTrip[core.CanonicalError](t, core.CanonicalErrorDuplicateKey{Key: core.PreviewOf("abc")},
		`{"key":{"head":"abc","length":3},"kind":"DuplicateKey"}`, core.CanonicalErrorCodec{})
	long := strings.Repeat("é", 40)
	roundTrip[core.CanonicalError](t, core.CanonicalErrorDuplicateKey{Key: core.PreviewOf(long)},
		`{"key":{"head":"`+strings.Repeat("é", 32)+`","length":80},"kind":"DuplicateKey"}`, core.CanonicalErrorCodec{})
	roundTrip[core.CanonicalError](t,
		core.CanonicalErrorInvalidNumber{Length: core.Some(uint64(6)), Offset: core.Some(uint64(2)), Bound: core.Some[core.NumberBound](core.NumberBoundDigits{Digits: 5, Limit: 4})},
		`{"bound":{"digits":5,"kind":"Digits","limit":4},"kind":"InvalidNumber","length":6,"offset":2}`, core.CanonicalErrorCodec{})
	roundTrip[core.CanonicalError](t, core.CanonicalErrorInvalidNumber{},
		`{"kind":"InvalidNumber"}`, core.CanonicalErrorCodec{})
	roundTrip[core.CanonicalError](t, core.CanonicalErrorUnpairedSurrogate{},
		`{"kind":"UnpairedSurrogate"}`, core.CanonicalErrorCodec{})
	roundTrip[core.IntegerBound](t, core.IntegerBoundExact{Value: core.IntOf(-5)},
		`{"kind":"Exact","value":-5}`, core.IntegerBoundCodec{})
	roundTrip[core.IntegerBound](t, core.IntegerBoundWide{Negative: true, Bits: 200},
		`{"bits":200,"kind":"Wide","negative":true}`, core.IntegerBoundCodec{})
	roundTrip[core.DecodeReason](t, core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindMap, core.ValueKindText}, Actual: core.ValueKindInt},
		`{"actual":"int","expected":["map","text"],"kind":"ExpectedType"}`, core.DecodeReasonCodec{})
	roundTrip[core.DecodeRefusal](t,
		core.DecodeRefusalDecode{
			Reason: core.DecodeReasonMissingKey{Key: core.PreviewOf("x")},
			Path:   []core.PathSegment{core.PathSegmentKey{Key: core.PreviewOf("a")}, core.PathSegmentIndex{Index: 3}},
			Depth:  2,
		},
		`{"depth":2,"kind":"Decode","path":[{"key":{"head":"a","length":1},"kind":"Key"},{"index":3,"kind":"Index"}],"reason":{"key":{"head":"x","length":1},"kind":"MissingKey"}}`,
		core.DecodeRefusalCodec{})
	roundTrip[core.DecodeRefusal](t, core.DecodeRefusalCanonical{Cause: core.CanonicalErrorTrailingBytes{Offset: 9}},
		`{"cause":{"kind":"TrailingBytes","offset":9},"kind":"Canonical"}`, core.DecodeRefusalCodec{})
	roundTrip[core.HashError](t, core.HashErrorInvalidHex{Offset: 4},
		`{"kind":"InvalidHex","offset":4}`, core.HashErrorCodec{})
}

// A bounded array is refused past its maximum on both sides: an ExpectedType lists at most 8 kinds.
func TestAFamilyArrayIsBounded(t *testing.T) {
	nine := make([]core.ValueKind, 9)
	for i := range nine {
		nine[i] = core.ValueKindNull
	}
	nineKinds := core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonArrayLength{Actual: 9, Lower: 1, Upper: core.Some(uint32(8))}}
	if _, err := core.EncodeDecodeReason(core.DecodeReasonExpectedType{Expected: nine, Actual: core.ValueKindInt}, core.Encoding{}); err != error(nineKinds) {
		t.Errorf("nine kinds encode: %#v", err)
	}
	_, err := core.DecodeDecodeReason(mustJSON(t, `{"kind":"ExpectedType","actual":"int","expected":[]}`))
	expectRefusal(t, "no kinds", err, keys("expected"), core.DecodeReasonArrayLength{Actual: 0, Lower: 1, Upper: core.Some(uint32(8))})
	seventeen := make([]core.PathSegment, 17)
	for i := range seventeen {
		seventeen[i] = core.PathSegmentIndex{Index: uint64(i)}
	}
	deep := core.DecodeRefusalDecode{Reason: core.DecodeReasonOverWeight{Limit: 1}, Path: seventeen, Depth: 17}
	seventeenSegments := core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonArrayLength{Actual: 17, Lower: 0, Upper: core.Some(uint32(16))}}
	if _, err := core.EncodeDecodeRefusal(deep, core.Encoding{}); err != error(seventeenSegments) {
		t.Errorf("a path of 17 segments encodes: %#v", err)
	}
	segments := strings.Repeat(`{"kind":"Index","index":0},`, 17)
	_, err = core.DecodeDecodeRefusal(mustJSON(t, `{"kind":"Decode","depth":17,"reason":{"kind":"OverWeight","limit":1},"path":[`+segments[:len(segments)-1]+`]}`))
	expectRefusal(t, "a path of 17 segments", err, keys("path"), core.DecodeReasonArrayLength{Actual: 17, Lower: 0, Upper: core.Some(uint32(16))})
}

// A family's kind is checked before anything else of its map, cheapest first: a map, "kind" present, a text, one of
// the kinds; the map's other keys only then, against that kind's fields.
func TestKindOfChecksTheKindFirst(t *testing.T) {
	kinds := []string{"Exact", "Wide"}
	cases := []struct {
		what   string
		json   string
		path   []core.PathSegment
		reason core.DecodeReason
	}{
		{"not a map", `[1]`, keys(), core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindMap}, Actual: core.ValueKindArray}},
		{"no kind", `{"value":1}`, keys(), core.DecodeReasonMissingKey{Key: core.PreviewOf("kind")}},
		{"a kind that is no text", `{"kind":7}`, keys("kind"), core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindText}, Actual: core.ValueKindInt}},
		{"an unknown kind", `{"kind":"Narrow"}`, keys("kind"), core.DecodeReasonUnknownTextAlternative{Actual: core.PreviewOf("Narrow")}},
		{"an unknown kind beside an unknown key", `{"kind":"Narrow","zz":1}`, keys("kind"), core.DecodeReasonUnknownTextAlternative{Actual: core.PreviewOf("Narrow")}},
	}
	for _, c := range cases {
		_, err := core.KindOf(mustJSON(t, c.json), kinds)
		expectRefusal(t, c.what, err, c.path, c.reason)
		_, err = core.DecodeIntegerBound(mustJSON(t, c.json))
		expectRefusal(t, c.what+" (decoding)", err, c.path, c.reason)
	}
	if i, err := core.KindOf(mustJSON(t, `{"kind":"Wide","zz":1}`), kinds); i != 1 || err != nil {
		t.Errorf("a known kind is found before the keys are read: %d, %v", i, err)
	}
	_, err := core.DecodeIntegerBound(mustJSON(t, `{"kind":"Wide","zz":1,"negative":false,"bits":1}`))
	expectRefusal(t, "an unknown key, once the kind is known", err, keys(), core.DecodeReasonUnknownKeys{Count: 1, First: core.PreviewOf("zz")})
	_, err = core.DecodeIntegerBound(mustJSON(t, `{"kind":"Wide","bits":1}`))
	expectRefusal(t, "a kind's missing field", err, keys(), core.DecodeReasonMissingKey{Key: core.PreviewOf("negative")})
	_, err = core.DecodeIntegerBound(mustJSON(t, `{"kind":"Wide","negative":false,"bits":-1}`))
	expectRefusal(t, "a kind's field out of range", err, keys("bits"), core.DecodeReasonIntegerRange{
		Negative: true,
		Bits:     1,
		Lower:    core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(129)}),
		Upper:    core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(1<<53 - 1)}),
	})
}

// A wide bound is wider than 128 bits, as a narrower one is exact: 128 is refused at its bits, 129 accepted.
func TestAWideBoundIsWiderThan128Bits(t *testing.T) {
	_, err := core.DecodeIntegerBound(mustJSON(t, `{"kind":"Wide","negative":false,"bits":128}`))
	expectRefusal(t, "128 bits", err, keys("bits"), core.DecodeReasonIntegerRange{
		Bits:  8,
		Lower: core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(129)}),
		Upper: core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(1<<53 - 1)}),
	})
	got, err := core.DecodeIntegerBound(mustJSON(t, `{"kind":"Wide","negative":false,"bits":129}`))
	if err != nil || got != core.IntegerBound(core.IntegerBoundWide{Negative: false, Bits: 129}) {
		t.Errorf("129 bits: %#v, %v", got, err)
	}
	_, err = core.EncodeIntegerBound(core.IntegerBoundWide{Bits: 128}, core.Encoding{})
	var narrow core.CanonicalErrorTypeMismatch
	want := core.SchemaReasonIntegerRange{
		Bits:  8,
		Lower: core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(129)}),
		Upper: core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(1<<53 - 1)}),
	}
	if !errors.As(err, &narrow) || !reflect.DeepEqual(narrow.Reason, core.SchemaReason(want)) {
		t.Errorf("128 bits encodes: %#v", err)
	}
}

// A string a caller passes (a literal, a key, an enumeration's name) is previewed by PreviewOf, so an ill-formed one is
// held as U+FFFD counting 3, and the refusal holding it round trips through the reason's codec.
func TestACallersStringIsPreviewedByPreviewOf(t *testing.T) {
	ill := core.PreviewOf("\xff")
	if ill.Head() != "\ufffd" || ill.Length() != 3 {
		t.Fatalf("PreviewOf(\"\\xff\") is %q %d", ill.Head(), ill.Length())
	}
	text, _ := core.Text("a")
	empty, _ := core.Map()
	fields, err := core.RecordFields(empty, "\xff")
	if err != nil {
		t.Fatal(err)
	}
	_, missing := core.Required(fields, "\xff", core.TextCodec{})
	cases := []struct {
		what   string
		err    error
		reason core.DecodeReason
	}{
		{"a text literal", core.DecodeLiteralText(text, "\xff"), core.DecodeReasonTextLiteral{Expected: ill, Actual: core.PreviewOf("a")}},
		{"a required key", missing, core.DecodeReasonMissingKey{Key: ill}},
		{"an enumeration's name", func() error {
			_, err := core.DecodeEnum(core.Int64(9), []int{1}, func(c int) core.Int { return core.IntOf(int64(c)) }, "\xff")
			return err
		}(), core.DecodeReasonUnknownEnumInteger{EnumName: ill, ActualBits: 4}},
	}
	for _, c := range cases {
		expectRefusal(t, c.what, c.err, keys(), c.reason)
		v, err := core.EncodeDecodeReason(c.reason, core.Encoding{})
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		back, err := core.DecodeDecodeReason(v)
		if err != nil || !reflect.DeepEqual(back, c.reason) {
			t.Errorf("%s round trips as %#v, %v", c.what, back, err)
		}
	}
}

// A choice, family or enumeration of no alternatives is the codec's misuse, refused before the value is read.
func TestAnEmptyChoiceIsAMisuse(t *testing.T) {
	// the same tags in every SDK: a choice of nothing names no names; a family or an enumeration has no cases
	names := core.DecodeReasonMisuse{Misuse: core.CodecMisuseSchemaNames}
	cases := core.DecodeReasonMisuse{Misuse: core.CodecMisuseSchemaCases}
	for _, v := range []core.Value{core.Null(), core.Bool(true), core.Int64(1), mustJSON(t, `{"kind":"A"}`)} {
		_, err := core.SelectAlternative(v, nil, nil)
		expectRefusal(t, "a choice of nothing", err, keys(), names)
		_, err = core.KindOf(v, nil)
		expectRefusal(t, "a family of no kinds", err, keys(), cases)
		_, err = core.DecodeEnum(v, []int{}, func(c int) core.Int { return core.IntOf(int64(c)) }, "E")
		expectRefusal(t, "an enumeration of no cases", err, keys(), cases)
	}
}

// A decoded preview is exactly one PreviewOf could have built: refused, in order, for a head past 32 code points, a
// length below the head's, and a head of fewer code points whose length says the text was longer.
func TestADecodedPreviewIsOneThatPreviewOfBuilds(t *testing.T) {
	head32 := strings.Repeat("é", 32)
	head33 := strings.Repeat("é", 33)
	preview := func(head string, length uint64) string {
		return `{"head":"` + head + `","length":` + new(big.Int).SetUint64(length).String() + `}`
	}
	invalid := func(r core.PreviewRefusal) core.DecodeReason { return core.DecodeReasonInvalidPreview{Refusal: r} }
	refused := []struct {
		what   string
		json   string
		path   []core.PathSegment
		reason core.DecodeReason
	}{
		{"a head of 33 code points, its length below it too", preview(head33, 1), keys(), invalid(core.PreviewRefusalHeadTooLong)},
		{"a head of 33 code points", preview(head33, 66), keys(), invalid(core.PreviewRefusalHeadTooLong)},
		{"a length below the head, the head short too", preview("abc", 2), keys(), invalid(core.PreviewRefusalLengthBelowHead)},
		{"a length below a full head", preview(head32, 63), keys(), invalid(core.PreviewRefusalLengthBelowHead)},
		{"a short head of a longer text", preview("abc", 4), keys(), invalid(core.PreviewRefusalHeadNotFull)},
		{"a length past 2^53 - 1", preview(head32, 1<<53), keys("length"), core.DecodeReasonIntegerRange{
			Bits:  54,
			Lower: core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(0)}),
			Upper: core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(1<<53 - 1)}),
		}},
		{"a head that is no text", `{"head":1,"length":1}`, keys("head"), core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindText}, Actual: core.ValueKindInt}},
		{"another key", `{"head":"a","length":1,"tail":"b"}`, keys(), core.DecodeReasonUnknownKeys{Count: 1, First: core.PreviewOf("tail")}},
	}
	for _, c := range refused {
		_, err := core.DecodePreview(mustJSON(t, c.json))
		expectRefusal(t, c.what, err, c.path, c.reason)
	}
	accepted := []struct {
		json      string
		preview   core.Preview
		truncated bool
	}{
		{preview("", 0), core.PreviewOf(""), false},
		{preview("abc", 3), core.PreviewOf("abc"), false},
		{preview(head32, 64), core.PreviewOf(head32), false},
		{preview(head32, 1<<53-1), core.Preview{}, true},
		{preview("�x", 4), core.PreviewOf("\xed\xa0\x80x"), false},
	}
	for _, c := range accepted {
		p, err := core.DecodePreview(mustJSON(t, c.json))
		if err != nil {
			t.Errorf("%s refused: %v", c.json, err)
			continue
		}
		if p.Truncated() != c.truncated {
			t.Errorf("%s: truncated %v", c.json, p.Truncated())
		}
		if !c.truncated && p != c.preview {
			t.Errorf("%s decodes as %#v, want %#v", c.json, p, c.preview)
		}
		if again := renderOf(t, p, core.EncodePreview); again != c.json {
			t.Errorf("%s encodes back as %s", c.json, again)
		}
	}
	if p, _ := core.DecodePreview(mustJSON(t, preview(head32, 1<<53-1))); p.Head() != head32 || p.Length() != 1<<53-1 {
		t.Errorf("the longest length: %q %d", p.Head(), p.Length())
	}
}

// A nil family, or a kind held through a pointer, is no kind of the family: a TypeMismatch, never a panic.
func TestAFamilyEncodesOnlyItsKindsByValue(t *testing.T) {
	for _, x := range []core.CanonicalError{nil, &core.CanonicalErrorTrailingBytes{Offset: 1}} {
		_, err := core.EncodeCanonicalError(x, core.Encoding{})
		var mismatch core.CanonicalErrorTypeMismatch
		if !errors.As(err, &mismatch) || mismatch.Reason != core.SchemaReason(core.SchemaReasonNoAlternative{ChoiceName: core.PreviewOf("CanonicalError")}) {
			t.Errorf("%#v encodes: %v", x, err)
		}
	}
}

// An enumeration's unknown integer names the enumeration and the integer's bit length.
func TestAnEnumerationsUnknownIntegerIsTyped(t *testing.T) {
	_, err := core.DecodeEnum(core.Int64(-9), []int{1, 2}, func(c int) core.Int { return core.IntOf(int64(c)) }, "Small")
	expectRefusal(t, "an unknown case", err, keys(), core.DecodeReasonUnknownEnumInteger{EnumName: core.PreviewOf("Small"), Negative: true, ActualBits: 4})
	_, err = core.DecodeEnum(core.Int64(-8), []int{1, 2}, func(c int) core.Int { return core.IntOf(int64(c)) }, "Small")
	expectRefusal(t, "-2^3", err, keys(), core.DecodeReasonUnknownEnumInteger{EnumName: core.PreviewOf("Small"), Negative: true, ActualBits: 4})
}

// Every reason renders the message the runtime has always written: presentation only, rendered from the type.
func TestAReasonRendersItsMessage(t *testing.T) {
	exact := func(n int64) core.Optional[core.IntegerBound] {
		return core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(n)})
	}
	cases := []struct {
		reason core.DecodeReason
		want   string
	}{
		{core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindMap, core.ValueKindText}, Actual: core.ValueKindInt}, "<root>: expected map or text, got int"},
		{core.DecodeReasonIntegerRange{Bits: 9, Lower: exact(0), Upper: exact(255)}, "<root>: an integer of 9 bits outside 0..255"},
		{core.DecodeReasonIntegerRange{Negative: true, Bits: 300, Upper: core.Some[core.IntegerBound](core.IntegerBoundWide{Negative: true, Bits: 200})}, "<root>: a negative integer of 300 bits outside ..-<200-bit integer>"},
		{core.DecodeReasonByteLength{Actual: 3, Lower: 4, Upper: core.Some(uint32(4))}, "<root>: byte string of 3 bytes, expected 4"},
		{core.DecodeReasonTextLength{Actual: 3, Lower: 4}, "<root>: text of 3 UTF-8 bytes, expected 4.."},
		{core.DecodeReasonArrayLength{Actual: 3, Lower: 0, Upper: core.Some(uint32(2))}, "<root>: array of 3 elements, expected 0..2"},
		{core.DecodeReasonMissingKey{Key: core.PreviewOf("x")}, `<root>: missing required key "x"`},
		{core.DecodeReasonUnknownKeys{Count: 2, First: core.PreviewOf("a")}, `<root>: 2 unknown keys, the first "a" (UTF-8 length 1)`},
		{core.DecodeReasonIntegerLiteral{Expected: core.IntegerBoundExact{Value: core.IntOf(1)}, ActualBits: 3}, "<root>: expected 1, got an integer of 3 bits"},
		{core.DecodeReasonTextLiteral{Expected: core.PreviewOf("v"), Actual: core.PreviewOf("w")}, `<root>: expected "v", got "w" (UTF-8 length 1)`},
		{core.DecodeReasonPatternMismatch{Pattern: core.ProfilePatternHex, Actual: core.PreviewOf("z")}, `<root>: "z" (UTF-8 length 1) does not match ([0-9a-f]{2})*`},
		{core.DecodeReasonUnknownTextAlternative{Actual: core.PreviewOf("z")}, `<root>: "z" (UTF-8 length 1) is not an alternative`},
		{core.DecodeReasonNoMapAlternative{Keys: 2}, "<root>: no alternative fits a map of 2 keys"},
		{core.DecodeReasonUnknownEnumInteger{EnumName: core.PreviewOf("Small"), ActualBits: 4}, "<root>: an integer of 4 bits is not a Small"},
		{core.DecodeReasonInvalidPreview{Refusal: core.PreviewRefusalHeadNotFull}, "<root>: not a preview: headNotFull"},
		{core.DecodeReasonOverWeight{Limit: 8}, "<root>: the value weighs over 8"},
		{core.DecodeReasonCanonical{Cause: core.CanonicalErrorTrailingBytes{Offset: 9}}, "<root>: TrailingBytes (offset: 9)"},
		{core.DecodeReasonMisuse{Misuse: core.CodecMisuseNoDecoder}, "<root>: a codec without a decoder"},
	}
	if len(cases) != len(core.AllDecodeReasonKind())+1 {
		t.Fatalf("%d cases for %d kinds", len(cases), len(core.AllDecodeReasonKind()))
	}
	for _, c := range cases {
		if got := core.Failure(c.reason).Error(); got != c.want {
			t.Errorf("%#v renders %q, want %q", c.reason, got, c.want)
		}
	}
	if got := core.Failure(core.DecodeReasonOverWeight{Limit: 1}).AtIndex(0).AtKey("a").Error(); got != "a.[0]: the value weighs over 1" {
		t.Errorf("a path: %q", got)
	}
}

// A preview of ill-formed UTF-8 counts each ill-formed sequence 3 bytes, as its U+FFFD in the head does, so its codec
// writes what its decoder accepts; a well-formed text's length is its byte length.
func TestAPreviewOfIllFormedTextRoundTrips(t *testing.T) {
	cases := []struct {
		text      string
		head      string
		length    uint64
		truncated bool
	}{
		{"\xff", "\ufffd", 3, false},
		{"a\xc3\x41b", "a\ufffdb", 5, false},
		{"\xe2\x82", "\ufffd", 3, false},
		{"\xed\xa0\x80x", "\ufffdx", 4, false},
		{strings.Repeat("\xff", 40), strings.Repeat("\ufffd", 32), 120, true},
		{"héllo", "héllo", 6, false},
		{strings.Repeat("é", 40), strings.Repeat("é", 32), 80, true},
	}
	for _, c := range cases {
		p := core.PreviewOf(c.text)
		if p.Head() != c.head || p.Length() != c.length || p.Truncated() != c.truncated {
			t.Errorf("%q previews as %q %d %v, want %q %d %v", c.text, p.Head(), p.Length(), p.Truncated(), c.head, c.length, c.truncated)
		}
		v, err := core.EncodePreview(p, core.Encoding{})
		if err != nil {
			t.Fatalf("%q: %v", c.text, err)
		}
		back, err := core.DecodePreview(v)
		if err != nil || back != p {
			t.Errorf("%q round trips as %#v, %v", c.text, back, err)
		}
	}
}

// Every codec misuse renders its own message.
func TestEveryMisuseRendersItsMessage(t *testing.T) {
	want := map[core.CodecMisuse]string{
		core.CodecMisuseSchemaFunctions:      "the schema's functions are not functions",
		core.CodecMisuseSchemaIntegerBounds:  "the schema's integer bounds are not integers",
		core.CodecMisuseSchemaSizeBounds:     "the schema's size bounds are not numbers",
		core.CodecMisuseSchemaPattern:        "the schema's pattern is not one of the shared patterns",
		core.CodecMisuseSchemaTextLiteral:    "the schema's literal is not a string",
		core.CodecMisuseSchemaIntegerLiteral: "the schema's literal is not a bigint",
		core.CodecMisuseSchemaName:           "the schema's name is not a string",
		core.CodecMisuseSchemaCases:          "the schema's enumeration cases are not [label, integer] pairs",
		core.CodecMisuseSchemaFields:         "the schema's fields are not an object of record fields",
		core.CodecMisuseSchemaNames:          "the schema's names are not arrays of strings",
		core.CodecMisuseRevokedFunction:      "the schema's function is a revoked Proxy",
		core.CodecMisuseNotAValue:            "expected a canonical value",
		core.CodecMisuseWeightBudget:         "the weight budget is not an integer",
		core.CodecMisuseNotAResult:           "a hand-made codec gave what is not a Result",
		core.CodecMisuseNotACodec:            "the schema's codec is not a codec",
		core.CodecMisuseCircularCodec:        "the codec refers to itself without reading a container",
		core.CodecMisuseNoDecoder:            "a codec without a decoder",
		core.CodecMisuseNoEncoder:            "a codec without an encoder",
		core.CodecMisuseEncodedNotAValue:     "a hand-made codec's encoder gave what is not a canonical value",
	}
	all := core.AllCodecMisuse()
	if len(all) != len(want) {
		t.Fatalf("%d misuses, %d messages", len(all), len(want))
	}
	for _, m := range all {
		if got := core.Failure(core.DecodeReasonMisuse{Misuse: m}).Error(); got != "<root>: "+want[m] {
			t.Errorf("%s renders %q, want %q", m, got, "<root>: "+want[m])
		}
	}
}

// An integer literal's refusal holds the literal as an integer bound, exactly, and the integer by its bit length.
func TestAnIntegerLiteralIsRefusedByItsBound(t *testing.T) {
	err := core.DecodeLiteralInt(core.Int64(2), 1)
	expectRefusal(t, "2 for the literal 1", err, keys(), core.DecodeReasonIntegerLiteral{Expected: core.IntegerBoundExact{Value: core.IntOf(1)}, ActualBits: 2})
	if got := err.Error(); got != "<root>: expected 1, got an integer of 2 bits" {
		t.Errorf("message %q", got)
	}
	wide, _ := core.IntFromBig(new(big.Int).Lsh(big.NewInt(1), 64))
	err = core.DecodeLiteralInt(core.IntValue(wide), -9223372036854775808)
	expectRefusal(t, "2^64 for the least literal", err, keys(), core.DecodeReasonIntegerLiteral{Expected: core.IntegerBoundExact{Value: core.IntOf(-9223372036854775808)}, ActualBits: 65})
	if err := core.DecodeLiteralInt(core.Int64(1), 1); err != nil {
		t.Errorf("the literal itself: %v", err)
	}
}

// One rule for a choice's value of a wrong kind: ExpectedType naming map when the choice has records and text when it has
// texts; a map no record fits is NoMapAlternative, a text none of the texts UnknownTextAlternative.
func TestAChoiceRefusesAWrongKindByWhatItHas(t *testing.T) {
	m := mustJSON(t, `{"a":1}`)
	text := mustJSON(t, `"z"`)
	both := mustJSON(t, `true`)
	records := []core.Keys{{Required: []string{"b"}, Allowed: []string{"b"}}}
	kinds := func(ks ...core.ValueKind) []core.ValueKind { return ks }
	cases := []struct {
		what    string
		value   core.Value
		records []core.Keys
		texts   []string
		reason  core.DecodeReason
	}{
		{"a map, texts only", m, nil, []string{"y"}, core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindText), Actual: core.ValueKindMap}},
		{"a text, records only", text, records, nil, core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindMap), Actual: core.ValueKindText}},
		{"a boolean, both", both, records, []string{"y"}, core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindMap, core.ValueKindText), Actual: core.ValueKindBool}},
		{"a boolean, texts only", both, nil, []string{"y"}, core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindText), Actual: core.ValueKindBool}},
		{"a map no record fits", m, records, []string{"y"}, core.DecodeReasonNoMapAlternative{Keys: 1}},
		{"a text that is none of the texts", text, records, []string{"y"}, core.DecodeReasonUnknownTextAlternative{Actual: core.PreviewOf("z")}},
	}
	for _, c := range cases {
		_, err := core.SelectAlternative(c.value, c.records, c.texts)
		expectRefusal(t, c.what, err, keys(), c.reason)
	}
	_, err := core.DecodePreviewRefusal(both)
	expectRefusal(t, "a text choice given a boolean", err, keys(), core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindText), Actual: core.ValueKindBool})
	_, err = core.DecodePreviewRefusal(m)
	expectRefusal(t, "a text choice given a map", err, keys(), core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindText), Actual: core.ValueKindMap})
	_, err = core.DecodePreviewRefusal(text)
	expectRefusal(t, "a text choice given another text", err, keys(), core.DecodeReasonUnknownTextAlternative{Actual: core.PreviewOf("z")})
	_, err = core.DecodeDecodeReason(mustJSON(t, `{"kind":"InvalidPreview","refusal":true}`))
	expectRefusal(t, "a reason's text choice given a boolean", err, keys("refusal"), core.DecodeReasonExpectedType{Expected: kinds(core.ValueKindText), Actual: core.ValueKindBool})
}

// A path is typed: a map key "[3]" and the array index 3 are distinct segments, which render alike. Decoding places an
// array element under its index and a map member under its key.
func TestAPathIsTyped(t *testing.T) {
	r := core.DecodeReasonOverWeight{Limit: 1}
	key, index := core.Failure(r).AtKey("[3]"), core.Failure(r).AtIndex(3)
	if want := keys("[3]"); !slices.Equal(key.Path(), want) {
		t.Errorf("a key: %#v, want %#v", key.Path(), want)
	}
	if want := []core.PathSegment{core.PathSegmentIndex{Index: 3}}; !slices.Equal(index.Path(), want) {
		t.Errorf("an index: %#v, want %#v", index.Path(), want)
	}
	if key.Error() != "[3]: the value weighs over 1" || index.Error() != key.Error() {
		t.Errorf("rendered: %q and %q", key.Error(), index.Error())
	}
	_, err := core.VecOf[uint64]{Lo: 0, Hi: core.None[int](), Elem: core.UintCodec{}}.Decode(mustJSON(t, `[1,"x"]`))
	text := core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindInt}, Actual: core.ValueKindText}
	expectRefusal(t, "an array's element", err, []core.PathSegment{core.PathSegmentIndex{Index: 1}}, text)
	_, err = core.TextMapCodec[uint64]{Value: core.UintCodec{}}.Decode(mustJSON(t, `{"[1]":"x"}`))
	expectRefusal(t, "a map's member", err, keys("[1]"), text)
	_, err = core.VecOf[core.TextMap[uint64]]{Lo: 0, Hi: core.None[int](), Elem: core.TextMapCodec[uint64]{Value: core.UintCodec{}}}.Decode(mustJSON(t, `[{"a":1},{"b":"x"}]`))
	expectRefusal(t, "a member of an element", err, []core.PathSegment{core.PathSegmentIndex{Index: 1}, core.PathSegmentKey{Key: core.PreviewOf("b")}}, text)
}

// A DecodeFailure projects onto the wire's decode-refusal: its reason, its first 16 segments and its whole depth; and
// FromCBOR's or FromJSON's refusal onto Canonical or Decode.
func TestADecodeFailureProjectsOntoTheWire(t *testing.T) {
	r := core.DecodeReasonOverWeight{Limit: 1}
	f := core.Failure(r)
	for i := range 17 {
		f = f.AtIndex(uint64(16 - i))
	}
	got := f.Refusal()
	first := []core.PathSegment{}
	for i := range 16 {
		first = append(first, core.PathSegmentIndex{Index: uint64(i)})
	}
	if got.Reason != core.DecodeReason(r) || !slices.Equal(got.Path, first) || got.Depth != 17 || len(f.Path()) != 17 {
		t.Errorf("17 segments project as %#v", got)
	}
	v, err := core.EncodeDecodeRefusal(got, core.Encoding{})
	if err != nil {
		t.Fatalf("the projection encodes: %v", err)
	}
	back, err := core.DecodeDecodeRefusal(v)
	if d, ok := back.(core.DecodeRefusalDecode); err != nil || !ok || d.Reason != got.Reason || !slices.Equal(d.Path, got.Path) || d.Depth != 17 {
		t.Errorf("the projection decodes as %#v, %v", back, err)
	}
	if root := core.Failure(r).Refusal(); root.Reason != core.DecodeReason(r) || len(root.Path) != 0 || root.Depth != 0 {
		t.Errorf("a failure at the root projects as %#v", root)
	}

	refusal, ok := core.ModelRefusal(func() error { _, err := core.FromCBOR([]byte{0x18, 0x01}, core.UintCodec{}); return err }())
	if want := core.DecodeRefusal(core.DecodeRefusalCanonical{Cause: core.CanonicalErrorNonCanonical{Offset: 0, Reason: core.NonCanonicalReasonNonShortestArgument}}); !ok || refusal != want {
		t.Errorf("FromCBOR of non-canonical CBOR: %#v, %v; want %#v", refusal, ok, want)
	}
	record := func(v core.Value) (uint64, error) {
		f, err := core.RecordFields(v, "a")
		if err != nil {
			return 0, err
		}
		return core.Required(f, "a", core.UintCodec{})
	}
	refusal, ok = core.ModelRefusal(func() error {
		_, err := core.FromJSON(`{"a":"x"}`, core.Funcs[uint64]{Enc: core.EncodeUint, Dec: record})
		return err
	}())
	d, isDecode := refusal.(core.DecodeRefusalDecode)
	text := core.DecodeReasonExpectedType{Expected: []core.ValueKind{core.ValueKindInt}, Actual: core.ValueKindText}
	if !ok || !isDecode || !reflect.DeepEqual(d.Reason, core.DecodeReason(text)) || !slices.Equal(d.Path, keys("a")) || d.Depth != 1 {
		t.Errorf("FromJSON of another shape: %#v, %v", refusal, ok)
	}
	for _, err := range []error{nil, errors.New("not a decoder's")} {
		if refusal, ok := core.ModelRefusal(err); ok || refusal != nil {
			t.Errorf("%v projects as %#v", err, refusal)
		}
	}
}

// An encoder refuses a value outside its schema with the decoder's payload for the same value, as a typed SchemaReason
// that round trips through the CanonicalError codec; a codec built without its pattern is the schema's misuse on both
// sides.
func TestAnEncoderRefusesWithTheDecodersPayload(t *testing.T) {
	exact := func(n int64) core.Optional[core.IntegerBound] {
		return core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(n)})
	}
	wide := func(negative bool, bits uint64) core.Optional[core.IntegerBound] {
		return core.Some[core.IntegerBound](core.IntegerBoundWide{Negative: negative, Bits: bits})
	}
	twoTo := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	big201, err := core.IntFromBig(twoTo(201))
	if err != nil {
		t.Fatal(err)
	}
	least, err := core.IntFromBig(new(big.Int).Neg(twoTo(64)))
	if err != nil {
		t.Fatal(err)
	}
	nintLower := core.Some[core.IntegerBound](core.IntegerBoundExact{Value: least})
	wideBounds := core.IntIn{Lo: core.BigBound{Negative: true, Magnitude: string(twoTo(200).Bytes())}, Hi: core.BigBound{Magnitude: string(twoTo(200).Bytes())}}
	encode := func(v core.Value, err error) error { return err }
	cases := []struct {
		what    string
		encoded error
		decoded error
		reason  core.SchemaReason
		decode  core.DecodeReason
	}{
		{"a uint64 past its range",
			encode(core.Uint64In{Lo: 2, Hi: 5}.Encode(9, core.Encoding{})), func() error { _, err := core.Uint64In{Lo: 2, Hi: 5}.Decode(core.Uint64(9)); return err }(),
			core.SchemaReasonIntegerRange{Bits: 4, Lower: exact(2), Upper: exact(5)}, core.DecodeReasonIntegerRange{Bits: 4, Lower: exact(2), Upper: exact(5)}},
		{"a uint32 below its range",
			encode(core.Uint32In{Lo: 2, Hi: 5}.Encode(1, core.Encoding{})), func() error { _, err := core.Uint32In{Lo: 2, Hi: 5}.Decode(core.Uint64(1)); return err }(),
			core.SchemaReasonIntegerRange{Bits: 1, Lower: exact(2), Upper: exact(5)}, core.DecodeReasonIntegerRange{Bits: 1, Lower: exact(2), Upper: exact(5)}},
		{"an int64 below its range",
			encode(core.Int64In{Lo: -3, Hi: 3}.Encode(-9, core.Encoding{})), func() error { _, err := core.Int64In{Lo: -3, Hi: 3}.Decode(core.Int64(-9)); return err }(),
			core.SchemaReasonIntegerRange{Negative: true, Bits: 4, Lower: exact(-3), Upper: exact(3)}, core.DecodeReasonIntegerRange{Negative: true, Bits: 4, Lower: exact(-3), Upper: exact(3)}},
		{"an int32 past its range",
			encode(core.Int32In{Lo: -3, Hi: 3}.Encode(4, core.Encoding{})), func() error { _, err := core.Int32In{Lo: -3, Hi: 3}.Decode(core.Int64(4)); return err }(),
			core.SchemaReasonIntegerRange{Bits: 3, Lower: exact(-3), Upper: exact(3)}, core.DecodeReasonIntegerRange{Bits: 3, Lower: exact(-3), Upper: exact(3)}},
		{"a wide integer past its wide range",
			encode(wideBounds.Encode(big201, core.Encoding{})), func() error { _, err := wideBounds.Decode(core.IntValue(big201)); return err }(),
			core.SchemaReasonIntegerRange{Bits: 202, Lower: wide(true, 201), Upper: wide(false, 201)}, core.DecodeReasonIntegerRange{Bits: 202, Lower: wide(true, 201), Upper: wide(false, 201)}},
		{"a CDDL nint that is 0",
			encode(core.EncodeNint(core.IntOf(0), core.Encoding{})), func() error { _, err := core.DecodeNint(core.Int64(0)); return err }(),
			core.SchemaReasonIntegerRange{Bits: 0, Lower: nintLower, Upper: exact(-1)}, core.DecodeReasonIntegerRange{Bits: 0, Lower: nintLower, Upper: exact(-1)}},
		{"a byte string past its size",
			encode(core.SizedBytes{Lo: 2, Hi: core.Some(4)}.Encode(make([]byte, 5), core.Encoding{})), func() error {
				_, err := core.SizedBytes{Lo: 2, Hi: core.Some(4)}.Decode(core.Bytes(make([]byte, 5)))
				return err
			}(),
			core.SchemaReasonByteLength{Actual: 5, Lower: 2, Upper: core.Some(uint32(4))}, core.DecodeReasonByteLength{Actual: 5, Lower: 2, Upper: core.Some(uint32(4))}},
		{"a byte string below an unbounded size",
			encode(core.SizedBytes{Lo: 2, Hi: core.None[int]()}.Encode(make([]byte, 1), core.Encoding{})), func() error {
				_, err := core.SizedBytes{Lo: 2, Hi: core.None[int]()}.Decode(core.Bytes(make([]byte, 1)))
				return err
			}(),
			core.SchemaReasonByteLength{Actual: 1, Lower: 2}, core.DecodeReasonByteLength{Actual: 1, Lower: 2}},
		{"a text past its size",
			encode(core.SizedText{Lo: 1, Hi: core.Some(3)}.Encode("abcd", core.Encoding{})), func() error {
				_, err := core.SizedText{Lo: 1, Hi: core.Some(3)}.Decode(mustJSON(t, `"abcd"`))
				return err
			}(),
			core.SchemaReasonTextLength{Actual: 4, Lower: 1, Upper: core.Some(uint32(3))}, core.DecodeReasonTextLength{Actual: 4, Lower: 1, Upper: core.Some(uint32(3))}},
		{"an array past its size",
			encode(core.VecOf[uint64]{Lo: 1, Hi: core.Some(2), Elem: core.UintCodec{}}.Encode([]uint64{1, 2, 3}, core.Encoding{})),
			func() error {
				_, err := core.VecOf[uint64]{Lo: 1, Hi: core.Some(2), Elem: core.UintCodec{}}.Decode(mustJSON(t, `[1,2,3]`))
				return err
			}(),
			core.SchemaReasonArrayLength{Actual: 3, Lower: 1, Upper: core.Some(uint32(2))}, core.DecodeReasonArrayLength{Actual: 3, Lower: 1, Upper: core.Some(uint32(2))}},
		{"a text outside its pattern",
			encode(core.Matching{Pattern: core.PatternHex}.Encode("0A", core.Encoding{})), func() error {
				_, err := core.Matching{Pattern: core.PatternHex}.Decode(mustJSON(t, `"0A"`))
				return err
			}(),
			core.SchemaReasonPatternMismatch{Pattern: core.ProfilePatternHex, Actual: core.PreviewOf("0A")}, core.DecodeReasonPatternMismatch{Pattern: core.ProfilePatternHex, Actual: core.PreviewOf("0A")}},
		{"a long text outside its pattern",
			encode(core.Matching{Pattern: core.PatternStateKey}.Encode(strings.Repeat("A", 40), core.Encoding{})),
			func() error {
				_, err := core.Matching{Pattern: core.PatternStateKey}.Decode(mustJSON(t, `"`+strings.Repeat("A", 40)+`"`))
				return err
			}(),
			core.SchemaReasonPatternMismatch{Pattern: core.ProfilePatternStateKey, Actual: core.PreviewOf(strings.Repeat("A", 40))},
			core.DecodeReasonPatternMismatch{Pattern: core.ProfilePatternStateKey, Actual: core.PreviewOf(strings.Repeat("A", 40))}},
		{"an ill-formed text outside its pattern",
			encode(core.Matching{Pattern: core.PatternHex}.Encode("\xff", core.Encoding{})), nil,
			core.SchemaReasonPatternMismatch{Pattern: core.ProfilePatternHex, Actual: core.PreviewOf("\xff")}, nil},
		{"a codec built without a pattern",
			encode(core.Matching{}.Encode("", core.Encoding{})), func() error { _, err := core.Matching{}.Decode(mustJSON(t, `""`)); return err }(),
			core.SchemaReasonMisuse{Misuse: core.CodecMisuseSchemaPattern}, core.DecodeReasonMisuse{Misuse: core.CodecMisuseSchemaPattern}},
		{"a text that is none of a choice's",
			encode(core.EncodeTextChoice("\xff", false, "Choice", core.Encoding{})), nil,
			core.SchemaReasonUnknownTextAlternative{Actual: core.PreviewOf("\xff")}, nil},
		{"an integer that is none of an enumeration's cases",
			encode(core.EncodeEnum(core.IntOf(9), false, "Small", core.Encoding{})), nil,
			core.SchemaReasonUnknownEnumCase{EnumName: core.PreviewOf("Small")}, nil},
		{"a choice holding no alternative", core.NoAlternative("Choice"), nil,
			core.SchemaReasonNoAlternative{ChoiceName: core.PreviewOf("Choice")}, nil},
	}
	for _, c := range cases {
		var mismatch core.CanonicalErrorTypeMismatch
		if !errors.As(c.encoded, &mismatch) || !reflect.DeepEqual(mismatch.Reason, c.reason) {
			t.Errorf("%s encodes: %#v, want the reason %#v", c.what, c.encoded, c.reason)
			continue
		}
		if c.decode != nil {
			expectRefusal(t, c.what+" (decoding)", c.decoded, keys(), c.decode)
		}
		v, err := core.EncodeCanonicalError(mismatch, core.Encoding{})
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		back, err := core.DecodeCanonicalError(v)
		if err != nil || !reflect.DeepEqual(back, core.CanonicalError(mismatch)) {
			t.Errorf("%s round trips as %#v, %v", c.what, back, err)
		}
	}
}

// A sized pattern (`(text .size (lo..hi)) .regexp`) checks the size before the pattern, decoding and encoding alike.
func TestASizedPatternChecksItsSizeFirst(t *testing.T) {
	codec := core.SizedMatching{Pattern: core.PatternHex, Lo: 0, Hi: core.Some(4)}
	long, _ := core.Text("zzzzzz")
	_, err := codec.Decode(long)
	expectRefusal(t, "a long text that does not match", err, keys(), core.DecodeReasonTextLength{Actual: 6, Lower: 0, Upper: core.Some[uint32](4)})
	odd, _ := core.Text("abc")
	_, err = codec.Decode(odd)
	expectRefusal(t, "a short text that does not match", err, keys(), core.DecodeReasonPatternMismatch{Pattern: core.ProfilePatternHex, Actual: core.PreviewOf("abc")})
	fits, _ := core.Text("abcd")
	if s, err := codec.Decode(fits); s != "abcd" || err != nil {
		t.Errorf("a fitting text decodes: %q, %v", s, err)
	}
	if v, err := codec.Encode("abcd", core.Encoding{}); err != nil || !v.Equal(fits) {
		t.Errorf("a fitting text encodes: %v, %v", v, err)
	}
	var mismatch core.CanonicalErrorTypeMismatch
	if _, err := codec.Encode("zzzzzz", core.Encoding{}); !errors.As(err, &mismatch) {
		t.Errorf("a long text is refused on encoding: %v", err)
	}
	if _, err := codec.Encode("abc", core.Encoding{}); !errors.As(err, &mismatch) {
		t.Errorf("a short text that does not match is refused on encoding: %v", err)
	}
}

// A refused integer is named by its sign and its magnitude's bit length (docs/specs/conformance.md section 8): -1 has 1
// bit and -2^k has k + 1, where Java's bitLength gives 0 and k. Encoding, decoding and a literal agree.
func TestARefusedIntegerIsNamedByItsSignAndMagnitudesBitLength(t *testing.T) {
	five := core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(5)})
	only5 := core.IntIn{Lo: core.BigBound{Magnitude: "\x05"}, Hi: core.BigBound{Magnitude: "\x05"}}
	pow := func(k uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), k) }
	cases := []struct {
		n        *big.Int
		negative bool
		bits     uint64
	}{
		{big.NewInt(-1), true, 1},
		{big.NewInt(0), false, 0},
		{big.NewInt(1), false, 1},
		{pow(64), false, 65},
		{new(big.Int).Neg(pow(64)), true, 65},
		{new(big.Int).Add(new(big.Int).Neg(pow(64)), big.NewInt(1)), true, 64},
		{new(big.Int).Neg(pow(200)), true, 201},
	}
	for _, c := range cases {
		n, err := core.IntFromBig(c.n)
		if err != nil {
			t.Fatal(err)
		}
		want := core.DecodeReasonIntegerRange{Negative: c.negative, Bits: c.bits, Lower: five, Upper: five}
		_, err = only5.Decode(core.IntValue(n))
		expectRefusal(t, c.n.String()+" decoded", err, keys(), want)
		_, err = only5.Encode(n, core.Encoding{})
		var mismatch core.CanonicalErrorTypeMismatch
		wantSchema := core.SchemaReasonIntegerRange{Negative: c.negative, Bits: c.bits, Lower: five, Upper: five}
		if !errors.As(err, &mismatch) || !reflect.DeepEqual(mismatch.Reason, core.SchemaReason(wantSchema)) {
			t.Errorf("%s encoded: %#v, want %#v", c.n, err, wantSchema)
		}
		err = core.DecodeLiteralInt(core.IntValue(n), 5)
		literal := core.DecodeReasonIntegerLiteral{Expected: core.IntegerBoundExact{Value: core.IntOf(5)}, Negative: c.negative, ActualBits: c.bits}
		expectRefusal(t, c.n.String()+" for the literal 5", err, keys(), literal)
	}
	_, err := only5.Decode(core.Int64(-1 << 62))
	if got := err.Error(); got != "<root>: a negative integer of 63 bits outside 5..5" {
		t.Errorf("message %q", got)
	}
}

// A size bound is 0 <= Lo <= Hi <= MaxEncodedBytes (conformance.md section 6): any other, a negative one included, is
// the codec's misuse (schemaSizeBounds), refused before any value is read, in each sized codec; 0 and the ceiling are
// bounds, reported exactly.
func TestSizeBoundsPastTheCeilingOrOutOfOrderAreTheCodecsMisuse(t *testing.T) {
	ceiling := core.MaxEncodedBytes
	encoding := core.CanonicalError(core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonMisuse{Misuse: core.CodecMisuseSchemaSizeBounds}})
	decoding := error(core.Failure(core.DecodeReasonMisuse{Misuse: core.CodecMisuseSchemaSizeBounds}))
	type bounds struct {
		lo int
		hi core.Optional[int]
	}
	misused := []bounds{
		{ceiling + 1, core.None[int]()},
		{0, core.Some(ceiling + 1)},
		{2, core.Some(1)},
		{ceiling + 1, core.Some(ceiling)},
		{-1, core.None[int]()},
		{0, core.Some(-1)},
		{-2, core.Some(-1)},
	}
	for _, b := range misused {
		at := fmt.Sprintf("%d..%v", b.lo, b.hi)
		check := func(what string, err, want error) {
			t.Helper()
			if !reflect.DeepEqual(err, want) {
				t.Errorf("%s %s: %#v, want %#v", what, at, err, want)
			}
		}
		_, err := core.SizedBytes{Lo: b.lo, Hi: b.hi}.Encode(nil, core.Encoding{})
		check("bytes encoded", err, encoding)
		_, err = core.SizedBytes{Lo: b.lo, Hi: b.hi}.Decode(core.Null())
		check("bytes decoded, before the value", err, decoding)
		_, err = core.SizedText{Lo: b.lo, Hi: b.hi}.Encode("", core.Encoding{})
		check("text encoded", err, encoding)
		_, err = core.SizedText{Lo: b.lo, Hi: b.hi}.Decode(core.Null())
		check("text decoded, before the value", err, decoding)
		_, err = core.SizedMatching{Pattern: core.PatternHex, Lo: b.lo, Hi: b.hi}.Encode("", core.Encoding{})
		check("matching encoded", err, encoding)
		_, err = core.SizedMatching{Pattern: core.PatternHex, Lo: b.lo, Hi: b.hi}.Decode(core.Null())
		check("matching decoded, before the value", err, decoding)
		vec := core.VecOf[core.Value]{Lo: b.lo, Hi: b.hi, Elem: core.AnyCodec{}}
		_, err = vec.Encode(nil, core.Encoding{})
		check("array encoded", err, encoding)
		_, err = vec.Decode(core.Null())
		check("array decoded, before the value", err, decoding)
		// the codec's misuse, which a codec built from it carries and every entry point refuses first
		_, err = core.TextMapCodec[[]core.Value]{Value: vec}.Decode(core.Null())
		check("a map of arrays decoded, before the value", err, decoding)
		_, err = core.ToCBORWithin(nil, vec, 0)
		check("ToCBORWithin, before its limit", err, encoding)
		_, err = core.FromCBOR([]byte{0xff}, vec)
		check("FromCBOR, before its input", err, decoding)
		_, err = core.DecodeWithin(core.Null(), 0, vec)
		check("DecodeWithin, before its weight", err, decoding)
		for what, m := range map[string]core.Optional[core.CodecMisuse]{
			"bytes": core.SizedBytes{Lo: b.lo, Hi: b.hi}.Misuse(), "text": core.SizedText{Lo: b.lo, Hi: b.hi}.Misuse(),
			"matching": core.SizedMatching{Pattern: core.PatternHex, Lo: b.lo, Hi: b.hi}.Misuse(), "array": vec.Misuse(),
		} {
			if got, ok := m.Get(); !ok || got != core.CodecMisuseSchemaSizeBounds {
				t.Errorf("%s %s: misuse %v", what, at, m)
			}
		}
	}
	bound := uint32(ceiling)
	if got, err := (core.SizedBytes{Lo: 0, Hi: core.Some(0)}).Decode(core.Bytes(nil)); err != nil || len(got) != 0 {
		t.Errorf("0..0: %v, %v", got, err)
	}
	_, err := core.SizedBytes{Lo: ceiling, Hi: core.Some(ceiling)}.Decode(core.Bytes(nil))
	if want := error(core.Failure(core.DecodeReasonByteLength{Actual: 0, Lower: bound, Upper: core.Some(bound)})); !reflect.DeepEqual(err, want) {
		t.Errorf("the ceiling is a bound: %#v, want %#v", err, want)
	}
	_, err = core.SizedText{Lo: ceiling, Hi: core.None[int]()}.Encode("", core.Encoding{})
	if want := core.CanonicalError(core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonTextLength{Actual: 0, Lower: bound}}); !reflect.DeepEqual(err, want) {
		t.Errorf("the ceiling is a lower bound: %#v, want %#v", err, want)
	}
}

// A text map's values are taken in the canonical order of the encoded keys (canonical-encoding.md section 2): the
// order a TextMap holds its entries in, whatever order they were given in, so the first refusal is the first in it.
func TestATextMapsValuesAreTakenInTheEncodedKeysOrder(t *testing.T) {
	zeros := core.TextMapCodec[uint64]{Value: core.Uint64In{Lo: 0, Hi: 0}}
	zero := core.Some[core.IntegerBound](core.IntegerBoundExact{Value: core.IntOf(0)})
	outside := func(bits uint64) error {
		return core.CanonicalErrorTypeMismatch{Reason: core.SchemaReasonIntegerRange{Bits: bits, Lower: zero, Upper: zero}}
	}
	entries := func(kvs ...any) []core.TextEntry[uint64] {
		out := make([]core.TextEntry[uint64], 0, len(kvs)/2)
		for i := 0; i+1 < len(kvs); i += 2 {
			out = append(out, core.TextEntry[uint64]{Key: kvs[i].(string), Value: uint64(kvs[i+1].(int))})
		}
		return out
	}
	cases := []struct {
		what    string
		entries []core.TextEntry[uint64]
		budget  uint64
		want    error
	}{
		{"two values refused: the shorter key's", entries("aa", 1, "z", 5), core.DefaultEncodingWeight, outside(3)},
		{"given the other way", entries("z", 5, "aa", 1), core.DefaultEncodingWeight, outside(3)},
		{"the budget at the shorter key's value", entries("aa", 1, "z", 0), 1, core.TooLarge{Limit: 1}},
		{"the budget at the shorter key", entries("aa", 1, "z", 0), 3, core.TooLarge{Limit: 3}},
		{"then the longer key's value", entries("aa", 1, "z", 0), 4, outside(1)},
		{"a refused value at the shorter key before the budget", entries("aa", 0, "z", 5), 3, outside(3)},
		{"one UTF-8 length in code-point order", entries("b", 1, "a", 5), core.DefaultEncodingWeight, outside(3)},
		{"the UTF-8 length, not the UTF-16 one", entries("\U0001F600", 5, "abc", 1), core.DefaultEncodingWeight, outside(1)},
		{"code-point order, not UTF-16 order", entries("\U00010000", 5, "\uE000a", 1), core.DefaultEncodingWeight, outside(1)},
		{"the longer key past the budget", entries("aa", 0, "z", 0), 7, core.TooLarge{Limit: 7}},
	}
	for _, c := range cases {
		m, err := core.NewTextMap(c.entries...)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if _, err := zeros.Encode(m, core.EncodingWithin(c.budget)); !reflect.DeepEqual(err, c.want) {
			t.Errorf("%s: %#v, want %#v", c.what, err, c.want)
		}
	}
	fits, err := core.NewTextMap(entries("aa", 0, "z", 0)...)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := core.ToCBORWithin(fits, zeros, 8); err != nil || fmt.Sprintf("%x", b) != "a2617a0062616100" {
		t.Errorf("within its weight: %x, %v", b, err)
	}
}

// A text map with more entries than the budget and allowance it has left hold at 2 an entry is refused by its count as
// it opens, the budget's TooLarge, before any key is read (canonical-encoding.md section 2). "a"'s map drops a null
// under a key of 2^24 - 12 bytes, which leaves the allowance 10; within a budget of 20, "b"'s map opens with 15 of it
// left, so it holds 7 + 5 = 12 entries.
func TestATextMapPastItsCountIsRefusedAsItOpens(t *testing.T) {
	nested := core.TextMapCodec[core.TextMap[core.Value]]{Value: core.TextMapCodec[core.Value]{Value: core.AnyCodec{}}}
	textMap := func(entries ...core.TextEntry[core.Value]) core.TextMap[core.Value] {
		m, err := core.NewTextMap(entries...)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	spentThen := func(n int, v core.Value) core.TextMap[core.TextMap[core.Value]] {
		b := make([]core.TextEntry[core.Value], 0, n)
		for i := range n {
			b = append(b, core.TextEntry[core.Value]{Key: fmt.Sprintf("k%d", 10+i), Value: v})
		}
		spent := textMap(core.TextEntry[core.Value]{Key: strings.Repeat("k", int(core.DefaultEncodingWeight)-12), Value: core.Null()})
		m, err := core.NewTextMap(
			core.TextEntry[core.TextMap[core.Value]]{Key: "a", Value: spent},
			core.TextEntry[core.TextMap[core.Value]]{Key: "b", Value: textMap(b...)},
		)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	cases := []struct {
		what   string
		n      int
		v      core.Value
		budget uint64
		want   error
	}{
		{"13 nulls: the count, the budget", 13, core.Null(), 20, core.TooLarge{Limit: 20}},
		{"12 nulls: the allowance, at the third dropped key", 12, core.Null(), 20, core.TooLarge{Limit: int(core.DefaultEncodingWeight)}},
		{"13 kept entries: the count, as 13 nulls", 13, core.Int64(0), 20, core.TooLarge{Limit: 20}},
		{"a budget of 0: the outer map's own node", 13, core.Null(), 0, core.TooLarge{Limit: 0}},
	}
	for _, c := range cases {
		if _, err := nested.Encode(spentThen(c.n, c.v), core.EncodingWithin(c.budget)); !reflect.DeepEqual(err, c.want) {
			t.Errorf("%s: %#v, want %#v", c.what, err, c.want)
		}
	}
	if b, err := core.ToCBORWithin(spentThen(2, core.Null()), nested, 20); err != nil || fmt.Sprintf("%x", b) != "a26161a06162a0" {
		t.Errorf("2 nulls, the allowance spent exactly: %x, %v", b, err)
	}
}
