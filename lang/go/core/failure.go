package core

import (
	"slices"
	"strconv"
	"strings"
)

// DecodeFailure is why a canonical value is not a model's shape, and where: the path runs from the root, each step a
// typed PathSegment (a map key, previewed, as a key may be the caller's; or an array index). The reason is typed
// (codec-errors.cddl's decode-reason), and quotes caller input only through a Preview (docs/specs/conformance.md
// section 8). The zero DecodeFailure is a failure at the root with no reason.
type DecodeFailure struct {
	path   []PathSegment
	reason DecodeReason
}

// Failure is a decode failure at the value itself.
func Failure(reason DecodeReason) DecodeFailure { return DecodeFailure{reason: reason} }

// Path is a copy of the path, from the root: each segment a PathSegmentKey or a PathSegmentIndex, held by value.
func (f DecodeFailure) Path() []PathSegment { return slices.Clone(f.path) }

// Reason is what is wrong there.
func (f DecodeFailure) Reason() DecodeReason { return f.reason }

// AtKey is f one level further down, under the map key (or JSON object member) key, previewed.
func (f DecodeFailure) AtKey(key string) DecodeFailure {
	return f.under(PathSegmentKey{Key: PreviewOf(key)})
}

// AtIndex is f one level further down, under the array element index.
func (f DecodeFailure) AtIndex(index uint64) DecodeFailure {
	return f.under(PathSegmentIndex{Index: index})
}

// under is f one level further down, under the segment s.
func (f DecodeFailure) under(s PathSegment) DecodeFailure {
	path := make([]PathSegment, 0, len(f.path)+1)
	path = append(path, s)
	return DecodeFailure{path: append(path, f.path...), reason: f.reason}
}

// refusalPathSteps is the most path segments a decode-refusal holds (codec-errors.cddl).
const refusalPathSteps = 16

// Refusal is f as the wire holds it (codec-errors.cddl's decode-refusal Decode): its reason, the first 16 segments of
// its path, and the whole path's number of segments.
func (f DecodeFailure) Refusal() DecodeRefusalDecode {
	return DecodeRefusalDecode{
		Reason: f.reason,
		Path:   slices.Clone(f.path[:min(len(f.path), refusalPathSteps)]),
		Depth:  uint64(len(f.path)),
	}
}

// ModelRefusal is the refusal of FromCBOR or FromJSON as the wire holds it (codec-errors.cddl's decode-refusal): a
// CanonicalError as Canonical, a DecodeFailure as its Refusal. Any other error, which no decoder of this package or the
// generated models gives, is no decode-refusal: false.
func ModelRefusal(err error) (DecodeRefusal, bool) {
	switch e := err.(type) {
	case DecodeFailure:
		return e.Refusal(), true
	case CanonicalError:
		return DecodeRefusalCanonical{Cause: e}, true
	}
	return nil, false
}

// Error is the path from the root (<root> when empty), a key in its preview's short form and an index as [i], joined
// by ".", then the reason's message.
func (f DecodeFailure) Error() string {
	var b strings.Builder
	if len(f.path) == 0 {
		b.WriteString("<root>")
	}
	for i, s := range f.path {
		if i > 0 {
			b.WriteByte('.')
		}
		switch s := s.(type) {
		case PathSegmentKey:
			b.WriteString(s.Key.Short())
		case PathSegmentIndex:
			b.WriteString("[" + strconv.FormatUint(s.Index, 10) + "]")
		}
	}
	b.WriteString(": ")
	b.WriteString(describe(f.reason))
	return b.String()
}

// describe is a decode reason's message: presentation only, rendered from the typed reason, never read back.
func describe(r DecodeReason) string {
	switch r := r.(type) {
	case DecodeReasonExpectedType:
		names := make([]string, 0, len(r.Expected))
		for _, k := range r.Expected {
			names = append(names, string(k))
		}
		return "expected " + strings.Join(names, " or ") + ", got " + string(r.Actual)
	case DecodeReasonIntegerRange:
		return integer(r.Negative, r.Bits) + " outside " + showBound(r.Lower) + ".." + showBound(r.Upper)
	case DecodeReasonByteLength:
		return "byte string of " + strconv.FormatUint(r.Actual, 10) + " bytes, expected " + showSize(r.Lower, r.Upper)
	case DecodeReasonTextLength:
		return "text of " + strconv.FormatUint(r.Actual, 10) + " UTF-8 bytes, expected " + showSize(r.Lower, r.Upper)
	case DecodeReasonArrayLength:
		return "array of " + strconv.FormatUint(r.Actual, 10) + " elements, expected " + showSize(r.Lower, r.Upper)
	case DecodeReasonMissingKey:
		return "missing required key " + quoted(r.Key)
	case DecodeReasonUnknownKeys:
		noun := "keys"
		if r.Count == 1 {
			noun = "key"
		}
		return strconv.FormatUint(r.Count, 10) + " unknown " + noun + ", the first " + r.First.String()
	case DecodeReasonIntegerLiteral:
		return "expected " + showEnd(r.Expected) + ", got " + integer(r.Negative, r.ActualBits)
	case DecodeReasonTextLiteral:
		return "expected " + quoted(r.Expected) + ", got " + r.Actual.String()
	case DecodeReasonPatternMismatch:
		return r.Actual.String() + " does not match " + string(r.Pattern)
	case DecodeReasonUnknownTextAlternative:
		return r.Actual.String() + " is not an alternative"
	case DecodeReasonNoMapAlternative:
		return "no alternative fits a map of " + strconv.FormatUint(r.Keys, 10) + " keys"
	case DecodeReasonUnknownEnumInteger:
		return integer(r.Negative, r.ActualBits) + " is not a " + r.EnumName.Short()
	case DecodeReasonInvalidPreview:
		return "not a preview: " + string(r.Refusal)
	case DecodeReasonOverWeight:
		return "the value weighs over " + strconv.FormatUint(r.Limit, 10)
	case DecodeReasonCanonical:
		if r.Cause == nil {
			return ""
		}
		return r.Cause.Error()
	case DecodeReasonMisuse:
		return describeMisuse(r.Misuse)
	}
	return ""
}

// describeMisuse is a codec misuse's message.
func describeMisuse(m CodecMisuse) string {
	switch m {
	case CodecMisuseSchemaFunctions:
		return "the schema's functions are not functions"
	case CodecMisuseSchemaIntegerBounds:
		return "the schema's integer bounds are not integers"
	case CodecMisuseSchemaSizeBounds:
		return "the schema's size bounds are not numbers"
	case CodecMisuseSchemaPattern:
		return "the schema's pattern is not one of the shared patterns"
	case CodecMisuseSchemaTextLiteral:
		return "the schema's literal is not a string"
	case CodecMisuseSchemaIntegerLiteral:
		return "the schema's literal is not a bigint"
	case CodecMisuseSchemaName:
		return "the schema's name is not a string"
	case CodecMisuseSchemaCases:
		return "the schema's enumeration cases are not [label, integer] pairs"
	case CodecMisuseSchemaFields:
		return "the schema's fields are not an object of record fields"
	case CodecMisuseSchemaNames:
		return "the schema's names are not arrays of strings"
	case CodecMisuseRevokedFunction:
		return "the schema's function is a revoked Proxy"
	case CodecMisuseNotAValue:
		return "expected a canonical value"
	case CodecMisuseWeightBudget:
		return "the weight budget is not an integer"
	case CodecMisuseNotAResult:
		return "a hand-made codec gave what is not a Result"
	case CodecMisuseNotACodec:
		return "the schema's codec is not a codec"
	case CodecMisuseCircularCodec:
		return "the codec refers to itself without reading a container"
	case CodecMisuseNoDecoder:
		return "a codec without a decoder"
	case CodecMisuseNoEncoder:
		return "a codec without an encoder"
	case CodecMisuseEncodedNotAValue:
		return "a hand-made codec's encoder gave what is not a canonical value"
	}
	return string(m)
}

// showBound is a range's end as a message shows it (showEnd), nothing when absent.
func showBound(o Optional[IntegerBound]) string {
	b, ok := o.Get()
	if !ok {
		return ""
	}
	return showEnd(b)
}

// showEnd is an integer bound as a message shows it: exact, or a wider one by its sign and bit length.
func showEnd(b IntegerBound) string {
	switch b := b.(type) {
	case IntegerBoundExact:
		return b.Value.String()
	case IntegerBoundWide:
		sign := ""
		if b.Negative {
			sign = "-"
		}
		return sign + "<" + strconv.FormatUint(b.Bits, 10) + "-bit integer>"
	}
	return ""
}

// showSize is a size bound as a message shows it: lo..hi (hi empty when unbounded), or one size when they are equal.
func showSize(lo uint32, hi Optional[uint32]) string {
	h, ok := hi.Get()
	low := strconv.FormatUint(uint64(lo), 10)
	switch {
	case !ok:
		return low + ".."
	case h == lo:
		return low
	}
	return low + ".." + strconv.FormatUint(uint64(h), 10)
}

// quoted is a schema text (a key, a literal) as a message quotes it: a Go string literal, then "…" when truncated.
func quoted(p Preview) string {
	if p.Truncated() {
		return strconv.Quote(p.Head()) + "…"
	}
	return strconv.Quote(p.Head())
}

// at places err, a decoder's refusal, under segment: a DecodeFailure gets the segment prepended. Any other error (none
// of this package's decoders give one) is returned as it is, never flattened to its text.
func at(err error, segment PathSegment) error {
	if f, ok := err.(DecodeFailure); ok {
		return f.under(segment)
	}
	return err
}

// atKey is at for the map key k, previewed (a canonical key by previewOfText, a caller's key by PreviewOf).
func atKey(err error, k Preview) error { return at(err, PathSegmentKey{Key: k}) }

// atIndex is at for the array element i.
func atIndex(err error, i int) error { return at(err, PathSegmentIndex{Index: uint64(i)}) }

// TooLarge is a value whose canonical encoding or commitment is longer than a limit, found without producing more
// than the limit (docs/specs/conformance.md section 4). It carries the limit as applied (a negative limit is 0, a
// limit past the ceiling is the ceiling), never a measured size. Go's types rule out encode-error's TypeMismatch, so
// this is the narrow form of codec-errors.cddl's encode-error, which EncodeError gives.
type TooLarge struct {
	Limit int
}

func (t TooLarge) Error() string { return "the encoding is over " + strconv.Itoa(t.Limit) + " bytes" }

// EncodeError is t as the wire holds it: encode-error's TooLarge.
func (t TooLarge) EncodeError() EncodeError {
	return EncodeErrorTooLarge{Limit: bound(t.Limit)}
}

// typeMismatch is a value outside its schema, or an argument outside its type, for reason.
func typeMismatch(reason SchemaReason) CanonicalError {
	return CanonicalErrorTypeMismatch{Reason: reason}
}

// MaxEncodedBytes is the longest encoding every SDK builds: 2^31 - 9 bytes (limits.cddl's canonical-max-encoded-bytes,
// the JVM's largest array). Encode is EncodeWithin at it, and the content hash and value commitments refuse past it as
// TooLarge, as every SDK does (docs/specs/conformance.md section 4).
const MaxEncodedBytes = CanonicalMaxEncodedBytes

// integer is a refused integer as a message names it: by its sign and its magnitude's bit length, never its digits.
func integer(negative bool, bits uint64) string {
	if negative {
		return "a negative integer of " + strconv.FormatUint(bits, 10) + " bits"
	}
	return "an integer of " + strconv.FormatUint(bits, 10) + " bits"
}
