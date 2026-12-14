package core

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxPreviewCodePoints is the most code points a Preview keeps.
const MaxPreviewCodePoints = 32

// Preview is caller text as an error may hold it (docs/specs/conformance.md section 8): its first
// MaxPreviewCodePoints code points, each ill-formed sequence (an unpaired surrogate's included) replaced by U+FFFD, and
// its whole length in UTF-8 bytes, each ill-formed sequence counting 3, as its replacement does (the spec's rule for an
// unpaired surrogate). Its fields are unexported and PreviewOf truncates, so an error holding a preview holds at most
// that much of what the caller sent, however long the text was. The zero Preview is the preview of "".
type Preview struct {
	head   string
	length uint64
}

// PreviewOf is the preview of text: O(MaxPreviewCodePoints) to copy its head, and its length read when text is
// well-formed UTF-8, else measured in one pass that allocates nothing. Its head is a fresh copy, never a view of text.
func PreviewOf(text string) Preview { return previewOfWTF8(text) }

// previewOfText is the preview of s, which is well-formed UTF-8 because this package validated it (a canonical value's
// text or map key) or wrote it (an index, "kind"): its first MaxPreviewCodePoints code points and its byte length,
// reading no further than the head. A string a caller passes (a literal, a key, a name) goes through PreviewOf, which
// measures any ill-formed sequence, so no refusal holds an ill-formed head.
func previewOfText(s string) Preview {
	cut, n := len(s), 0
	for i := range s {
		if n == MaxPreviewCodePoints {
			cut = i
			break
		}
		n++
	}
	return Preview{head: strings.Clone(s[:cut]), length: uint64(len(s))}
}

// previewOfWTF8 is the preview of generalised UTF-8 (WTF-8), where an unpaired surrogate is its 3-byte form: the JSON
// parser's member names before they are checked. Any other ill-formed sequence also previews as U+FFFD: each
// sequence is as wide as its lead byte says (2 for 0xc0..0xdf, 3 for 0xe0..0xef, 4 for 0xf0..0xf7, else 1), as the
// Rust SDK reads it, and is U+FFFD unless it is one well-formed code point. The length counts each sequence as its
// head does: its own bytes when well-formed, 3 (U+FFFD's) when not, so a preview of fewer code points than the limit
// has exactly its head's length, as one PreviewOf builds from well-formed text does.
func previewOfWTF8(text string) Preview {
	var head strings.Builder
	at := 0
	for range MaxPreviewCodePoints {
		if at >= len(text) {
			break
		}
		r, end, _ := sequenceAt(text, at)
		at = end
		head.WriteRune(r)
	}
	length := uint64(len(text))
	if !utf8.ValidString(text) {
		length = 0
		for i := 0; i < len(text); {
			_, end, width := sequenceAt(text, i)
			length += width
			i = end
		}
	}
	return Preview{head: head.String(), length: length}
}

// sequenceAt is the sequence of text at at, as a preview reads it: the code point it previews as (U+FFFD unless it is
// one well-formed code point), where the next sequence starts, and the UTF-8 length it counts (its own, or U+FFFD's).
func sequenceAt(text string, at int) (rune, int, uint64) {
	width := 1
	switch lead := text[at]; {
	case lead >= 0xc0 && lead <= 0xdf:
		width = 2
	case lead >= 0xe0 && lead <= 0xef:
		width = 3
	case lead >= 0xf0 && lead <= 0xf7:
		width = 4
	}
	end := min(at+width, len(text))
	unit := text[at:end]
	r, size := utf8.DecodeRuneInString(unit)
	if r == utf8.RuneError || size != len(unit) {
		return utf8.RuneError, end, uint64(utf8.RuneLen(utf8.RuneError))
	}
	return r, end, uint64(size)
}

// MaxDecodedPreviewLength is the longest text a decoded Preview may describe: 2^53 - 1 UTF-8 bytes, which every SDK
// holds exactly (docs/specs/conformance.md section 8).
const MaxDecodedPreviewLength = 1<<53 - 1

// previewDecoded is the Preview a codec decodes from its normative fields, exactly when PreviewOf could have produced
// it from some text, else the refusal, in this order: a head of more than MaxPreviewCodePoints code points (counted
// only that far); a length below the head's UTF-8 length; a head of fewer code points whose length says the text was
// longer. A decoded head is well-formed UTF-8, so it holds no ill-formed sequence of its own. The head is copied.
func previewDecoded(head string, length uint64) (Preview, error) {
	points := 0
	for range head {
		if points > MaxPreviewCodePoints {
			break
		}
		points++
	}
	bytes := uint64(len(head))
	switch {
	case points > MaxPreviewCodePoints:
		return Preview{}, Failure(DecodeReasonInvalidPreview{Refusal: PreviewRefusalHeadTooLong})
	case length < bytes:
		return Preview{}, Failure(DecodeReasonInvalidPreview{Refusal: PreviewRefusalLengthBelowHead})
	case points < MaxPreviewCodePoints && length > bytes:
		return Preview{}, Failure(DecodeReasonInvalidPreview{Refusal: PreviewRefusalHeadNotFull})
	}
	return Preview{head: strings.Clone(head), length: length}, nil
}

// EncodePreview is p's normative fields, {"head": text, "length": uint} (docs/specs/conformance.md section 8): the
// codec of an error's preview field. A length past MaxDecodedPreviewLength, which no decoder accepts, is a TypeMismatch.
func EncodePreview(p Preview, at Encoding) (Value, error) {
	inner, err := at.Nested()
	if err != nil {
		return Value{}, err
	}
	head, err := EncodeText(p.head, inner)
	if err != nil {
		return Value{}, err
	}
	length, err := (Uint64In{Lo: 0, Hi: MaxDecodedPreviewLength}).Encode(p.length, inner)
	if err != nil {
		return Value{}, err
	}
	return inner.Record(Req("head", head), Req("length", length))
}

// DecodePreview is the Preview whose normative fields v holds, decoded only as PreviewOf could have built it: the
// record's shape first (its keys, a text head, a length within MaxDecodedPreviewLength), then the preview's own checks
// (DecodeReasonInvalidPreview).
func DecodePreview(v Value) (Preview, error) {
	f, err := RecordFields(v, "head", "length")
	if err != nil {
		return Preview{}, err
	}
	head, err := Required(f, "head", TextCodec{})
	if err != nil {
		return Preview{}, err
	}
	length, err := Required(f, "length", Uint64In{Lo: 0, Hi: MaxDecodedPreviewLength})
	if err != nil {
		return Preview{}, err
	}
	return previewDecoded(head, length)
}

// Head is the first MaxPreviewCodePoints code points.
func (p Preview) Head() string { return p.head }

// Length is the whole text's length in UTF-8 bytes.
func (p Preview) Length() uint64 { return p.length }

// Truncated reports whether the text was longer than Head.
func (p Preview) Truncated() bool { return uint64(len(p.head)) < p.length }

// String is the head quoted, "…" when truncated, and the length: "abc" (UTF-8 length 3).
func (p Preview) String() string {
	var b strings.Builder
	b.WriteByte('"')
	escapeHead(&b, p.head)
	b.WriteByte('"')
	if p.Truncated() {
		b.WriteString("…")
	}
	b.WriteString(" (UTF-8 length ")
	b.WriteString(strconv.FormatUint(p.length, 10))
	b.WriteByte(')')
	return b.String()
}

// Short is the head with JSON's escapes, then "…" when truncated: a path segment's form.
func (p Preview) Short() string {
	var b strings.Builder
	escapeHead(&b, p.head)
	if p.Truncated() {
		b.WriteString("…")
	}
	return b.String()
}

func escapeHead(b *strings.Builder, head string) {
	const digits = "0123456789abcdef"
	for _, r := range head {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < ' ' || r == 0x7f:
			b.WriteString(`\u00`)
			b.WriteByte(digits[r>>4])
			b.WriteByte(digits[r&0xf])
		default:
			b.WriteRune(r)
		}
	}
}
