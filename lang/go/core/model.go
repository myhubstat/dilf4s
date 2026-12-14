package core

// The entry points of the generated models through CBOR and JSON. Each takes a codec (Codec) and refuses its misuse
// first, before it reads its input or checks a limit.

// FromCBOR is the typed value of canonical CBOR: c's misuse, then the CanonicalError of Decode, or c's DecodeFailure.
func FromCBOR[T any](b []byte, c Codec[T]) (T, error) {
	var zero T
	if err := misusedDecoding(c); err != nil {
		return zero, err
	}
	v, err := Decode(b)
	if err != nil {
		return zero, err
	}
	return c.Decode(v)
}

// FromJSON is the typed value of JSON text (canonical-encoding.md section 3): c's misuse, then the CanonicalError of
// ParseJSON, or c's DecodeFailure.
func FromJSON[T any](text string, c Codec[T]) (T, error) {
	var zero T
	if err := misusedDecoding(c); err != nil {
		return zero, err
	}
	v, err := ParseJSON(text)
	if err != nil {
		return zero, err
	}
	return c.Decode(v)
}

// ToCBOR is the canonical CBOR of x, encoded by c from the zero Encoding (DefaultEncodingWeight): c's misuse first,
// then Encode of its value.
func ToCBOR[T any](x T, c Codec[T]) ([]byte, error) {
	if err := misusedEncoding(c); err != nil {
		return nil, err
	}
	v, err := c.Encode(x, Encoding{})
	if err != nil {
		return nil, err
	}
	return Encode(v)
}

// ToCBORWithin is the canonical CBOR of x, encoded by c, if it is at most maxBytes long (EncodeWithin's bounds): c's
// misuse first, then the model encoded within a weight budget of the limit, as no encoding is shorter than its value's
// weight, so a model that shares its parts is refused as TooLarge before more than the limit is built. The budget is
// charged what the value weighs, so whether x fits depends on its value alone. The null members its maps drop are
// charged apart (Encoding): past their allowance, x is refused as TooLarge with the allowance as its limit.
func ToCBORWithin[T any](x T, c Codec[T], maxBytes int) ([]byte, error) {
	if err := misusedEncoding(c); err != nil {
		return nil, err
	}
	limit := byteLimit(maxBytes, MaxEncodedBytes)
	if limit == 0 {
		return nil, TooLarge{Limit: 0}
	}
	// a value past the budget is refused with the limit, the budget as applied
	v, err := c.Encode(x, EncodingWithin(uint64(limit)))
	if err != nil {
		return nil, err
	}
	return EncodeWithin(v, limit)
}
