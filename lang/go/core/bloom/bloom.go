// Package bloom is the dilf4s Bloom filter (docs/specs/bloom.md): m bits, a power of two from 64 to 2^24, and k
// hashes, from 1 to 32. An item is hashed once, d = taggedHash_SHA-256("dilf4s/bloom/v1", item); its indices are
// (h1 + i*h2) mod m for i from 0 to k-1, h1 the first 8 bytes of d and h2 the next 8 with the lowest bit set, both
// big-endian. A typed value is hashed as its canonical encoding, streamed. Bits are numbered MSB-first, and a filter's
// canonical value is {"m": bits, "k": hashes, "b": the bits as m/8 bytes} (shared/schemas/bloom.cddl).
//
// Refusals are the generated bloomerrors.BloomError, and core's TooLarge for a value whose encoding is past
// core.MaxEncodedBytes. A Filter is immutable: adding gives a new filter. The zero Params and the zero Filter are no
// filter: they are refused wherever they are used, as InvalidBits of 0 bits.
package bloom

import (
	"encoding/binary"
	"math"
	"math/bits"
	"slices"

	"github.com/scasplte2/dilf4s/lang/go/core"
	"github.com/scasplte2/dilf4s/lang/go/core/generated/bloomerrors"
)

// Tag is the domain tag every item is hashed under.
const Tag = "dilf4s/bloom/v1"

// Params are a filter's size in bits and its number of hashes, both checked.
type Params struct {
	bits, hashes uint32
}

func invalidBits(actual int32) error {
	return bloomerrors.BloomErrorInvalidBits{Actual: actual, Minimum: core.BloomMinBits, Maximum: core.BloomMaxBits}
}

// NewParams is the parameters bits and hashes: InvalidBits for a size that is not a power of two from
// core.BloomMinBits to core.BloomMaxBits, then InvalidHashes for a count outside 1 to core.BloomMaxHashes.
func NewParams(bits, hashes int32) (Params, error) {
	if bits < core.BloomMinBits || bits > core.BloomMaxBits || bits&(bits-1) != 0 {
		return Params{}, invalidBits(bits)
	}
	if hashes < 1 || hashes > core.BloomMaxHashes {
		return Params{}, bloomerrors.BloomErrorInvalidHashes{Actual: hashes, Maximum: core.BloomMaxHashes}
	}
	return Params{bits: uint32(bits), hashes: uint32(hashes)}, nil
}

// Ledger is 2048 bits and 4 hashes: the ledger filter, the default.
func Ledger() Params { return Params{bits: 2048, hashes: 4} }

// Bits is the size in bits, m; 0 for the zero Params.
func (p Params) Bits() uint32 { return p.bits }

// Hashes is the number of hashes, k; 0 for the zero Params.
func (p Params) Hashes() uint32 { return p.hashes }

func (p Params) check() error {
	if p.bits == 0 {
		return invalidBits(0)
	}
	return nil
}

// Digest is taggedHash_SHA-256(Tag, item): the digest an item's indices come from.
func Digest(item []byte) ([]byte, error) {
	t, err := tagged()
	if err != nil {
		return nil, err
	}
	return t.Hash(item)
}

func tagged() (core.TaggedHash, error) {
	tag, err := core.NewDomainTag(Tag)
	if err != nil {
		return core.TaggedHash{}, err
	}
	return core.NewTaggedHash(core.SHA256, tag)
}

// Indices are item's k indices in a filter of p, for i from 0 to k-1 in order.
func (p Params) Indices(item []byte) ([]uint64, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	d, err := Digest(item)
	if err != nil {
		return nil, err
	}
	return p.indices(d), nil
}

// indices are those of the 32-byte digest d. m is a power of two, so (h1 + i*h2) mod m is the low bits of the running
// sum, which wrapping at 2^64 leaves as they are.
func (p Params) indices(d []byte) []uint64 {
	next, step, mask := binary.BigEndian.Uint64(d[0:8]), binary.BigEndian.Uint64(d[8:16])|1, uint64(p.bits-1)
	out := make([]uint64, p.hashes)
	for i := range out {
		out[i] = next & mask
		next += step
	}
	return out
}

// Filter is a Bloom filter over byte strings and canonical values: Contains never answers false for what was added,
// and answers true for what was not at roughly (1 - e^(-k n / m))^k after n additions.
type Filter struct {
	params Params
	bits   []byte
}

// Empty is the empty filter of p.
func Empty(p Params) (Filter, error) {
	if err := p.check(); err != nil {
		return Filter{}, err
	}
	return Filter{params: p, bits: make([]byte, p.bits/8)}, nil
}

// Params are the filter's parameters.
func (f Filter) Params() Params { return f.params }

// Bytes are a copy of the filter's bits, MSB-first, as m/8 bytes. The zero filter is refused.
func (f Filter) Bytes() ([]byte, error) {
	if err := f.params.check(); err != nil {
		return nil, err
	}
	return slices.Clone(f.bits), nil
}

// SetBits is the number of bits set. The zero filter is refused.
func (f Filter) SetBits() (int, error) {
	if err := f.params.check(); err != nil {
		return 0, err
	}
	n := 0
	for _, b := range f.bits {
		n += bits.OnesCount8(b)
	}
	return n, nil
}

// IsEmpty reports whether no bit is set. The zero filter is refused.
func (f Filter) IsEmpty() (bool, error) {
	n, err := f.SetBits()
	return n == 0, err
}

func (f Filter) set(d []byte) {
	for _, i := range f.params.indices(d) {
		f.bits[i>>3] |= 0x80 >> (i & 7)
	}
}

func (f Filter) has(d []byte) bool {
	for _, i := range f.params.indices(d) {
		if f.bits[i>>3]&(0x80>>(i&7)) == 0 {
			return false
		}
	}
	return true
}

// with is a copy of f with the digest of each of items set, by digest. Every digest is taken, and so every item's own
// refusal given, before the filter's bits are copied, and the first before room is made for the rest.
func (f Filter) with(n int, digest func(i int) ([]byte, error)) (Filter, error) {
	if err := f.params.check(); err != nil {
		return Filter{}, err
	}
	var digests [][]byte
	for i := range n {
		d, err := digest(i)
		if err != nil {
			return Filter{}, err
		}
		if digests == nil {
			digests = make([][]byte, 0, n)
		}
		digests = append(digests, d)
	}
	out := Filter{params: f.params, bits: slices.Clone(f.bits)}
	for _, d := range digests {
		out.set(d)
	}
	return out, nil
}

// Add is f with each of items added.
func (f Filter) Add(items ...[]byte) (Filter, error) {
	t, err := tagged()
	if err != nil {
		return Filter{}, err
	}
	return f.with(len(items), func(i int) ([]byte, error) { return t.Hash(items[i]) })
}

// AddValues is f with each of values added as a typed value, by its canonical encoding; one whose encoding is longer
// than core.MaxEncodedBytes is TooLarge, and nothing is added. Once the filter's parameters have passed, every value's
// cached weight is checked (no encoding is shorter than its value's weight), then every value's encoded length, before
// the tagged hash is built: nothing is hashed, not even the tag.
func (f Filter) AddValues(values ...core.Value) (Filter, error) {
	if err := f.params.check(); err != nil {
		return Filter{}, err
	}
	for _, v := range values {
		if v.Weight() > uint64(core.MaxEncodedBytes) {
			return Filter{}, core.TooLarge{Limit: core.MaxEncodedBytes}
		}
	}
	for _, v := range values {
		if err := fits(v); err != nil {
			return Filter{}, err
		}
	}
	t, err := tagged()
	if err != nil {
		return Filter{}, err
	}
	return f.with(len(values), func(i int) ([]byte, error) { return t.Content(values[i]) })
}

// fits is nil if v's encoding is at most core.MaxEncodedBytes long, else its TooLarge: from v's weight when that is
// over, else measured, without encoding v.
func fits(v core.Value) error {
	_, err := core.EncodedLengthWithin(v, core.MaxEncodedBytes)
	return err
}

// Contains reports whether f may hold item: false is definitely absent.
func (f Filter) Contains(item []byte) (bool, error) {
	if err := f.params.check(); err != nil {
		return false, err
	}
	d, err := Digest(item)
	if err != nil {
		return false, err
	}
	return f.has(d), nil
}

// ContainsValue reports whether f may hold a typed value: false is definitely absent. A value whose encoding is longer
// than core.MaxEncodedBytes is TooLarge, before the tagged hash is built: nothing is hashed, not even the tag.
func (f Filter) ContainsValue(v core.Value) (bool, error) {
	if err := f.params.check(); err != nil {
		return false, err
	}
	if err := fits(v); err != nil {
		return false, err
	}
	t, err := tagged()
	if err != nil {
		return false, err
	}
	d, err := t.Content(v)
	if err != nil {
		return false, err
	}
	return f.has(d), nil
}

// Union is the filter of both filters' items (bitwise OR), or Mismatch for filters of different parameters.
func (f Filter) Union(o Filter) (Filter, error) {
	return f.combine(o, func(a, b byte) byte { return a | b })
}

// Intersect is the bitwise AND, or Mismatch for filters of different parameters: it accepts every item both filters
// hold and only what both accept, but may accept more than the filter built from the items both hold.
func (f Filter) Intersect(o Filter) (Filter, error) {
	return f.combine(o, func(a, b byte) byte { return a & b })
}

func (f Filter) combine(o Filter, op func(a, b byte) byte) (Filter, error) {
	if err := f.params.check(); err != nil {
		return Filter{}, err
	}
	if err := o.params.check(); err != nil {
		return Filter{}, err
	}
	if f.params != o.params {
		return Filter{}, bloomerrors.BloomErrorMismatch{
			LeftBits: f.params.bits, LeftHashes: f.params.hashes, RightBits: o.params.bits, RightHashes: o.params.hashes,
		}
	}
	out := make([]byte, len(f.bits))
	for i := range out {
		out[i] = op(f.bits[i], o.bits[i])
	}
	return Filter{params: f.params, bits: out}, nil
}

// Encode is the filter's canonical value, {"m": bits, "k": hashes, "b": bytes}.
func (f Filter) Encode() (core.Value, error) {
	if err := f.params.check(); err != nil {
		return core.Value{}, err
	}
	return core.Map(
		core.Entry{Key: "m", Value: core.Uint64(uint64(f.params.bits))},
		core.Entry{Key: "k", Value: core.Uint64(uint64(f.params.hashes))},
		core.Entry{Key: "b", Value: core.Bytes(f.bits)},
	)
}

// int32Of is v as a 32-bit integer, if it is an integer within that range.
func int32Of(v core.Value) (int32, bool) {
	i, ok := v.AsInt()
	if !ok {
		return 0, false
	}
	n, ok := i.Int64()
	if !ok || n < math.MinInt32 || n > math.MaxInt32 {
		return 0, false
	}
	return int32(n), true
}

// Decode is a filter from its canonical value, refused in this order: InvalidShape for anything but a map of exactly
// m, k and b; InvalidFields for an m or k that is not an integer within 32 bits, or a b that is not bytes; the
// parameters' refusal (NewParams); then ByteLength for a b that is not m/8 bytes.
func Decode(v core.Value) (Filter, error) {
	// the kind and the entry count are O(1), so a map of any other size is refused before a key is looked up
	if v.Kind() != core.KindMap || v.Len() != 3 {
		return Filter{}, bloomerrors.BloomErrorInvalidShape{}
	}
	mv, hasM := v.Get("m")
	kv, hasK := v.Get("k")
	bv, hasB := v.Get("b")
	if !hasM || !hasK || !hasB {
		return Filter{}, bloomerrors.BloomErrorInvalidShape{}
	}
	m, mOk := int32Of(mv)
	k, kOk := int32Of(kv)
	// b's kind and length are read in O(1); its bytes are copied only once m, k and the length have passed
	if !mOk || !kOk || bv.Kind() != core.KindBytes {
		return Filter{}, bloomerrors.BloomErrorInvalidFields{}
	}
	p, err := NewParams(m, k)
	if err != nil {
		return Filter{}, err
	}
	if n := uint64(bv.Len()); n != uint64(p.bits/8) {
		return Filter{}, bloomerrors.BloomErrorByteLength{Expected: p.bits / 8, Actual: n}
	}
	b, _ := bv.AsBytes()
	return Filter{params: p, bits: b}, nil
}
