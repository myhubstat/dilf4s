# dilf4s Bloom filter (v1)

Status: normative.
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.

A filter has `m` bits and `k` hash functions:

- `m` is a power of two in `64..2^24`;
- `k` is in `1..32`;
- the 2048-bit, 4-hash ledger filter is the default.

**Indices.** For an item `x`, let `d = taggedHash_H("dilf4s/bloom/v1", x)` (`canonical-encoding.md` §4), where `H`
is SHA-256: `bloom_v1.json`'s indices are its, the Rust, TypeScript and Go filters take no other hash, and the
reference's filter, generic over its hasher, conforms when it uses SHA-256. Then:

- `h1` = the first 8 bytes of `d`, big-endian unsigned;
- `h2` = the next 8 bytes, big-endian unsigned, with the lowest bit set;
- the indices are `(h1 + i·h2) mod m` for `i = 0..k-1`.

Bits are numbered MSB-first. Typed values are added as the canonical CBOR of their canonical value; one whose encoding
is past the encoding ceiling is `TooLarge`, before anything is hashed, the tag included: in a batch, before any of its
values is (`conformance.md` §4).

**Encoding.** The filter's canonical value is the following record. This is the normative schema
`shared/schemas/bloom.cddl`, reproduced verbatim. The decoder also requires `m` to be a power of two and
`len(b) = m / 8`:

```cddl
; dilf4s Bloom filter (docs/specs/bloom.md). "m" is the number of bits, a power of two (checked by the domain
; decoder); "k" the number of hash functions; "b" the m bits, MSB-first, as m / 8 bytes.
;# import limits as limits

bloom-filter = {
  "m": limits.bloom-min-bits .. limits.bloom-max-bits,
  "k": 1 .. limits.bloom-max-hashes,
  "b": bytes,
}
```

**Parameters.** Filter parameters are refused with `bloom-errors.cddl`'s `bloom-error`: a size that is not a power of
two in `64..2^24` as `InvalidBits` (the size given and the bounds), checked before the hash count, then a count outside
`1..32` as `InvalidHashes` (the count given and its maximum).

**Combining.** Two filters of the same `m` and `k` combine bitwise: the union ORs their bits (the filter of the union of
their items) and the intersection ANDs them: it accepts every item both filters hold and only what both accept, but
colliding bits can make it accept more than the filter built from the items both hold.
Filters of different parameters are refused as `Mismatch`, the left filter's bits and hashes first.

**Decoding.** A canonical value decodes as a filter only if each check passes, in this order:

1. it is a map of exactly the keys `m`, `k` and `b`, else `InvalidShape`;
2. `m` and `k` are integers within the signed 32-bit range and `b` is bytes, else `InvalidFields`;
3. `m` and `k` are valid parameters, else `InvalidBits` or `InvalidHashes`, as above;
4. `b` is `m / 8` bytes, else `ByteLength` (the bytes `m` needs, then the bytes given).

A filter that decodes encodes to the same canonical bytes again.

**Vectors.** `shared/vectors/bloom_v1.json` (schema `shared/schemas/bloom-vectors.cddl`), written by the reference's
`BloomVectorGen`, pins indices (each item's digest and its `k` indices), filters built from items and typed values
(their encoding, set bits and membership queries), unions and intersections with their `Mismatch` refusals, parameter
refusals, and decodings in the order above, each refusal recorded whole. Scala, Rust, TypeScript and Go implement the
filter independently and each checks every row.
