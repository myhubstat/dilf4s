# dilf4s zero-knowledge verification (v1)

Status: normative. Conformance vectors: `shared/vectors/zk_v3.json` (sections 1 and 2: the BN254 operations on
exact-width bytes, and SP1 Groth16 with tamperings, each with its outcome) and `shared/vectors/poseidon_v1.json`
(Poseidon in `core.hash`, the tree in `accumulators.poseidon`). Reference vectors are in `docs/test-vectors/zk/`:
go-ethereum's EIP-196/197 precompile vectors, and two real SP1 v6.1.0 proofs.
Refusals (their kinds, normative fields and the work allowed before them) follow `conformance.md`.

Everything here is **verification only**. The arithmetic is variable time, over public data: proofs, public
inputs, verifying keys and Merkle data. Never hash or multiply secrets with these functions.

## 1. BN254 (alt_bn128)

BN254 is byte-compatible with the EVM precompiles (EIP-196/197).

- **Field elements.** 32-byte big-endian, and must be below `p`. A value `≥ p` is *malformed*, never reduced.
- **G1.** `x ‖ y`, 64 bytes. `(0, 0)` is infinity; any other point must be on `y² = x³ + 3`.
- **G2.** `x.imag ‖ x.real ‖ y.imag ‖ y.real`, 128 bytes, in EIP-197 order. All zeros is infinity. Any other point
  must be on the twist `y² = x³ + 3/(9+i)` **and** in the order-`r` subgroup (`r·Q = O`).
- **Pairing.** The optimal ate pairing; a product of pairings is checked with one final exponentiation.

**Order.** An operation with several faults is refused for the first met: every argument's width first (addition's
two points, multiplication's point then scalar, each pair's G1 then G2 point in order), then each point in the same
order, whole: its coordinates below `p`, then on its curve, then for G2 in the subgroup. So a point off the curve
beside an argument of the wrong width is refused for the width. `zk_v3.json` pins one such row per operation.

## 2. Groth16

A verifying key is `(α ∈ G1, β, γ, δ ∈ G2, IC ∈ G1^(n+1))`.

- **Proof encoding.** 256 bytes: `A (G1) ‖ B (G2) ‖ C (G1)` in the encodings above. `A`, `B` and `C` must not be the
  identity.
- **Public inputs.** Each `xᵢ` must satisfy `0 ≤ xᵢ < r`.
- **Check.** Let `L = IC₀ + Σ xᵢ·ICᵢ₊₁`. Accept if and only if `e(−A, B)·e(α, β)·e(L, γ)·e(C, δ) = 1`.

| Error | Meaning |
|---|---|
| Malformed | Wrong lengths, a non-canonical field element, or the wrong number of inputs. |
| Invalid proof | A point off the curve, outside the subgroup, or the identity; or an input outside `[0, r)`. |
| Pairing check failed | The pairing equation does not hold. |

**Order.** A proof with several faults is refused for the first met, in this order:

1. the proof's width;
2. an identity among `A`, `B` and `C`, in that order;
3. `A`'s coordinates canonical;
4. the number of inputs; then, where a binding reads the inputs as bytes, every input's width (32 bytes), in order;
   then an input outside `[0, r)`, the first by its position;
5. the points `A`, `B` and `C`, in that order, each whole: its coordinates canonical (malformed), then on its curve,
   then for `B` in the subgroup (invalid proof).

So an `A` off the curve is an invalid proof even when a coordinate of `B` is `≥ p`, and a `B` off the twist even when
a coordinate of `C` is. `zk_v3.json` pins those two pairs, a pair across each boundary from step 2 to step 5 (an
identity before `A`'s coordinates, `A`'s coordinates before the inputs, an input outside `[0, r)` or the inputs'
number before a point's malformed coordinate), and the inputs' number before an input's range. Every width (the
proof's, each input's, SP1's program key's and framed proof's, each BN254 argument's) is measured before its bytes are
copied or read, so a refusal of a width costs nothing in proportion to the argument.

Each refusal carries its typed reason (`crypto-errors.cddl`), and `zk_v3.json` pins each whole: a BN254 refusal names
the encoding and its width, the coordinate not below `p` (`g1X` to `g2YReal`), or the group of a point off its curve,
or the subgroup; a Groth16 refusal names the input and its width, `A`'s coordinate (step 3), the inputs' count, the
first input outside `[0, r)` by its position, the identity among `A`, `B` and `C`, or the BN254 refusal met decoding a
point (step 5), and SP1's framing as `selector`, `exitCode` or `vkRoot`.

A verifying key a caller builds is checked before any proof or input is read, cheapest first: each point's width, in
field order (64 bytes for `α`, 128 for `β`, `γ` and `δ`, then 64 for each `IC` point; `Width` names the first that
differs, an `IC` point by its position); then that `IC` is not empty (`EmptyIc`); then the points in the order `α`,
`β`, `γ`, `δ`, `IC₀`, `IC₁`, …, each decoded whole (§1) and then refused if it is the identity (`KeyIdentity`, an IC
point by its position). The reference builds its keys from typed points, which hold neither a wrong width nor the
identity, so a key point's `Width` and `KeyIdentity` are the other SDKs' alone. `zk_v3.json`'s `groth16` rows, which
SP1's framing cannot reach, pin that order (a width before an empty `IC` and before an identity, the first width in
field order, an empty `IC` before an identity, and the first identity by position) and the inputs' number beside the
steps around it.

**SP1's order.** `programVKey`'s width, then `proofBytes`'; then the framing, the selector, the exit code, then the VK
root (`Rejected`, naming it); then the Groth16 order above, for the inputs the framing gives. So a wrong selector beside
a non-zero exit code is refused for the selector, and a wrong VK root beside a fault of the proof for the root.
`zk_v3.json`'s `sp1Groth16` rows pin each neighbouring pair.

### SP1 (`SP1VerifierGroth16.sol`, circuit v6.1.0)

- **`proofBytes`.** `selector (4) ‖ exitCode ‖ vkRoot ‖ nonce ‖ proof (8 words)`, with selector `4388a21c`.
- **Required values.** `exitCode = 0` and `vkRoot = 0x002f850e…5352`.
- **Public inputs.** `[programVKey, sha256(publicValues) & (2^253 − 1), exitCode, vkRoot, nonce]`.
- **Verifying key.** The verifying key of the Solidity contract. Its negated `β`, `γ` and `δ` are negated back.
- **A proved JLVM call** is such a proof of the guest `dilf4s-zk-jlvm-call`, whose public values are a call's statement:
  `zk-jlvm.md`.

## 3. Poseidon

Poseidon is byte-compatible with circomlib and circomlibjs over the BN254 scalar field `r`.

- **Parameters.** S-box `x⁵`, 8 full rounds, and partial rounds 56/57/56/60 for widths `t` = 2/3/4/5.
- **Rounds.** Each round adds its `t` round constants, applies the S-box to every element (full rounds) or to element 0
  only (partial rounds), and multiplies by the MDS matrix, `newᵢ = Σⱼ Mᵢⱼ·sⱼ`. The first 4 and last 4 rounds are full.
- **Hashing.** `hash(x₁..xₙ)` for `1 ≤ n ≤ 4` canonical inputs uses width `t = n + 1` with state `[0, x₁, …, xₙ]`, and
  returns `state[0]`.

### Constants

The constants are generated as the Poseidon paper specifies (Grassi et al., eprint 2019/458, Appendix F; the authors'
`generate_parameters_grain.sage`), from a Grain LFSR:

- **Seed.** 80 bits, each field most significant bit first:
  - field type 1 (prime), 2 bits;
  - S-box 0 (`x^α`), 4 bits;
  - field size 254, 12 bits;
  - `t`, 12 bits;
  - full rounds 8, 10 bits;
  - partial rounds, 10 bits;
  - then 30 ones.
- **Steps.** Each step appends `b₆₂ ⊕ b₅₁ ⊕ b₃₈ ⊕ b₂₃ ⊕ b₁₃ ⊕ b₀` and drops `b₀`. The first 160 steps are discarded.
- **Output.** Bits are drawn in pairs: the second is output if the first is 1, and both are discarded otherwise. A
  draw is 254 output bits, most significant first.
- **Round constants.** `(8 + RP)·t` draws in round order. A draw `≥ r` is discarded and drawn again.
- **MDS matrix.** The next `2t` draws, reduced mod `r` (not redrawn), are `x₀..x_{t−1}, y₀..y_{t−1}`. Then
  `Mᵢⱼ = 1/(xᵢ + yⱼ)`.
  - The reference script redraws if the points repeat or some `xᵢ + yⱼ = 0`. It also redraws until the matrix passes
    its invariant-subspace checks (Algorithms 1–3).
  - For every width here the first draw is usable, and it is the matrix circomlib uses. An implementation must fail
    rather than redraw.
  - dilf4s does not reimplement Algorithms 1–3. Their verdict cannot change the matrices, which compatibility fixes.

The constants equal circomlibjs's (`poseidon_constants.js` and `poseidon_constants_opt.js` at commit `48b3ab37`) for
every width, table for table. In the code:
- `PoseidonDerivation` (core tests) derives them.
- `PoseidonConstantsGen` writes the checked-in tables.
- `PoseidonCircomlibCheck` compares a circomlibjs checkout with the derivation:
  `tools/sbt "core/Test/runMain xyz.kd5ujc.core.hash.PoseidonCircomlibCheck <circomlibjs>/src"`.
  circomlibjs is GPL-3.0, so its files are not in this repository. `PoseidonSuite` pins a digest of each width's
  tables as the check prints them.

### Evaluation (informative)

The implementation evaluates the equivalent optimised form (the paper's Appendix B, laid out as circomlibjs's
`poseidon_opt`):
- round constants are moved through the linear layers, leaving one scalar per partial round;
- each partial round's matrix is factored into a sparse one, of `2t − 1` multiplications, and the factors left over are
  folded into one matrix before the first partial round.

The optimised tables are derived from the constants above, and tests check the two forms agree.

## 4. Poseidon Merkle tree

The tree is sparse, with fixed depth `d` and positions in `[0, 2^d)`. It is compatible with metakit and the SP1
shielded-transfer circuit.

- **Leaves.** Canonical field elements; 0 means empty.
- **Nodes.** `node = Poseidon(left, right)`.
- **Empty subtrees.** `zero₀ = 0` and `zeroᵢ₊₁ = Poseidon(zeroᵢ, zeroᵢ)`.
- **Proof.** `(position, siblings)`, with siblings **root-first**. Verification folds from the leaf upward: at level
  `i`, bit `i` of the position chooses whether the path node is the right child.
- **Absence.** An absence proof is an inclusion proof of 0.
- **Verification depth.** A verifier takes the tree's depth `d` as an argument of its own, from configuration or an
  authenticated source, never from the proof. A proof's number of siblings is the prover's choice, and a leaf and an
  inner node share one value domain: a path one level short folds an inner node to the root, and the empty path folds
  the root to itself. So verification checks, in order:
  1. `d` is in `1..PoseidonMaxDepth` (256), or the refusal is `Depth`;
  2. the proof has exactly `d` siblings, or the refusal is `DepthMismatch`, naming `d` (`expected`) and the number of
     siblings (`actual`);
  3. the fold from the leaf equals the root: `true` or `false`.

  Inclusion and absence verification both take `d`. Folding a proof to a root (`computeRoot`) does not authenticate its
  depth and takes none. The hash profile is unchanged: a leaf is placed in the tree as given, so existing roots, proofs
  and the SP1 shielded-transfer circuit's depth-8 paths keep their meaning.
- **Building.** A tree is built from `(position, leaf)` entries in order, each as an insertion: a later entry for a
  position replaces an earlier one, and a later 0 empties it. Every position is checked against `2^d` first, before
  anything is hashed (the empty subtrees included). Positions are the caller's choice and some runtimes hash large
  integers by their low bits only, so implementations order positions and never hash them: building from `n` entries
  costs O(n log n) comparisons and O(n · d) compressions. `shared/vectors/poseidon_v1.json` pins it (`builds`).

### Proof encoding

The proof's wire form is the canonical value below: the normative schema `shared/schemas/poseidon.cddl`, reproduced
verbatim and checked by a test. Field elements are integers in `[0, r)`. Decoders also require `position < 2^depth`,
where depth is the number of siblings; in the Scala API that invariant, and the field range, are carried by the types
(`Fr`, `PoseidonMerkleProof`). A proof value heavier than `MaxProofWeight` (2^24) is `Encoding`, refused before it is
decoded (`conformance.md` §5).

```cddl
; dilf4s Poseidon Merkle tree proofs, v1 (docs/specs/zk.md section 4). Normative for shape.
; Siblings are root-first BN254 scalar-field elements. The tree depth is the number of siblings; the domain decoder
; additionally requires position < 2^depth.

poseidon-merkle-proof = {
  "position": tree-position,
  "siblings": [0*256 field-element],
}

tree-position = 0..115792089237316195423570985008687907853269984665640564039457584007913129639935

field-element = 0..21888242871839275222246405745257275088548364400416034343698204186575808495616
```
