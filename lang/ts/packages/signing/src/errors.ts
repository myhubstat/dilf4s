/**
 * Typed errors, generated from `shared/schemas/crypto-errors.cddl` (`models.cryptoErrors`): each family is a union on
 * `kind`, its kinds the Scala reference's cases, which the conformance vectors use. A kind added to the schema is a
 * member here.
 */
import { err, type Err, type models, type Thrown } from "@kd5ujc/dilf4s-core";

/**
 * A key or signature its scheme does not accept: what the bytes were read as (`subject`) and the first rule they break
 * (`reason`), or a key's reason. `BackendFailure` is a library's own failure: in this package only noble's BIP-340
 * signer refusing a signature it made (`s = 0`), and noble's ECDSA signer giving up its RFC 6979 nonce search (past its
 * retry limit), which no input is known to reach.
 */
export type CryptoError = models.cryptoErrors.CryptoError;

/**
 * A `BackendFailure` this package gives, with the library's own failure kept beside it as it was thrown, under the
 * foreign call's closed tag (TypeScript only: `cause` is not on the wire, and the family's codec writes only `kind` and
 * `operation`). Core's `thrownCause` gives the same cause. `confirmation`, when present, is what the zero-nonce
 * confirmation threw in its turn (BIP-340's nonce, computed again to tell the two failures apart), kept as well.
 */
export type BackendFailure = Extract<CryptoError, { readonly kind: "BackendFailure" }> & {
  readonly cause: Thrown<"secp256k1SignSchnorr">;
  readonly confirmation?: Thrown<"secp256k1Bip340Nonce">;
};

/**
 * A Schnorr signer's own failure once its arguments passed, with what noble's signer threw kept beside it as `cause`
 * (TypeScript only, as {@link BackendFailure}'s): BIP-340's zero nonce when `k'` is confirmed zero, else the signer's
 * `BackendFailure`.
 */
export type SignerFailure =
  | { readonly kind: "InvalidKey"; readonly reason: { readonly kind: "ZeroNonce" }; readonly cause: Thrown<"secp256k1SignSchnorr"> }
  | BackendFailure;

/**
 * An ECDSA signer's own failure once its arguments passed: noble's RFC 6979 nonce search giving up past its retry limit
 * (no input is known to reach it), the wire's `BackendFailure` of `ecdsaSign`, with what noble threw kept as `cause`
 * (TypeScript only, as {@link BackendFailure}'s) and beside it for core's `thrownCause`.
 */
export type EcdsaSignerFailure = Extract<CryptoError, { readonly kind: "BackendFailure" }> & {
  readonly operation: "ecdsaSign";
  readonly cause: Thrown<"secp256k1EcdsaSign" | "p256EcdsaSign">;
};

/**
 * An Ed25519 or ristretto255 signer's refusal of a nonce of zero (Ed25519's `r = SHA-512(prefix || M) mod L`,
 * ristretto255's `k = Hn(randomness || sk || M)`, which no input is known to reach): the signature it would make, the
 * identity as `R` and the challenge times the secret scalar as `S`, gives that scalar away to anyone, so none is made. The wire's `InvalidKey` of reason `ZeroNonce`, as BIP-340's; nothing was thrown, so it keeps no cause.
 */
export type ZeroNonce = Extract<CryptoError, { readonly kind: "InvalidKey" }> & { readonly reason: { readonly kind: "ZeroNonce" } };

/** The {@link ZeroNonce} refusal, one frozen value for every signer that makes it. */
export const ZERO_NONCE: Err<ZeroNonce> = Object.freeze(err(Object.freeze({ kind: "InvalidKey" as const, reason: Object.freeze({ kind: "ZeroNonce" as const }) })));

/** A `CryptoError` of kind `InvalidEncoding`. */
export type InvalidEncoding = Extract<CryptoError, { readonly kind: "InvalidEncoding" }>;

/** What refused bytes were read as: a scheme's key or signature, or another input of a scheme's operation. */
export type CryptoSubject = models.cryptoErrors.CryptoSubject;

/** Why bytes are not their subject (`InvalidEncoding`). */
export type CryptoEncodingReason = models.cryptoErrors.CryptoEncodingReason;

/** Why a key of the right length is not a key (`InvalidKey`). */
export type CryptoKeyReason = models.cryptoErrors.CryptoKeyReason;

/** A signature scheme, as an error names it. */
export type SigningScheme = models.cryptoErrors.SigningScheme;

/** Why ecrecover refused its input (`Recovery`). */
export type EcrecoverError = models.cryptoErrors.EcrecoverError;

/** A key-derivation failure. */
export type KeyError = models.cryptoErrors.KeyError;

/** Why a BIP-39 phrase is refused. */
export type MnemonicReason = models.cryptoErrors.MnemonicReason;

/** Why a caller's BIP-39 word list is refused. */
export type WordListReason = models.cryptoErrors.WordListReason;

/** Why a passphrase is refused. */
export type PassphraseReason = models.cryptoErrors.PassphraseReason;

/** Why an HD derivation is refused. */
export type DerivationReason = models.cryptoErrors.DerivationReason;

/** Why a derivation path is refused: the first rule it breaks, its segments checked in order (`signing.md` 3). */
export type PathRefusal = models.cryptoErrors.PathRefusal;

/** A derivation path `parsePath` refuses: the rule, and the segment (and its digits) where the rule names them. */
export type InvalidPath = Extract<KeyError, { readonly kind: "InvalidPath" }>;

/**
 * A VRF failure. `Malformed` is a wrong length; `ZeroNonce` is a prover's nonce of zero, which no input is known to
 * reach; every other kind is a rejection (the JLVM's `{valid: false}`).
 */
export type VrfError = models.cryptoErrors.VrfError;

/** A KES failure. */
export type KesError = models.cryptoErrors.KesError;

/** Malformed sigma input (`sigma.md` section 6); a well-formed proof that fails is `false`, never one of these. */
export type SigmaError = models.cryptoErrors.SigmaError;

/**
 * Why the sigma prover refused (`sigma.md` section 7): a proposition that does not decode (`InvalidProposition`,
 * holding the decoder's `SigmaError`) or secrets that do not satisfy it (`UnsatisfiedProposition`). The schema's
 * other kinds are checks of the prover's own state, which no input reaches.
 */
export type SigmaProverError = models.cryptoErrors.SigmaProverError;

export const invalidEncoding = (subject: CryptoSubject, reason: CryptoEncodingReason): InvalidEncoding => ({ kind: "InvalidEncoding", subject, reason });
export const invalidKey = (reason: CryptoKeyReason): CryptoError => ({ kind: "InvalidKey", reason });
export const lengthError = (subject: CryptoSubject, expected: number, actual: number): InvalidEncoding =>
  invalidEncoding(subject, { kind: "Width", expected: BigInt(expected), actual: BigInt(actual) });

/** A scheme's signing key, verifying key or signature, as a refusal's subject. */
export const signingKeySubject = (scheme: SigningScheme): CryptoSubject => ({ kind: "SigningKey", scheme });
export const verifyingKeySubject = (scheme: SigningScheme): CryptoSubject => ({ kind: "VerifyingKey", scheme });
export const signatureSubject = (scheme: SigningScheme): CryptoSubject => ({ kind: "Signature", scheme });
