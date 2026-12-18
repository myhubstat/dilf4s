//! BIP-39 (`signing.md` section 2.1): entropy to mnemonic, mnemonic to entropy, and mnemonic to seed.
//!
//! The English list is embedded; other languages are supplied as a validated [`WordList`].

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use unicode_normalization::UnicodeNormalization as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use dilf4s_core::Preview;

use crate::error::{KeyError, MnemonicReason, PassphraseReason, RngError, WordListReason};
use crate::keys::unicode15::assigned_text;
use crate::secret::{Secret, SecretBytes};
use crate::util::{sha256, size};

// NFKD as of Unicode 15.0 at least: for a code point 15.0 assigns, the only kind BIP-39 accepts, every later version
// normalises alike (signing.md section 2.1)
const _: () = assert!(unicode_normalization::UNICODE_VERSION.0 >= 15, "unicode-normalization predates Unicode 15.0");

const ENGLISH: &str = include_str!("bip39-english.txt");

/// The entropy lengths BIP-39 allows, in bytes.
pub const ENTROPY_LENGTHS: [usize; 5] = [16, 20, 24, 28, 32];
/// The word counts BIP-39 allows.
pub const WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];

fn nfkd(s: &str) -> String {
    s.nfkd().collect()
}

/// `prefix` then the NFKD form of secret text, in storage of its final size wiped when it drops: measured first, so
/// no smaller copy is freed unwiped as it grows.
fn secret_nfkd(prefix: &str, s: &str) -> Zeroizing<String> {
    let length = s.nfkd().map(char::len_utf8).fold(prefix.len(), usize::saturating_add);
    let mut out = Zeroizing::new(String::with_capacity(length));
    out.push_str(prefix);
    for c in s.nfkd() {
        out.push(c);
    }
    out
}

/// `words` joined by `separator`, in storage of its final size wiped when it drops.
fn secret_join(words: &[String], separator: char) -> Zeroizing<String> {
    let separators = separator.len_utf8().saturating_mul(words.len().saturating_sub(1));
    let length = words.iter().map(String::len).fold(separators, usize::saturating_add);
    let mut out = Zeroizing::new(String::with_capacity(length));
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            out.push(separator);
        }
        out.push_str(w);
    }
    out
}

/// A validated BIP-39 word list: exactly 2048 distinct words (NFKD-normalised), and the separator its phrases use.
#[derive(Clone, PartialEq, Eq)]
pub struct WordList {
    words: Vec<String>,
    index: BTreeMap<String, u16>,
    separator: char,
}

impl fmt::Debug for WordList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WordList({} words, separator {:?})", self.words.len(), self.separator)
    }
}

impl WordList {
    /// A list from its words, which are NFKD-normalised; anything but 2048 distinct, non-empty words without a
    /// separator in them is `InvalidWordList`, checked in this order: the separator, the count, each word's code points,
    /// then the normalised words together. `separator` joins phrases (U+3000 for Japanese, a space otherwise) and must
    /// be one that parsing splits on, so that every generated phrase parses back.
    pub fn new(words: Vec<String>, separator: char) -> Result<Self, KeyError> {
        if !is_separator(separator) {
            let mut buf = [0u8; 4];
            return Err(KeyError::InvalidWordList {
                reason: WordListReason::Separator,
                separator: Some(Preview::of(separator.encode_utf8(&mut buf))),
            });
        }
        // the count is checked before any word is normalised or indexed
        if words.len() != 2048 {
            return Err(word_list(WordListReason::Count { actual: size(words.len()) }));
        }
        if let Some(word) = words.iter().position(|w| !assigned_text(w)) {
            return Err(word_list(WordListReason::UnassignedCodePoint { word: size(word) }));
        }
        let words: Vec<String> = words.into_iter().map(|w| nfkd(&w)).collect();
        let index: BTreeMap<String, u16> = words.iter().zip(0u16..).map(|(w, i)| (w.clone(), i)).collect();
        let well_formed = words.iter().all(|w| !w.is_empty() && !w.chars().any(is_separator));
        if words.len() == 2048 && index.len() == 2048 && well_formed {
            Ok(Self { words, index, separator })
        } else {
            Err(word_list(WordListReason::InvalidWords))
        }
    }

    /// A list from text with one word per line (as the BIP-39 repository's files); blank lines are skipped.
    pub fn from_text(text: &str, separator: char) -> Result<Self, KeyError> {
        Self::new(
            text.lines()
                .map(|l| l.trim_matches(|c: char| c <= ' '))
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect(),
            separator,
        )
    }

    /// The embedded English list.
    pub fn english() -> Self {
        let words: Vec<String> = ENGLISH.lines().filter(|l| !l.is_empty()).map(String::from).collect();
        let index = words.iter().zip(0u16..).map(|(w, i)| (w.clone(), i)).collect();
        Self { words, index, separator: ' ' }
    }

    /// The word at `index` (below 2048).
    pub fn word(&self, index: u16) -> Option<&str> {
        self.words.get(usize::from(index)).map(String::as_str)
    }

    /// The index of an NFKD-normalised word.
    pub fn index_of(&self, word: &str) -> Option<u16> {
        self.index.get(word).copied()
    }

    /// The phrase separator.
    pub const fn separator(&self) -> char {
        self.separator
    }
}

/// A mnemonic phrase: its NFKD-normalised words (secret: never printed, zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Mnemonic {
    words: Vec<String>,
    #[zeroize(skip)]
    separator: char,
}

impl Mnemonic {
    /// The words joined by the list's separator.
    pub fn phrase(&self) -> Zeroizing<String> {
        secret_join(&self.words, self.separator)
    }

    /// The number of words.
    pub fn len(&self) -> usize {
        self.words.len()
    }

    /// Whether there are no words (never, for a parsed or generated mnemonic).
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }
}

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mnemonic(<{} words redacted>)", self.words.len())
    }
}

impl PartialEq for Mnemonic {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        let (a, b) = (self.phrase(), other.phrase());
        bool::from(a.as_bytes().ct_eq(b.as_bytes()))
    }
}

impl Eq for Mnemonic {}

/// The bits of `bytes`, most significant first, as 0/1 bytes, with room for `more` bits after them (so appending them
/// frees no smaller copy unwiped).
fn bits_of(bytes: &[u8], more: usize) -> Zeroizing<Vec<u8>> {
    let mut bits = Zeroizing::new(Vec::with_capacity(bytes.len().saturating_mul(8).saturating_add(more)));
    for b in bytes {
        for j in (0u32..8).rev() {
            bits.push(b.checked_shr(j).unwrap_or(0) & 1);
        }
    }
    bits
}

/// Bits (0/1 bytes, most significant first) packed into an integer.
fn pack(bits: &[u8]) -> u16 {
    bits.iter().fold(0u16, |acc, b| acc.wrapping_shl(1) | u16::from(*b))
}

/// `entropy` (16, 20, 24, 28 or 32 bytes) as 12 to 24 words: each encodes 11 bits of
/// `entropy || SHA-256(entropy)[0 : ENT/32 bits]`.
pub fn to_mnemonic(entropy: &[u8], list: &WordList) -> Result<Mnemonic, KeyError> {
    let n = entropy.len();
    if !ENTROPY_LENGTHS.contains(&n) {
        return Err(KeyError::InvalidEntropy { actual: Some(size(n)) });
    }
    let checksum = Zeroizing::new(sha256(&[entropy]));
    // ENT / 32 checksum bits: n bytes are 8n bits, so n / 4
    let mut bits = bits_of(entropy, n / 4);
    let cs_bits = bits_of(checksum.get(..1).unwrap_or_default(), 0);
    bits.extend(cs_bits.iter().take(n / 4));
    let words = bits.chunks(11).map(|group| String::from(list.word(pack(group)).unwrap_or_default())).collect();
    Ok(Mnemonic { words, separator: list.separator })
}

/// A fresh mnemonic from `entropy_bytes` (16, 20, 24, 28 or 32) of randomness drawn from `rng`. Another count is
/// refused before anything is drawn; a generator that fails is `Randomness`.
pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore + ?Sized>(
    entropy_bytes: usize,
    list: &WordList,
    rng: &mut R,
) -> Result<Mnemonic, RngError<KeyError>> {
    if !ENTROPY_LENGTHS.contains(&entropy_bytes) {
        return Err(KeyError::InvalidEntropy { actual: Some(size(entropy_bytes)) }.into());
    }
    let mut entropy = Zeroizing::new(alloc::vec![0u8; entropy_bytes]);
    rng.try_fill_bytes(&mut entropy).map_err(RngError::Randomness)?;
    Ok(to_mnemonic(&entropy, list)?)
}

/// `InvalidWordList` for `reason`, naming no separator.
const fn word_list(reason: WordListReason) -> KeyError {
    KeyError::InvalidWordList { reason, separator: None }
}

/// Java's `\s` (the reference splits on it) and U+3000.
const fn is_separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | '\u{3000}')
}

/// Parses and validates a phrase: only code points Unicode 15.0 assigns, NFKD-normalised, split on whitespace
/// (including U+3000), with a valid word count, every word in the list, and a matching checksum. Returns the mnemonic
/// and its entropy.
pub fn to_entropy(phrase: &str, list: &WordList) -> Result<(Mnemonic, SecretBytes), KeyError> {
    if !assigned_text(phrase) {
        return Err(KeyError::InvalidMnemonic { reason: MnemonicReason::UnassignedCodePoint });
    }
    let normalised = secret_nfkd("", phrase);
    let tokens: Vec<String> = normalised.split(is_separator).filter(|t| !t.is_empty()).map(String::from).collect();
    let mnemonic = Mnemonic { words: tokens, separator: list.separator };
    let count = mnemonic.words.len();
    if !WORD_COUNTS.contains(&count) {
        return Err(KeyError::InvalidMnemonic { reason: MnemonicReason::WordCount { actual: size(count) } });
    }
    let mut bits = Zeroizing::new(Vec::with_capacity(count.saturating_mul(11)));
    for (at, w) in mnemonic.words.iter().enumerate() {
        let i = list
            .index_of(w)
            .ok_or_else(|| KeyError::InvalidMnemonic { reason: MnemonicReason::UnknownWord { word: size(at) } })?;
        for j in (0u32..11).rev() {
            bits.push(u8::from(i.checked_shr(j).unwrap_or(0) & 1 == 1));
        }
    }
    // 11 bits per word, of which one in 33 is checksum
    let cs = count / 3;
    let (entropy_bits, checksum_bits) = bits.split_at(bits.len().saturating_sub(cs));
    let entropy =
        SecretBytes::from_vec(entropy_bits.chunks(8).map(|byte| u8::try_from(pack(byte)).unwrap_or(0)).collect());
    let checksum = Zeroizing::new(sha256(&[entropy.expose()]));
    let expected = bits_of(checksum.get(..1).unwrap_or_default(), 0);
    if expected.get(..cs) != Some(checksum_bits) {
        return Err(KeyError::InvalidMnemonic { reason: MnemonicReason::Checksum });
    }
    Ok((mnemonic, entropy))
}

/// The 64-byte seed: `PBKDF2-HMAC-SHA512(NFKD(words joined by " "), "mnemonic" || NFKD(passphrase), 2048, 64)`, or
/// `InvalidPassphrase` for a passphrase holding a code point Unicode 15.0 does not assign (signing.md section 2.1).
pub fn seed(mnemonic: &Mnemonic, passphrase: &str) -> Result<Secret<64>, KeyError> {
    if !assigned_text(passphrase) {
        return Err(KeyError::InvalidPassphrase { reason: PassphraseReason::UnassignedCodePoint });
    }
    let password = secret_nfkd("", &secret_join(&mnemonic.words, ' '));
    let salt = secret_nfkd("mnemonic", passphrase);
    let mut out = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password.as_bytes(), salt.as_bytes(), 2048, &mut out);
    let secret = Secret::new(out);
    out.zeroize();
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{bits_of, nfkd, secret_join, secret_nfkd};

    /// Secret text is built in storage of its final size: never grown, so no smaller copy is freed unwiped.
    #[test]
    fn secret_text_is_built_at_its_final_size() {
        // U+00C5 and U+FB01 decompose (NFKD) into two code points each, one to longer UTF-8
        for (prefix, text) in [("", ""), ("mnemonic", ""), ("", "abandon"), ("mnemonic", "p\u{c5}ss \u{fb01} \u{3000}")]
        {
            let built = secret_nfkd(prefix, text);
            assert_eq!(*built, String::from(prefix) + &nfkd(text), "{prefix:?} {text:?}");
            assert_eq!(built.capacity(), built.len(), "{prefix:?} {text:?}: sized exactly");
        }
        let words: Vec<String> = ["abandon", "\u{3042}", "zoo"].into_iter().map(String::from).collect();
        for separator in [' ', '\u{3000}'] {
            let joined = secret_join(&words, separator);
            assert_eq!(*joined, words.join(separator.encode_utf8(&mut [0; 4])), "{separator:?}");
            assert_eq!(joined.capacity(), joined.len(), "{separator:?}: sized exactly");
        }
        assert_eq!(*secret_join(&[], ' '), "", "no words");
        let bits = bits_of(&[0xa5], 3);
        assert_eq!(*bits, [1, 0, 1, 0, 0, 1, 0, 1], "most significant first");
        assert_eq!(bits.capacity(), 11, "room for the three bits after them");
    }
}
