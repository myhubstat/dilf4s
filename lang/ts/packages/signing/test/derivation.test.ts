import { readdirSync } from "node:fs";
import { inspect } from "node:util";

import { describe, expect, test, vi } from "vitest";

import { digest, models, Preview, thrownCause, type HostType, type Result } from "@kd5ujc/dilf4s-core";

import {
  bip32Secp256k1,
  ChildIndex,
  ed25519Bip32,
  ExtendedKey,
  generateMnemonic,
  icarus,
  mnemonicToSeed,
  parsePath,
  secp256k1Ecdsa,
  Secret,
  slip10Ed25519,
  toEntropy,
  toMnemonic,
  WordList,
  type DerivationReason,
  type InvalidPath,
  type KeyError,
  type MnemonicReason,
  type PathRefusal,
  type WordListReason,
} from "../src/index.js";
import { ENGLISH } from "../src/wordlists/english.js";
import { expectOk, h, loadVectors, readDoc, readResource, resourcesDir, utf8, hexOf } from "./vectors.js";

const vectors = loadVectors("signing_v3.json", models.signingVectors.SigningVectors);
const kind = <T>(r: Result<T, KeyError | { kind: string }>): string => (r.ok ? "ok" : r.error.kind);
/** The refusal of a call, whole, or "ok". */
const refusalOf = <T>(r: Result<T, unknown>): unknown => (r.ok ? "ok" : r.error);
const derivation = (reason: DerivationReason): KeyError => ({ kind: "InvalidDerivation", reason });
const mismatch = (expected: HostType, position: number, element?: number): unknown => ({
  kind: "TypeMismatch",
  reason: element === undefined ? { kind: "ArgumentType", expected, position } : { kind: "ArgumentType", expected, position, element },
});
const path = (p: string): readonly ChildIndex[] => expectOk(parsePath(p), p);
const nfkd = (s: string): string => s.normalize("NFKD");

/** A bundled word list as Scala loads it: lines, trimmed, NFKD, without empties. */
function wordList(language: string): WordList {
  const words = readResource(`bip-0039/${language}.txt`)
    .split("\n")
    .map((w) => nfkd(w.trim()))
    .filter((w) => w.length > 0);
  return expectOk(WordList.of(words, language === "japanese" ? "　" : " "), language);
}

describe("BIP-39", { timeout: 60_000 }, () => {
  test("the embedded English list is lang/scala/crypto/src/main/resources/bip-0039/english.txt, byte for byte", () => {
    const file = readResource("bip-0039/english.txt");
    expect(hexOf(digest("SHA-256", utf8(ENGLISH.join("\n"))))).toBe(hexOf(digest("SHA-256", utf8(file))));
    expect(WordList.english.words.length).toBe(2048);
  });

  test("signing_v3.json bip39: entropy to phrase to entropy, and the seed", () => {
    expect(vectors.bip39.length, "bip39 rows").toBe(7);
    for (const v of vectors.bip39) {
      const m = expectOk(toMnemonic(h(v.entropy)), "mnemonic");
      expect(m.phrase).toBe(v.mnemonic);
      expect(hexOf(expectOk(toEntropy(v.mnemonic), "entropy").entropy.bytes)).toBe(v.entropy);
      expect(hexOf(expectOk(mnemonicToSeed(m, v.passphrase), "seed").bytes)).toBe(v.seed);
    }
  });

  test("Trezor vectors (passphrase TREZOR)", () => {
    const trezor = [
      [
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
      ],
      [
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
      ],
      [
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
        "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
      ],
    ] as const;
    for (const [entropy, phrase, seed] of trezor) {
      const m = expectOk(toMnemonic(h(entropy)), "m");
      expect(m.phrase).toBe(phrase);
      expect(hexOf(expectOk(toEntropy(phrase), "e").entropy.bytes)).toBe(entropy);
      expect(hexOf(expectOk(mnemonicToSeed(m, "TREZOR"), "seed").bytes)).toBe(seed);
    }
  });

  test("Japanese vectors (ideographic spaces, NFKD passphrase) through a caller-supplied WordList", () => {
    const words = wordList("japanese");
    const pass = "㍍ガバヴァぱばぐゞちぢ十人十色";
    const japanese = [
      [
        "00000000000000000000000000000000",
        "あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら",
        "a262d6fb6122ecf45be09c50492b31f92e9beb7d9a845987a02cefda57a15f9c467a17872029a9e92299b5cbdf306e3a0ee620245cbd508959b6cb7ca637bd55",
      ],
      [
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　やちん　そつう　れきだい　ほんやく　わかめ",
        "aee025cbe6ca256862f889e48110a6a382365142f7d16f2b9545285b3af64e542143a577e9c144e101a6bdca18f8d97ec3366ebf5b088b1c1af9bc31346e60d9",
      ],
      [
        "000000000000000000000000000000000000000000000000",
        "あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あらいぐま",
        "d99e8f1ce2d4288d30b9c815ae981edd923c01aa4ffdc5dee1ab5fe0d4a3e13966023324d119105aff266dac32e5cd11431eeca23bbd7202ff423f30d6776d69",
      ],
    ] as const;
    for (const [entropy, phrase, seed] of japanese) {
      const m = expectOk(toMnemonic(h(entropy), words), "m");
      expect(m.phrase).toBe(phrase.split("　").map(nfkd).join("　"));
      const parsed = expectOk(toEntropy(phrase, words), "e");
      expect(hexOf(parsed.entropy.bytes)).toBe(entropy);
      expect(hexOf(expectOk(mnemonicToSeed(parsed.mnemonic, pass), "seed").bytes)).toBe(seed);
      expect(hexOf(expectOk(mnemonicToSeed(m, pass), "seed").bytes)).toBe(seed);
    }
  });

  test("every bundled word list loads and round-trips", () => {
    const languages = readdirSync(`${resourcesDir}bip-0039`).filter((f) => f.endsWith(".txt"));
    expect(languages.length).toBe(10);
    for (const f of languages) {
      const words = wordList(f.replace(".txt", ""));
      const m = expectOk(toMnemonic(h("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f"), words), f);
      expect(hexOf(expectOk(toEntropy(m.phrase, words), f).entropy.bytes)).toBe("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
    }
  });

  test("mnemonic to entropy (BramblSc Bip39MnemonicToEntropy.json)", () => {
    const vs = JSON.parse(readDoc("Bip39MnemonicToEntropy.json")) as { inputs: { mnemonic: string }; outputs: { entropy: string } }[];
    expect(vs.length).toBe(25);
    for (const v of vs) expect(hexOf(expectOk(toEntropy(v.inputs.mnemonic), v.inputs.mnemonic).entropy.bytes)).toBe(v.outputs.entropy);
  });

  test("bad checksum, unknown word, wrong length, bad entropy, bad lists and lone surrogates are typed errors", () => {
    const abandon = (n: number): string => Array<string>(n).fill("abandon").join(" ");
    const mnemonic = (reason: MnemonicReason): KeyError => ({ kind: "InvalidMnemonic", reason });
    const wordList = (reason: WordListReason): KeyError => ({ kind: "InvalidWordList", reason });
    expect(refusalOf(toEntropy(abandon(12)))).toStrictEqual(mnemonic({ kind: "Checksum" }));
    expect(refusalOf(toEntropy(`${abandon(11)} abou`))).toStrictEqual(mnemonic({ kind: "UnknownWord", word: 11 }));
    expect(refusalOf(toEntropy(abandon(11)))).toStrictEqual(mnemonic({ kind: "WordCount", actual: 11 }));
    expect(refusalOf(toEntropy(`${abandon(11)} \uFDD0`))).toStrictEqual(mnemonic({ kind: "UnassignedCodePoint" }));
    expect(refusalOf(toMnemonic(new Uint8Array(17)))).toStrictEqual({ kind: "InvalidEntropy", actual: 17n });
    expect(refusalOf(generateMnemonic(17))).toStrictEqual({ kind: "InvalidEntropy", actual: 17n });
    // a requested length that is no size has none
    expect(refusalOf(generateMnemonic(16.5))).toStrictEqual({ kind: "InvalidEntropy" });
    expect(refusalOf(generateMnemonic(-16))).toStrictEqual({ kind: "InvalidEntropy" });
    expect(kind(toEntropy(`  ${abandon(11)}   about \t`))).toBe("ok");
    // U+2028 is whitespace to JavaScript's \s, not to Java's: not a separator here
    expect(refusalOf(toEntropy(`${abandon(11)}\u2028about`))).toStrictEqual(mnemonic({ kind: "WordCount", actual: 11 }));
    expect(refusalOf(WordList.of(ENGLISH.slice(1)))).toStrictEqual(wordList({ kind: "Count", actual: 2047 }));
    expect(refusalOf(WordList.of([...ENGLISH.slice(1), "ability"]))).toStrictEqual(wordList({ kind: "InvalidWords" }));
    expect(refusalOf(WordList.of([...ENGLISH.slice(1), "two words"]))).toStrictEqual(wordList({ kind: "InvalidWords" }));
    const unassigned = [...ENGLISH];
    unassigned[7] = "w\uFDD0";
    unassigned[9] = "w\uFDD1";
    expect(refusalOf(WordList.of(unassigned)), "the first such word").toStrictEqual(wordList({ kind: "UnassignedCodePoint", word: 7 }));
    // the caller's separator is held as a preview (conformance.md section 8), never as reason text
    const comma = WordList.of(ENGLISH, ",");
    expect(comma.ok ? undefined : comma.error).toEqual({ kind: "InvalidWordList", reason: { kind: "Separator" }, separator: Preview.of(",") });
    // a JavaScript caller's words of the wrong type are refused by their type, never converted or echoed
    const hostile = { toString: (): string => { throw new Error("read"); } };
    expect(refusalOf(WordList.of({ length: 2048 } as unknown as string[]))).toStrictEqual(mismatch("array", 0));
    expect(refusalOf(WordList.of("abandon " as unknown as string[]))).toStrictEqual(mismatch("array", 0));
    const mixed: unknown[] = [...ENGLISH];
    mixed[5] = hostile;
    expect(refusalOf(WordList.of(mixed as string[]))).toStrictEqual(mismatch("text", 0, 5));
    mixed[5] = 7;
    expect(refusalOf(WordList.of(mixed as string[]))).toStrictEqual(mismatch("text", 0, 5));
    expect(refusalOf(WordList.of(["a", "b", "c"]))).toStrictEqual(wordList({ kind: "Count", actual: 3 }));
    const lying = new Proxy([...ENGLISH], { get: (t, k, r): unknown => (k === "length" ? hostile : (Reflect.get(t, k, r) as unknown)) });
    expect(refusalOf(WordList.of(lying)), "a length that is no size is no array's").toStrictEqual(mismatch("array", 0));
    const notText = WordList.of(ENGLISH, 32 as unknown as string);
    expect(refusalOf(notText), "a separator that is not a string, by its type").toStrictEqual(mismatch("text", 1));
    // every argument's type comes before any rule (conformance.md section 5), then the separator before the count
    expect(refusalOf(WordList.of(null as unknown as string[], "ab")), "words that are no array").toStrictEqual(mismatch("array", 0));
    expect(refusalOf(WordList.of(["a", "b"], "ab")), "the separator, then the count").toStrictEqual(wordList({ kind: "Separator" }));
    const two = WordList.of(ENGLISH, "  ");
    expect(refusalOf(two), "a longer one by its length alone").toStrictEqual(wordList({ kind: "Separator" }));
    // one code point is one character, a supplementary one included: refused as no separator, previewed
    const astral = WordList.of(ENGLISH, "\u{1F600}");
    expect(refusalOf(astral)).toEqual({ kind: "InvalidWordList", reason: { kind: "Separator" }, separator: Preview.of("\u{1F600}") });
    expect(refusalOf(WordList.of(ENGLISH, "\uD800")), "a lone surrogate is no character").toStrictEqual(wordList({ kind: "Separator" }));
    // conformance.md section 8: a long separator is refused by its length, unread and never echoed
    const reads = vi.spyOn(String.prototype, "codePointAt");
    const long = WordList.of(ENGLISH, " ".repeat(1 << 20));
    expect(reads.mock.calls.length, "code points read").toBe(0);
    reads.mockRestore();
    expect(long.ok ? 0 : JSON.stringify(long.error).length).toBeLessThanOrEqual(512);
    // a list of the wrong length is refused before any word is normalised
    const normalised = vi.spyOn(String.prototype, "normalize");
    expect(refusalOf(WordList.of([...ENGLISH, "extra"]))).toStrictEqual(wordList({ kind: "Count", actual: 2049 }));
    expect(normalised.mock.calls.length, "words normalised").toBe(0);
    normalised.mockRestore();
    const m = expectOk(toMnemonic(new Uint8Array(16)), "m");
    expect(refusalOf(mnemonicToSeed(m, "\uD800"))).toStrictEqual({ kind: "InvalidPassphrase", reason: "unassignedCodePoint" });
    // an Icarus passphrase is its UTF-8 bytes: a lone surrogate has none
    expect(refusalOf(icarus.fromEntropy(new Uint8Array(16), "x\uDC00"))).toStrictEqual({ kind: "InvalidPassphrase", reason: "loneSurrogate" });
  });

  test("generated mnemonics have the requested length and validate", () => {
    for (const n of [16, 20, 24, 28, 32]) {
      const m = expectOk(generateMnemonic(n), String(n));
      expect(m.words.length).toBe((n * 3) / 4);
      expect(toEntropy(m.phrase).ok).toBe(true);
    }
  });

  test("secrets and mnemonics are redacted", () => {
    const m = expectOk(toMnemonic(new Uint8Array(16)), "m");
    const s = expectOk(Secret.of(h("deadbeef")), "secret");
    const text = [String(m), JSON.stringify(m), inspect(m), String(s), JSON.stringify({ s }), inspect(s)].join(" ");
    expect(text).not.toContain("abandon");
    expect(text).not.toContain("deadbeef");
  });
});

describe("paths", { timeout: 60_000 }, () => {
  test("hardened and soft segments parse; malformed and out-of-range ones are errors", () => {
    expect(path("m/44'/0/7").map((i) => i.serialized)).toEqual([0x8000002c, 0, 7]);
    expect(path("m/0h").map((i) => i.serialized)).toEqual([0x80000000]);
    expect(path("m")).toEqual([]);
    expect(path("m/2147483647'").map((i) => i.serialized)).toEqual([0xffffffff]);
    for (const bad of ["44'/0", "m/x", "m/2147483648", "m/-1", "m/+1", "m/0/", "m//0", "m/0''", " m/0", "M/0", "m/1e3", "m/0x1"])
      expect(kind(parsePath(bad)), bad).toBe("InvalidPath");
    expect(refusalOf(ChildIndex.soft(2 ** 31))).toStrictEqual(derivation({ kind: "IndexRange" }));
    expect(refusalOf(ChildIndex.hardened(-1))).toStrictEqual(derivation({ kind: "IndexRange" }));
    expect(refusalOf(ChildIndex.soft(1.5))).toStrictEqual(derivation({ kind: "IndexRange" }));
    // a refusal shared by every call that gives it is frozen whole: no caller changes what the next one is given
    const first = ChildIndex.soft(-1);
    expect(first.ok).toBe(false);
    if (!first.ok && first.error.kind === "InvalidDerivation") {
      expect(Reflect.set(first.error.reason, "kind", "ZeroKey"), "its reason").toBe(false);
      expect(Reflect.set(first.error, "reason", { kind: "ZeroKey" }), "the error").toBe(false);
    }
    expect(refusalOf(ChildIndex.soft(-2))).toStrictEqual(derivation({ kind: "IndexRange" }));
  });

  // the same boundary and the same reasons as Scala's KeyDerivationSuite
  test("a segment has no leading zero and at most ten digits, is below 2^31, and a path has at most 255", () => {
    const zeros = "0".repeat(4096);
    const accepted: [string, number[]][] = [
      ["m/2147483647", [0x7fffffff]],
      ["m/1000000000'", [0x80000000 + 1000000000]],
      ["m/0'/10h/0", [0x80000000, 0x8000000a, 0]],
      [`m${"/7".repeat(255)}`, Array<number>(255).fill(7)],
      [`m${"/1'".repeat(255)}`, Array<number>(255).fill(0x80000001)],
    ];
    for (const [p, is] of accepted) expect(path(p).map((i) => i.serialized), p.slice(0, 40)).toEqual(is);
    // each refusal names the segment by position, and past the digit bound its number of digits; never its text
    const at = (refusal: PathRefusal, segment: number, digits?: number): InvalidPath =>
      digits === undefined ? { kind: "InvalidPath", refusal, segment } : { kind: "InvalidPath", refusal, segment, digits };
    const whole = (refusal: PathRefusal): InvalidPath => ({ kind: "InvalidPath", refusal });
    const refused: [string, InvalidPath][] = [
      ["m/2147483648'", at("outOfRange", 0)],
      ["m/4294967295", at("outOfRange", 0)],
      ["m/9999999999", at("outOfRange", 0)],
      ["m/0/10000000000", at("tooManyDigits", 1, 11)],
      [`m/1/2/${"9".repeat(4096)}'`, at("tooManyDigits", 2, 4096)],
      ["m/007", at("leadingZero", 0)],
      ["m/00", at("leadingZero", 0)],
      ["m/000'", at("leadingZero", 0)],
      ["m/1/01h", at("leadingZero", 1)],
      ["m/02147483647'", at("leadingZero", 0)],
      [`m/${zeros}1'`, at("leadingZero", 0)],
      [`m/${zeros}12345678901`, at("leadingZero", 0)],
      ["m/1/x9", at("malformed", 1)],
      ["m/", at("malformed", 0)],
      [`m${"/7".repeat(256)}`, whole("tooDeep")],
      [`m${"/7".repeat(255)}/x`, whole("tooDeep")],
      [`m${"/7".repeat(9)}/x${"/7".repeat(300)}`, at("malformed", 9)],
      ["44'/0", whole("missingMaster")],
      ["", whole("missingMaster")],
    ];
    for (const [p, error] of refused) expect(refusalOf(parsePath(p)), p.slice(0, 40)).toStrictEqual(error);
  });

  test("a million-digit segment, a million leading zeros and a million segments are refused in linear time", () => {
    const long = `m/${"1".repeat(1_000_000)}'`;
    const padded = `m/${"0".repeat(1_000_000)}7`;
    const deep = `m${"/0".repeat(1_000_000)}`;
    const start = performance.now();
    const [l, p, d] = [parsePath(long), parsePath(padded), parsePath(deep)];
    const took = performance.now() - start;
    expect(took, `took ${String(took)} ms`).toBeLessThan(1000);
    expect(refusalOf(l)).toStrictEqual({ kind: "InvalidPath", refusal: "tooManyDigits", segment: 0, digits: 1_000_000 });
    expect(refusalOf(p)).toStrictEqual({ kind: "InvalidPath", refusal: "leadingZero", segment: 0 });
    expect(refusalOf(d)).toStrictEqual({ kind: "InvalidPath", refusal: "tooDeep" });
  });
});

describe("SLIP-10 Ed25519", { timeout: 60_000 }, () => {
  test("signing_v3.json slip10Ed25519", () => {
    const v = vectors.slip10Ed25519;
    const master = expectOk(slip10Ed25519.master(h(v.seed)), "master");
    expect(hexOf(master.key.bytes)).toBe(v.master.key);
    expect(hexOf(master.chainCode)).toBe(v.master.chainCode);
    const child = expectOk(slip10Ed25519.derive(h(v.seed), path(v.path)), "child");
    expect(hexOf(child.key.bytes)).toBe(v.child.key);
    expect(hexOf(child.chainCode)).toBe(v.child.chainCode);
  });

  test("SLIP-10 test vector 1; soft indices and bad seeds are rejected", () => {
    const seed = h("000102030405060708090a0b0c0d0e0f");
    const m = expectOk(slip10Ed25519.derive(seed, []), "m");
    expect(hexOf(m.key.bytes)).toBe("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7");
    expect(hexOf(m.chainCode)).toBe("90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb");
    const c = expectOk(slip10Ed25519.derive(seed, path("m/0'")), "m/0'");
    expect(hexOf(c.key.bytes)).toBe("68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3");
    expect(hexOf(c.chainCode)).toBe("8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69");
    expect(refusalOf(slip10Ed25519.derive(seed, path("m/0")))).toStrictEqual(derivation({ kind: "HardenedOnly" }));
    expect(refusalOf(slip10Ed25519.master(new Uint8Array(15)))).toStrictEqual(derivation({ kind: "SeedLength", actual: 15n }));
    expect(refusalOf(slip10Ed25519.master(new Uint8Array(65)))).toStrictEqual(derivation({ kind: "SeedLength", actual: 65n }));
  });
});

describe("BIP32 secp256k1", { timeout: 60_000 }, () => {
  test("signing_v3.json bip32Secp256k1, private and public derivation", () => {
    const v = vectors.bip32Secp256k1;
    const master = expectOk(bip32Secp256k1.master(h(v.seed)), "master");
    expect(hexOf(master.key.bytes)).toBe(v.master.key);
    expect(hexOf(master.chainCode)).toBe(v.master.chainCode);
    const child = expectOk(bip32Secp256k1.derive(h(v.seed), path(v.path)), "child");
    expect(hexOf(child.key.bytes)).toBe(v.child.key);
    expect(hexOf(child.chainCode)).toBe(v.child.chainCode);
    expect(hexOf(expectOk(secp256k1Ecdsa.publicKey(child.key), "publicKey").bytes)).toBe(v.verifyingKey);

    const p = v.publicDerivation;
    const parent = expectOk(bip32Secp256k1.derive(h(v.seed), path(p.parentPath)), "parent");
    expect(hexOf(expectOk(secp256k1Ecdsa.publicKey(parent.key), "publicKey").bytes)).toBe(p.parentVerifyingKey);
    expect(hexOf(parent.chainCode)).toBe(p.parentChainCode);
    let acc = { key: expectOk(secp256k1Ecdsa.verifyingKey(h(p.parentVerifyingKey)), "vk"), chainCode: h(p.parentChainCode) };
    for (const i of path(p.path)) acc = expectOk(bip32Secp256k1.publicChild(acc.key, acc.chainCode, i), "public child");
    expect(hexOf(acc.key.bytes)).toBe(p.verifyingKey);
    expect(hexOf(acc.chainCode)).toBe(p.chainCode);
  });

  test("BIP32 test vector 1, and CKDpub matches CKDpriv", () => {
    const seed = h("000102030405060708090a0b0c0d0e0f");
    const at = (p: string) => expectOk(bip32Secp256k1.derive(seed, path(p)), p);
    expect(hexOf(at("m").key.bytes)).toBe("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35");
    expect(hexOf(at("m").chainCode)).toBe("873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508");
    expect(hexOf(at("m/0'").key.bytes)).toBe("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea");
    expect(hexOf(at("m/0'").chainCode)).toBe("47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141");
    expect(hexOf(at("m/0'/1").key.bytes)).toBe("3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368");
    expect(hexOf(at("m/0'/1").chainCode)).toBe("2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19");
    const parent = at("m/0'");
    const pub = expectOk(bip32Secp256k1.publicChild(expectOk(secp256k1Ecdsa.publicKey(parent.key), "publicKey"), parent.chainCode, expectOk(ChildIndex.soft(1), "1")), "pub");
    expect(hexOf(pub.key.bytes)).toBe("03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c");
    expect(hexOf(pub.key.bytes)).toBe(hexOf(expectOk(secp256k1Ecdsa.publicKey(at("m/0'/1").key), "publicKey").bytes));
    expect(hexOf(pub.chainCode)).toBe(hexOf(at("m/0'/1").chainCode));
    expect(refusalOf(bip32Secp256k1.publicChild(expectOk(secp256k1Ecdsa.publicKey(parent.key), "publicKey"), parent.chainCode, expectOk(ChildIndex.hardened(1), "1'")))).toStrictEqual(
      derivation({ kind: "PrivateKeyRequired" }),
    );
    // HMAC takes a key of any length, so a chain code of the wrong length must be refused before it is used
    for (const cc of [new Uint8Array(0), parent.chainCode.subarray(0, 31), new Uint8Array(33)])
      expect(refusalOf(bip32Secp256k1.publicChild(expectOk(secp256k1Ecdsa.publicKey(parent.key), "publicKey"), cc, expectOk(ChildIndex.soft(1), "1"))), String(cc.length)).toStrictEqual(
        derivation({ kind: "ChainCodeLength", actual: BigInt(cc.length) }),
      );
  });
});

describe("BIP32-Ed25519 (Icarus)", { timeout: 60_000 }, () => {
  test("signing_v3.json ed25519Bip32: root, account, address, keys, signatures and public derivation", () => {
    const v = vectors.ed25519Bip32;
    const root = expectOk(icarus.fromEntropy(h(v.entropy), v.passphrase), "root");
    expect(hexOf(root.key.bytes)).toBe(v.root.key);
    expect(hexOf(root.chainCode)).toBe(v.root.chainCode);
    const account = expectOk(icarus.derive(root, path(v.accountPath)), "account");
    expect(hexOf(account.key.bytes)).toBe(v.account.key);
    expect(hexOf(account.chainCode)).toBe(v.account.chainCode);
    expect(hexOf(expectOk(ed25519Bip32.publicKey(account.key), "publicKey").bytes)).toBe(v.accountVerifyingKey);
    const address = expectOk(icarus.derive(account, path(v.addressPath)), "address");
    expect(hexOf(address.key.bytes)).toBe(v.address.key);
    expect(hexOf(address.chainCode)).toBe(v.address.chainCode);
    const addressVk = expectOk(ed25519Bip32.publicKey(address.key), "publicKey");
    expect(hexOf(addressVk.bytes)).toBe(v.addressVerifyingKey);
    expect(v.signatures.length).toBe(3);
    for (const s of v.signatures) {
      expect(hexOf(expectOk(ed25519Bip32.sign(address.key, h(s.message)), "sign").bytes)).toBe(s.signature);
      expect(ed25519Bip32.verifyBytes(addressVk.bytes, h(s.message), h(s.signature))).toEqual({ ok: true, value: true });
    }
    let acc = { key: expectOk(ed25519Bip32.publicKey(account.key), "publicKey"), chainCode: account.chainCode };
    for (const i of path(v.addressPath)) acc = expectOk(icarus.publicChild(acc.key, acc.chainCode, i), "public child");
    expect(hexOf(acc.key.bytes)).toBe(v.addressVerifyingKey);
    expect(hexOf(acc.chainCode)).toBe(v.address.chainCode);
    const soft0 = expectOk(ChildIndex.soft(0), "0");
    for (const cc of [new Uint8Array(0), account.chainCode.subarray(0, 31), new Uint8Array(33)])
      expect(refusalOf(icarus.publicChild(expectOk(ed25519Bip32.publicKey(account.key), "publicKey"), cc, soft0)), String(cc.length)).toStrictEqual(
        derivation({ kind: "ChainCodeLength", actual: BigInt(cc.length) }),
      );
  });

  test("child key derivation (Brambl Bip32Ed25519Ckd.json), private and public", () => {
    interface Ckd {
      inputs: { rootSecretKey: string; path: [string, number][] };
      outputs: { childSecretKey: string; childVerificationKey: string };
    }
    const vs = JSON.parse(readDoc("Bip32Ed25519Ckd.json")) as Ckd[];
    expect(vs.length).toBe(10);
    for (const v of vs) {
      const rootBytes = h(v.inputs.rootSecretKey);
      const root = expectOk(ExtendedKey.of(expectOk(ed25519Bip32.signingKey(rootBytes.subarray(0, 64)), "root"), rootBytes.subarray(64)), "root");
      const p = v.inputs.path.map(([k, i]) => expectOk(k === "hard" ? ChildIndex.hardened(i) : ChildIndex.soft(i), "index"));
      const child = expectOk(icarus.derive(root, p), "child");
      expect(hexOf(child.key.bytes) + hexOf(child.chainCode)).toBe(v.outputs.childSecretKey);
      expect(hexOf(expectOk(ed25519Bip32.publicKey(child.key), "publicKey").bytes) + hexOf(child.chainCode)).toBe(v.outputs.childVerificationKey);
      // public derivation from the deepest hardened ancestor through the trailing soft indices
      const cut = p.map((i) => i.hardened).lastIndexOf(true) + 1;
      const anchor = expectOk(icarus.derive(root, p.slice(0, cut)), "anchor");
      let acc = { key: expectOk(ed25519Bip32.publicKey(anchor.key), "publicKey"), chainCode: anchor.chainCode };
      for (const i of p.slice(cut)) acc = expectOk(icarus.publicChild(acc.key, acc.chainCode, i), "public");
      expect(hexOf(acc.key.bytes) + hexOf(acc.chainCode)).toBe(v.outputs.childVerificationKey);
    }
  });

  test("Icarus master keys from mnemonics (Brambl Bip32Ed25519Icarus.json) and the CIP-0003 reference", () => {
    const vs = JSON.parse(readDoc("Bip32Ed25519Icarus.json")) as { inputs: { mnemonic: string; password: string }; outputs: { extendedEd25519: string } }[];
    expect(vs.length).toBe(32);
    for (const v of vs) {
      const entropy = expectOk(toEntropy(v.inputs.mnemonic), "entropy").entropy;
      const key = expectOk(icarus.fromEntropy(entropy, v.inputs.password), "icarus");
      expect(hexOf(key.key.bytes) + hexOf(key.chainCode)).toBe(v.outputs.extendedEd25519);
    }
    const cip3 = expectOk(icarus.fromEntropy(expectOk(toEntropy("eight country switch draw meat scout mystery blade tip drift useless good keep usage title"), "e").entropy), "cip3");
    expect(hexOf(cip3.key.bytes) + hexOf(cip3.chainCode)).toBe(
      "c065afd2832cd8b087c4d9ab7011f481ee1e0721e78ea5dd609f3ab3f156d245d176bd8fd4ec60b4731c3918a2a72a0226c0cd119ec35b47e4d55884667f552a23f7fdcd4a10c6cd2c7393ac61d877873e248f417634aa3d812af327ffe9d620",
    );
  });

  test("hardened public derivation, non-canonical keys, bad roots and unclamped keys are rejected", () => {
    const root = expectOk(icarus.fromEntropy(new Uint8Array(16)), "root");
    const vk = expectOk(ed25519Bip32.publicKey(root.key), "publicKey");
    expect(refusalOf(icarus.publicChild(vk, root.chainCode, expectOk(ChildIndex.hardened(0), "0'")))).toStrictEqual(derivation({ kind: "PrivateKeyRequired" }));
    // y = p + 1 decodes (to the identity) under ZIP-215 but is not canonical
    const nonCanonical = expectOk(ed25519Bip32.verifyingKey(h("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")), "vk");
    const refused = refusalOf(icarus.publicChild(nonCanonical, root.chainCode, expectOk(ChildIndex.soft(0), "0")));
    expect(refused).toStrictEqual(derivation({ kind: "NonCanonicalPoint" }));
    expect(thrownCause(refused), "refused for its encoding, which no decoder threw on: nothing kept").toBeUndefined();
    expect(refusalOf(icarus.root(new Uint8Array(95)))).toStrictEqual(derivation({ kind: "RootLength", actual: 95n }));
    const raw = new Uint8Array(96).fill(0xff);
    const clamped = expectOk(icarus.root(raw), "clamped");
    expect(raw[0]).toBe(0xff);
    expect(hexOf(clamped.key.bytes.subarray(0, 1)) + hexOf(clamped.key.bytes.subarray(31, 32))).toBe("f85f");
    expect(refusalOf(ExtendedKey.of(root.key, new Uint8Array(31)))).toStrictEqual(derivation({ kind: "ChainCodeLength", actual: 31n }));
    expect(String(root)).not.toContain(hexOf(root.chainCode));
  });
});
