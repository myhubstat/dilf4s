package xyz.kd5ujc.dilf4s.error;

/**
 * What an argument should have been ({@code host-type} of {@code shared/schemas/codec-errors.cddl}, its members in
 * the schema's order): the schema's closed list of every SDK's host types. A Java call names an argument it refuses by
 * the type of its parameter ({@code byte[]} is {@link #BYTES}, {@code String} {@link #TEXT}, {@code BigInteger}
 * {@link #INTEGER}, a {@code List} {@link #ARRAY}, a {@code Map} {@link #MAP}, {@code Optional} and
 * {@code OptionalLong} {@link #OPTIONAL}, a type of this API by its own member), and an element of a list by the
 * element's type ({@link SchemaReason.ArgumentType}).
 */
public enum HostType {
  /** {@code boolean}: a boolean. */
  BOOLEAN("boolean"),
  /** {@code integer}: an integer of any width. */
  INTEGER("integer"),
  /** {@code natural}: an integer from 0, of any width. */
  NATURAL("natural"),
  /** {@code number}: a number. */
  NUMBER("number"),
  /** {@code wholeNumber}: a number with an integer value. */
  WHOLE_NUMBER("wholeNumber"),
  /** {@code int64}: a number with an integer value from -2^63 to 2^63 - 1. */
  INT64("int64"),
  /** {@code safeSize}: a whole number from 0 to 2^53 - 1. */
  SAFE_SIZE("safeSize"),
  /** {@code uint32}: an integer from 0 to 2^32 - 1. */
  UINT32("uint32"),
  /** {@code uint64}: an integer from 0 to 2^64 - 1. */
  UINT64("uint64"),
  /** {@code text}: text. */
  TEXT("text"),
  /** {@code scalarText}: text without surrogates. */
  SCALAR_TEXT("scalarText"),
  /** {@code character}: one character. */
  CHARACTER("character"),
  /** {@code bytes}: bytes. */
  BYTES("bytes"),
  /** {@code function}: a function. */
  FUNCTION("function"),
  /** {@code array}: an array (Java a {@code List}). */
  ARRAY("array"),
  /** {@code iterable}: an iterable. */
  ITERABLE("iterable"),
  /** {@code iteratorResult}: an iterator's step result. */
  ITERATOR_RESULT("iteratorResult"),
  /** {@code record}: an object of named fields. */
  RECORD("record"),
  /** {@code map}: a map (Java a {@code Map}). */
  MAP("map"),
  /** {@code mapEntry}: a {@code [key, value]} pair (Java a {@code Map.Entry}). */
  MAP_ENTRY("mapEntry"),
  /** {@code options}: an options object. */
  OPTIONS("options"),
  /** {@code optional}: an optional value (Java {@code Optional} and {@code OptionalLong}). */
  OPTIONAL("optional"),
  /** {@code value}: a canonical value. */
  VALUE("value"),
  /** {@code rational}: a rational value. */
  RATIONAL("rational"),
  /** {@code mapShape}: a map shape. */
  MAP_SHAPE("mapShape"),
  /** {@code preview}: a preview. */
  PREVIEW("preview"),
  /** {@code hashAlgorithm}: a hash algorithm. */
  HASH_ALGORITHM("hashAlgorithm"),
  /** {@code domainTag}: a domain tag. */
  DOMAIN_TAG("domainTag"),
  /** {@code hashState}: a hash state. */
  HASH_STATE("hashState"),
  /** {@code hashing}: an incremental hash the SDK started. */
  HASHING("hashing"),
  /** {@code taggedHash}: a tagged hash. */
  TAGGED_HASH("taggedHash"),
  /** {@code buildStep}: a built-value step. */
  BUILD_STEP("buildStep"),
  /** {@code callerResult}: a result of the type a caller's function must give. */
  CALLER_RESULT("callerResult"),
  /** {@code backends}: the native backends the SDK loaded ({@code Backends}). */
  BACKENDS("backends"),
  /** {@code bloomFilter}: a Bloom filter. */
  BLOOM_FILTER("bloomFilter"),
  /** {@code signatureScheme}: a signature scheme. */
  SIGNATURE_SCHEME("signatureScheme"),
  /** {@code signingScheme}: a signing scheme. */
  SIGNING_SCHEME("signingScheme"),
  /** {@code vrfSuite}: a VRF suite. */
  VRF_SUITE("vrfSuite"),
  /** {@code signingKey}: a signing key. */
  SIGNING_KEY("signingKey"),
  /** {@code blsSigningKey}: a BLS12-381-PoP signing key. */
  BLS_SIGNING_KEY("blsSigningKey"),
  /** {@code verifyingKey}: a verifying key. */
  VERIFYING_KEY("verifyingKey"),
  /** {@code signature}: a signature. */
  SIGNATURE("signature"),
  /** {@code vrfProof}: a VRF proof. */
  VRF_PROOF("vrfProof"),
  /** {@code extendedKey}: an extended key. */
  EXTENDED_KEY("extendedKey"),
  /** {@code childIndex}: a child index. */
  CHILD_INDEX("childIndex"),
  /** {@code secret}: a secret. */
  SECRET("secret"),
  /** {@code randomness}: a source of randomness, or the randomness it gives. */
  RANDOMNESS("randomness"),
  /** {@code noRandomness}: no randomness (a deterministic scheme). */
  NO_RANDOMNESS("noRandomness"),
  /** {@code mnemonic}: a mnemonic. */
  MNEMONIC("mnemonic"),
  /** {@code wordList}: a word list. */
  WORD_LIST("wordList"),
  /** {@code wordListLanguage}: a word list's language ({@code Bip39.Language}). */
  WORD_LIST_LANGUAGE("wordListLanguage"),
  /** {@code message32}: a 32-byte message. */
  MESSAGE32("message32"),
  /** {@code kesSum}: a sum KES construction. */
  KES_SUM("kesSum"),
  /** {@code kesProduct}: a product KES construction. */
  KES_PRODUCT("kesProduct"),
  /** {@code cardanoSumKes}: a Cardano sum KES construction. */
  CARDANO_SUM_KES("cardanoSumKes"),
  /** {@code kesConstruction}: any KES construction ({@code Kes.Construction}). */
  KES_CONSTRUCTION("kesConstruction"),
  /** {@code kesKey}: a KES key of its construction. */
  KES_KEY("kesKey"),
  /** {@code sigmaProposition}: a sigma proposition. */
  SIGMA_PROPOSITION("sigmaProposition"),
  /** {@code groth16VerifyingKey}: a Groth16 verifying key. */
  GROTH16_VERIFYING_KEY("groth16VerifyingKey"),
  /** {@code fr}: a BN254 scalar field element. */
  FR("fr"),
  /** {@code pointPair}: a pair of curve points' bytes. */
  POINT_PAIR("pointPair"),
  /** {@code merkleHashing}: a Merkle tree's hashing. */
  MERKLE_HASHING("merkleHashing"),
  /** {@code merkleHead}: a Merkle head. */
  MERKLE_HEAD("merkleHead"),
  /** {@code inclusionProof}: an inclusion proof. */
  INCLUSION_PROOF("inclusionProof"),
  /** {@code consistencyProof}: a consistency proof. */
  CONSISTENCY_PROOF("consistencyProof"),
  /** {@code proofOfAlgorithm}: a proof of the hashing's algorithm. */
  PROOF_OF_ALGORITHM("proofOfAlgorithm"),
  /** {@code poseidonMerkleProof}: a Poseidon Merkle proof. */
  POSEIDON_MERKLE_PROOF("poseidonMerkleProof"),
  /** {@code positionedLeaf}: a {@code [position, leaf]} pair. */
  POSITIONED_LEAF("positionedLeaf"),
  /** {@code keyMode}: a trie's key mode. */
  KEY_MODE("keyMode"),
  /** {@code trieHashing}: a trie's hashing. */
  TRIE_HASHING("trieHashing"),
  /** {@code segment}: a trie key segment. */
  SEGMENT("segment"),
  /** {@code trieProof}: a trie proof. */
  TRIE_PROOF("trieProof"),
  /** {@code verifiedTrieProof}: a verified trie proof. */
  VERIFIED_TRIE_PROOF("verifiedTrieProof"),
  /** {@code trieRecord}: a trie record. */
  TRIE_RECORD("trieRecord"),
  /** {@code trieEntry}: a trie entry. */
  TRIE_ENTRY("trieEntry"),
  /** {@code keyValue}: a {@code [key, value]} trie pair. */
  KEY_VALUE("keyValue"),
  /** {@code keyValueHash}: a {@code [key, valueHash]} pair. */
  KEY_VALUE_HASH("keyValueHash"),
  /** {@code stateKey}: a state key. */
  STATE_KEY("stateKey"),
  /** {@code stateNamespace}: a state namespace. */
  STATE_NAMESPACE("stateNamespace"),
  /** {@code versionKey}: a version key. */
  VERSION_KEY("versionKey"),
  /** {@code versionedTrie}: a versioned trie. */
  VERSIONED_TRIE("versionedTrie"),
  /** {@code versionedHead}: a versioned head. */
  VERSIONED_HEAD("versionedHead"),
  /** {@code versionedTrieProof}: a versioned-trie proof. */
  VERSIONED_TRIE_PROOF("versionedTrieProof"),
  /** {@code versionRoot}: a {@code [version, root]} pair. */
  VERSION_ROOT("versionRoot"),
  /** {@code stateEntry}: a {@code [stateKey, value]} pair. */
  STATE_ENTRY("stateEntry"),
  /** {@code verifiedState}: a verified state. */
  VERIFIED_STATE("verifiedState"),
  /** {@code snapshotChunk}: a snapshot chunk. */
  SNAPSHOT_CHUNK("snapshotChunk"),
  /** {@code snapshotReader}: a snapshot reader. */
  SNAPSHOT_READER("snapshotReader"),
  /** {@code snapshot}: a snapshot. */
  SNAPSHOT("snapshot"),
  /** {@code delta}: a delta. */
  DELTA("delta"),
  /** {@code replica}: a replica. */
  REPLICA("replica"),
  /** {@code program}: a program. */
  PROGRAM("program"),
  /** {@code compiledProgram}: a compiled program ({@code Jlvm.Compiled}). */
  COMPILED_PROGRAM("compiledProgram"),
  /** {@code bindings}: host bindings. */
  BINDINGS("bindings"),
  /** {@code gasSchedule}: a published gas schedule. */
  GAS_SCHEDULE("gasSchedule"),
  /** {@code programSource}: a program, or a program's text or canonical CBOR. */
  PROGRAM_SOURCE("programSource"),
  /** {@code givenProgram}: a program, a compiled program, or a program's text or canonical CBOR. */
  GIVEN_PROGRAM("givenProgram"),
  /** {@code givenData}: a value, or data's text or canonical CBOR. */
  GIVEN_DATA("givenData"),
  /** {@code input}: a program's or data's text or canonical CBOR ({@code Jlvm.Input}). */
  INPUT("input");

  private final String wire;

  HostType(String wire) {
    this.wire = wire;
  }

  /**
   * Its name in the schema: for presentation and the wire, never to branch on.
   *
   * @return the name
   */
  public String wire() {
    return wire;
  }
}
