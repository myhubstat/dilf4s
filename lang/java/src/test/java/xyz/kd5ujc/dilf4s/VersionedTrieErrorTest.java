package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.RootComponent;
import xyz.kd5ujc.dilf4s.error.VersionedTrieError;

final class VersionedTrieErrorTest {

  @Test
  void versionRefusalsHoldTheirTypedDetails() {
    assertEquals(new VersionedTrieError.InvalidVersion(new VersionedTrieError.VersionRefusal.Width(VersionedTrieError.VersionKeyFormat.UNSIGNED_LONG, 0, 8)),
      err(VersionedTrie.versionKey(0, 1), "invalid width"));
    assertEquals(new VersionedTrieError.InvalidVersion(new VersionedTrieError.VersionRefusal.ValueRange(256, 255)),
      err(VersionedTrie.versionKey(1, 256), "outside range"));
    assertEquals(new VersionedTrieError.InvalidVersion(new VersionedTrieError.VersionRefusal.EncodedWidth(8, 7)),
      err(VersionedTrie.version(8, new byte[7]), "wrong encoded width"));
  }

  @Test
  void verificationRefusalsHoldTheirTypedDetails() throws IOException {
    final Value.Map vectors = file("versioned_trie_v3.json");
    final Value.Map row = rows(vectors, "proofs").getFirst();
    assertEquals("current-keys", str(row, "name"));
    final Value proof = cbor(str(row, "cbor"));
    final byte[] root = hexAt(vectors, "root");
    final Hashing.Algorithm hash = Hashing.Algorithm.SHA_256;
    assertEquals(new VersionedTrieError.RootMismatch(RootComponent.ROOT, Optional.of("00".repeat(32)), Optional.of(str(vectors, "root"))),
      err(VersionedTrie.verifyState(8, hash, new byte[32], proof), "wrong trusted root"));
    assertEquals(new VersionedTrieError.Malformed(new VersionedTrieError.MalformedReason.MissingProof(VersionedTrieError.ProofPart.HISTORY)),
      err(VersionedTrie.verifyHead(8, hash, root, proof), "missing history"));
    final VersionedTrie.State state = ok(VersionedTrie.verifyState(8, hash, root, proof), "current state");
    assertEquals(new VersionedTrieError.NotCovered(new VersionedTrieError.ProofQuery.Key(new Preview("meta", 4, false))), err(state.lookup("meta"), "uncovered key"));
  }

  @Test
  void theVersionsAQueryNamesAreCheckedBeforeTheProofIsDecoded() {
    // a proof that does not decode, against a root of the right width: each query's own argument answers first
    final Value proof = textValue("not a proof");
    final byte[] root = new byte[32];
    final Hashing.Algorithm hash = Hashing.Algorithm.SHA_256;
    final VersionedTrieError negative =
      new VersionedTrieError.InvalidVersion(new VersionedTrieError.VersionRefusal.ValueRange(-1, Long.MAX_VALUE));
    assertEquals(negative, err(VersionedTrie.verifyVersion(8, hash, root, proof, -1), "verifyVersion"));
    assertEquals(negative, err(VersionedTrie.verifyHistoricalKey(8, hash, root, proof, -1), "verifyHistoricalKey"));
    assertEquals(negative, err(VersionedTrie.verifyAsOf(8, hash, root, proof, -1), "verifyAsOf"));
    assertEquals(negative, err(VersionedTrie.verifyVersions(8, hash, root, proof, -1, OptionalLong.empty(), List.of()), "from"));
    assertEquals(negative, err(VersionedTrie.verifyVersions(8, hash, root, proof, 0, OptionalLong.of(-1), List.of()), "until"));
    assertEquals(negative, err(VersionedTrie.verifyVersions(8, hash, root, proof, 0, OptionalLong.empty(), List.of(Map.entry(-1L, new byte[32]))), "a claim's version"));
    // a claimed state root of another width is a malformed argument, refused before the proof is decoded
    assertEquals(
      new VersionedTrieError.Malformed(new VersionedTrieError.MalformedReason.Digest(
        new HashError.InvalidLength(Hashing.Algorithm.SHA_256, 32, 31), VersionedTrieError.DigestSubject.STATE_ROOT)),
      err(VersionedTrie.verifyVersions(8, hash, root, proof, 0, OptionalLong.empty(), List.of(Map.entry(1L, new byte[31]))), "a claim's root"));
  }
}
