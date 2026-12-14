import { afterEach, describe, expect, it, vi } from "vitest";

import type { feedFitting as FeedFitting } from "../src/cbor.js";
import type { startHashOf as StartHashOf } from "../src/hash.js";
import { BloomFilter, cbor, Value } from "../src/index.js";
import { expectOk } from "./vectors.js";

// a value is hashed by one feedFitting of it into a hash from startHashOf, which this file's modules note
const feedFitting = vi.hoisted(() => vi.fn<typeof FeedFitting>());
vi.mock(import("../src/cbor.js"), async (original) => {
  const m = await original();
  feedFitting.mockImplementation(m.feedFitting);
  return { ...m, feedFitting };
});
const startHashOf = vi.hoisted(() => vi.fn<typeof StartHashOf>());
vi.mock(import("../src/hash.js"), async (original) => {
  const m = await original();
  startHashOf.mockImplementation(m.startHashOf);
  return { ...m, startHashOf };
});

// Every value's cached weight, then its encoded length, is checked before any hash is started (conformance.md section
// 4). Work is counted, never timed.
describe("a filter's values", () => {
  afterEach(() => {
    feedFitting.mockClear();
    startHashOf.mockClear();
  });

  const chunk = expectOk(Value.bytes(new Uint8Array(1 << 20)), "a MiB");
  // 2048 references to one MiB: a value of 2 GiB, past the limit, built in a few KiB
  const heavy = expectOk(Value.array(Array.from({ length: 2048 }, () => chunk)), "2 GiB, shared");
  const ledger = BloomFilter.ledger();
  const tooLarge = { ok: false, error: { kind: "TooLarge", limit: cbor.MAX_ENCODED_BYTES } };

  it("refuses a later value past the limit before it hashes an earlier one", () => {
    expect(ledger.addValues([chunk, heavy])).toStrictEqual(tooLarge);
    expect(feedFitting, "no value is fed").not.toHaveBeenCalled();
    expect(startHashOf, "no hash is started, not even with the tag").not.toHaveBeenCalled();
  });

  it("refuses a membership query past the limit before it starts a hash", () => {
    expect(ledger.containsValue(heavy)).toStrictEqual(tooLarge);
    expect(feedFitting, "the value is not fed").not.toHaveBeenCalled();
    expect(startHashOf, "no hash is started, not even with the tag").not.toHaveBeenCalled();
  });

  it("hashes each value once all are within it", () => {
    expectOk(ledger.addValues([chunk, Value.null]), "two values");
    expect(feedFitting).toHaveBeenCalledTimes(2);
    expect(startHashOf).toHaveBeenCalledTimes(2);
  });
});
