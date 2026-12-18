import { describe, expect, it, vi } from "vitest";

// The width-3 permutation is Poseidon's compression, and it reads its parameters' width once: this file's constants
// module counts those reads, so each compression is counted, never timed
const compressions = vi.hoisted(() => ({ count: 0 }));
vi.mock(import("../src/poseidon-constants.js"), async (original) => {
  const m = await original();
  const counted = new Proxy(m.WIDTH3, {
    get(target, key, receiver): unknown {
      if (key === "t") compressions.count++;
      return Reflect.get(target, key, receiver);
    },
  });
  return { ...m, WIDTH3: counted };
});

import { poseidon } from "../src/index.js";
import { expectErr, expectOk } from "./vectors.js";

const fr = (d: bigint): poseidon.Fr => expectOk(poseidon.Fr.of(d), "field element");

/** `f`'s answer, and how many compressions it made. */
function counted<A>(f: () => A): readonly [A, number] {
  const before = compressions.count;
  const a = f();
  return [a, compressions.count - before];
}

/** The compressions a tree of `depth` makes for leaves at `positions`, all non-zero: each level hashes each parent once. */
function pathCompressions(depth: number, positions: readonly bigint[]): number {
  let level = new Set(positions);
  let total = 0;
  for (let i = 0; i < depth; i++) {
    level = new Set([...level].map((p) => p >> 1n));
    total += level.size;
  }
  return total;
}

// zk.md section 4, "Building": the depth, then each position as its entry is read, before anything is hashed, the
// empty subtrees included, as Rust's tree_root and Scala's fromEntries check them
describe("treeRoot checks the depth and every position before it hashes anything", () => {
  const depth = 8;
  const entries: (readonly [bigint, poseidon.Fr])[] = Array.from({ length: 64 }, (_, i) => [BigInt(i * 3), fr(BigInt(i + 1))] as const);

  it("refuses a last position outside the tree, or a depth outside 1..MAX_DEPTH, with no compression", () => {
    const [above, aboveWork] = counted(() => poseidon.treeRoot(depth, [...entries, [256n, fr(1n)]]));
    expect(expectErr(above, "256")).toStrictEqual({ kind: "Position", negative: false, positionBits: 9, depth: 8 });
    expect(aboveWork, "compressions before the refusal").toBe(0);
    const [below, belowWork] = counted(() => poseidon.treeRoot(depth, [...entries, [-1n, fr(1n)]]));
    expect(expectErr(below, "-1")).toStrictEqual({ kind: "Position", negative: true, positionBits: 1, depth: 8 });
    expect(belowWork, "compressions before the refusal").toBe(0);
    const [deep, deepWork] = counted(() => poseidon.treeRoot(poseidon.MAX_DEPTH + 1, entries));
    expect(expectErr(deep, "depth")).toStrictEqual({ kind: "Depth", negative: false, depthBits: 9 });
    expect(deepWork, "compressions before the refusal").toBe(0);
  });

  it("reads no entry after the first refused, from a lazy iterable", () => {
    let reads = 0;
    function* lazy(): Generator<readonly [bigint, poseidon.Fr]> {
      yield [-1n, fr(1n)];
      for (let i = 0; i < 1 << 20; i++) {
        reads++;
        yield [BigInt(i), fr(1n)];
      }
    }
    const [refused, work] = counted(() => poseidon.treeRoot(depth, lazy()));
    expect(expectErr(refused, "-1")).toStrictEqual({ kind: "Position", negative: true, positionBits: 1, depth: 8 });
    expect([reads, work], "entries read and compressions after the refusal").toStrictEqual([0, 0]);
  });

  it("hashes the empty subtrees, then each level's parents once, when every check passes", () => {
    const [root, work] = counted(() => poseidon.treeRoot(depth, entries));
    expectOk(root, "the root");
    expect(work, "the empty subtrees, then each parent").toBe(depth + pathCompressions(depth, entries.map(([p]) => p)));
  });
});
