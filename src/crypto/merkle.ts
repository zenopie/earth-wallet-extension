// Depth-32 Poseidon2 Merkle tree (PRIVACY_FORMATS.md §8).
// Empty leaf = 0; node = H(left, right).
// Stores sparse populated nodes so computing root and auth paths is fast even for large trees.

import { poseidon2Hash } from "./poseidon2";

export const MERKLE_DEPTH = 32;

let cachedZeroHashes: bigint[] | null = null;
export function zeroHashes(): readonly bigint[] {
  if (!cachedZeroHashes) {
    const z: bigint[] = new Array(MERKLE_DEPTH + 1);
    z[0] = 0n;
    for (let d = 0; d < MERKLE_DEPTH; d++) {
      z[d + 1] = poseidon2Hash([z[d], z[d]]);
    }
    cachedZeroHashes = z;
  }
  return cachedZeroHashes;
}

export class PoseidonMerkleTree {
  readonly depth: number;
  private levels: Map<number, bigint>[];
  private count = 0;

  constructor(depth = MERKLE_DEPTH) {
    this.depth = depth;
    this.levels = Array.from({ length: depth + 1 }, () => new Map<number, bigint>());
  }

  get size(): number {
    return this.count;
  }

  getLeaf(index: number): bigint {
    return this.levels[0].get(index) ?? 0n;
  }

  setLeaf(index: number, leaf: bigint): void {
    if (index >= this.count) this.count = index + 1;
    const z = zeroHashes();
    let curIdx = index;
    let curVal = leaf;
    this.levels[0].set(curIdx, curVal);
    for (let lvl = 0; lvl < this.depth; lvl++) {
      const siblingIdx = curIdx ^ 1;
      const sibling = this.levels[lvl].get(siblingIdx) ?? z[lvl];
      const left = (curIdx & 1) === 0 ? curVal : sibling;
      const right = (curIdx & 1) === 0 ? sibling : curVal;
      curVal = poseidon2Hash([left, right]);
      curIdx = Math.floor(curIdx / 2);
      this.levels[lvl + 1].set(curIdx, curVal);
    }
  }

  /** Bulk append leaves starting at current size, recomputing internal layers level-by-level. */
  appendLeaves(leaves: readonly bigint[]): void {
    if (leaves.length === 0) return;
    const startIdx = this.count;
    for (let i = 0; i < leaves.length; i++) {
      this.levels[0].set(startIdx + i, leaves[i]);
    }
    this.count += leaves.length;

    const z = zeroHashes();
    let dirtyStart = Math.floor(startIdx / 2);
    let dirtyEnd = Math.floor((this.count - 1) / 2);
    for (let lvl = 0; lvl < this.depth; lvl++) {
      const src = this.levels[lvl];
      const dst = this.levels[lvl + 1];
      for (let p = dirtyStart; p <= dirtyEnd; p++) {
        const left = src.get(p * 2) ?? z[lvl];
        const right = src.get(p * 2 + 1) ?? z[lvl];
        dst.set(p, poseidon2Hash([left, right]));
      }
      dirtyStart = Math.floor(dirtyStart / 2);
      dirtyEnd = Math.floor(dirtyEnd / 2);
    }
  }

  root(): bigint {
    return this.levels[this.depth].get(0) ?? zeroHashes()[this.depth];
  }

  path(index: number): { siblings: bigint[]; indices: number[] } {
    const z = zeroHashes();
    const siblings: bigint[] = new Array(this.depth);
    const indices: number[] = new Array(this.depth);
    let cur = index;
    for (let lvl = 0; lvl < this.depth; lvl++) {
      indices[lvl] = cur & 1;
      siblings[lvl] = this.levels[lvl].get(cur ^ 1) ?? z[lvl];
      cur = Math.floor(cur / 2);
    }
    return { siblings, indices };
  }

  serializeLeaves(): string[] {
    const out: string[] = new Array(this.count);
    for (let i = 0; i < this.count; i++) {
      out[i] = (this.levels[0].get(i) ?? 0n).toString(16);
    }
    return out;
  }

  static fromSerializedLeaves(hexLeaves: readonly string[], depth = MERKLE_DEPTH): PoseidonMerkleTree {
    const tree = new PoseidonMerkleTree(depth);
    const bigs = hexLeaves.map((h) => (h ? BigInt("0x" + h) : 0n));
    tree.appendLeaves(bigs);
    return tree;
  }
}
