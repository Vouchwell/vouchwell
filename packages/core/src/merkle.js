import { sha256, LEAF_PREFIX, NODE_PREFIX, equalBytes } from './hash.js';

/**
 * RFC 6962 Merkle tree — the same construction Certificate Transparency uses.
 *
 * Two proofs matter here, and they answer different questions:
 *
 *   inclusion   "receipt #4,201 is in the log you published" — for anyone
 *               holding a single receipt who wants to tie it to a root.
 *   consistency "the log you published today still contains, unmodified,
 *               everything you published last Tuesday" — this is the one that
 *               makes deletion and back-dating detectable. Without it an
 *               operator can quietly rewrite history and re-sign a new root.
 */

/** Root of the empty tree, per RFC 6962 §2.1. */
const EMPTY_ROOT = sha256(Buffer.alloc(0));

/**
 * @param {Buffer} data  The canonical bytes of a receipt.
 * @returns {Buffer}
 */
export function leafHash(data) {
  return sha256(LEAF_PREFIX, data);
}

/**
 * @param {Buffer} left
 * @param {Buffer} right
 * @returns {Buffer}
 */
export function nodeHash(left, right) {
  return sha256(NODE_PREFIX, left, right);
}

/**
 * Largest power of two strictly less than n. Defined only for n > 1.
 *
 * @param {number} n
 * @returns {number}
 */
function splitPoint(n) {
  let k = 1;
  while (k << 1 < n) k <<= 1;
  return k;
}

/**
 * Merkle tree head over a slice of leaf hashes.
 *
 * @param {Buffer[]} leaves
 * @returns {Buffer}
 */
export function merkleRoot(leaves) {
  if (leaves.length === 0) return EMPTY_ROOT;
  if (leaves.length === 1) return leaves[0];
  const k = splitPoint(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/**
 * An append-only tree that keeps roots and proofs cheap.
 *
 * It holds the hash of every *complete* subtree: `_nodes[d][i]` covers leaves
 * `i·2^d` up to `(i+1)·2^d`. An append adds a leaf and whichever subtrees it
 * completes, one hash each and one per append on average, and nothing already
 * there ever changes.
 *
 * That is enough for everything. RFC 6962 splits a range of leaves at the
 * largest power of two inside it, so the left half is always one of these
 * complete subtrees, already hashed, and only the right edge is left to fold:
 * at most log₂(n) hashes, for the tree at any size it has ever had. Working
 * from the leaves instead costs the whole tree each time. Checking a log
 * against its own checkpoints does it once per checkpoint: 100 of them over
 * 20,000 entries took three seconds, and now takes a few milliseconds.
 */
export class MerkleTree {
  /** @param {Buffer[]} [leaves] Existing leaf hashes, oldest first. */
  constructor(leaves = []) {
    /** @type {Buffer[]} */
    this.leaves = [];
    /** Complete subtrees by height; `_nodes[0]` is `leaves`. @type {Buffer[][]} */
    this._nodes = [this.leaves];
    /**
     * Folds of the right edge at the current size, by where they start. Every
     * proof against the current root needs some of the same few.
     * @type {Map<number, Buffer>}
     */
    this._edge = new Map();
    for (const l of leaves) this.append(l);
  }

  /** @returns {number} */
  get size() {
    return this.leaves.length;
  }

  /**
   * @param {Buffer} hash  A leaf hash, already domain-tagged by `leafHash`.
   * @returns {number} The index the leaf was stored at.
   */
  append(hash) {
    const at = this.leaves.length;
    this.leaves.push(hash);
    this._edge.clear();
    // An odd index completes a pair, whose parent may complete one in turn.
    let i = at;
    for (let d = 0; (i & 1) === 1; d++) {
      const level = this._nodes[d];
      if (this._nodes.length === d + 1) this._nodes.push([]);
      this._nodes[d + 1].push(nodeHash(level[i - 1], level[i]));
      i >>>= 1;
    }
    return at;
  }

  /**
   * The root over leaves `lo` up to `hi`, where the range is one RFC 6962's
   * splitting produces: `lo` a multiple of the power of two it splits at.
   *
   * @param {number} lo
   * @param {number} hi
   * @returns {Buffer}
   * @private
   */
  _range(lo, hi) {
    const n = hi - lo;
    if ((n & (n - 1)) === 0) {
      const d = 31 - Math.clz32(n);
      return this._nodes[d][lo / n];
    }
    const edge = hi === this.leaves.length;
    const kept = edge ? this._edge.get(lo) : undefined;
    if (kept) return kept;
    const k = splitPoint(n);
    const hash = nodeHash(this._range(lo, lo + k), this._range(lo + k, hi));
    if (edge) this._edge.set(lo, hash);
    return hash;
  }

  /** @returns {Buffer} */
  get root() {
    return this.leaves.length === 0 ? EMPTY_ROOT : this._range(0, this.leaves.length);
  }

  /**
   * Root the tree had when it held exactly `size` leaves. Needed to check a
   * historical checkpoint against the log as it stands now.
   *
   * @param {number} size
   * @returns {Buffer}
   */
  rootAt(size) {
    if (!Number.isInteger(size) || size < 0 || size > this.leaves.length) {
      throw new RangeError(`size ${size} out of range for tree of ${this.leaves.length}`);
    }
    return size === 0 ? EMPTY_ROOT : this._range(0, size);
  }

  /**
   * PATH(m, D[n]) from RFC 6962 §2.1.1.
   *
   * @param {number} index
   * @param {number} [treeSize]  Defaults to the current size.
   * @returns {Buffer[]}
   */
  inclusionProof(index, treeSize = this.leaves.length) {
    if (!Number.isInteger(treeSize) || treeSize > this.leaves.length) {
      throw new RangeError(`size ${treeSize} out of range for tree of ${this.leaves.length}`);
    }
    if (!Number.isInteger(index) || index < 0 || index >= treeSize) {
      throw new RangeError(`leaf index ${index} out of range for ${treeSize} leaves`);
    }
    /** @type {Buffer[]} */
    const proof = [];
    let lo = 0;
    let hi = treeSize;
    while (hi - lo > 1) {
      const mid = lo + splitPoint(hi - lo);
      if (index < mid) {
        proof.push(this._range(mid, hi));
        hi = mid;
      } else {
        proof.push(this._range(lo, mid));
        lo = mid;
      }
    }
    // Walked from the root down; a proof is read from the leaf up.
    return proof.reverse();
  }

  /**
   * PROOF(m, D[n]) from RFC 6962 §2.1.2.
   *
   * @param {number} fromSize
   * @param {number} [toSize]  Defaults to the current size.
   * @returns {Buffer[]}
   */
  consistencyProof(fromSize, toSize = this.leaves.length) {
    if (!Number.isInteger(toSize) || toSize < 0 || toSize > this.leaves.length) {
      throw new RangeError(`size ${toSize} out of range for tree of ${this.leaves.length}`);
    }
    if (!Number.isInteger(fromSize) || fromSize < 0 || fromSize > toSize) {
      throw new RangeError(`fromSize ${fromSize} out of range for ${toSize} leaves`);
    }
    if (fromSize === 0 || fromSize === toSize) return [];
    /** @type {Buffer[]} */
    const proof = [];
    let lo = 0;
    let hi = toSize;
    // The old tree's own root is not sent while it is still a subtree of the
    // range being walked: whoever checks this already has it.
    let sendLast = false;
    while (fromSize !== hi) {
      const mid = lo + splitPoint(hi - lo);
      if (fromSize <= mid) {
        proof.push(this._range(mid, hi));
        hi = mid;
      } else {
        proof.push(this._range(lo, mid));
        lo = mid;
        sendLast = true;
      }
    }
    if (sendLast) proof.push(this._range(lo, hi));
    return proof.reverse();
  }
}

/**
 * PATH(m, D[n]) from RFC 6962 §2.1.1 — the sibling hashes from a leaf up to
 * the root, bottom-first.
 *
 * @param {Buffer[]} leaves
 * @param {number} index
 * @returns {Buffer[]}
 */
export function inclusionProof(leaves, index) {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) {
    throw new RangeError(`leaf index ${index} out of range for ${leaves.length} leaves`);
  }
  if (leaves.length === 1) return [];
  const k = splitPoint(leaves.length);
  if (index < k) {
    return [...inclusionProof(leaves.slice(0, k), index), merkleRoot(leaves.slice(k))];
  }
  return [...inclusionProof(leaves.slice(k), index - k), merkleRoot(leaves.slice(0, k))];
}

/**
 * Recompute the root a proof implies, then compare. Returns false rather than
 * throwing on malformed input: a verifier is fed hostile data by definition.
 *
 * @param {object} args
 * @param {Buffer} args.leafHash
 * @param {number} args.index
 * @param {number} args.treeSize
 * @param {Buffer[]} args.proof
 * @param {Buffer} args.root
 * @returns {boolean}
 */
export function verifyInclusion({ leafHash: leaf, index, treeSize, proof, root }) {
  if (!Number.isInteger(index) || !Number.isInteger(treeSize)) return false;
  if (index < 0 || treeSize <= 0 || index >= treeSize) return false;

  let fn = index;
  let sn = treeSize - 1;
  let acc = leaf;

  for (const sibling of proof) {
    if (sn === 0) return false;
    if (sibling.length !== 32) return false;
    if ((fn & 1) === 1 || fn === sn) {
      acc = nodeHash(sibling, acc);
      while (fn !== 0 && (fn & 1) === 0) {
        fn >>>= 1;
        sn >>>= 1;
      }
    } else {
      acc = nodeHash(acc, sibling);
    }
    fn >>>= 1;
    sn >>>= 1;
  }

  // A proof that runs out before reaching the root proves nothing.
  if (sn !== 0) return false;
  return equalBytes(acc, root);
}

/**
 * PROOF(m, D[n]) from RFC 6962 §2.1.2 — evidence that the size-m tree is a
 * prefix of the size-n tree.
 *
 * @param {Buffer[]} leaves  The larger (current) leaf set.
 * @param {number} fromSize  The smaller, historical size m.
 * @returns {Buffer[]}
 */
export function consistencyProof(leaves, fromSize) {
  const n = leaves.length;
  if (!Number.isInteger(fromSize) || fromSize < 0 || fromSize > n) {
    throw new RangeError(`fromSize ${fromSize} out of range for ${n} leaves`);
  }
  if (fromSize === 0 || fromSize === n) return [];
  return subProof(leaves, fromSize, true);
}

/**
 * @param {Buffer[]} leaves
 * @param {number} m
 * @param {boolean} isRootOfOld  True while the old root is still an exact
 *   subtree root of the path we are walking, so it need not be sent.
 * @returns {Buffer[]}
 */
function subProof(leaves, m, isRootOfOld) {
  const n = leaves.length;
  if (m === n) return isRootOfOld ? [] : [merkleRoot(leaves)];
  const k = splitPoint(n);
  if (m <= k) {
    return [...subProof(leaves.slice(0, k), m, isRootOfOld), merkleRoot(leaves.slice(k))];
  }
  return [...subProof(leaves.slice(k), m - k, false), merkleRoot(leaves.slice(0, k))];
}

/**
 * Check that `secondRoot` is an append-only extension of `firstRoot`.
 *
 * This is the check an auditor runs on a schedule. If it ever fails, the log
 * operator has rewritten history — no further interpretation required.
 *
 * @param {object} args
 * @param {number} args.firstSize
 * @param {number} args.secondSize
 * @param {Buffer} args.firstRoot
 * @param {Buffer} args.secondRoot
 * @param {Buffer[]} args.proof
 * @returns {boolean}
 */
export function verifyConsistency({ firstSize, secondSize, firstRoot, secondRoot, proof }) {
  if (!Number.isInteger(firstSize) || !Number.isInteger(secondSize)) return false;
  if (firstSize < 0 || secondSize < firstSize) return false;

  if (firstSize === secondSize) {
    return proof.length === 0 && equalBytes(firstRoot, secondRoot);
  }
  // Everything extends the empty tree; there is nothing to prove.
  if (firstSize === 0) return proof.length === 0;

  let fn = firstSize - 1;
  let sn = secondSize - 1;
  // Strip the trailing ones: those levels are shared by both roots.
  while ((fn & 1) === 1) {
    fn >>>= 1;
    sn >>>= 1;
  }

  if (proof.length === 0) return false;
  let i = 0;
  let fr;
  let sr;
  if (fn !== 0) {
    // The old root was not a complete subtree, so its left edge is supplied.
    fr = proof[i];
    sr = proof[i];
    i++;
  } else {
    fr = firstRoot;
    sr = firstRoot;
  }

  for (; i < proof.length; i++) {
    const p = proof[i];
    if (sn === 0) return false;
    if (p.length !== 32) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = nodeHash(p, fr);
      sr = nodeHash(p, sr);
      while (fn !== 0 && (fn & 1) === 0) {
        fn >>>= 1;
        sn >>>= 1;
      }
    } else {
      sr = nodeHash(sr, p);
    }
    fn >>>= 1;
    sn >>>= 1;
  }

  if (sn !== 0) return false;
  return equalBytes(fr, firstRoot) && equalBytes(sr, secondRoot);
}
