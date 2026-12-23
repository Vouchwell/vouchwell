"""RFC 6962 Merkle trees, proofs and their verification.

A line-for-line port of packages/core/src/merkle.js, and checked against the
same Certificate Transparency reference tree in the tests.
"""

from __future__ import annotations

from typing import Sequence

from .hashing import LEAF_PREFIX, NODE_PREFIX, equal_bytes, sha256

EMPTY_ROOT = sha256(b"")


def leaf_hash(data: bytes) -> bytes:
    return sha256(LEAF_PREFIX, data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_PREFIX, left, right)


def _split_point(n: int) -> int:
    """The largest power of two strictly less than n."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    if not leaves:
        return EMPTY_ROOT
    if len(leaves) == 1:
        return leaves[0]
    k = _split_point(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    if not isinstance(index, int) or index < 0 or index >= len(leaves):
        raise IndexError(f"leaf index {index} out of range for {len(leaves)} leaves")
    if len(leaves) == 1:
        return []
    k = _split_point(len(leaves))
    if index < k:
        return inclusion_proof(leaves[:k], index) + [merkle_root(leaves[k:])]
    return inclusion_proof(leaves[k:], index - k) + [merkle_root(leaves[:k])]


def consistency_proof(leaves: Sequence[bytes], from_size: int) -> list[bytes]:
    n = len(leaves)
    if not isinstance(from_size, int) or from_size < 0 or from_size > n:
        raise IndexError(f"from_size {from_size} out of range for {n} leaves")
    if from_size in (0, n):
        return []
    return _sub_proof(leaves, from_size, True)


def _sub_proof(leaves: Sequence[bytes], m: int, is_root_of_old: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if is_root_of_old else [merkle_root(leaves)]
    k = _split_point(n)
    if m <= k:
        return _sub_proof(leaves[:k], m, is_root_of_old) + [merkle_root(leaves[k:])]
    return _sub_proof(leaves[k:], m - k, False) + [merkle_root(leaves[:k])]


def verify_inclusion(leaf: bytes, index: int, tree_size: int, proof: Sequence[bytes], root: bytes) -> bool:
    if not isinstance(index, int) or not isinstance(tree_size, int):
        return False
    if index < 0 or tree_size <= 0 or index >= tree_size:
        return False
    fn, sn, acc = index, tree_size - 1, leaf
    for sibling in proof:
        if sn == 0 or len(sibling) != 32:
            return False
        if fn & 1 or fn == sn:
            acc = node_hash(sibling, acc)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            acc = node_hash(acc, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and equal_bytes(acc, root)


def verify_consistency(
    first_size: int, second_size: int, first_root: bytes, second_root: bytes, proof: Sequence[bytes]
) -> bool:
    if not isinstance(first_size, int) or not isinstance(second_size, int):
        return False
    if first_size < 0 or second_size < first_size:
        return False
    if first_size == second_size:
        return len(proof) == 0 and equal_bytes(first_root, second_root)
    if first_size == 0:
        return len(proof) == 0
    fn, sn = first_size - 1, second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if not proof:
        return False
    i = 0
    if fn:
        fr = sr = proof[0]
        i = 1
    else:
        fr = sr = first_root
    for p in proof[i:]:
        if sn == 0 or len(p) != 32:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(p, fr)
            sr = node_hash(p, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and equal_bytes(fr, first_root) and equal_bytes(sr, second_root)


class MerkleTree:
    """Append-only tree with cheap roots and proofs.

    Holds the hash of every *complete* subtree: ``_nodes[d][i]`` covers leaves
    ``i * 2**d`` up to ``(i + 1) * 2**d``. RFC 6962 splits a range at the largest
    power of two inside it, so the left half is always one of those and only
    the right edge is left to fold: a root or a proof, at any size the tree has
    had, takes at most a few times log2(n) hashes rather than all of them.
    """

    def __init__(self, leaves: Sequence[bytes] = ()) -> None:
        self.leaves: list[bytes] = []
        self._nodes: list[list[bytes]] = [self.leaves]
        #: Folds of the right edge at the current size, by where they start.
        self._edge: dict[int, bytes] = {}
        for leaf in leaves:
            self.append(leaf)

    @property
    def size(self) -> int:
        return len(self.leaves)

    def append(self, h: bytes) -> int:
        at = len(self.leaves)
        self.leaves.append(h)
        self._edge.clear()
        # An odd index completes a pair, whose parent may complete one in turn.
        i, d = at, 0
        while i & 1:
            if len(self._nodes) == d + 1:
                self._nodes.append([])
            level = self._nodes[d]
            self._nodes[d + 1].append(node_hash(level[i - 1], level[i]))
            i >>= 1
            d += 1
        return at

    def _range(self, lo: int, hi: int) -> bytes:
        """The root over leaves ``lo`` to ``hi``, a range RFC 6962's splitting makes."""
        n = hi - lo
        if n & (n - 1) == 0:
            return self._nodes[n.bit_length() - 1][lo // n]
        edge = hi == len(self.leaves)
        if edge and lo in self._edge:
            return self._edge[lo]
        k = _split_point(n)
        h = node_hash(self._range(lo, lo + k), self._range(lo + k, hi))
        if edge:
            self._edge[lo] = h
        return h

    def _check_size(self, size: int) -> None:
        if not isinstance(size, int) or size < 0 or size > len(self.leaves):
            raise IndexError(f"size {size} out of range for tree of {len(self.leaves)}")

    @property
    def root(self) -> bytes:
        return self.root_at(len(self.leaves))

    def root_at(self, size: int) -> bytes:
        self._check_size(size)
        return self._range(0, size) if size else EMPTY_ROOT

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> list[bytes]:
        n = len(self.leaves) if tree_size is None else tree_size
        self._check_size(n)
        if not isinstance(index, int) or index < 0 or index >= n:
            raise IndexError(f"leaf index {index} out of range for {n} leaves")
        proof, lo, hi = [], 0, n
        while hi - lo > 1:
            mid = lo + _split_point(hi - lo)
            if index < mid:
                proof.append(self._range(mid, hi))
                hi = mid
            else:
                proof.append(self._range(lo, mid))
                lo = mid
        proof.reverse()  # walked from the root down; read from the leaf up
        return proof

    def consistency_proof(self, from_size: int, to_size: int | None = None) -> list[bytes]:
        n = len(self.leaves) if to_size is None else to_size
        self._check_size(n)
        if not isinstance(from_size, int) or from_size < 0 or from_size > n:
            raise IndexError(f"from_size {from_size} out of range for {n} leaves")
        if from_size in (0, n):
            return []
        proof, lo, hi, send_last = [], 0, n, False
        while from_size != hi:
            mid = lo + _split_point(hi - lo)
            if from_size <= mid:
                proof.append(self._range(mid, hi))
                hi = mid
            else:
                proof.append(self._range(lo, mid))
                lo = mid
                send_last = True  # the old root is no longer a subtree here
        if send_last:
            proof.append(self._range(lo, hi))
        proof.reverse()
        return proof
