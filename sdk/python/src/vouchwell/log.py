"""The local log, and bundle verification. Mirrors packages/core/src/log.js.

The directory layout is the one the JavaScript CLI reads and writes, so a log
written here passes ``vw verify``, and a bundle exported here passes
``vw check``, and the other way round:

    config.json        {log, created, kid}
    key.pem            the log's Ed25519 key, PKCS#8 (keep private)
    keyring.json       kid → public key, for this log and trusted witnesses
    entries.jsonl      one canonical receipt per line
    checkpoints.jsonl  one signed checkpoint per line
    salts.jsonl        one {seq, params, result?} per line (keep private)
    .gitignore         keeps key.pem and salts.jsonl out of a commit

Several processes can write one log, in either language: every write takes the
log's lock and first reads what others have added (see ``files.py``).

Files are written as bytes with ``\\n`` line endings on every platform, so a
log written on Windows is byte-identical to one written anywhere else.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Optional, Union

from .canonical import canonical_bytes, canonicalize
from .checkpoint import build_checkpoint, checkpoint_digest, sign_checkpoint, verify_checkpoint
from .files import append_line, ignore_secrets, mend_tail, read_rows, replace_file, writer_lock
from .hashing import from_hex, to_hex
from .keys import Identity, generate_identity, identity_from_pem, identity_from_public_key, verify
from .merkle import MerkleTree, leaf_hash, verify_consistency, verify_inclusion
from .receipt import GENESIS_PREV, build_receipt, entry_hash, now_iso, open_seal, sign_receipt, verify_chain, verify_receipt

FILES = {
    "config": "config.json",
    "key": "key.pem",
    "keyring": "keyring.json",
    "entries": "entries.jsonl",
    "checkpoints": "checkpoints.jsonl",
    "salts": "salts.jsonl",
}

PathLike = Union[str, "os.PathLike[str]"]


def _write(p: Path, text: str, private: bool = False) -> None:
    data = text.encode("utf-8")
    if private:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    else:
        p.write_bytes(data)


def _pretty(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


class ProofLog:
    """An append-only, signed, Merkle-committed log of receipts in a directory."""

    def __init__(self, directory: Path, config: dict, identity: Identity, keyring: dict, entries: list[dict], tree: MerkleTree, head: str):
        self.dir = directory
        self.config = config
        self.identity = identity
        self.keyring = keyring
        self.entries = entries
        self.tree = tree
        self.head = head
        #: Bytes of entries.jsonl read so far, so ``refresh`` reads only what is new.
        self._bytes = 0
        #: Bytes of an unfinished last line still in the file, which a read-only
        #: log leaves alone and ``audit`` reports.
        self.torn: Optional[int] = None

    # ── lifecycle ──────────────────────────────────────────────────────────

    @classmethod
    def create(cls, directory: PathLike, log_id: Optional[str] = None) -> "ProofLog":
        d = Path(directory)
        if (d / FILES["config"]).exists():
            raise FileExistsError(f"a Vouchwell log already exists at {d}")
        entries = d / FILES["entries"]
        if entries.exists() and entries.stat().st_size > 0:
            # A log that lost one small file, not an empty place for a new one.
            raise FileExistsError(
                f"{d} holds a log with receipts in it but no {FILES['config']}. Restore {FILES['config']} "
                "from a backup or version control; nothing here has been changed"
            )
        d.mkdir(parents=True, exist_ok=True)
        ignore_secrets(d)
        identity, pem = generate_identity()
        config = {"log": log_id or "lg_" + os.urandom(8).hex(), "created": now_iso(), "kid": identity.kid}
        _write(d / FILES["key"], pem, private=True)
        _write(d / FILES["keyring"], _pretty({identity.kid: identity.public_key}))
        _write(d / FILES["entries"], "")
        _write(d / FILES["checkpoints"], "")
        _write(d / FILES["salts"], "", private=True)
        # Last, since it is what makes the directory a log.
        _write(d / FILES["config"], _pretty(config))
        return cls.open(d)

    @classmethod
    def open(cls, directory: PathLike, read_only: bool = False) -> "ProofLog":
        d = Path(directory)
        if not (d / FILES["config"]).exists():
            raise FileNotFoundError(f"no Vouchwell log at {d} (create one with ProofLog.create or `vw init`)")
        config = json.loads((d / FILES["config"]).read_bytes().decode("utf-8"))
        keyring = json.loads((d / FILES["keyring"]).read_bytes().decode("utf-8"))
        if read_only:
            identity = identity_from_public_key(keyring[config["kid"]])
        else:
            identity = identity_from_pem((d / FILES["key"]).read_bytes().decode("ascii"))
            if identity.kid != config["kid"]:
                raise ValueError(f"key.pem does not match config: key is {identity.kid}, config says {config['kid']}")
        log = cls(d, config, identity, keyring, [], MerkleTree(), GENESIS_PREV)
        if read_only:
            log.refresh()
            log.torn = log._unfinished()
        else:
            # A line left by a writer that died is set aside now, so that what
            # this instance holds is everything the file does.
            with writer_lock(d):
                log._catch_up()
        return log

    @classmethod
    def open_or_create(cls, directory: PathLike) -> "ProofLog":
        d = Path(directory)
        return cls.open(d) if (d / FILES["config"]).exists() else cls.create(d)

    # ── reading what others write ──────────────────────────────────────────

    def refresh(self) -> list[dict]:
        """Read whatever other writers have appended since this instance last
        looked, and return it. Whole lines only: a fragment after the last
        newline is normally one another writer has not finished."""
        try:
            with open(self.dir / FILES["entries"], "rb") as f:
                size = f.seek(0, os.SEEK_END)
                if size < self._bytes:
                    raise ValueError(
                        f"entries.jsonl in {self.dir} is {size} bytes, shorter than the {self._bytes} already read: "
                        "it was truncated or rewritten"
                    )
                f.seek(self._bytes)
                data = f.read()
        except FileNotFoundError:
            return []
        end = data.rfind(b"\n") + 1
        added: list[dict] = []
        for line in data[:end].split(b"\n"):
            if not line.strip():
                continue
            try:
                receipt = json.loads(line)
            except ValueError as err:
                raise ValueError(f"entries.jsonl line {len(self.entries) + 1} is not valid JSON: {err}") from err
            self._take(receipt)
            added.append(receipt)
        self._bytes += end
        return added

    def _take(self, receipt: dict) -> None:
        self.entries.append(receipt)
        self.tree.append(leaf_hash(canonical_bytes(receipt)))
        self.head = entry_hash(receipt)

    def _unfinished(self) -> Optional[int]:
        """Look at what follows the last newline, for a log opened to read. A
        whole receipt there is read; the size of anything else is returned."""
        deadline = time.monotonic() + 1.0
        while True:
            with open(self.dir / FILES["entries"], "rb") as f:
                f.seek(self._bytes)
                tail = f.read()
            if not tail.strip():
                return None
            if b"\n" in tail:  # finished while we looked
                self.refresh()
                continue
            try:
                receipt = json.loads(tail)
            except ValueError:
                # Perhaps another writer's, partway through: give it a moment.
                if time.monotonic() < deadline:
                    time.sleep(0.01)
                    continue
                return len(tail)
            self._take(receipt)
            self._bytes += len(tail)
            return None

    def _catch_up(self) -> None:
        """Bring this instance level with the file before writing to it. Holds the lock."""
        mend_tail(self.dir / FILES["entries"])
        self.refresh()

    # ── state ──────────────────────────────────────────────────────────────

    @property
    def size(self) -> int:
        return len(self.entries)

    @property
    def root(self) -> str:
        return to_hex(self.tree.root)

    @property
    def log_id(self) -> str:
        return self.config["log"]

    # ── writing ────────────────────────────────────────────────────────────

    def append(self, **kwargs: Any) -> dict:
        """Sign and durably record a receipt; see ``build_receipt`` for the fields.

        Returns once the receipt is on disk (fsync'd). Safe from several threads,
        and from several processes on one log.
        """
        if not self.identity.can_sign:
            raise PermissionError("log is open read-only; cannot append")
        with writer_lock(self.dir):
            self._catch_up()
            body, salts = build_receipt(log=self.config["log"], seq=len(self.entries), prev=self.head, **kwargs)
            receipt = sign_receipt(self.identity, body)
            self._bytes += append_line(self.dir / FILES["entries"], canonicalize(receipt))
            # Counted before anything else can fail: not counted, its number
            # would be given to the next receipt too.
            self._take(receipt)
            salts_file = self.dir / FILES["salts"]
            mend_tail(salts_file, keep=False)
            append_line(salts_file, canonicalize({"seq": receipt["seq"], **salts}), private=True)
            return receipt

    def checkpoint(self) -> dict:
        """Sign the log's current state: what witnesses countersign."""
        with writer_lock(self.dir):
            self._catch_up()
            body = build_checkpoint(log=self.config["log"], size=self.size, root=self.root, head=self.head)
            cp = sign_checkpoint(self.identity, body, "log")
            file = self.dir / FILES["checkpoints"]
            mend_tail(file)
            append_line(file, canonicalize(cp))
            return cp

    def checkpoints(self) -> list[dict]:
        return read_rows(self.dir / FILES["checkpoints"])

    def add_signature(self, size: int, signature: dict) -> dict:
        """Attach a witness countersignature to the checkpoint at ``size``.

        It has to be a witness's, and is checked against that witness's key when
        the log holds it (``trust_key``): one naming the log's own key would
        otherwise replace the log's signature on its checkpoint."""
        with writer_lock(self.dir):
            all_cps = self.checkpoints()
            target = next((cp for cp in all_cps if cp["body"]["size"] == size), None)
            if target is None:
                raise ValueError(f"no checkpoint at size {size} in this log")
            kid = signature.get("kid")
            if signature.get("role") != "witness" or kid == self.config["kid"]:
                raise ValueError("only a witness's signature can be added to a checkpoint")
            key = self.keyring.get(kid)
            if key is not None and not verify(key, checkpoint_digest(target["body"]), signature.get("sig", "")):
                raise ValueError(f"the signature from witness {kid} does not verify over the checkpoint at size {size}")
            target["sigs"] = [s for s in target["sigs"] if s.get("kid") != signature.get("kid")] + [signature]
            replace_file(self.dir / FILES["checkpoints"], "".join(canonicalize(cp) + "\n" for cp in all_cps))
            return target

    def trust_key(self, kid: str, public_key: str) -> None:
        """Keep another key (a witness's) with the log, so its signatures verify
        here. The key id has to be the key's own."""
        try:
            derived = identity_from_public_key(public_key).kid
        except (TypeError, ValueError):
            raise ValueError("that is not a public key: expected a raw 32-byte Ed25519 key in base64url") from None
        if derived != kid:
            raise ValueError(f"{kid} is not the id of that public key, which is {derived}")
        with writer_lock(self.dir):
            file = self.dir / FILES["keyring"]
            on_disk = json.loads(file.read_bytes().decode("utf-8"))
            self.keyring = {**on_disk, **self.keyring, kid: public_key}
            replace_file(file, _pretty(self.keyring))

    # ── payloads ───────────────────────────────────────────────────────────

    def salts_for(self, seq: int) -> dict:
        for row in read_rows(self.dir / FILES["salts"]):
            if row.get("seq") == seq:
                return {k: v for k, v in row.items() if k != "seq"}
        return {}

    def reveal(self, seq: int, which: str, value: Any) -> bool:
        """Prove ``value`` is what receipt ``seq`` committed to (``which`` is 'params' or 'result')."""
        if not 0 <= seq < self.size:
            return False
        r = self.entries[seq]
        sealed = r["action"]["params"] if which == "params" else (r.get("result") or {}).get("payload")
        return bool(sealed) and open_seal(sealed, self.salts_for(seq).get(which), value)

    def shred(self, predicate: Callable[[dict], bool]) -> int:
        """Destroy the salts of matching receipts: their payloads become permanently
        unprovable, and every receipt still verifies."""
        with writer_lock(self.dir):
            # Other writers' receipts are in scope too: an erasure request covers
            # the whole log, not the part this process happened to have read.
            self._catch_up()
            doomed = {r["seq"] for r in self.entries if predicate(r)}
            if not doomed:
                return 0
            kept = [row for row in read_rows(self.dir / FILES["salts"]) if row.get("seq") not in doomed]
            replace_file(self.dir / FILES["salts"], "".join(canonicalize(row) + "\n" for row in kept), private=True)
        return len(doomed)

    # ── proving ────────────────────────────────────────────────────────────

    def proof_for(self, seq: int) -> dict:
        if not isinstance(seq, int) or not 0 <= seq < self.size:
            raise IndexError(f"no entry {seq} in a log of {self.size}")
        return {
            "log": self.config["log"],
            "seq": seq,
            "treeSize": self.size,
            "root": self.root,
            "leaf": to_hex(self.tree.leaves[seq]),
            "proof": [to_hex(p) for p in self.tree.inclusion_proof(seq)],
        }

    def audit(self) -> dict:
        """Re-verify everything: signatures, chain, tree, and every checkpoint."""
        chain = verify_chain(self.entries, self.keyring)
        issues = list(chain["issues"])
        if self.torn:
            issues.append({
                "kind": "format",
                "message": f"entries.jsonl ends in a line that was never finished ({self.torn} bytes), as a crash or a full "
                "disk leaves. The next process to write to this log moves it to entries.jsonl.torn and carries on",
            })
        root = self.tree.root
        for i in range(self.size):
            if not verify_inclusion(self.tree.leaves[i], i, self.size, self.tree.inclusion_proof(i), root):
                issues.append({"seq": i, "kind": "chain", "message": "entry is not provably in the tree"})
        for cp in self.checkpoints():
            res = verify_checkpoint(cp, self.keyring)
            size = cp["body"].get("size")
            if not res["ok"]:
                issues.extend({"kind": "signature", "message": f"checkpoint at size {size}: {m}"} for m in res["issues"])
                continue
            if size > self.size:
                issues.append({"kind": "chain", "message": f"a signed checkpoint covers {size} entries but the log holds only {self.size}: entries have been removed"})
                continue
            if not verify_consistency(size, self.size, from_hex(cp["body"]["root"]), root, self.tree.consistency_proof(size)):
                issues.append({"kind": "chain", "message": f"the log no longer extends the checkpoint signed at size {size} ({cp['body'].get('ts')}): history was rewritten"})
        return {"ok": not issues, "size": self.size, "root": self.root, "issues": issues, "warnings": chain["warnings"]}

    def bundle(self, filter: Optional[Callable[[dict], bool]] = None) -> dict:
        """Evidence for a third party: receipts with inclusion proofs, the keys,
        and the checkpoints. No payloads and no salts, so it is safe to send."""
        selected = [r for r in self.entries if filter(r)] if filter else list(self.entries)
        checkpoints = self.checkpoints()
        return {
            "v": 1,
            "kind": "vouchwell.bundle",
            "log": self.config["log"],
            "exported": now_iso(),
            "treeSize": self.size,
            "root": self.root,
            "head": self.head,
            "keyring": self.keyring,
            "checkpoints": checkpoints,
            "consistency": consistency_for(self.tree, checkpoints),
            "partial": len(selected) != self.size,
            "entries": [{"receipt": r, "proof": [to_hex(p) for p in self.tree.inclusion_proof(r["seq"])]} for r in selected],
        }


def consistency_for(tree: MerkleTree, checkpoints: list[dict]) -> dict:
    """A consistency proof from the latest witnessed checkpoint to the tree's
    current root, keyed by size, so a filtered bundle can tie its witnesses to
    its own root. Mirrors ``consistencyFor`` in @vouchwell/core."""
    sizes = [
        cp["body"]["size"]
        for cp in checkpoints
        if any(isinstance(s, dict) and s.get("role") == "witness" for s in cp.get("sigs") or [])
        and isinstance(cp["body"].get("size"), int)
        and 0 < cp["body"]["size"] < tree.size
    ]
    if not sizes:
        return {}
    size = max(sizes)
    return {str(size): [to_hex(p) for p in tree.consistency_proof(size)]}


def verify_bundle(
    bundle: Any,
    expect_root: Optional[str] = None,
    min_witnesses: int = 0,
    trusted_witnesses: Optional[dict] = None,
    trusted_log_keys: Optional[dict] = None,
) -> dict:
    """Verify an evidence bundle with nothing but itself (and, optionally,
    keys you obtained elsewhere). The same checks as ``vw check``.

    Without ``trusted_log_keys`` (kid → public key, as the log's owner published
    it) a bundle proves someone signed this history, not who."""
    try:
        return _verify_bundle(_whole(bundle), expect_root, min_witnesses, trusted_witnesses, trusted_log_keys)
    except Exception as err:  # a malformed bundle must fail verification, never crash it
        return {"ok": False, "issues": [f"could not verify this bundle: {err}"], "warnings": [], "checked": 0}


def _whole(v: Any) -> Any:
    """``5.0`` as ``5``. JSON has one kind of number and canonical form writes
    both the same way, so a size that JavaScript reads as whole is one here."""
    if isinstance(v, float) and v.is_integer() and abs(v) <= 2**53 - 1:
        return int(v)
    if isinstance(v, list):
        return [_whole(x) for x in v]
    if isinstance(v, dict):
        return {k: _whole(x) for k, x in v.items()}
    return v


def _items(v: Any, what: str) -> list:
    """A list, or nothing where there is none. Anything else is malformed."""
    if v is None:
        return []
    if not isinstance(v, list):
        raise ValueError(f"{what} is not a list")
    return v


def _pin_problems(bundle: dict, keyring: dict, trusted: Any) -> list[str]:
    """What is wrong with who signed this, given the log keys the verifier
    brought. Compared by public key: a key id is only a name for one."""
    pinned = {k for k in trusted.values() if isinstance(k, str) and k}
    signers = set()
    for entry in _items(bundle.get("entries"), "entries"):
        receipt = entry.get("receipt") if isinstance(entry, dict) else None
        attest = receipt.get("attest") if isinstance(receipt, dict) else None
        if isinstance(attest, dict) and isinstance(attest.get("kid"), str):
            signers.add(attest["kid"])
    for cp in _items(bundle.get("checkpoints"), "checkpoints"):
        for sig in (cp.get("sigs") if isinstance(cp, dict) and isinstance(cp.get("sigs"), list) else []):
            if isinstance(sig, dict) and sig.get("role") == "log" and isinstance(sig.get("kid"), str):
                signers.add(sig["kid"])
    if not signers:
        # An empty bundle in place of a log must not meet a pin by default.
        return ["nothing in this bundle is signed by the log, so nothing shows whose history it is"]
    return [
        f"signed with key {kid}, which is not a log key you pinned: this may be someone else's history"
        for kid in sorted(signers)
        if keyring.get(kid) not in pinned
    ]


def _verify_bundle(
    bundle: Any, expect_root: Optional[str], min_witnesses: int, trusted: Optional[dict], trusted_log_keys: Optional[dict]
) -> dict:
    issues: list[str] = []
    # "proofwire.bundle" is what the project wrote before it was renamed
    # Vouchwell (0.5.0 and earlier); the receipts inside verify as they always did.
    if not isinstance(bundle, dict) or bundle.get("kind") not in ("vouchwell.bundle", "proofwire.bundle") or bundle.get("v") != 1:
        return {"ok": False, "issues": ["not a Vouchwell v1 bundle"], "warnings": [], "checked": 0}
    keyring = bundle.get("keyring") or {}
    if trusted_log_keys is not None:
        if not isinstance(trusted_log_keys, dict) or not any(isinstance(k, str) and k for k in trusted_log_keys.values()):
            return {"ok": False, "issues": ["trusted_log_keys was given but names no key"], "warnings": [], "checked": 0}
        issues.extend(_pin_problems(bundle, keyring, trusted_log_keys))
    try:
        root = from_hex(bundle.get("root"))
    except (ValueError, TypeError):
        return {"ok": False, "issues": ["bundle root is not valid hex"], "warnings": [], "checked": 0}
    if expect_root and expect_root != bundle["root"]:
        issues.append(f"bundle root {bundle['root'][:16]}… does not match the expected {expect_root[:16]}…: you were shown a different history")
    if not isinstance(min_witnesses, int) or isinstance(min_witnesses, bool) or min_witnesses < 0:
        return {"ok": False, "issues": [f"min_witnesses must be a non-negative integer, got {min_witnesses!r}"], "warnings": [], "checked": 0}
    pinned = trusted if isinstance(trusted, dict) else None
    if min_witnesses > 0 and pinned is None:
        issues.append(f"{min_witnesses} witness signature(s) required, but no trusted witness keys were supplied: a bundle's own keyring cannot vouch for its witnesses")
    checkpoints = _items(bundle.get("checkpoints"), "checkpoints")
    # As JavaScript reads it: an empty list or object there counts as yes.
    partial = bundle.get("partial") not in (None, False, 0, "")
    checkpoint_results: list[tuple[Any, bool]] = []
    for cp in checkpoints:
        res = verify_checkpoint(cp, keyring, min_witnesses if pinned is not None else 0, pinned)
        checkpoint_results.append((cp, res["ok"]))
        if not res["ok"]:
            issues.append(f"checkpoint at size {(cp.get('body') or {}).get('size') if isinstance(cp, dict) else None}: {'; '.join(res['issues'])}")

        # The bundle's `log` is a label nobody signed; the checkpoint's is what a
        # witness signed. One history witnessed under another log's name must not
        # pass for this one.
        body = cp.get("body") if isinstance(cp, dict) else None
        if isinstance(body, dict) and body.get("log") != bundle.get("log"):
            issues.append(f"checkpoint at size {body.get('size')} is for log \"{body.get('log')}\", not \"{bundle.get('log')}\" as this bundle is labelled")

    tree_size = bundle.get("treeSize")
    checked = 0
    receipts: list[dict] = []
    leaves: list[bytes] = []
    for entry in _items(bundle.get("entries"), "entries"):
        try:
            receipt = entry.get("receipt")
            if not isinstance(receipt, dict) or not isinstance(receipt.get("seq"), int) or isinstance(receipt.get("seq"), bool):
                raise ValueError("entry carries no receipt with a sequence number")
            leaf = leaf_hash(canonical_bytes(receipt))
            receipts.append(receipt)
            leaves.append(leaf)
            proof = [from_hex(p) for p in entry.get("proof") or []]
            if not verify_inclusion(leaf, receipt["seq"], tree_size, proof, root):
                issues.append(f"entry {receipt['seq']} is not provably part of the logged tree")
        except Exception as err:
            issues.append(f"malformed entry: {err}")
        checked += 1

    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 0:
        issues.append("bundle treeSize is not a non-negative integer")
        tree_size = -1
    tip = next((r for r in receipts if r["seq"] == tree_size - 1), None)
    if tip is not None and entry_hash(tip) != bundle.get("head"):
        issues.append(f"bundle head {str(bundle.get('head'))[:16]}… is not the hash of its final entry")

    prefix_roots: Optional[dict[int, str]] = None
    if not partial:
        if len(receipts) != tree_size:
            issues.append(f"bundle is marked complete but holds {len(receipts)} of {tree_size} entries: entries were left out")
        else:
            wanted = {cp["body"]["size"] for cp in checkpoints if isinstance(cp, dict) and isinstance((cp.get("body") or {}).get("size"), int)}
            tree = MerkleTree()
            # A checkpoint of the empty log names the empty root.
            prefix_roots = {0: to_hex(tree.root)} if 0 in wanted else {}
            for k, leaf in enumerate(leaves):
                tree.append(leaf)
                if k + 1 in wanted:
                    prefix_roots[k + 1] = to_hex(tree.root)
            if to_hex(tree.root) != bundle["root"]:
                issues.append("bundle root does not match the root of its own entries")
            if tree_size == 0 and bundle.get("head") != GENESIS_PREV:
                issues.append("an empty bundle must carry the genesis head")
            for cp in checkpoints:
                size = (cp.get("body") or {}).get("size") if isinstance(cp, dict) else None
                if not isinstance(size, int):
                    continue
                if size > tree_size:
                    issues.append(f"checkpoint at size {size} covers more entries than this bundle holds")
                    continue
                if prefix_roots.get(size) != cp["body"].get("root"):
                    issues.append(f"checkpoint at size {size} names root {str(cp['body'].get('root'))[:16]}…, but this bundle's own entries hash to a different one: history was rewritten")

    # Which checkpoints vouch for *these* entries: a checkpoint's witnesses say
    # nothing about this bundle unless its root is tied to the bundle's tree.
    witnessed_size = _anchor_checkpoints(bundle, root, tree_size, prefix_roots, checkpoint_results, issues)
    witnessing = pinned is not None and min_witnesses > 0
    if witnessing and witnessed_size is None:
        issues.append(
            f"no checkpoint carrying {min_witnesses} trusted witness signature(s) covers this "
            "bundle's entries: nothing independent vouches for this history"
        )

    warnings: list[str] = []
    if not partial:
        chain = verify_chain(receipts, keyring)
        issues.extend(f"entry {i.get('seq')}: {i['message']}" for i in chain["issues"])
        warnings.extend(f"entry {w.get('seq')}: {w['message']}" for w in chain["warnings"])
    else:
        for r in receipts:
            issues.extend(f"entry {i.get('seq')}: {i['message']}" for i in verify_receipt(r, keyring))

    result = {"ok": not issues, "issues": issues, "warnings": warnings, "checked": checked}
    if witnessing:
        # Entries at or past this are signed by the log alone.
        result["witnessedSize"] = witnessed_size or 0
    return result


def _anchor_checkpoints(
    bundle: dict, root: bytes, tree_size: int, prefix_roots: Optional[dict], results: list, issues: list[str]
) -> Optional[int]:
    """Tie each checkpoint to the bundle's tree, report any that contradict
    it, and return the largest size covered by one that passed (None if none)."""
    if tree_size < 0:
        return None
    proofs = bundle.get("consistency") if isinstance(bundle.get("consistency"), dict) else {}
    best: Optional[int] = None
    for cp, ok in results:
        body = cp.get("body") if isinstance(cp, dict) else None
        size = body.get("size") if isinstance(body, dict) else None
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            continue
        anchored = False
        try:
            if prefix_roots is not None:
                anchored = size <= tree_size and prefix_roots.get(size) == body.get("root")
            elif size > tree_size:
                issues.append(f"checkpoint at size {size} covers more entries than this bundle holds")
            elif size == tree_size:
                anchored = body.get("root") == bundle.get("root")
                if not anchored:
                    issues.append(
                        f"checkpoint at size {size} names root {str(body.get('root'))[:16]}…, but this "
                        f"bundle's root is {str(bundle.get('root'))[:16]}…: history was rewritten"
                    )
            elif size == 0:
                anchored = body.get("root") == to_hex(MerkleTree().root)
            elif str(size) in proofs:
                proof = proofs[str(size)]
                if not isinstance(proof, list):
                    raise ValueError("consistency proof is not a list")
                anchored = verify_consistency(size, tree_size, from_hex(body.get("root")), root, [from_hex(p) for p in proof])
                if not anchored:
                    issues.append(f"checkpoint at size {size} is not consistent with this bundle's root: history was rewritten")
        except Exception as err:
            issues.append(f"checkpoint at size {size}: malformed consistency evidence: {err}")
            anchored = False
        if anchored and ok and (best is None or size > best):
            best = size
    return best
