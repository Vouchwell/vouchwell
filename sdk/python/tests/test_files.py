"""A log with more than one writer, and a log after things go wrong around it.
The same guarantees as packages/core/test/{writers,recovery}.test.js, with the
JavaScript side as the other writer."""

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from vouchwell import ProofLog, Recorder, cosign, generate_identity, sign_checkpoint, verify_bundle
from vouchwell.files import append_line, mend_tail, read_rows, replace_file, writer_lock

ROOT = Path(__file__).resolve().parents[3]
CORE = (ROOT / "packages" / "core" / "src" / "index.js").as_uri()
SRC = str(Path(__file__).resolve().parents[1] / "src")
NODE = shutil.which("node")
FRAGMENT = b'{"v":1,"log":"lg_x","seq":2,"act'


def call(target="t"):
    return dict(
        actor={"agent": "a", "runtime": "r", "session": "s", "principal": "p"},
        action={"kind": "tool_call", "target": target, "params": {"target": target}},
        decision={"outcome": "allow", "policy": "none", "rules": []},
    )


def sound(path):
    log = ProofLog.open(path, read_only=True)
    assert log.audit()["issues"] == []
    return log


PY_WRITER = """
import sys; sys.path.insert(0, sys.argv[1])
from vouchwell import ProofLog
log = ProofLog.open(sys.argv[2])
for i in range(int(sys.argv[3])):
    log.append(actor=dict(agent='py', runtime='r', session='s', principal='p'),
               action=dict(kind='tool_call', target='py', params=dict(i=i)), decision=dict(outcome='allow', policy='none', rules=[]))
"""
JS_WRITER = """
const [core, dir, n] = process.argv.slice(1);
const { ProofLog } = await import(core);
const log = ProofLog.open(dir);
for (let i = 0; i < Number(n); i++) log.append({ actor: { agent: 'js', runtime: 'r', session: 's', principal: 'p' },
  action: { kind: 'tool_call', target: 'js', params: { i } }, decision: { outcome: 'allow', policy: 'none', rules: [] } });
"""


@pytest.mark.skipif(NODE is None, reason="needs node")
def test_python_and_javascript_write_one_log_at_once(tmp_path):
    # Each used to append the next number it remembered, and forked the chain.
    d = tmp_path / "log"
    ProofLog.create(d)
    writers = [subprocess.Popen([sys.executable, "-c", PY_WRITER, SRC, str(d), "25"]) for _ in range(2)]
    writers += [subprocess.Popen([NODE, "--input-type=module", "-e", JS_WRITER, CORE, str(d), "25"]) for _ in range(2)]
    assert [w.wait(timeout=60) for w in writers] == [0, 0, 0, 0]
    log = sound(d)
    assert log.size == 100
    assert sum(r["actor"]["agent"] == "js" for r in log.entries) == 50
    assert not (d / "hook.lock").exists()


def test_threads_and_instances_in_one_process_take_turns(tmp_path):
    ProofLog.create(tmp_path)
    logs = [ProofLog.open(tmp_path) for _ in range(3)]
    threads = [threading.Thread(target=lambda log=log: [log.append(**call()) for _ in range(20)]) for log in logs]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sound(tmp_path).size == 60


def test_a_lock_left_by_a_dead_process_is_taken_over_and_a_live_one_is_not(tmp_path, monkeypatch):
    log = ProofLog.create(tmp_path)
    dead = subprocess.Popen([sys.executable, "-c", ""])
    dead.wait()
    lock = tmp_path / "hook.lock"
    lock.write_text(str(dead.pid))
    os.utime(lock, (time.time() - 5, time.time() - 5))
    log.append(**call())
    assert sound(tmp_path).size == 1

    lock.write_text(str(os.getpid()))
    os.utime(lock, (time.time() - 5, time.time() - 5))
    monkeypatch.setenv("VOUCHWELL_LOCK_WAIT_MS", "200")
    with pytest.raises(TimeoutError, match="stayed locked"):
        log.append(**call())
    lock.unlink()
    with writer_lock(tmp_path), writer_lock(tmp_path):  # reentrant
        assert lock.read_text() == str(os.getpid())
    assert not lock.exists()


def test_a_line_cut_short_by_a_crash_is_set_aside(tmp_path):
    log = ProofLog.create(tmp_path)
    log.append(**call("a"))
    log.checkpoint()
    entries = tmp_path / "entries.jsonl"
    for f, piece in ((entries, FRAGMENT), (tmp_path / "checkpoints.jsonl", b'{"body'), (tmp_path / "salts.jsonl", b'{"seq":9,"p')):
        with open(f, "ab") as h:
            h.write(piece)

    reader = ProofLog.open(tmp_path, read_only=True)
    assert reader.size == 1 and len(reader.checkpoints()) == 1
    assert "never finished (32 bytes)" in reader.audit()["issues"][0]["message"]

    log.append(**call("b"))  # already open
    ProofLog.open(tmp_path).append(**call("c"))  # opened since
    log.checkpoint()
    assert sound(tmp_path).size == 3
    assert (tmp_path / "entries.jsonl.torn").read_bytes() == FRAGMENT + b"\n"
    assert not (tmp_path / "salts.jsonl.torn").exists()
    assert ProofLog.open(tmp_path).shred(lambda r: True) == 3


def test_a_last_line_missing_only_its_newline_is_kept(tmp_path):
    ProofLog.create(tmp_path).append(**call())
    entries = tmp_path / "entries.jsonl"
    entries.write_bytes(entries.read_bytes().rstrip())
    assert sound(tmp_path).size == 1
    ProofLog.open(tmp_path).append(**call())
    assert sound(tmp_path).size == 2


def test_mending_and_reading_rows(tmp_path):
    f = tmp_path / "f"
    assert mend_tail(f) is None and read_rows(f) == []
    f.write_bytes(b'{"a":1}\n' + b"x" * 200_000)
    assert mend_tail(f) == 200_000
    assert append_line(f, '{"b":2}') == 8
    assert read_rows(f) == [{"a": 1}, {"b": 2}]
    f.write_bytes(b"broken\n{}\n")
    with pytest.raises(ValueError, match="line 1 is not valid JSON"):
        read_rows(f)


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_private_files_are_their_owners_and_the_umask_decides_the_rest(tmp_path):
    def mode(p):
        return p.stat().st_mode & 0o777

    old = os.umask(0o027)
    try:
        append_line(tmp_path / "entries", "1")
        append_line(tmp_path / "salts", "1", private=True)
        replace_file(tmp_path / "keyring", "{}")
        replace_file(tmp_path / "key", "k", private=True)
        assert [mode(tmp_path / n) for n in ("entries", "keyring", "salts", "key")] == [0o640, 0o640, 0o600, 0o600]
        # Replacing a file keeps the mode someone gave it.
        (tmp_path / "keyring").chmod(0o664)
        replace_file(tmp_path / "keyring", "{}")
        assert mode(tmp_path / "keyring") == 0o664
    finally:
        os.umask(old)


def test_a_log_that_lost_its_config_is_never_written_over(tmp_path):
    ProofLog.create(tmp_path).append(**call())
    before = {f.name: f.read_bytes() for f in tmp_path.iterdir() if f.name != "config.json"}
    (tmp_path / "config.json").unlink()
    with pytest.raises(FileExistsError, match="no config.json"):
        ProofLog.open_or_create(tmp_path)
    assert {f.name: f.read_bytes() for f in tmp_path.iterdir()} == before


def test_the_key_is_kept_out_of_git_the_same_way_in_both(tmp_path):
    ProofLog.create(tmp_path)
    js = (ROOT / "packages" / "core" / "src" / "files.js").read_text("utf-8")
    template = js.split("LOG_GITIGNORE = `")[1].split("`")[0]
    assert (tmp_path / ".gitignore").read_text("utf-8") == template


def test_only_a_witness_adds_a_signature_and_a_key_id_is_its_keys_own(tmp_path):
    log = ProofLog.create(tmp_path)
    log.append(**call())
    cp = log.checkpoint()
    witness, _ = generate_identity()
    good = next(s for s in cosign(cp, witness)["sigs"] if s["role"] == "witness")
    with pytest.raises(ValueError, match="is not the id of that public key"):
        log.trust_key(log.config["kid"], witness.public_key)
    log.trust_key(witness.kid, witness.public_key)
    for bad in ({**good, "role": "log"}, {**good, "kid": log.config["kid"]}, {**good, "sig": cp["sigs"][0]["sig"]}):
        with pytest.raises(ValueError):
            log.add_signature(1, bad)
    log.add_signature(1, good)
    sound(tmp_path)


def test_a_result_that_cannot_be_recorded_does_not_fail_the_call(tmp_path, monkeypatch):
    log = ProofLog.create(tmp_path)
    rec = Recorder(log, agent="a", principal="p", previews="none")
    append = log.append
    monkeypatch.setattr(log, "append", lambda **k: append(**k) if k.get("phase") != "outcome" else (_ for _ in ()).throw(OSError("disk full")))
    with pytest.warns(RuntimeWarning, match="refund ran, but its result could not be recorded"):
        assert rec.tool("refund")(lambda amount: "refunded")(5) == "refunded"
    assert [r["phase"] for r in log.entries] == ["intent"]
    assert "preview" not in log.entries[0]["action"]["params"]


# ── one verdict in every verifier ────────────────────────────────────────


def odd(tmp_path, **over):
    log = ProofLog.create(tmp_path / f"{len(list(tmp_path.iterdir()))}", log_id="lg_odd")
    log.append(**call())
    cp = sign_checkpoint(log.identity, {**log.checkpoint()["body"], **over})
    return {**log.bundle(), "checkpoints": [cp]}


@pytest.mark.skipif(NODE is None, reason="needs node")
def test_javascript_gives_the_same_verdicts(tmp_path):
    bundles = [odd(tmp_path, **o) for o in (
        {}, {"size": "1"}, {"size": 1.5}, {"size": -1}, {"size": None}, {"root": "xyz"}, {"head": 7}, {"ts": 0}, {"log": "lg_other"}, {"v": 2},
    )]
    whole = odd(tmp_path)
    bundles += [{**whole, **o} for o in (
        {"checkpoints": 0}, {"checkpoints": {}}, {"entries": {}}, {"partial": {}}, {"partial": []}, {"treeSize": 1.0}, {"log": "lg_renamed"},
    )]
    mine = [verify_bundle(b)["ok"] for b in bundles]
    script = f"const {{verifyBundle}} = await import({json.dumps(CORE)}); let t=''; for await (const c of process.stdin) t+=c; console.log(JSON.stringify(JSON.parse(t).map((b)=>verifyBundle(b).ok)))"
    out = subprocess.run([NODE, "--input-type=module", "-e", script], input=json.dumps(bundles), capture_output=True, text=True, check=True, encoding="utf-8")
    assert mine == json.loads(out.stdout)
    assert mine[0] is True and mine.count(True) == 4, mine


def test_the_logs_own_key_can_be_pinned(tmp_path):
    log = ProofLog.create(tmp_path)
    log.append(**call())
    log.checkpoint()
    key, stranger = log.identity.public_key, generate_identity()[0].public_key
    assert verify_bundle(log.bundle(), trusted_log_keys={"any name": key})["ok"] is True
    for bad in ({log.identity.kid: stranger}, {}, [key]):
        assert verify_bundle(log.bundle(), trusted_log_keys=bad)["ok"] is False
    # Nothing signed is not a pin met.
    empty = ProofLog.create(tmp_path / "empty").bundle()
    assert verify_bundle(empty)["ok"] is True
    assert verify_bundle(empty, trusted_log_keys={"any name": key})["ok"] is False
