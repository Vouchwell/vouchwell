"""Writing a log's files, and one writer at a time.

Mirrors packages/core/src/lock.js and files.js, and uses the same lock file:
a Python agent, ``vw proxy`` and a coding agent's hooks can all write one log.
Without the lock each appends the next sequence number it remembers, the chain
forks, and an honest log reports tampering.
"""

from __future__ import annotations

import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

LOCK = "hook.lock"

#: How long a dead holder's lock must sit unchanged before it is taken over.
_ABANDONED_S = 1.0

#: What a log directory asks git to leave alone, as the JavaScript side writes it.
LOG_GITIGNORE = """# Vouchwell. The signing key and the commitment salts are never committed.
key.pem
salts.jsonl
# Working files, remade as needed.
append-state.json*
hook-pending.json*
hub-policy.json
hook.lock
*.torn
*.tmp
"""


class _Held:
    """This process's hold on one log: which thread, and how deeply."""

    def __init__(self) -> None:
        self.threads = threading.RLock()
        self.depth = 0


_held: dict[str, _Held] = {}
_held_guard = threading.Lock()


def _alive(pid: int) -> bool:
    """Whether a process is running."""
    if os.name == "nt":
        # Not os.kill(pid, 0): on Windows signal 0 is CTRL_C_EVENT, and is sent.
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return kernel32.GetLastError() == 5  # exists, and is someone else's
        try:
            return kernel32.WaitForSingleObject(handle, 0) == 0x102  # still running
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return True


def _read_lock(file: str) -> Optional[str]:
    """The lock's contents, or None when it is gone or cannot be read just now."""
    try:
        with open(file, encoding="ascii", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _abandoned(file: str) -> bool:
    """Whether the lock names a process that has exited, and has sat untouched
    for a while. A dead holder alone is not enough: between reading its name and
    removing the file it may have released it and someone else taken it."""
    holder = _read_lock(file)
    if holder is None or not holder.strip().isdigit() or _alive(int(holder)):
        return False
    try:
        if time.time() - os.stat(file).st_mtime < _ABANDONED_S:
            return False
    except OSError:
        return False
    return _read_lock(file) == holder


def _remove(file: str) -> None:
    for attempt in range(6):
        try:
            os.unlink(file)
            return
        except FileNotFoundError:
            return
        except OSError:  # on Windows, a reader can be holding it
            if attempt == 5:
                raise
            time.sleep(0.02)


@contextmanager
def writer_lock(directory: Path) -> Iterator[None]:
    """Hold the log's writer lock. Reentrant within a thread; other threads and
    other processes wait, up to ``VOUCHWELL_LOCK_WAIT_MS`` (15 seconds)."""
    file = str(Path(directory).resolve() / LOCK)
    with _held_guard:
        mine = _held.setdefault(file, _Held())
    with mine.threads:
        if mine.depth == 0:
            _acquire(file)
        mine.depth += 1
        try:
            yield
        finally:
            mine.depth -= 1
            if mine.depth == 0:
                _remove(file)


def _acquire(file: str) -> None:
    try:
        wait = float(os.environ.get("VOUCHWELL_LOCK_WAIT_MS") or 15_000) / 1000
    except ValueError:
        wait = 15.0
    deadline = time.monotonic() + wait
    while True:
        try:
            f = open(file, "x", encoding="ascii")
        except FileExistsError:
            if _abandoned(file):
                _remove(file)
        except PermissionError:
            # On Windows a file just deleted, and still open somewhere, cannot
            # be created again until it is closed. Anywhere else it is real.
            if os.name != "nt":
                raise
        else:
            with f:
                f.write(str(os.getpid()))
            return
        if time.monotonic() > deadline:
            raise TimeoutError(f"the log at {os.path.dirname(file)} stayed locked for {wait:g}s")
        time.sleep(0.02)


# ── files ────────────────────────────────────────────────────────────────


def _private(path: str, flags: int) -> int:
    """An opener for ``open()``: a file it creates is its owner's alone.
    Without it the umask decides, as for any other file."""
    return os.open(path, flags, 0o600)


def replace_file(p: Path, text: str, private: bool = False) -> None:
    """Replace a file in one step: a reader sees the old one or the new one,
    and a crash leaves one of them, never half."""
    p = Path(os.path.realpath(p))
    # The mode it already has, unless it is to be private.
    mode = p.stat().st_mode & 0o777 if p.exists() and not private else None
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
    try:
        with open(tmp, "wb", opener=_private if private or mode is not None else None) as f:
            if mode is not None:
                os.chmod(tmp, mode)
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(51):
            try:
                os.replace(tmp, p)
                return
            except PermissionError:  # on Windows, while someone is reading it
                if attempt == 50:
                    raise
                time.sleep(0.02)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass  # never made, or already moved into place
        raise


def append_line(p: Path, line: str, private: bool = False) -> int:
    """Append one line and force it to disk; returns its size in bytes. What a
    full disk let through of it is taken back off."""
    data = line.encode("utf-8") + b"\n"
    with open(p, "ab", buffering=0, opener=_private if private else None) as f:
        before = os.fstat(f.fileno()).st_size
        try:
            view = memoryview(data)
            while view:
                view = view[f.write(view) :]
            os.fsync(f.fileno())
        except OSError:
            try:
                f.truncate(before)
            except OSError:
                pass  # `mend_tail` sets it aside before the next write
            raise
    return len(data)


def mend_tail(p: Path, keep: bool = True) -> Optional[int]:
    """Make a line-based file end in a newline, before the next line goes on.

    A last line that parses is missing only its newline, which is added. One
    that does not is what a writer left when it died partway through (the
    caller holds the lock, so nobody is still writing it): it is moved to
    ``<file>.torn``, or dropped with ``keep=False``. Returns the bytes set
    aside, or None when the file was already sound.
    """
    try:
        f = open(p, "r+b")
    except FileNotFoundError:
        return None
    with f:
        size = f.seek(0, os.SEEK_END)
        if size == 0:
            return None
        f.seek(size - 1)
        if f.read(1) == b"\n":
            return None  # the usual case, and all it costs
        start = _last_newline(f, size) + 1
        f.seek(start)
        fragment = f.read(size - start)
        blank = not fragment.strip()
        if not blank and _parses(fragment):
            f.seek(size)
            f.write(b"\n")
            return None
        if not blank and keep:
            with open(f"{p}.torn", "ab", opener=_private) as torn:
                torn.write(fragment + b"\n")
        f.truncate(start)
        return None if blank else len(fragment)


def _last_newline(f: Any, size: int) -> int:
    end = size
    while end > 0:
        start = max(0, end - 64 * 1024)
        f.seek(start)
        at = f.read(end - start).rfind(b"\n")
        if at != -1:
            return start + at
        end = start
    return -1


def _parses(data: bytes) -> bool:
    try:
        json.loads(data)
        return True
    except ValueError:
        return False


def read_rows(p: Path) -> list[Any]:
    """A line-based JSON file's rows. A last line with no newline that does not
    parse is still being written, or was cut short, and is left out."""
    try:
        lines = p.read_bytes().split(b"\n")
    except FileNotFoundError:
        return []
    rows = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except ValueError as err:
            if i == len(lines) - 1:
                break
            raise ValueError(f"{p} line {i + 1} is not valid JSON: {err}") from err
    return rows


def ignore_secrets(directory: Path) -> None:
    """Keep the log's key and salts out of git, wherever the log is made."""
    try:
        with open(directory / ".gitignore", "xb") as f:
            f.write(LOG_GITIGNORE.encode("utf-8"))
    except FileExistsError:
        pass  # someone's own, or this one already
