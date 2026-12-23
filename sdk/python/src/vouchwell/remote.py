"""Ship a local log's receipts to a Vouchwell hub.

The local log stays the source of truth; the hub is a replica that verifies
every receipt before storing it. ``push`` sends whatever the hub doesn't have
yet, in batches, and is safe to call repeatedly: the batch id is derived from
the batch's contents, so a retry the hub already accepted is a no-op.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .log import ProofLog


class HubError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"hub answered {status} {code}: {message}")
        self.status = status
        self.code = code


def _loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_url(url: str, allow_insecure: bool) -> str:
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https":
        return url.rstrip("/")
    if u.scheme == "http" and (_loopback(u.hostname or "") or allow_insecure):
        return url.rstrip("/")
    raise ValueError(
        f"{url} is plain HTTP: the API key would cross the network unencrypted. "
        "Use https://, or allow_insecure=True on a network you trust."
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects. urllib would follow one with the API key attached,
    to any host and over plain HTTP; the key goes to the hub's address only."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _request(method: str, url: str, token: str, body: Any = None, timeout: float = 15) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("authorization", f"Bearer {token}")
    req.add_header("accept", "application/json")
    if data is not None:
        req.add_header("content-type", "application/json")
    for attempt in range(6):
        try:
            with _opener.open(req, timeout=timeout) as res:  # noqa: S310  (URL checked above)
                return res.status, json.loads(res.read() or b"null")
        except urllib.error.HTTPError as err:
            if err.code == 429 and attempt < 5:
                err.close()
                time.sleep(_retry_after(err.headers.get("retry-after")))
                continue
            try:
                payload = json.loads(err.read() or b"null")
            except ValueError:
                payload = None
            return err.code, payload
    raise AssertionError("unreachable")


def _retry_after(header: Optional[str]) -> float:
    """Seconds a busy hub asks to wait, from one to sixty."""
    try:
        return min(max(float(header or 2), 1.0), 60.0)
    except ValueError:  # a date; hubs send seconds
        return 2.0


#: A batch stops growing here: half of what a hub takes, so it never has to refuse one.
_BATCH_CHARS = 4 * 1024 * 1024


def _next_batch(entries: list[dict], cursor: int, limit: int) -> list[dict]:
    """The next receipts to send: what fits by count and by size, at least one."""
    batch: list[dict] = []
    chars = 0
    for receipt in entries[cursor : cursor + limit]:
        chars += len(json.dumps(receipt))
        if batch and chars > _BATCH_CHARS:
            break
        batch.append(receipt)
    return batch


def _error(status: int, payload: Any) -> HubError:
    e = (payload or {}).get("error", {}) if isinstance(payload, dict) else {}
    return HubError(status, e.get("code", "error"), e.get("message", "unexpected response"))


def push(
    log: ProofLog,
    url: str,
    token: str,
    *,
    name: Optional[str] = None,
    batch_size: int = 200,
    allow_insecure: bool = False,
    timeout: float = 15,
) -> dict:
    """Send the hub every receipt it doesn't have. Returns ``{sent, hub_size}``.

    ``name`` is the log's name on the hub (defaults to its id). The hub binds
    that name to this log's key on first push and refuses a different key for
    it afterwards.
    """
    base = _check_url(url, allow_insecure)
    log.refresh()
    slug = name or log.log_id
    status, payload = _request(
        "POST",
        f"{base}/v1/logs",
        token,
        {"slug": slug, "canonical": log.log_id, "kid": log.identity.kid, "publicKey": log.identity.public_key},
        timeout,
    )
    if status != 200:
        raise _error(status, payload)

    status, head = _request("GET", f"{base}/v1/logs/{urllib.parse.quote(slug, safe='')}/head", token, None, timeout)
    if status != 200:
        raise _error(status, head)
    cursor = int(head["size"])
    if cursor > log.size:
        raise HubError(409, "hub_ahead", f"the hub holds {cursor} receipts for {slug}, more than this log's {log.size}")

    sent = 0
    while cursor < log.size:
        batch = _next_batch(log.entries, cursor, batch_size)
        digest = hashlib.sha256("".join(r["attest"]["sig"] for r in batch).encode()).hexdigest()[:16]
        status, res = _request(
            "POST",
            f"{base}/v1/logs/{urllib.parse.quote(slug, safe='')}/receipts",
            token,
            {"receipts": batch, "batchId": f"b_{slug}_{batch[0]['seq']}_{len(batch)}_{digest}"},
            timeout,
        )
        if status == 413 and len(batch) > 1:
            batch_size = len(batch) // 2
            continue
        if status != 200:
            raise _error(status, res)
        if int(res["size"]) <= cursor:
            raise HubError(status, "no_progress", "the answer was not one a hub gives")
        sent += int(res["size"]) - cursor
        cursor = int(res["size"])
    return {"sent": sent, "hub_size": cursor}
