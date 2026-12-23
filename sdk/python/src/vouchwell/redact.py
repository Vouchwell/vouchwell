"""The redacted preview a receipt carries in place of raw arguments.

A port of packages/core/src/redact.js. The preview is signed as part of the
receipt but never recomputed by a verifier, so it need not match JavaScript
byte for byte; it does need to catch the same things. The patterns are the
same, compiled ASCII-only so ``\\b`` and ``\\d`` mean what they mean in
JavaScript.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Callable, NamedTuple, Optional


def _luhn(s: str) -> bool:
    digits = re.sub(r"[^0-9]", "", s)
    if not 13 <= len(digits) <= 19:
        return False
    total, double = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


class Detector(NamedTuple):
    type: str
    severity: str
    pattern: "re.Pattern[str]"
    confirm: Optional[Callable[[str], bool]] = None
    #: False to show nothing of the match: the last four characters tell one key
    #: from another, and are half of a short password.
    tail: bool = True


def _p(src: str, flags: int = 0) -> "re.Pattern[str]":
    return re.compile(src, re.ASCII | flags)


def _basic_credentials(s: str) -> bool:
    """Whether an HTTP Basic header decodes to ``user:password``."""
    data = re.sub(r"^Basic\s+", "", s)
    try:
        text = base64.b64decode(data + "=" * (-len(data) % 4)).decode("latin-1")
    except ValueError:
        return False
    return bool(re.fullmatch(r"[\x20-\x7e]+", text)) and ":" in text


DEFAULT_DETECTORS: list[Detector] = [
    # The whole block, not its first line: the key is what follows. One cut off
    # before its END line is masked to the end of the text.
    Detector(
        "private_key_block",
        "secret",
        _p(r"-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|\Z)"),
        tail=False,
    ),
    Detector(
        "url_credentials",
        "secret",
        _p(r"\b[A-Za-z][A-Za-z0-9+.-]{1,30}://[^\s/:@\"'<>]{0,256}:[^\s/@\"'<>]{1,256}@"),
        tail=False,
    ),
    Detector("aws_access_key", "secret", _p(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Detector(
        "aws_secret_key",
        "secret",
        _p(r"\baws_secret_access_key[\"']?\s{0,8}[=:]\s{0,8}[\"']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])", re.IGNORECASE),
    ),
    Detector("github_token", "secret", _p(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    Detector("github_token", "secret", _p(r"\bgithub_pat_[A-Za-z0-9_]{36,255}\b")),
    Detector("gitlab_token", "secret", _p(r"\bgl(?:pat|dt|rt|cbt|ptt|soat)-[A-Za-z0-9_-]{20,255}")),
    Detector("npm_token", "secret", _p(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Detector("pypi_token", "secret", _p(r"\bpypi-AgE[A-Za-z0-9_-]{50,1000}")),
    # Anthropic before OpenAI, and OpenAI's pattern excludes sk-ant-: a
    # mislabelled finding sends an incident responder to the wrong vendor.
    Detector("anthropic_key", "secret", _p(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    Detector("openai_key", "secret", _p(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    Detector("huggingface_token", "secret", _p(r"\bhf_[A-Za-z0-9]{30,64}\b")),
    Detector("stripe_key", "secret", _p(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    Detector("webhook_secret", "secret", _p(r"\bwhsec_[A-Za-z0-9+/_-]{20,255}")),
    Detector("slack_token", "secret", _p(r"\bx(?:ox[abeoprs]|app)-[A-Za-z0-9-]{10,}\b")),
    # By its path, whichever of Slack's hosts it is on: a tool often takes the
    # host and the path as separate arguments, and the path is the secret.
    Detector("slack_webhook", "secret", _p(r"/(?:services|workflows|triggers)/T[A-Z]{0,10}\d[A-Z0-9]{4,20}/[A-Za-z0-9/]{20,255}")),
    Detector("google_api_key", "secret", _p(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    Detector("google_oauth", "secret", _p(r"\b(?:ya29\.|GOCSPX-)[A-Za-z0-9_-]{20,}")),
    Detector("sendgrid_key", "secret", _p(r"\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,128}")),
    Detector("digitalocean_token", "secret", _p(r"\bdo[opr]_v1_[a-f0-9]{64}\b")),
    Detector("vault_token", "secret", _p(r"\bhv[sb]\.[A-Za-z0-9_-]{24,}")),
    Detector("vouchwell_key", "secret", _p(r"\bpwk_[a-f0-9]{24}\.[A-Za-z0-9_-]{20,64}")),
    Detector("jwt", "secret", _p(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    Detector("bearer_token", "secret", _p(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
    Detector("basic_auth", "secret", _p(r"\bBasic\s+[A-Za-z0-9+/]{8,512}={0,2}"), _basic_credentials, tail=False),
    Detector("credit_card", "financial", _p(r"\b(?:\d[ -]?){12,18}\d\b"), _luhn),
    Detector("us_ssn", "pii", _p(r"\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b")),
    Detector("iban", "financial", _p(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    # Lengths capped at the RFC 5321 limits: unbounded, a long run of
    # address-like characters with no @ took quadratic time to rule out.
    Detector("email", "pii", _p(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b")),
    Detector("phone_e164", "pii", _p(r"(?<![\w.])\+[1-9]\d{7,14}(?![\w.])")),
]

DENY_KEYS = [
    "password", "passwd", "passphrase", "secret", "token", "api_key", "x_api_key", "authorization",
    "proxy_authorization", "auth", "auth_token", "access_token", "refresh_token", "id_token", "session_token",
    "bearer_token", "credential", "credentials", "private_key", "secret_key", "secret_access_key",
    "aws_secret_access_key", "client_secret", "signing_secret", "webhook_secret", "session_key", "cookie",
    "set_cookie", "cvv", "cvc",
]


def _plain_name(k: Any) -> str:
    """A key's name with case and separators set aside: ``API-Key``,
    ``api_key`` and ``apiKey`` are one name."""
    return re.sub(r"[-_\s.]", "", str(k).lower())


def _mask(kind: str, match: str, show_tail: bool = True) -> str:
    if not show_tail:
        return f"[redacted:{kind}]"
    tail = re.sub(r"[^A-Za-z0-9]", "", match)[-4:]
    return f"[redacted:{kind}:…{tail}]"


class Finding(NamedTuple):
    path: str
    type: str
    severity: str


def redact(
    value: Any,
    detectors: Optional[list[Detector]] = None,
    deny_keys: Optional[list[str]] = None,
) -> tuple[Any, list[Finding]]:
    """A copy of ``value`` with secrets and personal data masked, and what was found."""
    dets = DEFAULT_DETECTORS if detectors is None else detectors
    deny = {_plain_name(k) for k in (DENY_KEYS if deny_keys is None else deny_keys)}
    findings: list[Finding] = []

    def scan(s: str, path: str) -> str:
        out = s
        for d in dets:
            def sub(m: "re.Match[str]", d: Detector = d) -> str:
                text = m.group(0)
                if d.confirm and not d.confirm(text):
                    return text
                findings.append(Finding(path, d.type, d.severity))
                return _mask(d.type, text, d.tail)

            out = d.pattern.sub(sub, out)
        return out

    def walk(v: Any, path: str) -> Any:
        if isinstance(v, str):
            return scan(v, path)
        if isinstance(v, (list, tuple)):
            return [walk(item, f"{path}[{i}]") for i, item in enumerate(v)]
        if isinstance(v, dict):
            out: dict = {}
            for k, val in v.items():
                # Keys too: a map from email address to record has them there.
                name = scan(k, path) if isinstance(k, str) else k
                child = f"{path}.{name}" if path else str(name)
                unique, n = name, 2
                while unique in out:  # two that mask alike are both kept
                    unique, n = f"{name} ({n})", n + 1
                # An empty value under a secret's name holds no secret.
                if _plain_name(k) in deny and val is not None and val != "":
                    walk(val, child)  # for what it says of whose key this is
                    findings.append(Finding(child, f"key:{str(k).lower()}", "secret"))
                    out[unique] = "[redacted:by-key]"
                    continue
                out[unique] = walk(val, child)
            return out
        return v

    return walk(value, ""), findings


def has_secrets(findings: list[Finding]) -> bool:
    return any(f.severity in ("secret", "financial") for f in findings)
