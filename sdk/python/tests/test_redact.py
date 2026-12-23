"""Redaction: what it finds, and that hostile text cannot stall it."""

import time

from vouchwell.redact import redact


def test_hostile_text_is_scanned_in_linear_time():
    # Redaction runs on every recorded call; the email pattern was quadratic.
    for s in ["1-" * 100_000 + "x", "a." * 100_000 + ".", "a@a." * 50_000]:
        t = time.perf_counter()
        redact({"s": s})
        assert time.perf_counter() - t < 2, s[:8]


def test_ordinary_email_addresses_are_still_found():
    value, findings = redact({"to": "write to dana.o+ops@mail.acme-corp.example today"})
    assert [f.type for f in findings] == ["email"]
    assert "dana" not in value["to"]


def _fill(prefix, n, chars="aB3dE5fG7h"):
    """Assembled here, so no key-shaped string is in the repository."""
    return prefix + (chars * n)[:n]


def test_the_credentials_agents_handle_most_are_recognised():
    import base64

    begin, end = " ".join(["-----BEGIN", "PRIVATE KEY-----"]), " ".join(["-----END", "PRIVATE KEY-----"])
    samples = {
        "private_key_block": f"{begin}\nMC4CAQAwSECRET\n{end}",
        "github_token": _fill("github_pat_", 82), "gitlab_token": _fill("glpat-", 20), "npm_token": _fill("npm_", 36),
        "pypi_token": _fill("pypi-AgE", 80), "huggingface_token": _fill("hf_", 34), "slack_token": _fill("xapp-1-", 30),
        "webhook_secret": _fill("whsec_", 32), "google_oauth": _fill("ya29.", 60), "sendgrid_key": f"{_fill('SG.', 22)}.{_fill('', 43)}",
        "digitalocean_token": _fill("dop_v1_", 64, "a1b2c3d4e5f6"), "vault_token": _fill("hvs.", 40),
        "vouchwell_key": f"{_fill('pwk_', 24, 'a1b2c3')}.{_fill('', 32)}",
        "slack_webhook": f"https://hooks.slack.com/services/T00000000/B00000000/{_fill('', 24)}",
        "aws_secret_key": f"export AWS_SECRET_ACCESS_KEY={_fill('', 40)}",
        "basic_auth": "Authorization: Basic " + base64.b64encode(b"deploy:hunter2").decode(),
        "url_credentials": "psql postgres://app:hunter2@db.internal/prod",
    }
    for kind, text in samples.items():
        value, findings = redact({"command": text})
        assert [f.type for f in findings] == [kind], text
        assert "SECRET" not in value["command"] or kind == "aws_secret_key"
    assert redact(f"{begin}\nMC4CAQAwSECRET")[0] == "[redacted:private_key_block]", "cut off, and still a key"
    assert "ter2" not in redact(samples["url_credentials"])[0]
    # A webhook's host and path are often separate arguments; the path is the secret.
    for path in ("/services/T0ABC1234/B0ABC1234/", "/workflows/T0ABC1234/A0ABC1234/4012/", "/triggers/T0ABC1234/4012/"):
        assert [f.type for f in redact({"host": "hooks.slack.com", "path": path + _fill("", 24)})[1]] == ["slack_webhook"]
    assert redact("/services/TAXATION/returns/annual/statement/of/account")[1] == []


def test_the_same_detectors_and_names_as_javascript():
    import re
    from pathlib import Path

    from vouchwell.redact import DEFAULT_DETECTORS, DENY_KEYS

    js = (Path(__file__).resolve().parents[3] / "packages" / "core" / "src" / "redact.js").read_text("utf-8")
    table = js.split("export const DEFAULT_DETECTORS = [")[1].split("\n];")[0]
    assert re.findall(r"type: '(\w+)'", table) == [d.type for d in DEFAULT_DETECTORS]
    assert re.findall(r"'(\w+)'", js.split("const DENY_KEYS = [")[1].split("]")[0]) == DENY_KEYS


def test_names_keys_and_empty_values():
    for k in ("accessToken", "X-Api-Key", "refresh-token", "Set-Cookie"):
        assert redact({k: "value"})[0] == {k: "[redacted:by-key]"}
    assert redact({"token": None, "password": "", "nextToken": "page-2"})[1] == []
    value, findings = redact({"jo@example.com": 1, "al@example.com": 2})
    assert sorted(value.values()) == [1, 2]
    assert "jo@" not in str(value) + str(findings)
