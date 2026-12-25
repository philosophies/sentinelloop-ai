from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from sentinelloop.config import IntelConfig
from sentinelloop.intel_lookup import IntelLookup, UnsafeQuery, packages_in_log
from sentinelloop.privacy import find_identifiers, redact_secrets, scrub_identifiers


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password=hunter2", "hunter2"),
        ('DB_PASSWORD: "two words"', "two words"),
        ('{"api_key": "abc123xyz"}', "abc123xyz"),
        ("Authorization: Bearer abcdef1234567890", "abcdef1234567890"),
        ("postgres://bob:s3cret@db/x", "s3cret"),
        ("mysql --password s3cret -u root", "s3cret"),
        ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
        ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
    ],
)
def test_secrets_are_redacted(text: str, secret: str) -> None:
    clean = redact_secrets(text)
    assert secret not in clean
    assert redact_secrets(clean) == clean


@pytest.mark.parametrize(
    "secret",
    ["10.1.2.3", "fe80::1", "db01.corp.local", "/home/alice/app.py", "C:\\Users\\alice\\x.txt", "\\\\nas\\share\\x",
     "alice@example.com", "root@web1", "CORP\\alice", "00:1A:2B:3C:4D:5E", "https://intranet.lan/x", "DESKTOP-AB12CD3"],
)  # fmt: skip
def test_identifiers_are_found_and_scrubbed(secret: str) -> None:
    text = f"failure at {secret} now"
    assert find_identifiers(text)
    clean = scrub_identifiers(text)
    assert secret not in clean and "alice" not in clean


def test_ordinary_text_is_left_alone() -> None:
    text = "TypeError: unsupported operand for requests 2.31.0"
    assert scrub_identifiers(text) == text and find_identifiers(text) == []


class Recorder:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = {
            "vulns": [
                {
                    "id": "GHSA-1",
                    "aliases": ["CVE-2023-1"],
                    "summary": "Leaks headers",
                    "affected": [
                        {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]}
                    ],
                }
            ]
        }
        return httpx.Response(200, json=body)


def lookup(tmp_path: Path, **overrides: object) -> tuple[IntelLookup, Recorder]:
    recorder = Recorder()
    config = IntelConfig(enabled=True, cache_path=str(tmp_path / "intel.sqlite"))
    for key, value in overrides.items():
        setattr(config, key, value)
    return IntelLookup(config, transport=httpx.MockTransport(recorder)), recorder


def test_package_lookup_sends_only_name_and_version_and_is_cached(tmp_path: Path) -> None:
    intel, recorder = lookup(tmp_path)
    advisories = intel.package_advisories("requests", "2.30.0")
    assert advisories[0].id == "CVE-2023-1" and advisories[0].fixed_in == "2.31.0"
    assert json.loads(recorder.requests[0].content) == {
        "version": "2.30.0",
        "package": {"name": "requests", "ecosystem": "PyPI"},
    }
    assert recorder.requests[0].headers["user-agent"] == "sentinelloop"
    assert intel.package_advisories("requests", "2.30.0") == advisories
    assert len(recorder.requests) == 1


@pytest.mark.parametrize(
    "product",
    ["printer on 10.0.0.5", "db01.corp.local", "/etc/passwd", "alice@example.com", "a\nb", "x" * 200, "password=abc"],
)
def test_private_looking_queries_never_leave(tmp_path: Path, product: str) -> None:
    intel, recorder = lookup(tmp_path)
    with pytest.raises(UnsafeQuery):
        intel.product_advisories(product)
    with pytest.raises(UnsafeQuery):
        intel.package_advisories(product, "1.0")
    assert recorder.requests == []


def test_private_packages_are_never_looked_up(tmp_path: Path) -> None:
    intel, recorder = lookup(tmp_path, private_packages=["acme-*"])
    with pytest.raises(UnsafeQuery):
        intel.package_advisories("acme-billing", "1.0")
    assert recorder.requests == []


def test_disabled_lookup_makes_no_request(tmp_path: Path) -> None:
    intel, recorder = lookup(tmp_path, enabled=False)
    assert intel.package_advisories("requests", "2.30.0") == []
    assert recorder.requests == []


def test_packages_are_read_from_a_stack_trace(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.30.0\nother>=1\n", encoding="utf-8")
    log = 'File "/x/site-packages/requests/api.py", line 1\nFile "/x/site-packages/unpinned/a.py", line 2'
    assert packages_in_log(log, tmp_path) == [("requests", "2.30.0", "PyPI")]
