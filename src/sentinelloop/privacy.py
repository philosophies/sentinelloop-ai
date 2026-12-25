"""Remove secrets and identifying details from text.

`redact_secrets` runs on everything SentinelLoop stores or shows to the local LLM.
`scrub_identifiers` is stricter and protects anything that could leave the network.
"""

from __future__ import annotations

import contextlib
import getpass
import re
import socket
from functools import lru_cache

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL),
        "<private-key>",
    ),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*"), "<token>"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<aws-key>"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|xox[abprs]-[\w-]{10,})"), "<token>"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), "<token>"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <redacted>"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@"), r"\1<redacted>@"),
    (
        re.compile(
            r"""(?ix)
            (\b[\w.-]*(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|credential)s?
            ["']?\s*[=:]\s*)
            (?!<)("[^"\n]*"|'[^'\n]*'|[^\s,;&"']+)
            """
        ),
        r"\1<redacted>",
    ),
    (
        re.compile(r"(?i)(--?(?:password|passwd|token|secret|api-?key)[ =])(?!<)(\"[^\"]*\"|'[^']*'|\S+)"),
        r"\1<redacted>",
    ),
)

_IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.]*\d)")
_IPV6 = re.compile(
    r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?"
    r"|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*))(?![\w:])",
    re.IGNORECASE,
)

# Order matters: larger structures (URLs, paths) go before their parts (hosts, users).
_IDENTIFIER_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("url", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+"), "<url>"),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "<email>"),
    ("unc_path", re.compile(r"\\\\[\w.$-]+(?:\\[^\s\"'<>|\\]+)+"), "<path>"),
    ("windows_path", re.compile(r"(?i)\b[a-z]:[\\/][^\r\n\"'<>|:*?,;]*"), "<path>"),
    ("unix_path", re.compile(r"(?<![\w<./])~?/(?:[\w.@+-]+/)+[\w.@+-]*|(?<![\w<./])~/[\w.@+-]+"), "<path>"),
    ("user_at_host", re.compile(r"\b[\w.-]+@[\w-]+\b"), "<user>@<host>"),
    ("domain_user", re.compile(r"\b[A-Z][A-Z0-9-]{1,14}\\[\w.$-]+"), "<user>"),
    ("sid", re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b"), "<sid>"),
    ("mac", re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"), "<mac>"),
    ("ipv6", _IPV6, "<ip>"),
    ("ipv4", _IPV4, "<ip>"),
    (
        "uuid",
        re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
        "<id>",
    ),
    (
        "hostname",
        re.compile(
            r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
            r"(?:com|net|org|io|dev|gov|edu|info|biz|local|lan|internal|intranet|corp|home|localdomain|test)\b"
        ),
        "<host>",
    ),
    ("windows_host", re.compile(r"\b(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{5,}\b"), "<host>"),
)

_GENERIC_NAMES = {"root", "user", "admin", "administrator", "localhost", "system", "runner", "app", "test"}


@lru_cache(maxsize=1)
def _local_names() -> tuple[str, ...]:
    """Return this machine's own host and user names, if they are distinctive."""
    names: set[str] = set()
    try:
        host = socket.gethostname()
        names.update({host, host.split(".")[0]})
    except OSError:
        pass
    with contextlib.suppress(OSError, KeyError, ImportError):
        names.add(getpass.getuser())
    return tuple(sorted(n for n in names if len(n) >= 3 and n.lower() not in _GENERIC_NAMES))


def redact_secrets(text: str) -> str:
    """Replace passwords, tokens, and keys. Safe to run more than once."""
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def scrub_identifiers(text: str, extra_names: tuple[str, ...] = ()) -> str:
    """Replace secrets plus host names, addresses, paths, and user names."""
    text = redact_secrets(text)
    for _, pattern, replacement in _IDENTIFIER_PATTERNS:
        text = pattern.sub(replacement, text)
    for name in (*_local_names(), *extra_names):
        if name:
            text = re.sub(rf"(?i)(?<!\w){re.escape(name)}(?!\w)", "<name>", text)
    return text


def find_identifiers(text: str, extra_names: tuple[str, ...] = ()) -> list[str]:
    """Return the kinds of identifying detail present in `text`."""
    found = [kind for kind, pattern, _ in _IDENTIFIER_PATTERNS if pattern.search(text)]
    if redact_secrets(text) != text:
        found.append("secret")
    for name in (*_local_names(), *extra_names):
        if name and re.search(rf"(?i)(?<!\w){re.escape(name)}(?!\w)", text):
            found.append("local_name")
            break
    return found
