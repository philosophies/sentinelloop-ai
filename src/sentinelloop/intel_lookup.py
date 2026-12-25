"""Look up public CVE, driver, and OS information without revealing who is asking.

Nothing free-form ever leaves the machine. A query is built only from short structured
fields (package, version, product), each checked against a strict character set and
against the identifier detector. A field that looks like a host name, address, path,
user name, or secret cancels the lookup.
"""

from __future__ import annotations

import fnmatch
import json
import re
import sqlite3
import time
from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from sentinelloop.config import IntelConfig
from sentinelloop.privacy import find_identifiers

OSV_QUERY = "https://api.osv.dev/v1/query"
NVD_SEARCH = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KERNEL_RELEASES = "https://www.kernel.org/releases.json"
OS_RELEASES = "https://endoflife.date/api/{product}.json"
_ALLOWED_HOSTS = {"api.osv.dev", "services.nvd.nist.gov", "www.kernel.org", "endoflife.date"}
_OS_PRODUCTS = {"windows", "windows-server", "ubuntu", "debian", "rhel", "fedora", "macos", "centos", "sles"}

_PACKAGE = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._-]{0,80}(/[A-Za-z0-9][A-Za-z0-9._-]{0,80})?$")
_VERSION = re.compile(r"^[vV]?\d[A-Za-z0-9._+-]{0,40}$")
_PRODUCT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .+-]{1,60}$")
_ECOSYSTEMS = {"PyPI", "npm", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist"}


class UnsafeQuery(ValueError):
    """The query holds something that must not leave the network."""


@dataclass(frozen=True)
class Advisory:
    """One public advisory or release note."""

    id: str
    summary: str
    url: str = ""
    fixed_in: str = ""

    def line(self) -> str:
        fixed = f" Fixed in {self.fixed_in}." if self.fixed_in else ""
        return f"{self.id}: {self.summary}{fixed}"


def _checked(value: str, pattern: re.Pattern[str], label: str) -> str:
    value = value.strip()
    if not pattern.match(value):
        raise UnsafeQuery(f"The {label} has characters that are not allowed in an online lookup")
    if kinds := find_identifiers(value):
        raise UnsafeQuery(f"The {label} looks like private data ({kinds[0]})")
    return value


class IntelLookup:
    """Cached, privacy-checked access to public advisories."""

    def __init__(self, config: IntelConfig, *, transport: httpx.BaseTransport | None = None) -> None:
        self._config = config
        self._transport = transport
        self._path = Path(config.cache_path)

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    def package_advisories(self, name: str, version: str, ecosystem: str = "PyPI") -> list[Advisory]:
        """Return known vulnerabilities for one published package version."""
        if ecosystem not in _ECOSYSTEMS:
            raise UnsafeQuery("Unknown package ecosystem")
        name = _checked(name, _PACKAGE, "package name")
        version = _checked(version, _VERSION, "version")
        if any(fnmatch.fnmatch(name.lower(), glob.lower()) for glob in self._config.private_packages):
            raise UnsafeQuery("The package is listed as private")
        body = {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
        data = self._fetch("POST", OSV_QUERY, body=body)
        advisories = []
        for item in (data or {}).get("vulns", [])[:10]:
            fixes = [
                event["fixed"]
                for affected in item.get("affected", [])
                for span in affected.get("ranges", [])
                if span.get("type") != "GIT"
                for event in span.get("events", [])
                if "fixed" in event
            ]
            cve = next((a for a in item.get("aliases", []) if a.startswith("CVE-")), item["id"])
            summary = item.get("summary") or item.get("details", "")
            advisories.append(
                Advisory(
                    cve,
                    _one_line(summary),
                    f"https://osv.dev/vulnerability/{item['id']}",
                    ", ".join(fixes[:3]),
                )
            )
        return advisories

    def product_advisories(self, product: str) -> list[Advisory]:
        """Search public CVEs for a driver or product name, such as `realtek audio driver`."""
        product = _checked(product, _PRODUCT, "product name")
        data = self._fetch("GET", NVD_SEARCH, params={"keywordSearch": product, "resultsPerPage": "5"})
        advisories = []
        for item in (data or {}).get("vulnerabilities", []):
            cve = item.get("cve", {})
            text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            advisories.append(
                Advisory(
                    cve.get("id", ""),
                    _one_line(text),
                    f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
                )
            )
        return advisories

    def os_releases(self, product: str) -> list[Advisory]:
        """Return the newest supported releases of an operating system."""
        product = product.strip().lower()
        if product == "linux":
            data = self._fetch("GET", KERNEL_RELEASES)
            return [
                Advisory(f"Linux {r['version']}", f"{r['moniker']} release, {r['released']['isodate']}")
                for r in (data or {}).get("releases", [])[:5]
            ]
        if product not in _OS_PRODUCTS:
            raise UnsafeQuery("Unknown operating system")
        rows = self._fetch("GET", OS_RELEASES.format(product=product))
        return [
            Advisory(
                f"{product} {r.get('cycle')}",
                f"latest {r.get('latest', 'n/a')}, end of support {r.get('eol')}",
            )
            for r in (rows if isinstance(rows, list) else [])[:5]
        ]

    def for_log(self, log: str, root: Path) -> list[Advisory]:
        """Return advisories for third-party packages named in a local stack trace."""
        if not self.enabled:
            return []
        found: list[Advisory] = []
        for name, version, ecosystem in packages_in_log(log, root)[:5]:
            try:
                found.extend(self.package_advisories(name, version, ecosystem))
            except (UnsafeQuery, httpx.HTTPError):
                continue  # Online intel is optional. Local analysis goes on without it.
        return found[:8]

    # -- transport and cache -------------------------------------------------

    def _fetch(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        if not self.enabled:
            return None
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in _ALLOWED_HOSTS:
            raise UnsafeQuery("That site is not on the lookup list")
        key = json.dumps([method, url, params, body], sort_keys=True)
        if (cached := self._read_cache(key)) is not None:
            return cached
        headers = {"User-Agent": "sentinelloop"}
        with httpx.Client(
            timeout=self._config.timeout_seconds,
            transport=self._transport,
            headers=headers,
            follow_redirects=False,
        ) as client:
            response = client.request(method, url, params=params, json=body)
            response.raise_for_status()
            data = response.json()
        self._write_cache(key, data)
        return data

    def _connect(self) -> sqlite3.Connection:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self._path, timeout=10)
        connection.execute("CREATE TABLE IF NOT EXISTS intel (key TEXT PRIMARY KEY, fetched REAL, body TEXT)")
        return connection

    def _read_cache(self, key: str) -> Any:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT fetched, body FROM intel WHERE key = ?", (key,)).fetchone()
        if row and time.time() - row[0] < self._config.cache_ttl_hours * 3600:
            return json.loads(row[1])
        return None

    def _write_cache(self, key: str, data: Any) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute("INSERT OR REPLACE INTO intel VALUES (?, ?, ?)", (key, time.time(), json.dumps(data)))


def _one_line(text: str, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def packages_in_log(log: str, root: Path) -> list[tuple[str, str, str]]:
    """Find (name, version, ecosystem) for third-party packages in a stack trace."""
    results: list[tuple[str, str, str]] = []
    pins = _python_pins(root)
    for name in dict.fromkeys(re.findall(r"site-packages[\\/]([A-Za-z0-9_.-]+)[\\/]", log)):
        key = name.lower().replace("_", "-")
        if key in pins:
            results.append((key, pins[key], "PyPI"))
    for raw in dict.fromkeys(re.findall(r"node_modules[\\/]((?:@[\w.-]+[\\/])?[\w.-]+)[\\/]", log)):
        name = raw.replace("\\", "/")
        manifest = root / "node_modules" / name / "package.json"
        try:
            version = str(json.loads(manifest.read_text(encoding="utf-8"))["version"])
        except (OSError, ValueError, KeyError):
            continue
        results.append((name, version, "npm"))
    return results


def _python_pins(root: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    files: Sequence[Path] = sorted(root.glob("requirements*.txt"))
    for path in files:
        for match in re.finditer(
            r"(?m)^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.+-]+)",
            path.read_text("utf-8", "replace"),
        ):
            pins[match.group(1).lower().replace("_", "-")] = match.group(2)
    return pins
