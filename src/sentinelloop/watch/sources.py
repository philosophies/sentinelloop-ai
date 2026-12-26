"""Read official notices from a fixed list of addresses.

Nothing about this network is sent: each request is the same for everyone, and every source is read whether or not its
product is in use here. Everything that comes back is untrusted text. It is cut short, cleaned, and only ever shown.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import urlsplit
from xml.etree import ElementTree

import httpx

from sentinelloop.inventory import clean_text
from sentinelloop.watch.catalog import PRODUCTS, SERVICES

MAX_BYTES = 12_000_000
MAX_NOTICES = 500
EXPLOITED_DAYS = 30
_RELEASE_HEALTH = "https://learn.microsoft.com/en-us/windows/release-health/status-"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,64}")


class SourceError(RuntimeError):
    """The source did not answer, or its answer does not look the way it should."""


@dataclass
class Notice:
    """One official notice. `subject` is a key in the catalogue. Matching never reads the title."""

    id: str
    kind: Literal["windows", "outage", "exploited"]
    subject: str
    title: str
    url: str
    status: str = ""
    since: str = ""
    # Set only for a security hole in a product that is not in the catalogue. `subject` is then empty.
    vendor: str = ""
    product: str = ""
    # Known Windows issues only.
    builds: list[int] = field(default_factory=list)
    server: bool | None = None
    caused_by: str = ""
    caused_at: int = 0
    fixed_by: str = ""
    fixed_at: int = 0


@dataclass(frozen=True)
class Source:
    """One address to read, how often, and how."""

    key: str
    name: str
    url: str
    page: str
    every: float
    parse: Callable[[str], list[Notice]]


# -- Windows release health ---------------------------------------------------------------

# Page name, its Windows builds, and whether it covers servers (None means both).
_WINDOWS_PAGES: tuple[tuple[str, str, tuple[int, ...], bool | None], ...] = (
    ("windows-11-26h2", "Windows 11 26H2", (26300,), False),
    ("windows-11-26h1", "Windows 11 26H1", (28000,), False),
    ("windows-11-25h2", "Windows 11 25H2", (26200,), False),
    ("windows-11-24h2", "Windows 11 24H2", (26100,), False),
    ("windows-11-23h2", "Windows 11 23H2", (22621, 22631), False),
    ("windows-10-22h2", "Windows 10 22H2", (19045,), False),
    ("windows-server-2025", "Windows Server 2025", (26100,), True),
    ("windows-server-2022", "Windows Server 2022", (20348,), True),
    ("windows-10-1809-and-windows-server-2019", "Windows Server 2019", (17763,), None),
    ("windows-10-1607-and-windows-server-2016", "Windows Server 2016", (14393,), None),
)
_HEADINGS = ["summary", "originating update", "status", "last updated"]


class _Tables(HTMLParser):
    """Collect table cells as text, one line per piece, plus the ids found in each row."""

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[tuple[list[list[str]], list[str]]] = []
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self.rows.append(([], []))
        elif tag in {"td", "th"} and self.rows:
            self._cell = []
            self.rows[-1][0].append(self._cell)
        elif self.rows and self._cell is not None and (name := dict(attrs).get("id")):
            self.rows[-1][1].append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"td", "th", "tr"}:
            self._cell = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None and data.strip():
            self._cell.append(data.strip())


def parse_windows(text: str, slug: str, builds: tuple[int, ...], server: bool | None) -> list[Notice]:
    """Read the "Known issues" table of one Windows version."""
    parser = _Tables()
    parser.feed(text)
    start = next((i for i, (cells, _) in enumerate(parser.rows) if _is_heading(cells)), None)
    if start is None:
        if "There are no active known issues" in text:
            return []
        raise SourceError("The page has no table of known issues. Its layout may have changed.")
    notices, revisions = [], {}
    for cells, ids in parser.rows[start + 1 :]:
        if len(cells) != 4 or not cells[0]:
            break  # The end of this table.
        summary, origin, status = cells[0], " ".join(cells[1]), " ".join(cells[2])
        cause = re.search(r"KB(\d{6,8})", origin)
        build = re.search(r"OS Build (\d+)\.(\d+)", origin)
        fix = re.search(r"KB(\d{6,8})", status)
        date = re.search(r"\d{4}-\d{2}-\d{2}", origin) or re.search(r"\d{4}-\d{2}-\d{2}", " ".join(cells[3]))
        if cause and build:
            revisions[f"KB{cause[1]}"] = int(build[2])
        number = next((m[1] for i in ids if (m := re.fullmatch(r"(\d{1,8})msg", i))), "")
        if not number:
            raise SourceError("A known issue has no number. The page layout may have changed.")
        notices.append(
            Notice(
                id=f"windows:{number}",
                kind="windows",
                subject="windows",
                title=clean_text(summary[0], 200),
                url=f"{_RELEASE_HEALTH}{slug}#{number}msgdesc",
                status=clean_text(cells[2][0] if cells[2] else "", 40).lower(),
                since=date[0] if date else "",
                builds=list(builds),
                server=server,
                caused_by=f"KB{cause[1]}" if cause else "",
                caused_at=int(build[2]) if build else 0,
                fixed_by=f"KB{fix[1]}" if fix else "",
            )
        )
    if not notices:
        raise SourceError("The table of known issues is empty. The page layout may have changed.")
    for notice in notices:
        notice.fixed_at = revisions.get(notice.fixed_by, 0)
    return notices


def _is_heading(cells: list[list[str]]) -> bool:
    return [" ".join(cell).lower() for cell in cells] == _HEADINGS


# -- status pages ---------------------------------------------------------------------------


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise SourceError("The answer is not valid JSON") from exc


def _rows(data: Any, key: str = "") -> list[dict[str, Any]]:
    rows = data.get(key) if key and isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise SourceError("The answer has no list of incidents. Its format may have changed.")
    return [row for row in rows if isinstance(row, dict)]


def _outage(service: str, number: object, title: object, impact: str, since: object, path: str = "") -> Notice:
    number = str(number)
    if not _TOKEN.fullmatch(number):
        raise SourceError("An incident has no usable number. The format may have changed.")
    day = re.match(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2})?", str(since or ""))
    page = SERVICES[service].url
    return Notice(
        id=f"outage:{service}:{number}",
        kind="outage",
        subject=service,
        title=clean_text(title, 200) or "No title",
        url=f"{page}/{path}{number}" if path else page,
        status=impact,
        since=day[0] if day else "",
    )


def parse_statuspage(text: str, service: str) -> list[Notice]:
    """Read the open incidents of a page that follows Atlassian Statuspage's format."""
    notices = []
    for row in _rows(_json(text), "incidents"):
        impact = str(row.get("impact"))
        if row.get("status") in {"resolved", "postmortem", "completed"} or impact not in {"minor", "major", "critical"}:
            continue
        since = row.get("started_at") or row.get("created_at")
        notices.append(_outage(service, row.get("id"), row.get("name"), impact, since, "incidents/"))
    return notices


def parse_slack(text: str, service: str) -> list[Notice]:
    """Read Slack's own status format."""
    levels = {"outage": "major", "incident": "minor"}  # The third type, "notice", is not a fault.
    return [
        _outage(service, row.get("id"), row.get("title"), levels[str(row.get("type"))], row.get("date_created"))
        for row in _rows(_json(text), "active_incidents")
        if row.get("status") == "active" and str(row.get("type")) in levels
    ]


def parse_google(text: str, service: str) -> list[Notice]:
    """Read the incident list of Google Cloud or Google Workspace. An open incident has no end time."""
    levels = {"SERVICE_OUTAGE": "major", "SERVICE_DISRUPTION": "minor"}
    notices = []
    for row in _rows(_json(text)):
        if row.get("end") or row.get("status_impact") not in levels:
            continue
        # Workspace starts with "**Title**" on a line of its own.
        lines = [line for line in str(row.get("external_desc") or "").splitlines() if line.strip()]
        title = next((line for line in lines if line.strip().strip("*").lower() not in {"title", "summary"}), "")
        level = levels[str(row["status_impact"])]
        notices.append(_outage(service, row.get("id"), title, level, row.get("begin"), "incidents/"))
    return notices


def parse_azure(text: str, service: str) -> list[Notice]:
    """Read Azure's RSS feed. It lists only current, widespread incidents."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise SourceError("The feed has a document type, which is not allowed")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise SourceError("The feed is not valid XML") from exc
    if root.tag != "rss" or root.find("channel") is None:
        raise SourceError("The answer is not an RSS feed")
    notices = []
    for item in root.iterfind("channel/item"):
        title = re.sub(r"<[^>]*>", " ", html.unescape(item.findtext("title") or ""))
        guid = item.findtext("guid") or item.findtext("link") or title
        number = re.sub(r"[^A-Za-z0-9_-]+", "-", guid)[-64:]
        notices.append(_outage(service, number, title, "major", ""))
    return notices


# -- security holes under attack ------------------------------------------------------------


def parse_exploited(text: str) -> list[Notice]:
    """Read CISA's list and keep recent entries. The Hub later compares each one with every installed app."""
    oldest = (datetime.now(timezone.utc) - timedelta(days=EXPLOITED_DAYS)).date().isoformat()
    rows = _rows(_json(text), "vulnerabilities")
    if len(rows) < 1000 or not all(re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(row.get("dateAdded"))) for row in rows):
        raise SourceError("The list looks incomplete")
    notices = []
    for row in rows:
        cve, added = str(row.get("cveID")), str(row["dateAdded"])
        if added < oldest or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            continue
        vendor, product = (re.sub(r"\s+", " ", str(row.get(key) or "")).strip() for key in ("vendorProject", "product"))
        known = [key for key, item in PRODUCTS.items() if item.named_by(vendor, product)]
        if not known or product == "Multiple Products":
            known.append("")  # Compare it by name with the apps that the catalogue does not know.
        for key in known:
            notices.append(
                Notice(
                    id=f"exploited:{key or 'other'}:{cve}",
                    kind="exploited",
                    subject=key,
                    title=clean_text(row.get("vulnerabilityName"), 200),
                    url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                    status="under attack",
                    since=added,
                    vendor="" if key else clean_text(vendor),
                    product="" if key else clean_text(product),
                )
            )
    return notices


# -- the list of sources, and how to read them ------------------------------------------------

_PARSERS = {"statuspage": parse_statuspage, "slack": parse_slack, "google": parse_google, "azure": parse_azure}
_OFTEN, _DAILY = 5 * 60.0, 4 * 3600.0


def _sources() -> list[Source]:
    found = [
        Source(
            f"windows:{slug}", name, _RELEASE_HEALTH + slug, _RELEASE_HEALTH + slug, _DAILY,
            lambda text, s=slug, b=builds, v=server: parse_windows(text, s, b, v),  # type: ignore[misc]
        )
        for slug, name, builds, server in _WINDOWS_PAGES
    ]  # fmt: skip
    found.append(
        Source(
            "exploited",
            "CISA list of security holes under attack",
            "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            _DAILY,
            parse_exploited,
        )
    )
    for key, service in SERVICES.items():
        parser = _PARSERS[service.format]
        found.append(
            Source(
                f"service:{key}", service.name, service.feed, service.url, _OFTEN,
                lambda text, p=parser, k=key: p(text, k),  # type: ignore[misc]
            )
        )  # fmt: skip
    return found


SOURCES: dict[str, Source] = {source.key: source for source in _sources()}


def read(client: httpx.Client, source: Source) -> list[Notice]:
    """Fetch one source and return its notices. Redirects are refused, and long answers are cut off."""
    if urlsplit(source.url).scheme != "https":
        raise SourceError("The address is not encrypted")
    try:
        with client.stream("GET", source.url) as response:
            if response.status_code != 200:
                raise SourceError(f"The site answered with code {response.status_code}")
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise SourceError("The answer is too long")
    except httpx.HTTPError as exc:
        raise SourceError(f"The site could not be reached ({type(exc).__name__})") from exc
    try:
        return source.parse(bytes(body).decode("utf-8-sig", "replace"))[:MAX_NOTICES]
    except SourceError:
        raise
    except Exception as exc:  # Odd data from outside must never stop the watch.
        raise SourceError(f"The answer could not be read ({type(exc).__name__})") from exc
