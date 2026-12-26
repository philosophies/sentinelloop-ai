"""Match official notices to the computers this Hub protects, and keep the result.

The watch has no way to run a command, to suggest one, or to approve one. It holds no reference to an executor, the
ticket engine, or the model. Its only output is alerts for the dashboard and short facts for tickets.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

from sentinelloop.config import WatchConfig
from sentinelloop.inventory import clean_inventory
from sentinelloop.models import atomic_write
from sentinelloop.watch.catalog import PRODUCTS, SERVICES, products_on
from sentinelloop.watch.names import App, NoticeName
from sentinelloop.watch.sources import SOURCES, Notice, Source, SourceError, read

log = logging.getLogger("sentinelloop.watch")
INVENTORY_EVERY = 24 * 3600.0
INVENTORY_RETRY = 3600.0
SOURCE_RETRY = 15 * 60.0
OUTAGE_IS_OLD = 3600.0
APPS_SHOWN = 200


@dataclass
class Alert:
    """One notice that affects at least one protected computer, or a service the admin listed."""

    id: str
    kind: str
    subject: str
    title: str
    status: str
    since: str
    advice: str
    url: str
    computers: list[dict[str, str]] = field(default_factory=list)
    listed_service: bool = False
    old: bool = False  # The source has not answered lately, so this may be over.
    dismissed: bool = False


@dataclass
class TicketFacts:
    """Lines built only from catalogue names and checked fields. They never hold text from a source."""

    for_admin: list[str] = field(default_factory=list)
    for_ai: list[str] = field(default_factory=list)


class NewsWatch:
    """Reads the sources, keeps app lists, and works out alerts. Safe to use from several threads."""

    def __init__(
        self,
        config: WatchConfig,
        folder: Path,
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._transport = transport
        self._clock = clock
        self._news_path = folder / "watch.json"
        self._apps_path = folder / "app_lists.json"
        self._lock = threading.RLock()
        self._sources: dict[str, dict[str, Any]] = {}
        self._notices: dict[str, list[Notice]] = {}
        self._apps: dict[str, dict[str, Any]] = {}
        self._products: dict[str, dict[str, str]] = {}
        self._matches: dict[str, list[dict[str, str]]] | None = None  # Kept until the news or an app list changes.
        self._asked: dict[str, float] = {}
        self._dismissed: set[str] = set()
        self._seen: set[str] = set()
        self._load()

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    @property
    def collects_apps(self) -> bool:
        return self._config.enabled and self._config.collect_apps

    # -- storage ---------------------------------------------------------------------

    def _load(self) -> None:
        try:
            news = json.loads(self._news_path.read_text(encoding="utf-8")) if self._news_path.is_file() else {}
            for key, item in news.get("sources", {}).items():
                if key in SOURCES:
                    self._notices[key] = [Notice(**n) for n in item.pop("notices")]
                    self._sources[key] = item
            self._dismissed, self._seen = set(news.get("dismissed", [])), set(news.get("seen", []))
            apps = json.loads(self._apps_path.read_text(encoding="utf-8")) if self._apps_path.is_file() else {}
            for agent_id, item in apps.items():
                self._keep(agent_id, item)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            log.warning("The saved news or app lists are damaged, so they will be collected again")
            self._sources, self._notices, self._apps, self._products = {}, {}, {}, {}

    def _save_news(self) -> None:
        sources = {
            key: {**state, "notices": [asdict(n) for n in self._notices.get(key, [])]}
            for key, state in self._sources.items()
        }
        data = {"sources": sources, "dismissed": sorted(self._dismissed), "seen": sorted(self._seen)}
        atomic_write(self._news_path, json.dumps(data, ensure_ascii=False), private=True)

    def _save_apps(self) -> None:
        atomic_write(self._apps_path, json.dumps(self._apps, ensure_ascii=False), private=True)

    # -- reading the sources ------------------------------------------------------------

    def refresh(self) -> bool:
        """Read every source that is due. Returns whether any was."""
        if not self.enabled:
            return False
        now = self._clock()
        with self._lock:
            due = [source for source in SOURCES.values() if now >= self._sources.get(source.key, {}).get("next", 0)]
        if not due:
            return False
        with (
            httpx.Client(
                timeout=20, transport=self._transport, headers={"User-Agent": "sentinelloop"}, follow_redirects=False
            ) as client,
            ThreadPoolExecutor(6, "sentinelloop-watch") as pool,
        ):
            results = list(pool.map(lambda source: self._read(client, source), due))
        with self._lock:
            for source, (notices, error) in zip(due, results, strict=True):
                state = self._sources.setdefault(source.key, {"worked": 0.0})
                state["error"] = error
                state["next"] = now + (min(source.every, SOURCE_RETRY) if error else source.every)
                if notices is not None:
                    state["worked"] = now
                    self._notices[source.key] = notices
            self._matches = None
            self._save_news()
        return True

    @staticmethod
    def _read(client: httpx.Client, source: Source) -> tuple[list[Notice] | None, str]:
        try:
            return read(client, source), ""
        except SourceError as exc:
            log.warning("%s could not be read: %s", source.name, exc)
            return None, str(exc)

    # -- app lists ----------------------------------------------------------------------

    def wants_apps_from(self, agent_id: str) -> bool:
        """Return whether to ask this agent for its app list now. Asking counts, so a refusal is not repeated at once."""
        if not self.collects_apps:
            return False
        now = self._clock()
        with self._lock:
            fresh = now - self._apps.get(agent_id, {}).get("time", 0) < INVENTORY_EVERY
            if fresh or now - self._asked.get(agent_id, 0) < INVENTORY_RETRY:
                return False
            self._asked[agent_id] = now
            return True

    def record_apps(self, agent_id: str, os_family: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._keep(agent_id, {**clean_inventory(data), "os_family": os_family, "time": self._clock()})
            self._save_apps()

    def _keep(self, agent_id: str, item: dict[str, Any]) -> None:
        self._products[agent_id] = products_on(item["apps"], item["os_family"])
        self._apps[agent_id] = item
        self._matches = None

    def forget(self, agent_id: str) -> None:
        with self._lock:
            self._products.pop(agent_id, None)
            self._matches = None
            self._asked.pop(agent_id, None)
            if self._apps.pop(agent_id, None) is not None:
                self._save_apps()

    # -- matching -----------------------------------------------------------------------

    def alerts(self) -> list[Alert]:
        """Return everything that matters here, most urgent first."""
        if not self.enabled:
            return []
        with self._lock:
            found: dict[str, Alert] = {}
            for key, notices in self._notices.items():
                old = self._clock() - self._sources.get(key, {}).get("worked", 0) > OUTAGE_IS_OLD
                for notice in notices:
                    alert = self._alert(notice)
                    if alert is None:
                        continue
                    alert.old = old and notice.kind == "outage"
                    alert.dismissed = notice.id in self._dismissed
                    if twin := found.get(notice.id):  # Windows issues are listed once for each Windows version.
                        alert.computers += twin.computers
                        if alert.status.startswith("resolved"):  # Show the version that still has the problem.
                            twin.computers = alert.computers
                            continue
                    found[notice.id] = alert
            for alert in found.values():
                alert.computers.sort(key=lambda c: c["id"].lower())
            newest = sorted(found.values(), key=lambda a: a.since, reverse=True)
            return sorted(newest, key=_rank)

    def _alert(self, notice: Notice) -> Alert | None:
        if notice.kind == "windows":
            computers = [
                {"id": agent_id, "detail": detail}
                for agent_id, item in self._apps.items()
                if item["os_family"] == "windows" and (detail := _windows_match(notice, item["system"]))
            ]
            fixed = notice.status.startswith("resolved")
            advice = (
                "Microsoft has released a fix, and these computers do not have it yet."
                if fixed
                else "Read Microsoft's notice before you install or remove this update."
            )
            name, listed = "Windows", False
        elif notice.kind == "outage":
            computers = [
                {"id": agent_id, "detail": f"Has {PRODUCTS[key].name}"}
                for agent_id, products in self._products.items()
                for key in products
                if PRODUCTS[key].service == notice.subject
            ]
            advice = "The fault is at the provider, so a change on a computer is unlikely to help."
            name, listed = SERVICES[notice.subject].name, notice.subject in self._config.services
        elif not notice.subject:
            computers, listed = list(self._other_apps_named_by(notice)), False
            name = notice.product if notice.product.startswith(notice.vendor) else f"{notice.vendor} {notice.product}"
            advice = "Check that this app is up to date. It was matched by name, so read the notice to be sure."
        else:
            computers = [
                {"id": agent_id, "detail": f"Version {products[notice.subject]}" if products[notice.subject] else ""}
                for agent_id, products in self._products.items()
                if notice.subject in products
            ]
            name, listed = PRODUCTS[notice.subject].name, False
            advice = f"Check that {name} is up to date. SentinelLoop cannot tell if the installed version is safe."
        if not computers and not listed:
            return None
        return Alert(
            notice.id, notice.kind, name, notice.title, notice.status, notice.since, advice, notice.url,
            computers, listed,
        )  # fmt: skip

    def _other_apps_named_by(self, notice: Notice) -> list[dict[str, str]]:
        """Compare a notice with every installed app that the catalogue does not know."""
        if self._matches is None:
            self._matches = {}
            apps: dict[App, list[dict[str, str]]] = {}
            for agent_id, item in self._apps.items():
                family = item["os_family"]
                for app in item["apps"]:
                    row = {"id": agent_id, "detail": f"Has {app['name']} {app['version']}".strip()}
                    apps.setdefault(App(app["name"], app["publisher"], family == "linux"), []).append(row)
            unknown = [
                (app.prepared(), rows)
                for app, rows in apps.items()
                if not any(p.matches(app.name, "linux" if app.linux else "windows") for p in PRODUCTS.values())
            ]
            for other in self._notices.get("exploited", []):
                if not other.subject:
                    name = NoticeName(other.vendor, other.product)
                    self._matches[other.id] = [row for app, rows in unknown if name.names(app) for row in rows]
        return self._matches.get(notice.id, [])

    def facts_for(self, agent_id: str, complaint: str) -> TicketFacts:
        """Return what is known about one computer, for its ticket.

        The model hears about an outage only if the person named the service, so that an unrelated one cannot mislead it.
        """
        facts = TicketFacts()
        for alert in self.alerts():
            details = [c["detail"] for c in alert.computers if c["id"] == agent_id]
            if alert.old or alert.dismissed or not (details or alert.listed_service):
                continue
            if alert.kind == "outage":
                named = _names(alert.subject, complaint)
                line = f"{alert.subject} reports an open incident ({alert.status} impact"
                line += f", since {alert.since.replace('T', ' ')} UTC)" if alert.since else ")"
                if details or named:
                    facts.for_admin.append(line)
                if named:
                    facts.for_ai.append(line)
            elif alert.kind == "windows" and details[0].startswith("Has") and not alert.status.startswith("resolved"):
                facts.for_admin.append(f"{details[0]}, which has an open known issue: {alert.url}")
        return facts

    # -- the dashboard --------------------------------------------------------------------

    def new_alerts(self) -> list[Alert]:
        """Return alerts not returned before, so that each is recorded once."""
        with self._lock:
            alerts = self.alerts()
            fresh = [alert for alert in alerts if alert.id not in self._seen]
            if fresh:
                self._seen = {alert.id for alert in alerts}
                known = {notice.id for notices in self._notices.values() for notice in notices}
                self._dismissed &= known
                self._save_news()
            return fresh

    def open_count(self) -> int:
        return sum(not alert.dismissed for alert in self.alerts())

    def dismiss(self, alert_id: str, dismissed: bool) -> None:
        """Hide an alert, or bring it back. Raises KeyError if there is no such alert."""
        with self._lock:
            if alert_id not in {alert.id for alert in self.alerts()}:
                raise KeyError(alert_id)
            (self._dismissed.add if dismissed else self._dismissed.discard)(alert_id)
            self._save_news()

    def view(self, agent_ids: list[str]) -> dict[str, Any]:
        """Return everything the dashboard shows."""
        with self._lock:
            sources = [
                {
                    "name": source.name,
                    "page": source.page,
                    "worked": self._sources.get(source.key, {}).get("worked", 0),
                    "error": self._sources.get(source.key, {}).get("error", ""),
                }
                for source in SOURCES.values()
            ]
            return {
                "enabled": self.enabled,
                "collects_apps": self.collects_apps,
                "alerts": [asdict(alert) for alert in self.alerts()],
                "sources": sources if self.enabled else [],
                "computers_without_apps": [a for a in agent_ids if a not in self._apps] if self.collects_apps else [],
            }

    def apps(self, search: str = "") -> dict[str, Any]:
        """Return every app found on any computer, most common first. Long lists are cut, and the total says so."""
        with self._lock:
            found: dict[str, dict[str, Any]] = {}
            for agent_id, item in self._apps.items():
                for app in item["apps"]:
                    row = found.setdefault(app["name"].lower(), {"name": app["name"], "on": set(), "service": ""})
                    row["on"].add(agent_id)
                    if len(row["on"]) == 1 and not row["service"]:
                        row["service"] = next(
                            (
                                SERVICES[p.service].name
                                for p in PRODUCTS.values()
                                if p.service and p.matches(app["name"], item["os_family"])
                            ),
                            "",
                        )
        wanted = search.lower().strip()
        rows = [row for key, row in found.items() if wanted in key]
        rows.sort(key=lambda row: (-len(row["on"]), row["name"].lower()))
        shown = [{**row, "on": len(row["on"])} for row in rows[:APPS_SHOWN]]
        return {"total": len(found), "found": len(rows), "apps": shown}


def _windows_match(notice: Notice, system: dict[str, Any]) -> str:
    """Return how a known issue touches one computer, or nothing if it does not."""
    if system["build"] not in notice.builds or (notice.server is not None and notice.server != system["server"]):
        return ""
    revision, resolved = system["revision"], notice.status.startswith("resolved")
    if not notice.caused_at or not revision:
        return "" if resolved else "Runs this version of Windows"
    if revision < notice.caused_at:
        # A computer that skips the bad update and later takes a newer one never meets a resolved issue.
        return "" if resolved else f"Does not have {notice.caused_by} yet"
    if resolved and (revision >= notice.fixed_at if notice.fixed_at else revision != notice.caused_at):
        return ""  # It has the fix, or a later update whose contents the page does not tell.
    if resolved:
        return f"Has {notice.caused_by}, fixed in {notice.fixed_by}" if notice.fixed_by else f"Has {notice.caused_by}"
    return f"Has {notice.caused_by}" if revision == notice.caused_at else f"Has {notice.caused_by} or a later update"


def _names(service: str, complaint: str) -> bool:
    """Return whether the person mentioned a service, or an app that depends on it."""
    key = next(key for key, item in SERVICES.items() if item.name == service)
    names = [service, *(product.name for product in PRODUCTS.values() if product.service == key)]
    flags = 0 if service == "Box" else re.I  # "a box on the screen" is not the company.
    return any(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", complaint, flags) for name in names)


def _rank(alert: Alert) -> int:
    if alert.dismissed:
        return 9
    if alert.status.startswith("resolved") or alert.old:
        return 4
    if alert.kind == "outage":
        return 0 if alert.status in {"major", "critical"} else 2
    return 1 if alert.kind == "windows" else 3
