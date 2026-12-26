"""FastAPI control plane: dashboard, help portal, mobile companion, and agent WebSocket."""

# No `from __future__ import annotations` here: FastAPI must see the real types of the
# dependencies that are declared inside create_app().

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import logging
import secrets as token_source
import threading
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from sentinelloop import __version__
from sentinelloop.adapters.remote_adapter import AgentExecutor, RemoteError, resolve_executor
from sentinelloop.ai_analyzer import Analyzer
from sentinelloop.audit import AuditLog
from sentinelloop.config import Config
from sentinelloop.guardrails import Approval, ApprovalRequest, Risk, classify
from sentinelloop.hub.registry import AgentRegistry
from sentinelloop.intel_lookup import IntelLookup
from sentinelloop.issue_tracker import IssueTracker
from sentinelloop.models import HostExecutor, atomic_write, ensure_state_dir, utc_now
from sentinelloop.orchestrator import Orchestrator, RunError
from sentinelloop.privacy import redact_secrets
from sentinelloop.support_engine import SandboxReplayer, SupportEngine, Ticket
from sentinelloop.triage import SYMPTOMS, clean_note
from sentinelloop.ux_formatter import UserState, format_end_user
from sentinelloop.watch.monitor import NewsWatch

log = logging.getLogger("sentinelloop.hub")
STATIC = Path(__file__).parent / "static"
APPROVAL_TIMEOUT_SECONDS = 3600
MAX_TICKETS_IN_MEMORY = 1000
WATCH_TICK = 30.0
_IMAGE_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"RIFF")
_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HubSecrets:
    """The three keys of a Hub. `signing` never leaves the server."""

    admin_token: str
    agent_token: str
    signing: str

    @classmethod
    def load(cls, state_dir: Path, environ: dict[str, str]) -> "HubSecrets":
        """Read the keys, creating them on first use. Environment variables take priority."""
        path = ensure_state_dir(state_dir) / "hub_secrets.json"
        stored: dict[str, str] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        if set(stored) != {"admin_token", "agent_token", "signing"}:
            stored = {key: token_source.token_urlsafe(32) for key in ("admin_token", "agent_token", "signing")}
            atomic_write(path, json.dumps(stored, indent=2), private=True)
        return cls(
            environ.get("SENTINELLOOP_ADMIN_TOKEN") or stored["admin_token"],
            environ.get("SENTINELLOOP_AGENT_TOKEN") or stored["agent_token"],
            stored["signing"],
        )

    def sign(self, purpose: str, value: str) -> str:
        return hmac.new(self.signing.encode(), f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()[:40]


def _same(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8"))


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


class PortalTicketBody(BaseModel):
    symptom: str = Field(max_length=32)
    note: str = Field(default="", max_length=2000)
    device_key: str = Field(default="", max_length=128)
    device: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=20)
    photo: str = ""


class TicketBody(BaseModel):
    host: str = Field(max_length=64)
    complaint: str = Field(min_length=1, max_length=2000)
    symptom: str = Field(default="", max_length=32)
    playbook: str = Field(default="", max_length=64)
    params: dict[str, str] = Field(default_factory=dict, max_length=20)


class AssignBody(BaseModel):
    host: str = Field(max_length=64)
    playbook: str = Field(default="", max_length=64)
    params: dict[str, str] = Field(default_factory=dict, max_length=20)


class FleetTriageBody(BaseModel):
    complaint: str = Field(min_length=1, max_length=2000)
    playbook: str = Field(default="", max_length=64)
    params: dict[str, str] = Field(default_factory=dict, max_length=20)
    hosts: list[str] = Field(default_factory=list, max_length=500)


class ExecBody(BaseModel):
    command: str = Field(min_length=1, max_length=4000)
    timeout: float = Field(default=60, ge=1, le=900)
    approve: bool = False


class WebCheckBody(BaseModel):
    url: str = Field(max_length=2000)
    steps: list[dict[str, str]] = Field(default_factory=list, max_length=50)
    explore_pages: int = Field(default=1, ge=1, le=25)


class RunBody(BaseModel):
    project: str = Field(max_length=64)


class DismissBody(BaseModel):
    id: str = Field(max_length=200)
    dismissed: bool = True


class DecisionBody(BaseModel):
    approve: bool


# ---------------------------------------------------------------------------
# Project runs started from the dashboard
# ---------------------------------------------------------------------------


@dataclass
class ProjectRun:
    """A bug-search run whose approvals are answered in the browser."""

    id: str
    project: str
    status: str = "running"
    lines: list[str] = field(default_factory=list)
    approval: dict[str, str] | None = None
    summary: dict[str, Any] | None = None
    started: str = field(default_factory=utc_now)
    _answered: threading.Event = field(default_factory=threading.Event)
    _approved: bool = False

    def wait_for_decision(self, request: ApprovalRequest, notify: Callable[[], None]) -> Approval:
        self._answered.clear()
        self._approved = False
        self.approval = {"title": request.title, "detail": request.detail, "warning": request.warning}
        self.status = "awaiting_approval"
        notify()
        answered = self._answered.wait(APPROVAL_TIMEOUT_SECONDS)
        self.approval = None
        self.status = "running"
        notify()
        return Approval(answered and self._approved, "hub admin")

    def decide(self, approve: bool) -> None:
        if self.approval is None:
            raise ValueError("Nothing is waiting for approval")
        self._approved = approve
        self._answered.set()

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "project": self.project,
            "status": self.status,
            "lines": self.lines[-300:],
            "approval": self.approval,
            "summary": self.summary,
            "started": self.started,
        }


# ---------------------------------------------------------------------------
# Hub state
# ---------------------------------------------------------------------------


class Hub:
    """Everything behind the HTTP routes."""

    def __init__(
        self,
        config: Config,
        state_dir: Path,
        secrets: HubSecrets,
        tracker: IssueTracker,
        *,
        analyzer: Analyzer | None = None,
        intel: IntelLookup | None = None,
        news: NewsWatch | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.secrets = secrets
        self.tracker = tracker
        self.analyzer = analyzer
        self.intel = intel
        self.news = news or NewsWatch(config.watch, state_dir / "hub")
        self.audit = AuditLog(state_dir)
        parallel = config.capabilities.parallel_fleet
        self.registry = AgentRegistry(
            state_dir / "hub" / "agents.json", parallel=parallel, max_parallel=config.hub.max_parallel_jobs
        )
        self.engine = SupportEngine(
            config,
            tracker,
            analyzer=analyzer,
            intel=intel,
            news=self.news,
            audit=self.audit,
            on_update=self._ticket_changed,
            sleep=sleep,
        )
        self.tickets: dict[str, Ticket] = {}
        self.runs: dict[str, ProjectRun] = {}
        self.loop: asyncio.AbstractEventLoop | None = None
        self._tickets_dir = state_dir / "hub" / "tickets"
        self._jobs = ThreadPoolExecutor(max(1, config.hub.max_parallel_jobs) if parallel else 1, "sentinelloop-job")
        self._run_pool = ThreadPoolExecutor(1, "sentinelloop-run")
        self._watchers: set[asyncio.Queue[str]] = set()
        self._busy: set[str] = set()
        self._lock = threading.Lock()
        self._ai_status = (0.0, "")
        self._load_tickets()

    def ai_problem(self) -> str:
        """Return why the local model cannot be used right now. Checked at most twice a minute."""
        if self.analyzer is None:
            return "off"
        checked, problem = self._ai_status
        if time.monotonic() - checked > 30 or not checked:
            problem = self.analyzer.llm.problem()
            self._ai_status = (time.monotonic(), problem)
        return problem

    # -- persistence and live updates ------------------------------------------------

    def _load_tickets(self) -> None:
        for path in sorted(self._tickets_dir.glob("T-*.json"), key=lambda p: p.stat().st_mtime)[
            -MAX_TICKETS_IN_MEMORY:
        ]:
            try:
                ticket = Ticket.from_dict(json.loads(path.read_text(encoding="utf-8")))
            except (ValueError, TypeError):
                log.warning("Skipped the damaged ticket file %s", path.name)
                continue
            if ticket.status in {"new", "investigating", "fixing", "verifying"}:
                ticket.status = "needs_human"
                ticket.show(format_end_user(UserState.ESCALATED))
                ticket.log("The Hub restarted while this ticket was in progress")
            self.tickets[ticket.id] = ticket

    def _ticket_changed(self, ticket: Ticket) -> None:
        atomic_write(self._tickets_dir / f"{ticket.id}.json", json.dumps(ticket.to_dict(), ensure_ascii=False))
        self.notify("tickets")

    def notify(self, topic: str) -> None:
        """Tell open dashboards that something changed. Carries no data, only the topic."""
        if self.loop is None or self.loop.is_closed():
            return

        def push() -> None:
            for queue in self._watchers:
                if queue.qsize() < 50:
                    queue.put_nowait(topic)

        self.loop.call_soon_threadsafe(push)

    @asynccontextmanager
    async def watch(self) -> AsyncIterator[asyncio.Queue[str]]:
        queue: asyncio.Queue[str] = asyncio.Queue()
        self._watchers.add(queue)
        try:
            yield queue
        finally:
            self._watchers.discard(queue)

    async def watch_news(self) -> None:
        """Read the news and ask agents for their app lists, for as long as the Hub runs."""
        while self.news.enabled:
            try:
                changed = await asyncio.to_thread(self.news.refresh)
                due = [a for a in self.registry.agents() if a.online and self.news.wants_apps_from(a.id)]
                gate = asyncio.Semaphore(self.config.hub.max_parallel_jobs)
                answers = await asyncio.gather(*(self._ask_for_apps(a.id, a.os_family, gate) for a in due))
                for alert in await asyncio.to_thread(self.news.new_alerts):
                    self.audit.write("watch_alert", alert=alert.id, computers=len(alert.computers))
                if changed or any(answers):
                    self.notify("watch")
            except Exception:
                log.exception("The news watch had a problem and will try again")
            await asyncio.sleep(WATCH_TICK)

    async def _ask_for_apps(self, agent_id: str, os_family: str, gate: asyncio.Semaphore) -> bool:
        async with gate:
            try:
                data = await self.registry.request(agent_id, "inventory", {}, timeout=90)
            except (RemoteError, TimeoutError) as exc:
                log.warning("%s did not send its app list: %s", agent_id, exc)
                return False
        await asyncio.to_thread(self.news.record_apps, agent_id, os_family, data)
        return True

    def close(self) -> None:
        for run in self.runs.values():
            run._answered.set()
        self._jobs.shutdown(wait=False, cancel_futures=True)
        self._run_pool.shutdown(wait=False, cancel_futures=True)

    # -- tickets ---------------------------------------------------------------------

    def ticket(self, ticket_id: str) -> Ticket:
        if ticket_id not in self.tickets:
            raise HTTPException(404, "No such ticket")
        return self.tickets[ticket_id]

    def add_ticket(self, ticket: Ticket) -> Ticket:
        self.tickets[ticket.id] = ticket
        self.audit.write("ticket_opened", ticket=ticket.id, host=ticket.host, symptom=ticket.symptom)
        self._ticket_changed(ticket)
        return ticket

    def work(self, ticket: Ticket, job: Callable[[HostExecutor], object]) -> None:
        """Queue one job for a ticket. A ticket never has two jobs at once."""
        with self._lock:
            if ticket.id in self._busy:
                raise HTTPException(409, "This ticket is already being worked on")
            self._busy.add(ticket.id)

        def run() -> None:
            try:
                executor = resolve_executor(
                    ticket.host, self.registry, self.config.remote_hosts, self.config.guardrails.extra_denylist
                )
                job(executor)
            except (RemoteError, ValueError) as exc:
                self._hand_over(ticket, str(exc))
            except Exception:
                log.exception("Ticket %s failed", ticket.id)
                self._hand_over(ticket, "SentinelLoop hit an internal error. See the Hub log.")
            finally:
                with self._lock:
                    self._busy.discard(ticket.id)

        self._jobs.submit(run)

    def _hand_over(self, ticket: Ticket, reason: str) -> None:
        ticket.status = "needs_human"
        ticket.show(format_end_user(UserState.ESCALATED))
        ticket.log(reason)
        self._ticket_changed(ticket)

    def investigate(self, ticket: Ticket, image: str = "") -> None:
        def job(executor: HostExecutor) -> None:
            replayer: SandboxReplayer | None = executor.replay if isinstance(executor, AgentExecutor) else None
            self.engine.investigate(ticket, executor, image=image, replayer=replayer)

        self.work(ticket, job)

    def approve(self, ticket: Ticket, by: str) -> None:
        if ticket.status != "awaiting_approval" or ticket.proposal is None:
            raise HTTPException(409, "This ticket has no fix waiting for approval")
        self.audit.write("approved", ticket=ticket.id, by=by, command=ticket.proposal.command)
        self.work(ticket, lambda executor: self.engine.remediate(ticket, executor, by))

    # -- project runs ------------------------------------------------------------------

    def start_run(self, project: str) -> ProjectRun:
        if project not in self.config.hub_projects:
            raise HTTPException(404, "That project is not listed under hub_projects")
        if any(run.project == project and run.summary is None for run in self.runs.values()):
            raise HTTPException(409, "This project is already being checked")
        root = Path(self.config.hub_projects[project])
        run = ProjectRun(f"R-{token_source.token_hex(4).upper()}", project)
        self.runs[run.id] = run
        self.audit.write("run_started", run=run.id, project=project)

        def report(line: str) -> None:
            run.lines.append(redact_secrets(line))
            self.notify("runs")

        def execute() -> None:
            try:
                if not root.is_dir():
                    raise RunError(f"The folder for {project} does not exist on the Hub")
                orchestrator = Orchestrator(
                    root,
                    self.config,
                    self.tracker,
                    approver=lambda request: run.wait_for_decision(request, lambda: self.notify("runs")),
                    analyzer=self.analyzer,
                    intel=self.intel,
                    audit=self.audit,
                    report=report,
                )
                run.summary = orchestrator.run().to_dict()
            except RunError as exc:
                report(str(exc))
                run.summary = {"success": False, "message": str(exc)}
            except Exception:
                log.exception("Run %s failed", run.id)
                run.summary = {"success": False, "message": "SentinelLoop hit an internal error. See the Hub log."}
            run.status = "passed" if run.summary.get("success") else "stopped"
            self.notify("runs")

        self._run_pool.submit(execute)
        return run


class _RateLimit:
    """A sliding one-minute window for each client address."""

    def __init__(self, per_minute: int) -> None:
        self._limit = per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, client: str) -> None:
        now = time.monotonic()
        if len(self._hits) > 10_000:
            self._hits.clear()
        hits = self._hits[client]
        while hits and now - hits[0] > 60:
            hits.popleft()
        if len(hits) >= self._limit:
            raise HTTPException(429, "Too many requests. Please wait a minute and try again.")
        hits.append(now)


def _decode_photo(photo: str, limit: int) -> str:
    """Accept only a real PNG, JPEG, or WebP image within the size limit."""
    if not photo:
        return ""
    data = photo.split(",", 1)[1] if photo.startswith("data:") and "," in photo else photo
    try:
        raw = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(422, "The photo could not be read") from exc
    if len(raw) > limit:
        raise HTTPException(413, "The photo is too large")
    if not raw.startswith(_IMAGE_MAGIC):
        raise HTTPException(422, "The photo must be a PNG, JPEG, or WebP image")
    return base64.b64encode(raw).decode("ascii")


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------


def create_app(hub: Hub) -> FastAPI:
    """Build the web application around a prepared Hub."""
    config = hub.config

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        hub.loop = asyncio.get_running_loop()
        watching = asyncio.create_task(hub.watch_news())
        yield
        watching.cancel()
        hub.close()

    app = FastAPI(title="SentinelLoop Hub", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)  # fmt: skip
    app.state.hub = hub
    ticket_limit = _RateLimit(config.hub.portal_tickets_per_minute)
    max_body = config.hub.max_photo_bytes * 4 // 3 + 100_000

    @app.middleware("http")
    async def protect(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        response: Response
        if request.method in {"POST", "PUT", "PATCH"}:
            length = request.headers.get("content-length", "")
            if not length.isdigit():
                return JSONResponse({"detail": "A content length is required"}, 411)
            if int(length) > max_body:
                return JSONResponse({"detail": "The request is too large"}, 413)
        response = await call_next(request)
        response.headers.update(_SECURITY_HEADERS)
        return response

    def admin(authorization: Annotated[str, Header()] = "") -> str:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not _same(token, hub.secrets.admin_token):
            raise HTTPException(401, "Sign in with the admin token", {"WWW-Authenticate": "Bearer"})
        return "hub admin"

    Admin = Annotated[str, Depends(admin)]

    def owned_ticket(ticket_id: str, x_ticket_key: Annotated[str, Header()] = "") -> Ticket:
        if not _same(x_ticket_key, hub.secrets.sign("ticket", ticket_id)):
            raise HTTPException(404, "No such ticket")
        return hub.ticket(ticket_id)

    OwnedTicket = Annotated[Ticket, Depends(owned_ticket)]

    # -- pages -----------------------------------------------------------------------

    def page(name: str) -> Callable[[], Awaitable[FileResponse]]:
        async def serve() -> FileResponse:
            return FileResponse(STATIC / name)

        return serve

    for route, name in {
        "/": "index.html", "/help": "help.html", "/mobile": "mobile.html", "/static/app.css": "app.css",
        "/static/dashboard.js": "dashboard.js", "/static/help.js": "help.js", "/static/icon.svg": "icon.svg",
    }.items():  # fmt: skip
        app.get(route, include_in_schema=False)(page(name))

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # -- help portal -------------------------------------------------------------------

    def portal_view(ticket: Ticket) -> dict[str, Any]:
        proposal = ticket.proposal
        return {
            "id": ticket.id,
            "view": ticket.view,
            "done": ticket.status in {"resolved", "needs_human"},
            # Shown only inside the collapsed "IT Only" drawer. Raw logs stay on the admin dashboard.
            "technical": {
                "ticket": ticket.id,
                "issue": ticket.issue_id,
                "status": ticket.status.replace("_", " "),
                "root_cause": ticket.rca.get("root_cause", ""),
                "proposed_fix": proposal.description if proposal else "",
                "clean_checks": ticket.clean_passes,
            },
        }

    @app.get("/api/portal/config")
    async def portal_config() -> dict[str, Any]:
        return {"symptoms": SYMPTOMS, "photos": config.capabilities.vision}

    @app.post("/api/portal/tickets", status_code=201)
    async def open_ticket(body: PortalTicketBody, request: Request) -> dict[str, Any]:
        ticket_limit.check(request.client.host if request.client else "unknown")
        if body.symptom not in SYMPTOMS:
            raise HTTPException(422, "Please pick one of the four options")
        photo = _decode_photo(body.photo, config.hub.max_photo_bytes) if config.capabilities.vision else ""
        host = ""
        if body.device_key:
            agent_id, _, signature = body.device_key.rpartition(".")
            if agent_id and _same(signature, hub.secrets.sign("portal", agent_id)):
                host = agent_id
        note = clean_note(body.note)
        device = {str(k)[:40]: redact_secrets(str(v))[:200] for k, v in body.device.items()}
        ticket = Ticket(
            symptom=body.symptom, note=note, complaint=f"{SYMPTOMS[body.symptom]}\n{note}".strip(), host=host
        )
        ticket.context = {"browser": device}
        if host:
            hub.add_ticket(ticket)
            hub.investigate(ticket, photo)
        else:
            ticket.status = "needs_human"
            ticket.show(format_end_user(UserState.ESCALATED))
            ticket.log("The request did not come from an enrolled computer. Assign one to start.")
            hub.add_ticket(ticket)
        return {**portal_view(ticket), "key": hub.secrets.sign("ticket", ticket.id)}

    @app.get("/api/portal/tickets/{ticket_id}")
    async def portal_ticket(ticket: OwnedTicket) -> dict[str, Any]:
        return portal_view(ticket)

    @app.post("/api/portal/tickets/{ticket_id}/fix")
    async def portal_fix(ticket: OwnedTicket) -> dict[str, Any]:
        if ticket.proposal is None or not ticket.proposal.end_user_approvable:
            raise HTTPException(403, "Your IT team needs to approve this fix")
        hub.approve(ticket, "the person who asked for help")
        return portal_view(ticket)

    @app.post("/api/portal/tickets/{ticket_id}/check-again")
    async def portal_check(ticket: OwnedTicket) -> dict[str, Any]:
        if ticket.status != "physical_action":
            raise HTTPException(409, "There is nothing to check right now")
        hub.work(ticket, lambda executor: hub.engine.recheck(ticket, executor))
        return portal_view(ticket)

    # -- dashboard ----------------------------------------------------------------------

    @app.get("/api/overview")
    async def overview(_: Admin) -> dict[str, Any]:
        agents = hub.registry.agents()
        tickets = list(hub.tickets.values())
        cards = hub.tracker.cards()
        return {
            "version": __version__,
            "tier": config.tier,
            "model": config.llm.model,
            "ai_problem": await asyncio.to_thread(hub.ai_problem),
            "agents_online": sum(a.online for a in agents),
            "agents_total": len(agents),
            "tickets_open": sum(t.status != "resolved" for t in tickets),
            "tickets_waiting": sum(t.status == "awaiting_approval" for t in tickets),
            "alerts": hub.news.open_count(),
            "known_fixes": sum(c.status == "resolved" for c in cards),
            "projects": sorted(config.hub_projects),
            "playbooks": {
                name: {"title": p.title, "os": p.os, "params": p.params} for name, p in config.playbooks.items()
            },
            "remote_hosts": sorted(config.remote_hosts),
        }

    @app.get("/api/agents")
    async def agents(_: Admin) -> list[dict[str, Any]]:
        base = config.hub.public_url.rstrip("/")
        return [
            {**a.public(), "help_link": f"{base}/help#d={a.id}.{hub.secrets.sign('portal', a.id)}"}
            for a in hub.registry.agents()
        ]

    def known_agent(agent_id: str) -> str:
        try:
            return hub.registry.get(agent_id).id
        except KeyError as exc:
            raise HTTPException(404, "No such agent") from exc

    KnownAgent = Annotated[str, Depends(known_agent)]

    @app.get("/api/agents/{agent_id}")
    async def agent_detail(_: Admin, agent_id: KnownAgent) -> dict[str, Any]:
        return hub.registry.get(agent_id).public()

    @app.delete("/api/agents/{agent_id}", status_code=204)
    async def forget_agent(by: Admin, agent_id: KnownAgent) -> None:
        try:
            hub.registry.forget(agent_id)
        except RemoteError as exc:
            raise HTTPException(409, str(exc)) from exc
        hub.news.forget(agent_id)
        hub.audit.write("agent_removed", agent=agent_id, by=by)
        hub.notify("agents")

    @app.post("/api/agents/{agent_id}/exec")
    async def run_command(body: ExecBody, by: Admin, agent_id: KnownAgent) -> dict[str, Any]:
        executor = AgentExecutor(hub.registry, agent_id, config.guardrails.extra_denylist)
        verdict = classify(body.command, executor.os_family, config.guardrails.extra_denylist)
        approved_by = by if body.approve and verdict.risk is Risk.STATE_CHANGING else ""
        result = await asyncio.to_thread(executor.run, body.command, timeout=body.timeout, approved_by=approved_by)
        hub.audit.write(
            "command", host=agent_id, command=body.command, by=by, approved=bool(approved_by), exit=result.exit_code
        )
        return {**result.to_dict(), "stdout": redact_secrets(result.stdout), "stderr": redact_secrets(result.stderr)}

    @app.post("/api/agents/{agent_id}/web-check")
    async def web_check(body: WebCheckBody, by: Admin, agent_id: KnownAgent) -> dict[str, Any]:
        hub.audit.write("web_check", host=agent_id, url=body.url, by=by)
        try:
            return await hub.registry.request(agent_id, "web_check", body.model_dump(), 180)
        except (RemoteError, TimeoutError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/api/agents/{agent_id}/mobile-check")
    async def mobile_check(by: Admin, agent_id: KnownAgent) -> dict[str, Any]:
        hub.audit.write("mobile_check", host=agent_id, by=by)
        try:
            return await hub.registry.request(agent_id, "mobile_check", {}, 180)
        except (RemoteError, TimeoutError) as exc:
            raise HTTPException(502, str(exc)) from exc

    @app.post("/api/fleet/health")
    async def fleet_health(by: Admin) -> dict[str, Any]:
        hub.audit.write("fleet_health", by=by)
        results = await hub.registry.fleet("health", {})
        hub.notify("agents")
        return {"parallel": config.capabilities.parallel_fleet, "results": results}

    def check_playbook(name: str) -> None:
        if name and name not in config.playbooks:
            raise HTTPException(422, "No such playbook")

    @app.post("/api/fleet/triage", status_code=201)
    async def fleet_triage(body: FleetTriageBody, _: Admin) -> list[str]:
        check_playbook(body.playbook)
        hosts = body.hosts or [a.id for a in hub.registry.agents() if a.online]
        opened = []
        for host in hosts:
            ticket = Ticket(complaint=clean_note(body.complaint), host=host, playbook=body.playbook, params=body.params)
            hub.add_ticket(ticket)
            hub.investigate(ticket)
            opened.append(ticket.id)
        return opened

    @app.get("/api/tickets")
    async def tickets(_: Admin) -> list[dict[str, Any]]:
        keys = ("id", "status", "symptom", "complaint", "host", "issue_id", "created", "updated")
        newest = sorted(hub.tickets.values(), key=lambda t: (t.created, t.id), reverse=True)[:200]
        return [{key: getattr(t, key) for key in keys} for t in newest]

    @app.post("/api/tickets", status_code=201)
    async def create_ticket(body: TicketBody, _: Admin) -> dict[str, Any]:
        check_playbook(body.playbook)
        ticket = Ticket(
            symptom=body.symptom if body.symptom in SYMPTOMS else "",
            complaint=clean_note(body.complaint), host=body.host, playbook=body.playbook, params=body.params,
        )  # fmt: skip
        hub.add_ticket(ticket)
        hub.investigate(ticket)
        return ticket.to_dict()

    @app.get("/api/tickets/{ticket_id}")
    async def ticket_detail(ticket_id: str, _: Admin) -> dict[str, Any]:
        return hub.ticket(ticket_id).to_dict()

    @app.post("/api/tickets/{ticket_id}/approve")
    async def approve_ticket(ticket_id: str, by: Admin) -> dict[str, Any]:
        ticket = hub.ticket(ticket_id)
        hub.approve(ticket, by)
        return ticket.to_dict()

    @app.post("/api/tickets/{ticket_id}/reject")
    async def reject_ticket(ticket_id: str, by: Admin) -> dict[str, Any]:
        ticket = hub.ticket(ticket_id)
        try:
            hub.engine.reject(ticket, by)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return ticket.to_dict()

    @app.post("/api/tickets/{ticket_id}/assign")
    async def assign_ticket(ticket_id: str, body: AssignBody, by: Admin) -> dict[str, Any]:
        ticket = hub.ticket(ticket_id)
        check_playbook(body.playbook)
        if ticket.status != "needs_human":
            raise HTTPException(409, "Only tickets that need a person can be assigned")
        ticket.host, ticket.playbook, ticket.params = body.host, body.playbook, body.params
        ticket.log(f"Assigned to {body.host} by {by}")
        hub.investigate(ticket)
        return ticket.to_dict()

    @app.get("/api/issues")
    async def issues(_: Admin) -> list[dict[str, Any]]:
        return [card.to_dict() for card in reversed(hub.tracker.cards())]

    @app.get("/api/issues/{issue_id}")
    async def issue_detail(issue_id: str, _: Admin) -> dict[str, Any]:
        try:
            card = hub.tracker.get(issue_id)
        except KeyError as exc:
            raise HTTPException(404, "No such issue") from exc
        logs = hub.tracker.logs(card.id)
        latest = logs[-1].read_text(encoding="utf-8")[-20_000:] if logs else ""
        return {**card.to_dict(), "latest_log": latest}

    @app.get("/api/watch")
    async def watch(_: Admin) -> dict[str, Any]:
        return await asyncio.to_thread(hub.news.view, [a.id for a in hub.registry.agents()])

    @app.get("/api/watch/apps")
    async def watch_apps(_: Admin, search: Annotated[str, Query(max_length=120)] = "") -> dict[str, Any]:
        return await asyncio.to_thread(hub.news.apps, search)

    @app.post("/api/watch/dismiss", status_code=204)
    async def dismiss_alert(body: DismissBody, by: Admin) -> None:
        try:
            hub.news.dismiss(body.id, body.dismissed)
        except KeyError as exc:
            raise HTTPException(404, "No such alert") from exc
        hub.audit.write("watch_dismissed" if body.dismissed else "watch_restored", alert=body.id, by=by)
        hub.notify("watch")

    @app.get("/api/audit")
    async def audit(_: Admin) -> list[dict[str, Any]]:
        return hub.audit.tail(200)

    @app.get("/api/runs")
    async def runs(_: Admin) -> list[dict[str, Any]]:
        return [run.public() for run in reversed(hub.runs.values())]

    @app.post("/api/runs", status_code=201)
    async def start_run(body: RunBody, _: Admin) -> dict[str, Any]:
        return hub.start_run(body.project).public()

    @app.post("/api/runs/{run_id}/decision")
    async def decide_run(run_id: str, body: DecisionBody, by: Admin) -> dict[str, Any]:
        if run_id not in hub.runs:
            raise HTTPException(404, "No such run")
        try:
            hub.runs[run_id].decide(body.approve)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        hub.audit.write("run_decision", run=run_id, approved=body.approve, by=by)
        return hub.runs[run_id].public()

    # -- WebSockets ------------------------------------------------------------------------

    @app.websocket("/ws/agent")
    async def agent_socket(socket: WebSocket) -> None:
        scheme, _, token = socket.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not _same(token, hub.secrets.agent_token):
            await socket.close(4401, "The agent token is wrong")
            return
        await socket.accept()
        writing = asyncio.Lock()

        async def send(message: dict[str, Any]) -> None:
            async with writing:
                await socket.send_json(message)

        try:
            hello = await asyncio.wait_for(socket.receive_json(), 15)
            agent = hub.registry.connect(hello if isinstance(hello, dict) else {}, send)
        except (RemoteError, ValueError, asyncio.TimeoutError) as exc:
            await socket.close(4403, str(exc)[:120])
            return
        except WebSocketDisconnect:
            return
        hub.audit.write("agent_connected", agent=agent.id, hostname=agent.hostname)
        hub.notify("agents")
        link = f"{config.hub.public_url.rstrip('/')}/help#d={agent.id}.{hub.secrets.sign('portal', agent.id)}"
        try:
            await send({"type": "welcome", "help_link": link})
            while True:
                message = await socket.receive_json()
                if isinstance(message, dict):
                    hub.registry.receive(agent, message)
                    if message.get("type") == "telemetry":
                        hub.notify("agents")
        except (WebSocketDisconnect, ValueError, RuntimeError):
            pass
        finally:
            hub.registry.disconnect(agent, send)
            hub.audit.write("agent_disconnected", agent=agent.id)
            hub.notify("agents")

    @app.websocket("/ws/dashboard")
    async def dashboard_socket(socket: WebSocket) -> None:
        # Browsers cannot set headers on a WebSocket, so the token comes in the first message.
        await socket.accept()
        try:
            first = await asyncio.wait_for(socket.receive_json(), 10)
            token = str(first.get("token", "")) if isinstance(first, dict) else ""
            if not _same(token, hub.secrets.admin_token):
                await socket.close(4401, "Sign in again")
                return
            async with hub.watch() as queue:
                await socket.send_json({"topic": "ready"})
                while True:
                    try:
                        topic = await asyncio.wait_for(queue.get(), 25)
                    except asyncio.TimeoutError:
                        topic = "ping"
                    await socket.send_json({"topic": topic})
        except (WebSocketDisconnect, ValueError, RuntimeError, asyncio.TimeoutError):
            return

    return app


def serve(hub: Hub) -> None:
    """Run the Hub until it is stopped."""
    import uvicorn

    settings = hub.config.hub
    uvicorn.run(
        create_app(hub),
        host=settings.host,
        port=settings.port,
        ssl_certfile=settings.tls_cert or None,
        ssl_keyfile=settings.tls_key or None,
        log_level="info",
        server_header=False,
    )
