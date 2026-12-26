"""Host agent: connects out to the Hub, reports health, and runs guarded jobs.

The agent never opens a listening port. It checks every command itself, so a mistake
or a compromise on the Hub still cannot run anything on the denylist here.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import random
import re
import secrets
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidStatus, WebSocketException

from sentinelloop import __version__
from sentinelloop.adapters.cli_adapter import LocalExecutor, current_os
from sentinelloop.adapters.mobile_adapter import AndroidBridge, IosBridge, check_connected_devices
from sentinelloop.adapters.web_adapter import visit
from sentinelloop.audit import AuditLog
from sentinelloop.config import Config, HealthCheck
from sentinelloop.guardrails import blocked_reason
from sentinelloop.inventory import collect_inventory
from sentinelloop.models import atomic_write, ensure_state_dir
from sentinelloop.sandbox import EphemeralSandbox
from sentinelloop.triage import collect_metrics, recent_errors

log = logging.getLogger("sentinelloop.agent")
MAX_REPLY_CHARS = 200_000
MAX_JOBS = 4


class AgentError(RuntimeError):
    """The agent cannot start with these settings."""


@dataclass(frozen=True)
class AgentIdentity:
    """A stable name and a private secret, created on first start."""

    agent_id: str
    secret: str

    @classmethod
    def load(cls, state_dir: Path, agent_id: str = "") -> AgentIdentity:
        path = ensure_state_dir(state_dir) / "agent_identity.json"
        if path.is_file():
            stored = json.loads(path.read_text(encoding="utf-8"))
            if not agent_id or stored["agent_id"] == agent_id:
                return cls(stored["agent_id"], stored["secret"])
        name = agent_id or re.sub(r"[^A-Za-z0-9_.-]+", "-", socket.gethostname()).strip("-.")[:60] or "host"
        identity = cls(name, secrets.token_urlsafe(32))
        atomic_write(path, json.dumps({"agent_id": name, "secret": identity.secret}), private=True)
        return identity


def websocket_url(hub_url: str, *, allow_http: bool) -> str:
    """Turn the Hub address into its agent endpoint. Plain HTTP needs an explicit opt-in."""
    parts = urlsplit(hub_url if "://" in hub_url else f"https://{hub_url}")
    schemes = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}
    if parts.scheme not in schemes or not parts.hostname:
        raise AgentError(f"Not a valid Hub address: {hub_url}")
    scheme = schemes[parts.scheme]
    if scheme == "ws" and parts.hostname not in {"127.0.0.1", "localhost", "::1"} and not allow_http:
        raise AgentError(
            "This Hub address is not encrypted, so others on the network could read the token or change commands. "
            "Use an https:// address, or pass --allow-http if you accept that risk."
        )
    return urlunsplit((scheme, parts.netloc, parts.path.rstrip("/") + "/ws/agent", "", ""))


class AgentDaemon:
    """Keeps one connection to the Hub and answers its jobs."""

    def __init__(
        self,
        config: Config,
        state_dir: Path,
        token: str,
        *,
        hub_url: str,
        agent_id: str = "",
        allow_http: bool = False,
        ca_file: str = "",
        read_only: bool = False,
    ) -> None:
        if not token:
            raise AgentError("The agent needs a token. Use --token-file or SENTINELLOOP_AGENT_TOKEN.")
        self._config = config
        self._token = token
        self._url = websocket_url(hub_url, allow_http=allow_http)
        self._state_dir = state_dir
        self._identity = AgentIdentity.load(state_dir, agent_id)
        self._read_only = read_only or config.agent.read_only
        self._executor = LocalExecutor(extra_denylist=config.guardrails.extra_denylist, read_only=self._read_only)
        self._audit = AuditLog(state_dir)
        self._jobs = asyncio.Semaphore(MAX_JOBS)
        self._tasks: set[asyncio.Task[None]] = set()
        self._ssl: ssl.SSLContext | None = None
        if self._url.startswith("wss://"):
            self._ssl = ssl.create_default_context(cafile=ca_file or None)
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "exec": self._exec,
            "health": self._health,
            "web_check": self._web_check,
            "mobile_check": self._mobile_check,
            "sandbox_replay": self._sandbox_replay,
            "inventory": self._inventory,
        }

    @property
    def agent_id(self) -> str:
        return self._identity.agent_id

    async def run_forever(self) -> None:
        """Stay connected, waiting longer after each failed attempt."""
        delay = 1.0
        while True:
            try:
                await self._session()
                delay = 1.0
            except InvalidStatus as exc:
                log.error("The Hub refused the connection (HTTP %s). Check the token.", exc.response.status_code)
                delay = max(delay, 30)
            except ConnectionClosed as exc:
                if exc.rcvd and exc.rcvd.code in {4401, 4403}:
                    log.error("The Hub refused this agent: %s", exc.rcvd.reason)
                    delay = max(delay, 30)
                else:
                    log.warning("The connection to the Hub closed")
            except (OSError, InvalidHandshake, WebSocketException, asyncio.TimeoutError) as exc:
                log.warning("Cannot reach the Hub: %s", exc)
            await asyncio.sleep(delay + random.uniform(0, delay / 2))
            delay = min(delay * 2, 60)

    async def _session(self) -> None:
        headers = {"Authorization": f"Bearer {self._token}"}
        async with connect(self._url, additional_headers=headers, ssl=self._ssl, max_size=2**22) as socket_:
            await self._send(
                socket_,
                {
                    "type": "hello",
                    "agent_id": self._identity.agent_id,
                    "secret": self._identity.secret,
                    "hostname": platform.node(),
                    "os_family": current_os(),
                    "version": __version__,
                    "read_only": self._read_only,
                },
            )
            reporter = asyncio.create_task(self._report(socket_))
            try:
                async for raw in socket_:
                    message = json.loads(raw)
                    if message.get("type") == "welcome":
                        self._welcome(message)
                    elif message.get("type") == "job":
                        task = asyncio.create_task(self._answer(socket_, message))
                        self._tasks.add(task)
                        task.add_done_callback(self._tasks.discard)
            finally:
                reporter.cancel()

    def _welcome(self, message: dict[str, Any]) -> None:
        log.info("Connected to the Hub as %s", self._identity.agent_id)
        link = str(message.get("help_link", ""))
        if link.startswith("/"):
            base = self._url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
            link = base.removesuffix("/ws/agent") + link
        atomic_write(self._state_dir / "help_link.txt", link + "\n")

    @staticmethod
    async def _send(socket_: ClientConnection, message: dict[str, Any]) -> None:
        await socket_.send(json.dumps(message, ensure_ascii=False))

    async def _report(self, socket_: ClientConnection) -> None:
        interval = max(5.0, self._config.agent.telemetry_interval_seconds)
        while True:
            data = await asyncio.to_thread(collect_metrics)
            await self._send(socket_, {"type": "telemetry", "data": data})
            await asyncio.sleep(interval)

    async def _answer(self, socket_: ClientConnection, message: dict[str, Any]) -> None:
        handler = self._handlers.get(str(message.get("op")))
        reply: dict[str, Any] = {"type": "result", "id": message.get("id")}
        payload = message.get("payload")
        async with self._jobs:
            if handler is None or not isinstance(payload, dict):
                reply["error"] = "This agent does not support that job"
            else:
                try:
                    reply["data"] = await asyncio.to_thread(handler, payload)
                except Exception as exc:  # A failed job must never take the agent down.
                    log.exception("Job failed")
                    reply["error"] = f"{type(exc).__name__}: {exc}"
        try:
            await self._send(socket_, reply)
        except ConnectionClosed:
            log.warning("A job finished after the connection closed")

    # -- jobs (run in worker threads) ------------------------------------------------------

    def _exec(self, payload: dict[str, Any]) -> dict[str, Any]:
        command, approved_by = str(payload["command"]), str(payload.get("approved_by", ""))
        timeout = min(900.0, max(1.0, float(payload.get("timeout", 60))))
        result = self._executor.run(command, timeout=timeout, approved_by=approved_by)
        self._audit.write(
            "command", command=command, approved_by=approved_by, exit=result.exit_code, blocked=result.blocked
        )
        data = result.to_dict()
        for key in ("stdout", "stderr"):
            data[key] = data[key][-MAX_REPLY_CHARS:]
        return data

    def _health(self, _payload: dict[str, Any]) -> dict[str, Any]:
        return {"metrics": collect_metrics(), "recent_errors": recent_errors()}

    def _inventory(self, _payload: dict[str, Any]) -> dict[str, Any]:
        if not self._config.agent.share_app_list:
            raise AgentError("This computer is set not to share its app list")
        self._audit.write("app_list_shared")
        return collect_inventory()

    def _web_check(self, payload: dict[str, Any]) -> dict[str, Any]:
        steps = payload.get("steps") or []
        report = visit(str(payload["url"]), steps=steps, explore_pages=min(25, int(payload.get("explore_pages", 1))))
        return {"ok": report.ok, "engine": report.engine, "pages": report.pages, "problems": report.problems}

    def _mobile_check(self, _payload: dict[str, Any]) -> dict[str, Any]:
        android, ios = AndroidBridge.available(), IosBridge.available()
        if not android and not ios:
            return {"ok": False, "results": [{"name": "phones", "passed": False, "detail": "No phone tools installed"}]}
        outcomes = check_connected_devices(android=android, ios=ios)
        rows = [
            {"name": o.name, "passed": o.passed, "detail": o.detail or (o.fault.title if o.fault else "")}
            for o in outcomes
        ]
        return {"ok": all(o.passed for o in outcomes), "results": rows}

    def _sandbox_replay(self, payload: dict[str, Any]) -> dict[str, Any]:
        checks = [HealthCheck(c["command"], c.get("expect", ""), c.get("reject", "")) for c in payload["checks"]]
        fix = str(payload["fix"])
        if reason := blocked_reason(fix, self._config.guardrails.extra_denylist):
            raise AgentError(f"The fix is blocked: it {reason}")
        if self._read_only:
            raise AgentError("This agent is in read-only mode")
        self._audit.write("sandbox_replay", container=payload["container"], command=fix)
        return EphemeralSandbox(self._config.sandbox).replay_container(str(payload["container"]), fix, checks).to_dict()


def read_token(token: str, token_file: str) -> str:
    """Take the token from a flag, a file, or the environment, in that order."""
    if token:
        return token.strip()
    if token_file:
        try:
            return Path(token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise AgentError(f"Cannot read the token file: {exc.strerror}") from exc
    return os.environ.get("SENTINELLOOP_AGENT_TOKEN", "").strip()
