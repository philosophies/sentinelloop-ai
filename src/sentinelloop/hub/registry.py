"""Track connected agents and dispatch work to one or many of them."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinelloop.adapters.remote_adapter import RemoteError
from sentinelloop.models import atomic_write, utc_now

AGENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
Send = Callable[[dict[str, Any]], Awaitable[None]]


@dataclass
class AgentConnection:
    """One agent, connected or remembered."""

    id: str
    hostname: str = ""
    os_family: str = "linux"
    version: str = ""
    read_only: bool = False
    first_seen: str = ""
    last_seen: str = ""
    telemetry: dict[str, Any] = field(default_factory=dict)
    send: Send | None = None
    pending: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)

    @property
    def online(self) -> bool:
        return self.send is not None

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "os_family": self.os_family,
            "version": self.version,
            "read_only": self.read_only,
            "online": self.online,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "telemetry": self.telemetry,
        }


class AgentRegistry:
    """Owns agent connections. Coroutines run on the Hub's event loop; `*_sync` is for worker threads."""

    def __init__(self, path: Path, *, parallel: bool, max_parallel: int = 8) -> None:
        self._path = path
        self._parallel = parallel
        self._max_parallel = max(1, max_parallel)
        self._agents: dict[str, AgentConnection] = {}
        self._pins: dict[str, str] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = threading.RLock()
        self._load()

    def _load(self) -> None:
        if not self._path.is_file():
            return
        for agent_id, item in json.loads(self._path.read_text(encoding="utf-8")).items():
            self._pins[agent_id] = item.pop("secret_sha256")
            self._agents[agent_id] = AgentConnection(id=agent_id, **item)

    def _save(self) -> None:
        keys = ("hostname", "os_family", "version", "read_only", "first_seen", "last_seen")
        data = {
            agent.id: {"secret_sha256": self._pins[agent.id], **{key: getattr(agent, key) for key in keys}}
            for agent in self._agents.values()
        }
        atomic_write(self._path, json.dumps(data, indent=2), private=True)

    # -- connection lifecycle ------------------------------------------------------

    def connect(self, hello: dict[str, Any], send: Send) -> AgentConnection:
        """Admit an agent. The first connection pins its secret, so no other agent can take its name."""
        agent_id, secret = str(hello.get("agent_id", "")), str(hello.get("secret", ""))
        if not AGENT_ID.match(agent_id):
            raise RemoteError("The agent ID is not valid")
        if len(secret) < 32:
            raise RemoteError("The agent secret is too short")
        if hello.get("os_family") not in {"linux", "windows", "macos"}:
            raise RemoteError("The operating system is not supported")
        digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        with self._lock:
            pinned = self._pins.get(agent_id)
            if pinned is not None and not hmac.compare_digest(pinned, digest):
                raise RemoteError(f"Another machine already uses the name {agent_id}")
            self._loop = asyncio.get_running_loop()
            agent = self._agents.get(agent_id) or AgentConnection(id=agent_id, first_seen=utc_now())
            self._fail_pending(agent, "the agent reconnected")
            agent.hostname = str(hello.get("hostname", ""))[:128]
            agent.os_family = str(hello["os_family"])
            agent.version = str(hello.get("version", ""))[:32]
            agent.read_only = bool(hello.get("read_only", False))
            agent.last_seen = utc_now()
            agent.send = send
            self._agents[agent_id] = agent
            self._pins[agent_id] = digest
            self._save()
            return agent

    def disconnect(self, agent: AgentConnection, send: Send) -> None:
        with self._lock:
            if agent.send is send:  # A newer connection may already have replaced this one.
                agent.send = None
                self._fail_pending(agent, "the agent disconnected")
                self._save()

    def forget(self, agent_id: str) -> None:
        """Remove an offline agent, so its name can be enrolled again."""
        with self._lock:
            agent = self.get(agent_id)
            if agent.online:
                raise RemoteError("Stop the agent before removing it")
            del self._agents[agent_id], self._pins[agent_id]
            self._save()

    @staticmethod
    def _fail_pending(agent: AgentConnection, reason: str) -> None:
        for future in agent.pending.values():
            if not future.done():
                future.set_exception(RemoteError(reason))
        agent.pending.clear()

    def receive(self, agent: AgentConnection, message: dict[str, Any]) -> None:
        """Handle a telemetry report or a reply from an agent."""
        agent.last_seen = utc_now()
        if message.get("type") == "telemetry" and isinstance(message.get("data"), dict):
            agent.telemetry = message["data"]
        elif message.get("type") == "result":
            future = agent.pending.pop(str(message.get("id", "")), None)
            if future is not None and not future.done():
                if message.get("error"):
                    future.set_exception(RemoteError(str(message["error"])[:500]))
                else:
                    data = message.get("data")
                    future.set_result(data if isinstance(data, dict) else {})

    # -- lookups ---------------------------------------------------------------------

    def get(self, agent_id: str) -> AgentConnection:
        with self._lock:
            if agent_id not in self._agents:
                raise KeyError(agent_id)
            return self._agents[agent_id]

    def agents(self) -> list[AgentConnection]:
        with self._lock:
            return sorted(self._agents.values(), key=lambda a: (not a.online, a.id.lower()))

    def is_online(self, agent_id: str) -> bool:
        agent = self._agents.get(agent_id)
        return agent is not None and agent.online

    def os_family(self, agent_id: str) -> str:
        return self.get(agent_id).os_family

    # -- dispatch --------------------------------------------------------------------

    async def request(self, agent_id: str, op: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Send one job and wait for its reply."""
        agent = self._agents.get(agent_id)
        if agent is None or agent.send is None:
            raise RemoteError(f"{agent_id} is offline")
        request_id = uuid.uuid4().hex
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        agent.pending[request_id] = future
        try:
            await agent.send({"type": "job", "id": request_id, "op": op, "payload": payload})
            return await asyncio.wait_for(future, timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError(f"no answer within {timeout:g} seconds") from exc
        finally:
            agent.pending.pop(request_id, None)

    def request_sync(self, agent_id: str, op: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Do the same from a worker thread."""
        if self._loop is None:
            raise RemoteError("No agent has connected yet")
        future = asyncio.run_coroutine_threadsafe(self.request(agent_id, op, payload, timeout), self._loop)
        return future.result(timeout + 5)

    async def fleet(
        self, op: str, payload: dict[str, Any], *, agent_ids: Sequence[str] = (), timeout: float = 60
    ) -> dict[str, dict[str, Any]]:
        """Run one job on many agents: at the same time on enterprise_hub, one by one on standard."""
        targets = [a.id for a in self.agents() if a.online and (not agent_ids or a.id in agent_ids)]
        gate = asyncio.Semaphore(self._max_parallel if self._parallel else 1)

        async def one(agent_id: str) -> dict[str, Any]:
            async with gate:
                started = time.monotonic()
                try:
                    data = await self.request(agent_id, op, payload, timeout)
                    return {"ok": True, "data": data, "seconds": round(time.monotonic() - started, 2)}
                except (RemoteError, TimeoutError) as exc:
                    return {"ok": False, "error": str(exc), "seconds": round(time.monotonic() - started, 2)}

        results = await asyncio.gather(*(one(agent_id) for agent_id in targets))
        return dict(zip(targets, results, strict=True))
