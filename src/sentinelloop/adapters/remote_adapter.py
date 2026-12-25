"""Run support commands on other machines: through an Agent, or directly over SSH or WinRM."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Sequence
from typing import Any, Protocol

import httpx

from sentinelloop.adapters.cli_adapter import run_process
from sentinelloop.config import HealthCheck, RemoteHost
from sentinelloop.guardrails import refuse
from sentinelloop.models import CommandResult, HostExecutor
from sentinelloop.sandbox import SandboxResult

_ADDRESS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@\\-]{0,63}$")


class RemoteError(RuntimeError):
    """The host cannot be reached with the current settings."""


class AgentChannel(Protocol):
    """The part of the Hub's agent registry that this module needs."""

    def is_online(self, agent_id: str) -> bool: ...

    def os_family(self, agent_id: str) -> str: ...

    def request_sync(self, agent_id: str, op: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]: ...


class AgentExecutor:
    """Sends commands to a connected Agent over its WebSocket. Used inside the Hub."""

    def __init__(self, channel: AgentChannel, agent_id: str, extra_denylist: Sequence[str] = ()) -> None:
        self._channel = channel
        self._agent_id = agent_id
        self._extra = tuple(extra_denylist)

    @property
    def name(self) -> str:
        return self._agent_id

    @property
    def os_family(self) -> str:
        return self._channel.os_family(self._agent_id)

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult:
        if refusal := refuse(command, self.os_family, approved_by, self._extra):
            return refusal
        payload = {"command": command, "timeout": timeout, "approved_by": approved_by}
        try:
            reply = self._channel.request_sync(self._agent_id, "exec", payload, timeout + 15)
        except (RemoteError, TimeoutError) as exc:
            return CommandResult(command, 255, stderr=f"The agent did not answer: {exc or 'timed out'}")
        return CommandResult.from_dict({**reply, "command": command})

    def replay(self, container: str, fix: str, checks: Sequence[HealthCheck]) -> SandboxResult:
        """Replay a container fix on the agent's own machine, where the container lives."""
        items = [{"command": c.command, "expect": c.expect, "reject": c.reject} for c in checks]
        payload = {"container": container, "fix": fix, "checks": items}
        try:
            reply = self._channel.request_sync(self._agent_id, "sandbox_replay", payload, 900)
            return SandboxResult(**reply)
        except (RemoteError, TimeoutError, TypeError) as exc:
            return SandboxResult("unavailable", "docker", detail=f"The agent could not run a sandbox: {exc}")


class SshExecutor:
    """Uses the system `ssh` client, so keys, agents, and known_hosts work as usual."""

    def __init__(self, name: str, host: RemoteHost, extra_denylist: Sequence[str] = ()) -> None:
        if not _ADDRESS.match(host.address) or (host.user and not _USER.match(host.user)):
            raise RemoteError(f"remote_hosts.{name} has an invalid address or user")
        self._name = name
        self._host = host
        self._extra = tuple(extra_denylist)

    @property
    def name(self) -> str:
        return self._name

    @property
    def os_family(self) -> str:
        return self._host.os

    def argv(self, command: str) -> list[str]:
        target = f"{self._host.user}@{self._host.address}" if self._host.user else self._host.address
        port = ["-p", str(self._host.port)] if self._host.port else []
        # BatchMode stops ssh from waiting for a password. An unknown host key is an error, not a prompt.
        options = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10"]
        return ["ssh", *options, *port, "--", target, command]

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult:
        if refusal := refuse(command, self.os_family, approved_by, self._extra):
            return refusal
        result = run_process(self.argv(command), timeout=timeout)
        return CommandResult(**{**result.to_dict(), "command": command})


class WinRmExecutor:
    """Uses pywinrm over HTTPS with credentials taken from the environment."""

    def __init__(self, name: str, host: RemoteHost, extra_denylist: Sequence[str] = ()) -> None:
        if not _ADDRESS.match(host.address):
            raise RemoteError(f"remote_hosts.{name} has an invalid address")
        self._name = name
        self._host = host
        self._extra = tuple(extra_denylist)

    @property
    def name(self) -> str:
        return self._name

    @property
    def os_family(self) -> str:
        return "windows"

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult:
        if refusal := refuse(command, "windows", approved_by, self._extra):
            return refusal
        try:
            import winrm
        except ImportError as exc:
            raise RemoteError("WinRM needs the `remote` extra: pip install 'sentinelloop[remote]'") from exc
        user = os.environ.get("SENTINELLOOP_WINRM_USER", self._host.user)
        password = os.environ.get("SENTINELLOOP_WINRM_PASSWORD", "")
        if not user or not password:
            raise RemoteError("Set SENTINELLOOP_WINRM_USER and SENTINELLOOP_WINRM_PASSWORD to use WinRM")
        started = time.monotonic()
        try:
            session = winrm.Session(
                f"https://{self._host.address}:{self._host.port or 5986}/wsman",
                auth=(user, password),
                transport="ntlm",
                operation_timeout_sec=int(timeout),
                read_timeout_sec=int(timeout) + 10,
            )
            reply = session.run_ps(f"$ErrorActionPreference='Stop'; {command}")
        except Exception as exc:  # pywinrm raises many unrelated types for connection problems
            return CommandResult(command, 255, stderr=f"WinRM failed: {type(exc).__name__}: {exc}")
        return CommandResult(
            command,
            int(reply.status_code),
            reply.std_out.decode("utf-8", "replace"),
            reply.std_err.decode("utf-8", "replace"),
            round(time.monotonic() - started, 3),
        )


class HubExecutor:
    """Sends commands to a connected Agent through the Hub's admin API."""

    def __init__(
        self,
        hub_url: str,
        admin_token: str,
        agent_id: str,
        *,
        extra_denylist: Sequence[str] = (),
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            base_url=hub_url.rstrip("/"),
            headers={"Authorization": f"Bearer {admin_token}"},
            timeout=30,
            transport=transport,
        )
        self._agent_id = agent_id
        self._extra = tuple(extra_denylist)
        try:
            response = self._client.get(f"/api/agents/{agent_id}")
            response.raise_for_status()
            agent = response.json()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise RemoteError(f"No agent named {agent_id} has connected to the Hub") from exc
            raise RemoteError(f"The Hub answered {exc.response.status_code}") from exc
        except httpx.HTTPError as exc:
            raise RemoteError(f"Cannot reach the Hub: {exc}") from exc
        if not agent.get("online"):
            raise RemoteError(f"The agent {agent_id} is offline")
        self._os = str(agent.get("os_family", "linux"))

    @property
    def name(self) -> str:
        return self._agent_id

    @property
    def os_family(self) -> str:
        return self._os

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult:
        if refusal := refuse(command, self._os, approved_by, self._extra):
            return refusal
        body = {"command": command, "timeout": timeout, "approve": bool(approved_by)}
        try:
            reply = self._client.post(f"/api/agents/{self._agent_id}/exec", json=body, timeout=timeout + 15)
            reply.raise_for_status()
        except httpx.HTTPError as exc:
            return CommandResult(command, 255, stderr=f"The Hub could not run this: {exc}")
        return CommandResult.from_dict(reply.json())


def resolve_executor(
    name: str, channel: AgentChannel, hosts: dict[str, RemoteHost], extra_denylist: Sequence[str] = ()
) -> HostExecutor:
    """Prefer a connected Agent. Otherwise fall back to a configured SSH or WinRM host."""
    if channel.is_online(name):
        return AgentExecutor(channel, name, extra_denylist)
    if name in hosts:
        return direct_executor(name, hosts[name], extra_denylist)
    raise RemoteError(f"{name} is offline and has no SSH or WinRM fallback in remote_hosts")


def direct_executor(name: str, host: RemoteHost, extra_denylist: Sequence[str] = ()) -> HostExecutor:
    """Return the SSH or WinRM executor for a configured host."""
    if host.transport == "ssh":
        return SshExecutor(name, host, extra_denylist)
    return WinRmExecutor(name, host, extra_denylist)
