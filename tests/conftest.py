"""Shared fixtures. No test needs a real model, network, phone, or serial port unless it is marked."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from sentinelloop.ai_analyzer import Analyzer, LocalLLM
from sentinelloop.config import Config, parse_config
from sentinelloop.issue_tracker import IssueTracker
from sentinelloop.models import CommandResult


@pytest.fixture
def config() -> Config:
    return parse_config({"stability": {"pass_interval_seconds": 0}})


@pytest.fixture
def enterprise() -> Config:
    return parse_config({"tier": "enterprise_hub", "stability": {"pass_interval_seconds": 0}})


@pytest.fixture
def tracker(tmp_path: Path) -> IssueTracker:
    return IssueTracker(tmp_path / "state")


@pytest.fixture
def model() -> Callable[..., tuple[Analyzer, list[dict[str, Any]]]]:
    """Build an analyzer whose model answers with the given replies, and record each request."""

    def build(config: Config, *replies: Any) -> tuple[Analyzer, list[dict[str, Any]]]:
        queue = list(replies)
        requests: list[dict[str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/api/chat":
                return httpx.Response(404, json={})
            requests.append(json.loads(request.content))
            reply = queue.pop(0) if len(queue) > 1 else queue[0]
            text = reply if isinstance(reply, str) else json.dumps(reply)
            return httpx.Response(200, json={"message": {"content": text}})

        return Analyzer(config, LocalLLM(config, transport=httpx.MockTransport(handler))), requests

    return build


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A committed Git project with one bug, caught by one test."""
    root = tmp_path / "project"
    (root / "tests").mkdir(parents=True)
    (root / "calc.py").write_text('def add(a, b):\n    """Add two numbers."""\n    return a - b\n', encoding="utf-8")
    (root / "tests" / "test_calc.py").write_text(
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n", encoding="utf-8"
    )
    (root / "conftest.py").write_text("", encoding="utf-8")
    (root / ".gitignore").write_text("__pycache__/\n.pytest_cache/\n", encoding="utf-8")
    for args in (
        ["init", "-q", "-b", "main"],
        ["config", "user.email", "dev@example.com"],
        ["config", "user.name", "Dev"],
        ["config", "commit.gpgsign", "false"],
        ["config", "core.autocrlf", "false"],
        ["add", "."],
        ["commit", "-qm", "start"],
    ):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    return root


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


class FakeHost:
    """A host whose service is down until the right command restarts it."""

    def __init__(self, *, os_family: str = "linux", fixed_by: str = "restart", flaky_after_fix: int = 0) -> None:
        self.os_family = os_family
        self.name = "web-01"
        self.healthy = False
        self.commands: list[tuple[str, str]] = []
        self._fixed_by = fixed_by
        self._flaky = flaky_after_fix

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult:
        from sentinelloop.guardrails import refuse

        if refusal := refuse(command, self.os_family, approved_by):
            return refusal
        self.commands.append((command, approved_by))
        if self._fixed_by in command and approved_by:
            self.healthy = True
            return CommandResult(command, 0)
        if "is-active" in command:
            if self.healthy and self._flaky:
                self._flaky -= 1
                # The first check passes, the next ones fail, so the count must reset.
                return CommandResult(command, 0, "active") if self._flaky == 1 else CommandResult(command, 3, "failed")
            return CommandResult(command, 0, "active") if self.healthy else CommandResult(command, 3, "failed")
        if "systemctl status" in command and not self.healthy:
            return CommandResult(command, 3, "app.service\n   Active: failed (Result: exit-code)")
        return CommandResult(command, 0, "ok")
