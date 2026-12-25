"""Try a fix on a throwaway copy before it touches anything real (enterprise_hub tier)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from sentinelloop.adapters.cli_adapter import run_process
from sentinelloop.config import HealthCheck, SandboxConfig
from sentinelloop.guardrails import blocked_reason
from sentinelloop.models import CheckOutcome, CommandResult, Fault

_IGNORED = shutil.ignore_patterns(
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".sentinelloop",
    ".tox",
)
_CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
# What a python command from the host becomes inside a container.
_HOST_PYTHON = re.compile(
    r"""^("[^"]*[\\/]python[\d.]*(?:\.exe)?"|\S*[\\/]python[\d.]*(?:\.exe)?)(?=\s)""", re.IGNORECASE
)


@dataclass(frozen=True)
class SandboxResult:
    """Whether a fix held up in isolation."""

    status: Literal["passed", "failed", "unavailable"]
    backend: str
    passes: int = 0
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SandboxCheck:
    """A check that can run against any copy of the project."""

    name: str
    run: Callable[[Path], CheckOutcome]
    command: str = ""


def docker_available() -> bool:
    """Return True if a Docker daemon answers."""
    if shutil.which("docker") is None:
        return False
    try:
        probe = subprocess.run(["docker", "info", "--format", "{{.ID}}"], capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


def output_matches(result: CommandResult, check: HealthCheck) -> bool:
    """Apply a health check's exit code, `expect`, and `reject` rules."""
    if not result.ok:
        return False
    if check.expect and not re.search(check.expect, result.stdout, re.MULTILINE):
        return False
    return not (check.reject and re.search(check.reject, result.stdout, re.MULTILINE))


class EphemeralSandbox:
    """Replays fixes in a temporary folder or in an isolated Docker container."""

    def __init__(self, config: SandboxConfig) -> None:
        self._config = config

    def _limits(self) -> list[str]:
        return [
            "--network", "none", "--memory", self._config.memory, "--cpus", self._config.cpus,
            "--pids-limit", "512", "--security-opt", "no-new-privileges",
        ]  # fmt: skip

    # -- code fixes ----------------------------------------------------------

    def replay_project(
        self,
        root: Path,
        apply_change: Callable[[Path], None],
        checks: Sequence[SandboxCheck],
        *,
        passes: int = 3,
    ) -> SandboxResult:
        """Copy the project, change the copy, and require consecutive clean passes there."""
        use_docker = self._config.backend != "workspace"
        if self._config.backend == "auto" and not (self._config.image and docker_available()):
            # A workspace copy runs unapproved code with this user's permissions, so a person must choose it.
            detail = "Set sandbox.image and start Docker to test changes before approval"
            return SandboxResult("unavailable", "none", detail=detail)
        if use_docker and not self._config.image:
            return SandboxResult("unavailable", "docker", detail="Set sandbox.image to use the Docker sandbox")
        backend = "docker" if use_docker else "workspace"
        usable = [check for check in checks if check.command] if use_docker else list(checks)
        if not usable:
            return SandboxResult("unavailable", backend, detail="No check can run in the sandbox")
        with tempfile.TemporaryDirectory(prefix="sentinelloop-sandbox-", ignore_cleanup_errors=True) as folder:
            copy = Path(folder) / "project"
            shutil.copytree(root, copy, ignore=_IGNORED, symlinks=True)
            apply_change(copy)
            for number in range(1, passes + 1):
                for check in usable:
                    outcome = self._docker_check(check, copy) if use_docker else check.run(copy)
                    if not outcome.passed:
                        detail = outcome.fault.log[-1500:] if outcome.fault else outcome.detail
                        return SandboxResult("failed", backend, number - 1, f"{check.name}: {detail}")
        return SandboxResult("passed", backend, passes, f"{len(usable)} check(s) passed {passes} times in a row")

    def _docker_check(self, check: SandboxCheck, copy: Path) -> CheckOutcome:
        command = _HOST_PYTHON.sub("python", check.command)
        # On Linux the copy belongs to this user, and a root without capabilities could not read it.
        getuid, getgid = getattr(os, "getuid", None), getattr(os, "getgid", None)
        user = ["--user", f"{getuid()}:{getgid()}"] if getuid and getgid else []
        argv = [
            "docker", "run", "--rm", *self._limits(), "--cap-drop", "ALL", *user, "-e", "HOME=/tmp",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{copy}:/work", "-w", "/work",
            "--entrypoint", "sh", self._config.image, "-c", command,
        ]  # fmt: skip
        result = run_process(argv, timeout=self._config.timeout_seconds)
        if result.ok:
            return CheckOutcome(check.name, True)
        return CheckOutcome(
            check.name,
            False,
            Fault("sandbox", check.name, result.output, command=command, exit_code=result.exit_code),
        )

    # -- service fixes ---------------------------------------------------------

    def replay_container(
        self,
        container: str,
        fix: str,
        checks: Sequence[HealthCheck],
        *,
        passes: int = 3,
        settle_seconds: float = 2,
    ) -> SandboxResult:
        """Clone a running container without its network or volumes, fix the clone, and test it."""
        if not _CONTAINER.match(container):
            return SandboxResult("unavailable", "docker", detail="Not a valid container name")
        if not checks:
            return SandboxResult("unavailable", "docker", detail="The playbook has no container_checks")
        if reason := blocked_reason(fix):
            return SandboxResult("failed", "docker", detail=f"The fix {reason}")
        if not docker_available():
            return SandboxResult("unavailable", "docker", detail="Docker is not running on this host")
        tag = f"sentinelloop-replay:{uuid.uuid4().hex[:12]}"
        clone = tag.replace(":", "-")
        try:
            # --pause=false keeps the live service running while its files are copied.
            snapshot = run_process(["docker", "commit", "--pause=false", container, tag], timeout=300)
            if not snapshot.ok:
                return SandboxResult("unavailable", "docker", detail=f"Cannot copy the container: {snapshot.output}")
            started = run_process(["docker", "run", "-d", "--name", clone, *self._limits(), tag], timeout=120)
            if not started.ok:
                return SandboxResult("failed", "docker", detail=f"The copy does not start: {started.output}")
            time.sleep(settle_seconds)
            applied = self._exec(clone, fix)
            if not applied.ok:
                return SandboxResult("failed", "docker", detail=f"The fix failed in the copy: {applied.output[-800:]}")
            for number in range(1, passes + 1):
                for check in checks:
                    result = self._exec(clone, check.command)
                    if not output_matches(result, check):
                        detail = f"`{check.command}` did not pass: {result.output[-800:]}"
                        return SandboxResult("failed", "docker", number - 1, detail)
                time.sleep(min(1.0, settle_seconds))
            return SandboxResult("passed", "docker", passes, f"The copy stayed healthy {passes} times in a row")
        finally:
            run_process(["docker", "rm", "-f", "-v", clone], timeout=60)
            run_process(["docker", "rmi", "-f", tag], timeout=60)

    def _exec(self, container: str, command: str) -> CommandResult:
        return run_process(["docker", "exec", container, "sh", "-c", command], timeout=self._config.timeout_seconds)


def container_command(container: str, command: str, os_family: str) -> str:
    """Build the host command that runs `command` inside the live container."""
    if not _CONTAINER.match(container):
        raise ValueError("Not a valid container name")
    quoted = "'" + command.replace("'", "''") + "'" if os_family == "windows" else shlex.quote(command)
    return f"docker exec {container} sh -c {quoted}"
