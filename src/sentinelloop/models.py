"""Small data types shared by every SentinelLoop module."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


def utc_now() -> str:
    """Return the current UTC time as an ISO 8601 string with second precision."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def atomic_write(path: Path, content: str, *, private: bool = False) -> None:
    """Write a UTF-8 text file so that readers never see a half-written file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temp_path = Path(temp_name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(content)
        if private:
            temp_path.chmod(0o600)
        elif path.exists():
            temp_path.chmod(path.stat().st_mode & 0o777)
        else:
            temp_path.chmod(0o644)
        os.replace(temp_path, path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def ensure_state_dir(path: Path) -> Path:
    """Create a state directory that ignores itself in Git."""
    path.mkdir(parents=True, exist_ok=True)
    ignore = path / ".gitignore"
    if not ignore.exists():
        ignore.write_text("*\n", encoding="utf-8")
    return path


@dataclass(frozen=True)
class CommandResult:
    """Outcome of one command, wherever it ran."""

    command: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    timed_out: bool = False
    blocked: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.blocked

    @property
    def output(self) -> str:
        return "\n".join(part for part in (self.stdout.rstrip(), self.stderr.rstrip()) if part)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CommandResult:
        return cls(
            command=str(data.get("command", "")),
            exit_code=int(data.get("exit_code", 1)),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            duration=float(data.get("duration", 0.0)),
            timed_out=bool(data.get("timed_out", False)),
            blocked=bool(data.get("blocked", False)),
        )


@dataclass(frozen=True)
class Fault:
    """A real failure found by an adapter or a check."""

    source: str
    title: str
    log: str
    target: str = ""
    command: str = ""
    exit_code: int | None = None
    screenshot: str = ""


@dataclass
class CheckOutcome:
    """Result of running one named check."""

    name: str
    passed: bool
    fault: Fault | None = None
    detail: str = ""


class HostExecutor(Protocol):
    """Runs shell commands on one host, whatever the transport."""

    @property
    def name(self) -> str: ...

    @property
    def os_family(self) -> str: ...

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult: ...


Reporter = Callable[[str], None]


def silent_reporter(_message: str) -> None:
    """Discard progress messages."""


@dataclass
class RunSummary:
    """What an autonomous run did."""

    success: bool
    clean_passes: int
    iterations: int
    message: str
    branch: str = ""
    resolved: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
