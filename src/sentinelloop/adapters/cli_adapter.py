"""Run local commands, watch their output, and recognise crashes."""

from __future__ import annotations

import os
import platform
import re
import shlex
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO

import psutil

from sentinelloop.guardrails import refuse
from sentinelloop.models import CheckOutcome, CommandResult, Fault

MAX_OUTPUT_CHARS = 1_000_000

_CRASH = re.compile(
    r"Traceback \(most recent call last\)|^panic: |thread '.*' panicked|Unhandled exception|UnhandledPromiseRejection"
    r"|Uncaught \w*Error|^Exception in thread|Segmentation fault|core dumped|AddressSanitizer|Fatal error:"
    r"|^\w*Error: .*\n\s+at ",
    re.MULTILINE,
)
_CRASH_CODES = {132, 134, 135, 136, 139, 0xC0000005, 0xC0000409, 0xC00000FD, 0xC0000374}
FUZZ_CORPUS: tuple[tuple[str, ...], ...] = (
    ("--help",),
    ("",),
    (" ",),
    ("--",),
    ("-1",),
    ("0",),
    ("99999999999999999999999999",),
    ("NaN",),
    ("A" * 5000,),
    ("héllo-世界-🙂",),
    ("'\"",),
    ("%s%n{0}",),
    ("../../nope",),
    ("--no-such-option",),
    ("a", "b", "c", "d", "e", "f"),
)


def current_os() -> str:
    """Return `windows`, `linux`, or `macos`."""
    return {"Windows": "windows", "Darwin": "macos"}.get(platform.system(), "linux")


def _kill_tree(pid: int) -> None:
    try:
        parent = psutil.Process(pid)
        family = [*parent.children(recursive=True), parent]
    except psutil.NoSuchProcess:
        return
    for process in family:
        try:
            process.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def run_process(
    command: str | Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: float = 60.0,
    env: Mapping[str, str] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> CommandResult:
    """Run a command, stream its output, and stop its whole process tree on timeout.

    A string runs through the system shell. A list runs directly, with no shell.
    """
    label = command if isinstance(command, str) else shlex.join(command)
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            command,
            shell=isinstance(command, str),
            cwd=cwd,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1", **(env or {})},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, ValueError) as exc:
        return CommandResult(label, 127, stderr=f"Cannot start the command: {exc}")

    chunks: dict[str, list[str]] = {"out": [], "err": []}

    def pump(stream: IO[str], key: str) -> None:
        size = 0
        for line in stream:
            if size < MAX_OUTPUT_CHARS:
                chunks[key].append(line)
                size += len(line)
            if on_line:
                on_line(line.rstrip("\n"))

    assert process.stdout is not None and process.stderr is not None
    readers = [
        threading.Thread(target=pump, args=(process.stdout, "out"), daemon=True),
        threading.Thread(target=pump, args=(process.stderr, "err"), daemon=True),
    ]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(process.pid)
        process.wait(timeout=10)
    for reader in readers:
        reader.join(timeout=5)
    stderr = "".join(chunks["err"])
    if timed_out:
        stderr += f"\nStopped after {timeout:g} seconds without finishing.\n"
    return CommandResult(
        command=label,
        exit_code=124 if timed_out else process.returncode,
        stdout="".join(chunks["out"]),
        stderr=stderr,
        duration=round(time.monotonic() - started, 3),
        timed_out=timed_out,
    )


def is_crash(result: CommandResult) -> bool:
    """Tell a real crash or hang apart from a program that politely rejected bad input."""
    if result.timed_out or result.exit_code < 0 or result.exit_code in _CRASH_CODES:
        return True
    return bool(_CRASH.search(result.output))


def run_check(name: str, command: str, cwd: Path, timeout: float) -> CheckOutcome:
    """Run a project check that must exit with code 0."""
    result = run_process(command, cwd=cwd, timeout=timeout)
    if result.ok:
        return CheckOutcome(name, True, detail=f"passed in {result.duration:g}s")
    log = result.output or f"The command exited with code {result.exit_code} and printed nothing."
    fault = Fault("cli", f"{name} failed", log, target=name, command=command, exit_code=result.exit_code)
    return CheckOutcome(name, False, fault)


def fuzz_cli(command: str, cwd: Path, timeout: float = 15) -> CheckOutcome:
    """Run a CLI with edge-case arguments. Only crashes and hangs count as faults."""
    base = shlex.split(command, posix=os.name != "nt")
    paths = os.pathsep.join([str(cwd), str(cwd / "src"), os.environ.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    with tempfile.TemporaryDirectory(prefix="sentinelloop-fuzz-") as scratch:
        for arguments in FUZZ_CORPUS:
            full = [*base, *arguments]
            result = run_process(full, cwd=Path(scratch), timeout=timeout, env={"PYTHONPATH": paths})
            if result.exit_code == 127 and result.stderr.startswith("Cannot start"):
                fault = Fault("cli", f"{command} cannot start", result.stderr, target=command, exit_code=127)
                return CheckOutcome(f"fuzz: {command}", False, fault)
            if is_crash(result):
                shown = [a if len(a) < 60 else f"{a[:20]}... ({len(a)} characters)" for a in arguments]
                fault = Fault(
                    "fuzz",
                    f"{command} crashes on unusual input {shown}",
                    f"Arguments: {shown}\n{result.output}",
                    target=command,
                    command=shlex.join(full),
                    exit_code=result.exit_code,
                )
                return CheckOutcome(f"fuzz: {command}", False, fault)
    return CheckOutcome(f"fuzz: {command}", True, detail=f"{len(FUZZ_CORPUS)} inputs, no crashes")


def shell_argv(command: str, os_family: str) -> list[str]:
    """Return the argument list that runs a support command in the host's native shell."""
    if os_family == "windows":
        # Without this preamble a failing cmdlet would still exit with code 0.
        script = f"$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; {command}"
        return ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script]
    return ["/bin/sh", "-c", command]


class LocalExecutor:
    """Runs guarded support commands on this machine."""

    def __init__(self, *, extra_denylist: Sequence[str] = (), read_only: bool = False) -> None:
        self._extra = tuple(extra_denylist)
        self._read_only = read_only

    @property
    def name(self) -> str:
        return platform.node() or "this computer"

    @property
    def os_family(self) -> str:
        return current_os()

    def run(self, command: str, *, timeout: float = 60.0, approved_by: str = "") -> CommandResult:
        if refusal := refuse(command, self.os_family, approved_by, self._extra, read_only=self._read_only):
            return refusal
        result = run_process(shell_argv(command, self.os_family), timeout=timeout)
        return CommandResult(**{**result.to_dict(), "command": command})
