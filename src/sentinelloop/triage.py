"""Intake: pick a mode, ask as little as possible, and gather context in the background."""

from __future__ import annotations

import platform
import re
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any

import psutil

from sentinelloop.adapters.cli_adapter import current_os, run_process, shell_argv
from sentinelloop.privacy import redact_secrets

Ask = Callable[[str], str]
Show = Callable[[str], None]

MODES: dict[str, str] = {
    "intake": "Something is wrong and I want help",
    "general": "Search this project for bugs",
    "support": "Work on a support request for a computer",
}

SYMPTOMS: dict[str, str] = {
    "app_frozen": "App Won't Open / Frozen",
    "slow": "Slow / Glitching",
    "device": "Device / Printer Issue",
    "connection": "Connection / Login Issue",
}

ADVANCED_QUESTIONS: tuple[tuple[str, str], ...] = (
    ("what_happened", "What happened?"),
    ("how_noticed", "How did you notice it?"),
    ("when_started", "When did it start?"),
    ("recent_changes", "What changed recently?"),
    ("repro_steps", "How can it be reproduced? Start with `$ ` to give a command that fails"),
    ("affected_target", "Which app, service, file, or device is affected?"),
    ("expected_vs_actual", "What did you expect, and what happened instead?"),
)

MAX_NOTE_CHARS = 500


@dataclass
class IntakeReport:
    """One request for help, from any screen."""

    symptom: str = ""
    note: str = ""
    answers: dict[str, str] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)

    @property
    def repro_command(self) -> str:
        """Return the failing command from the advanced wizard, if one was given."""
        steps = self.answers.get("repro_steps", "")
        return steps[2:].strip() if steps.startswith("$ ") else ""

    @property
    def target(self) -> str:
        return self.answers.get("affected_target", "")

    def complaint(self) -> str:
        """Return the request as compact text for playbook matching and the model."""
        lines = [SYMPTOMS.get(self.symptom, ""), self.note]
        lines += [f"{label} {self.answers[key]}" for key, label in ADVANCED_QUESTIONS if self.answers.get(key)]
        return "\n".join(line for line in lines if line)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def clean_note(text: str) -> str:
    """Limit and redact free text from a person."""
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", text)
    return redact_secrets(text).strip()[:MAX_NOTE_CHARS]


def _choose(options: dict[str, str], prompt: str, ask: Ask, show: Show) -> str:
    keys = list(options)
    for number, key in enumerate(keys, 1):
        show(f"  {number}. {options[key]}")
    while True:
        answer = ask(prompt).strip().lower()
        if answer.isdigit() and 1 <= int(answer) <= len(keys):
            return keys[int(answer) - 1]
        if answer in options:
            return answer
        show(f"Please type a number from 1 to {len(keys)}.")


def select_mode(ask: Ask = input, show: Show = print) -> str:
    """Ask which of the three modes to run."""
    show("What would you like to do?")
    return _choose(MODES, "Your choice: ", ask, show)


def concierge_intake(ask: Ask = input, show: Show = print) -> IntakeReport:
    """Ask one tap and one optional sentence while collecting context in the background."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        context: Future[dict[str, Any]] = pool.submit(collect_context)
        show("Hi! What is going on?")
        symptom = _choose(SYMPTOMS, "Pick the closest one: ", ask, show)
        note = clean_note(ask("Anything you want to add? (optional, press Enter to skip) "))
        show("Thanks! Taking a look now.")
        return IntakeReport(symptom, note, context=context.result())


def advanced_intake(ask: Ask = input, show: Show = print) -> IntakeReport:
    """Run the seven-question technical wizard. Any answer may be left blank."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        context: Future[dict[str, Any]] = pool.submit(collect_context)
        show("Seven quick questions. Press Enter to skip any of them.")
        answers = {}
        for number, (key, question) in enumerate(ADVANCED_QUESTIONS, 1):
            if answer := clean_note(ask(f"{number}/7 {question}: ")):
                answers[key] = answer
        return IntakeReport(answers=answers, context=context.result())


_RECENT_ERRORS = {
    "linux": "journalctl -p err -n 25 --no-pager",
    "macos": "log show --last 10m --predicate 'messageType == fault' --style compact | tail -n 25",
    "windows": "Get-WinEvent -FilterHashtable @{LogName='Application','System';Level=1,2} -MaxEvents 25 "
    "-ErrorAction SilentlyContinue | Select-Object TimeCreated,ProviderName,Id,Message | Format-List | Out-String -Width 200",
}


def recent_errors(limit: int = 6000) -> str:
    """Return recent system errors with secrets removed. Runs one fixed, read-only query."""
    family = current_os()
    result = run_process(shell_argv(_RECENT_ERRORS[family], family), timeout=25)
    return redact_secrets(result.stdout.strip())[:limit]


def collect_metrics() -> dict[str, Any]:
    """Return basic health numbers. Collects no file names, window titles, input, or browsing data."""
    memory = psutil.virtual_memory()
    disks = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts or not part.fstype or part.fstype in {"squashfs", "overlay"}:
            continue
        try:
            disks.append({"mount": part.mountpoint, "used_percent": psutil.disk_usage(part.mountpoint).percent})
        except OSError:
            continue
    return {
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "memory_percent": memory.percent,
        "memory_total_gb": round(memory.total / 2**30, 1),
        "disks": disks[:8],
        "uptime_hours": round((time.time() - psutil.boot_time()) / 3600, 1),
    }


def collect_context() -> dict[str, Any]:
    """Gather operating system details, health numbers, and recent errors."""
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "os_family": current_os(),
        "metrics": collect_metrics(),
        "recent_errors": recent_errors(),
    }
