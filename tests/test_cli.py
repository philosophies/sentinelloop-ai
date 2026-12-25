from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from sentinelloop import cli
from sentinelloop.issue_tracker import IssueTracker
from sentinelloop.models import Fault
from sentinelloop.triage import advanced_intake, concierge_intake, select_mode


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path_factory.mktemp("cwd")
    monkeypatch.chdir(folder)
    monkeypatch.setattr(Path, "home", lambda: folder)
    return folder


def answers(*items: str):
    queue = list(items)
    return lambda _prompt: queue.pop(0)


def test_concierge_asks_only_two_things(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinelloop.triage.recent_errors", lambda: "")
    shown: list[str] = []
    report = concierge_intake(answers("9", "3", "The printer hums. password=abc"), shown.append)
    assert report.symptom == "device" and "abc" not in report.note
    assert report.context["os"] and sum(line.strip()[:1].isdigit() for line in shown) == 4


def test_advanced_wizard_asks_seven_questions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinelloop.triage.recent_errors", lambda: "")
    report = advanced_intake(answers("It broke", "", "Today", "", "$ pytest -q", "billing", ""), lambda _line: None)
    assert report.repro_command == "pytest -q" and report.target == "billing"
    assert "What happened? It broke" in report.complaint()


def test_mode_menu() -> None:
    assert select_mode(answers("x", "2"), lambda _line: None) == "general"


def test_init_config_never_overwrites_by_accident(isolated: Path) -> None:
    assert cli.main(["init-config"]) == 0
    (isolated / "sentinelloop.yaml").write_text("tier: enterprise_hub\n", encoding="utf-8")
    assert cli.main(["init-config"]) == 2
    assert (isolated / "sentinelloop.yaml").read_text(encoding="utf-8") == "tier: enterprise_hub\n"
    assert cli.main(["init-config", "--force"]) == 0


def test_issue_commands(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["issues", "list"]) == 0
    assert "No issues" in capsys.readouterr().out
    IssueTracker(isolated / ".sentinelloop").record(Fault("cli", "It broke", "Error: x"))
    assert cli.main(["issues", "list"]) == 0
    assert "SL-0001" in capsys.readouterr().out
    assert cli.main(["issues", "list", "--status", "resolved"]) == 0
    assert "No matching" in capsys.readouterr().out
    assert cli.main(["issues", "show", "sl-0001", "--logs"]) == 0
    assert "Error: x" in capsys.readouterr().out
    assert cli.main(["issues", "show", "SL-9999"]) == 1
    assert cli.main(["issues", "export", "out.json"]) == 0
    assert json.loads((isolated / "out.json").read_text(encoding="utf-8"))
    assert cli.main(["issues", "export", "out.txt"]) == 2


def test_general_mode_on_a_healthy_project(project: Path, isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (isolated / "sentinelloop.yaml").write_text("stability: {pass_interval_seconds: 0}\n", encoding="utf-8")
    assert cli.main(["run", "--mode", "general", "--path", str(project), "--no-ai"]) == 0
    assert "Clean pass 3 of 3" in capsys.readouterr().out


def test_errors_are_short_and_have_exit_code_two(isolated: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (isolated / "sentinelloop.yaml").write_text("tier: gold\n", encoding="utf-8")
    assert cli.main(["run", "--mode", "general"]) == 2
    assert capsys.readouterr().err.startswith("Error: tier: expected one of")


def test_unknown_host_is_explained(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["run", "--mode", "support", "--host", "nope", "--complaint", "x", "--no-ai"]) == 2
    assert "remote_hosts" in capsys.readouterr().err


def test_standalone_escalation_does_not_claim_that_it_was_told(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sentinelloop.models import CommandResult

    monkeypatch.setattr(cli.LocalExecutor, "run", lambda self, command, **_: CommandResult(command, 0, "ok", ""))
    assert cli.main(["run", "--mode", "support", "--complaint", "It hums", "--no-ai"]) == 1
    out = capsys.readouterr().out
    assert "needs a person to look at it" in out and "SL-0001" in out
    assert "We sent your IT team" not in out


def test_a_browser_that_cannot_run_is_explained(
    isolated: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sentinelloop import orchestrator

    def broken(*_: object, **__: object) -> None:
        raise orchestrator.BrowserError("No browser is installed.")

    monkeypatch.setattr(orchestrator, "visit", broken)
    (isolated / "sentinelloop.yaml").write_text(
        "project: {web_targets: [{name: shop, url: 'http://127.0.0.1:9/'}]}\n", encoding="utf-8"
    )
    project = isolated / "site"
    project.mkdir()
    assert cli.main(["run", "--mode", "general", "--path", str(project), "--no-ai"]) == 2
    assert "Error: No browser is installed." in capsys.readouterr().err


def test_no_crash_command() -> None:
    def quoted(code: str) -> str:
        import shlex

        return json.dumps(shlex.join([sys.executable, "-c", code]))

    assert cli.main(["no-crash", quoted("raise SystemExit(2)")]) == 0
    assert cli.main(["no-crash", quoted("raise ValueError")]) == 1
