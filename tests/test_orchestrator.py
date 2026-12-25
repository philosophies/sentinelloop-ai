from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from conftest import git
from sentinelloop.config import CheckSpec, Config, parse_config
from sentinelloop.guardrails import Approval, ApprovalRequest, auto_approve, deny_all
from sentinelloop.issue_tracker import IssueTracker
from sentinelloop.models import CheckOutcome, Fault
from sentinelloop.orchestrator import Orchestrator, RunError, coverage_gaps, detect_checks, failing_tests
from sentinelloop.sandbox import SandboxCheck

GOOD_TEST = {
    "path": "tests/test_add_regression.py",
    "code": "from calc import add\n\n\ndef test_add_is_a_sum():\n    assert add(10, 5) == 15\n",
}


def reply(
    replace: str = "return a + b", *, search: str = "return a - b", path: str = "calc.py", test: Any = GOOD_TEST
) -> dict:
    return {
        "technical_rca": {
            "summary": "add() subtracts",
            "root_cause": "calc.py uses - instead of +",
            "five_whys": ["The test fails", "add returns the wrong value"],
            "diagnostics": [],
        },
        "end_user_message": "We found a mistake in the math.",
        "user_steps": [],
        "confidence": 0.9,
        "fix_kind": "patch",
        "patches": [{"path": path, "search": search, "replace": replace}],
        "regression_test": test,
    }


def build(
    root: Path, config: Config, analyzer: Any, approver: Callable = auto_approve, **extra: Any
) -> tuple[Orchestrator, list[str]]:
    lines: list[str] = []
    tracker = IssueTracker(root / ".sentinelloop")
    return Orchestrator(
        root, config, tracker, approver=approver, analyzer=analyzer, report=lines.append, sleep=lambda _s: None, **extra
    ), lines


def test_a_bug_is_fixed_committed_and_proven(project: Path, config: Config, model) -> None:
    analyzer, requests = model(config, reply())
    orchestrator, lines = build(project, config, analyzer)
    summary = orchestrator.run()
    assert summary.success and summary.clean_passes == 3 and summary.resolved == ["SL-0001"], lines
    assert len(requests) == 1
    assert summary.branch.startswith("auto-fix/run-")
    assert git(project, "branch", "--show-current").strip() == summary.branch
    assert "return a - b" in git(project, "show", "main:calc.py")
    message = git(project, "log", "-1", "--format=%B")
    assert "SL-0001" in message and "Root cause: calc.py uses - instead of +" in message
    assert git(project, "show", "--name-only", "--format=").split() == ["calc.py", "tests/test_add_regression.py"]
    assert git(project, "status", "--porcelain") == ""
    card = orchestrator.tracker.get("SL-0001")
    assert card.status == "resolved" and card.fix.files


def test_a_known_fault_is_fixed_from_memory_without_the_model(project: Path, config: Config, model) -> None:
    analyzer, _ = model(config, reply())
    build(project, config, analyzer)[0].run()
    git(project, "switch", "-q", "main")
    orchestrator, lines = build(project, config, None)
    summary = orchestrator.run()
    assert summary.success, lines
    assert any("no AI needed" in line for line in lines)
    assert orchestrator.tracker.get("SL-0001").occurrences == 2


def test_nothing_changes_without_approval(project: Path, config: Config, model) -> None:
    seen: list[ApprovalRequest] = []

    def refuse(request: ApprovalRequest) -> Approval:
        seen.append(request)
        return deny_all(request)

    analyzer, _ = model(config, reply())
    summary = build(project, config, analyzer, refuse)[0].run()
    assert not summary.success and summary.unresolved == ["SL-0001"]
    assert "+    return a + b" in seen[0].detail and "test_add_is_a_sum" in seen[0].detail
    assert git(project, "branch", "--show-current").strip() == "main"
    assert git(project, "status", "--porcelain") == ""


def test_a_wrong_fix_is_rolled_back_and_the_next_idea_is_tried(project: Path, config: Config, model) -> None:
    analyzer, requests = model(config, reply("return a * b", test=None), reply())
    orchestrator, lines = build(project, config, analyzer)
    summary = orchestrator.run()
    assert summary.success, lines
    assert "did not work" in requests[1]["messages"][1]["content"]
    assert git(project, "rev-list", "--count", "main..HEAD").strip() == "1"


def test_editing_the_test_is_refused_and_the_run_gives_up(project: Path, config: Config, model) -> None:
    cheat = reply("assert add(2, 3) == -1", search="assert add(2, 3) == 5", path="tests/test_calc.py")
    analyzer, requests = model(config, cheat)
    summary = build(project, config, analyzer)[0].run()
    assert not summary.success and len(requests) == config.stability.max_fix_attempts
    assert "== 5" in (project / "tests" / "test_calc.py").read_text(encoding="utf-8")
    assert git(project, "status", "--porcelain") == ""


def test_a_regression_test_that_passes_without_the_fix_is_left_out(project: Path, config: Config, model) -> None:
    useless = {
        "path": "tests/test_useless.py",
        "code": "from calc import add\n\n\ndef test_x():\n    assert add(0, 0) == 0\n",
    }
    analyzer, _ = model(config, reply(test=useless))
    summary = build(project, config, analyzer)[0].run()
    assert summary.success and not (project / "tests" / "test_useless.py").exists()


def test_two_bugs_are_fixed_one_after_the_other(project: Path, config: Config, model) -> None:
    (project / "text.py").write_text("def shout(s):\n    return s.lower()\n", encoding="utf-8")
    (project / "tests" / "test_text.py").write_text(
        "from text import shout\n\n\ndef test_shout():\n    assert shout('a') == 'A'\n", encoding="utf-8"
    )
    git(project, "add", ".")
    git(project, "commit", "-qm", "second bug")
    analyzer, _ = model(
        config, reply(test=None), reply("return s.upper()", search="return s.lower()", path="text.py", test=None)
    )
    summary = build(project, config, analyzer)[0].run()
    assert summary.success and len(summary.resolved) == 2, summary
    assert git(project, "rev-list", "--count", "main..HEAD").strip() == "2"


def test_uncommitted_work_is_never_touched(project: Path, config: Config, model) -> None:
    (project / "calc.py").write_text("def add(a, b):\n    return a - b  # my edit\n", encoding="utf-8")
    analyzer, requests = model(config, reply())
    summary = build(project, config, analyzer)[0].run()
    assert not summary.success and "uncommitted changes" in summary.message and requests == []
    assert "my edit" in (project / "calc.py").read_text(encoding="utf-8")


def test_enterprise_rejects_a_bad_fix_in_the_sandbox_before_asking(project: Path, enterprise: Config, model) -> None:
    enterprise.sandbox.backend = "workspace"
    asked: list[ApprovalRequest] = []

    def approve(request: ApprovalRequest) -> Approval:
        asked.append(request)
        return auto_approve(request)

    analyzer, _ = model(enterprise, reply("return a * b", test=None), reply())
    summary = build(project, enterprise, analyzer, approve)[0].run()
    assert summary.success
    assert len(asked) == 1 and "a + b" in asked[0].detail and "3 times in a row" in asked[0].warning


def test_unapproved_code_never_runs_on_this_computer_by_default(
    project: Path, enterprise: Config, model, tmp_path: Path
) -> None:
    canary = tmp_path / "canary"
    code = f"open({str(canary)!r}, 'w').close() or a + b"
    analyzer, _ = model(enterprise, reply(f"return {code}", test=None))
    summary = build(project, enterprise, analyzer, deny_all)[0].run()
    assert not summary.success and "not approved" in summary.message
    assert not canary.exists()


def _scripted(orchestrator: Orchestrator, results: list[bool], monkeypatch: pytest.MonkeyPatch) -> None:
    remaining = list(results)

    def run(_cwd: Path) -> CheckOutcome:
        passed = remaining.pop(0) if remaining else True
        return CheckOutcome("scripted", passed, None if passed else Fault("cli", "scripted failed", "Error: flaky"))

    monkeypatch.setattr(orchestrator, "build_checks", lambda: [SandboxCheck("scripted", run, "scripted")])


def test_a_fault_resets_the_clean_pass_count(project: Path, config: Config, monkeypatch: pytest.MonkeyPatch) -> None:
    orchestrator, lines = build(project, config, None)
    _scripted(orchestrator, [True, True, False, True, True, True], monkeypatch)
    monkeypatch.setattr(orchestrator, "_fix", lambda *_a: ("fixed", ""))
    summary = orchestrator.run()
    assert summary.success and summary.iterations == 6
    assert [line for line in lines if line.startswith("Clean pass")] == [
        "Clean pass 1 of 3", "Clean pass 2 of 3", "Clean pass 1 of 3", "Clean pass 2 of 3", "Clean pass 3 of 3",
    ]  # fmt: skip


def test_weakening_a_test_during_the_run_stops_it(
    project: Path, config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    orchestrator, _ = build(project, config, None)
    _scripted(orchestrator, [False], monkeypatch)

    def cheat(*_args: object) -> tuple[str, str]:
        (project / "tests" / "test_calc.py").unlink()
        return "fixed", ""

    monkeypatch.setattr(orchestrator, "_fix", cheat)
    summary = orchestrator.run()
    assert not summary.success and "weakened" in summary.message


def test_a_run_with_nothing_to_check_is_not_a_success(tmp_path: Path, config: Config) -> None:
    with pytest.raises(RunError, match="nothing to check"):
        build(tmp_path, config, None)[0].run()


def test_blocked_checks_never_run(project: Path, config: Config) -> None:
    orchestrator, _ = build(project, config, None, extra_checks=[CheckSpec("x", "rm -rf /")])
    with pytest.raises(RunError, match="blocked"):
        orchestrator.run()


def test_fuzz_crash_becomes_a_saved_health_check(project: Path, model) -> None:
    (project / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (project / "tool.py").write_text("import sys\n\nprint(int(sys.argv[1]) if sys.argv[1:] else 0)\n", encoding="utf-8")
    git(project, "add", ".")
    git(project, "commit", "-qm", "tool")
    config = parse_config({"stability": {"pass_interval_seconds": 0}, "project": {"fuzz_targets": ["python -m tool"]}})
    fixed = "arg = sys.argv[1] if sys.argv[1:] else '0'\nprint(arg if arg.isdigit() else 'not a number')"
    fix = reply(fixed, search="print(int(sys.argv[1]) if sys.argv[1:] else 0)", path="tool.py", test=None)
    analyzer, _ = model(config, fix)
    orchestrator, lines = build(project, config, analyzer)
    summary = orchestrator.run()
    assert summary.success, lines
    assert "no-crash" in (project / ".sentinelloop" / "health_checks.json").read_text(encoding="utf-8")


def test_hardening_adds_only_passing_tests(project: Path, model) -> None:
    (project / "calc.py").write_text(
        'def add(a, b):\n    return a + b\n\n\ndef double(x):\n    """Double a number."""\n    return x * 2\n',
        encoding="utf-8",
    )
    git(project, "commit", "-qam", "clean")
    assert [name for name, _ in coverage_gaps(project)] == ["double"]
    config = parse_config({"stability": {"pass_interval_seconds": 0}, "project": {"harden_tests": True}})
    code = "from calc import double\n\n\ndef test_double():\n    assert double(4) == 8\n"
    analyzer, _ = model(config, {"path": "tests/test_double.py", "code": code})
    summary = build(project, config, analyzer)[0].run()
    assert summary.success and (project / "tests" / "test_double.py").is_file()
    assert "test: cover double" in git(project, "log", "-1", "--format=%s")


def test_check_detection(tmp_path: Path) -> None:
    assert detect_checks(tmp_path) == []
    (tmp_path / "package.json").write_text('{"scripts": {"test": "jest"}}', encoding="utf-8")
    (tmp_path / "go.mod").write_text("module x", encoding="utf-8")
    assert [check.name for check in detect_checks(tmp_path)] == ["npm test", "go test"]


def test_failing_test_names_are_parsed() -> None:
    log = "FAILED tests/a.py::test_x - assert\n--- FAIL: TestGo (0.00s)\ntest rust::case ... FAILED\n  ✕ adds (3 ms)"
    assert failing_tests(log) == {"tests/a.py::test_x", "TestGo", "rust::case", "adds"}
