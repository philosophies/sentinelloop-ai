"""Autonomous QA loop: find a fault, fix it, prove it, and repeat until three clean passes."""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal

from sentinelloop.adapters.cli_adapter import fuzz_cli, run_check, run_process
from sentinelloop.adapters.device_adapter import monitor
from sentinelloop.adapters.mobile_adapter import check_connected_devices
from sentinelloop.adapters.web_adapter import BrowserError, visit
from sentinelloop.ai_analyzer import Analyzer, Diagnosis, LLMError, TechnicalRCA
from sentinelloop.audit import AuditLog
from sentinelloop.config import CheckSpec, Config, WebTarget
from sentinelloop.guardrails import ApprovalRequest, Approver, blocked_reason
from sentinelloop.intel_lookup import IntelLookup
from sentinelloop.issue_tracker import CaseCard, Fix, IssueTracker, Recall, fingerprint
from sentinelloop.models import (
    CheckOutcome,
    Fault,
    Reporter,
    RunSummary,
    atomic_write,
    ensure_state_dir,
    silent_reporter,
)
from sentinelloop.patcher import (
    AppliedChange,
    IntegritySnapshot,
    Patch,
    PatchError,
    check_regression_test,
    is_test_file,
    iter_project_files,
    plan_patches,
    render_diff,
)
from sentinelloop.sandbox import EphemeralSandbox, SandboxCheck, SandboxResult


class RunError(RuntimeError):
    """The run cannot start or continue."""


# ---------------------------------------------------------------------------
# Git safety net
# ---------------------------------------------------------------------------


class GitSafetyNet:
    """Keeps every AI change on its own branch, one commit per fix."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self.branch = ""

    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["git", *args], cwd=self._root, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        if check and result.returncode != 0:
            raise RunError(f"git {args[0]} failed: {(result.stderr or result.stdout).strip()}")
        return result

    def problem(self) -> str:
        """Return why changes cannot be made safely, or an empty string."""
        if shutil.which("git") is None:
            return "Git is not installed."
        if self._git("rev-parse", "--verify", "HEAD", check=False).returncode != 0:
            return "This folder is not a Git repository with at least one commit."
        if self._git("status", "--porcelain", "--untracked-files=no").stdout.strip():
            return "There are uncommitted changes. Commit or stash them first."
        return ""

    def begin(self) -> None:
        """Create and switch to `auto-fix/run-<timestamp>` before the first change."""
        if self.branch:
            return
        if problem := self.problem():
            raise RunError(problem)
        branch = f"auto-fix/run-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        self._git("switch", "-c", branch)
        self.branch = branch

    def commit(self, files: Sequence[Path], message: str) -> None:
        names = [path.relative_to(self._root).as_posix() for path in files]
        self._git("add", "--", *names)
        identity: list[str] = []
        if not self._git("config", "user.email", check=False).stdout.strip():
            identity = ["-c", "user.name=SentinelLoop", "-c", "user.email=sentinelloop@localhost"]
        self._git(*identity, "commit", "-m", message, "--", *names)

    def unstage(self, files: Sequence[Path]) -> None:
        self._git("reset", "-q", "--", *[path.relative_to(self._root).as_posix() for path in files], check=False)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def project_python(root: Path) -> str:
    """Return the project's own interpreter if it has a virtual environment."""
    for folder in (".venv", "venv"):
        for relative in ("bin/python", "Scripts/python.exe"):
            candidate = root / folder / relative
            if candidate.is_file():
                return f'"{candidate}"'
    if importlib.util.find_spec("pytest"):
        return f'"{sys.executable}"'
    return "python"


def detect_checks(root: Path) -> list[CheckSpec]:
    """Find the project's test commands from its files."""
    checks: list[CheckSpec] = []
    if any(is_test_file(p.relative_to(root).as_posix()) for p in iter_project_files(root, "*.py")):
        checks.append(CheckSpec("pytest", f"{project_python(root)} -m pytest -q"))
    manifest = root / "package.json"
    if manifest.is_file():
        try:
            script = str(json.loads(manifest.read_text(encoding="utf-8")).get("scripts", {}).get("test", ""))
        except (ValueError, AttributeError):
            script = ""
        if script and "no test specified" not in script:
            checks.append(CheckSpec("npm test", "npm test --silent"))
    if (root / "go.mod").is_file():
        checks.append(CheckSpec("go test", "go test ./..."))
    if (root / "Cargo.toml").is_file():
        checks.append(CheckSpec("cargo test", "cargo test --quiet"))
    return checks


def failing_tests(log: str) -> set[str]:
    """Return the names of failed tests in pytest, Go, Cargo, or Jest output."""
    patterns = (
        r"(?m)^(?:FAILED|ERROR) (\S+)",
        r"(?m)^\s*--- FAIL: (\S+)",
        r"(?m)^test (\S+) \.\.\. FAILED",
        r"(?m)^\s*[✕×] (.+?)(?: \(\d+ ?ms\))?$",
    )
    return {name for pattern in patterns for name in re.findall(pattern, log)}


def coverage_gaps(root: Path) -> list[tuple[str, Path]]:
    """Find documented public functions that no Python test mentions."""
    tested: set[str] = set()
    functions: list[tuple[str, Path]] = []
    for path in iter_project_files(root, "*.py"):
        try:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text)
        except (OSError, SyntaxError, ValueError):
            continue
        if is_test_file(path.relative_to(root).as_posix()):
            tested.update(re.findall(r"\w+", text))
            continue
        functions += [
            (node.name, path)
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_") and ast.get_docstring(node)
        ]
    return [(name, path) for name, path in functions if name not in tested]


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


@dataclass
class _Pending:
    """A fix that works so far, waiting for the three clean passes that prove it."""

    card: CaseCard
    diagnosis: Diagnosis
    fix: Fix
    check: str
    patches: list[dict[str, str]] = field(default_factory=list)


Outcome = Literal["fixed", "failed", "declined", "manual"]


class Orchestrator:
    """Runs the check, fix, verify loop for one project."""

    def __init__(
        self,
        root: Path,
        config: Config,
        tracker: IssueTracker,
        *,
        approver: Approver,
        analyzer: Analyzer | None = None,
        intel: IntelLookup | None = None,
        audit: AuditLog | None = None,
        report: Reporter = silent_reporter,
        sleep: Callable[[float], None] = time.sleep,
        context: str = "",
        extra_checks: Sequence[CheckSpec] = (),
        only_extra_checks: bool = False,
    ) -> None:
        self.root = root.resolve()
        self.config = config
        self.tracker = tracker
        self.git = GitSafetyNet(self.root)
        self._approve = approver
        self._analyzer = analyzer
        self._intel = intel
        self._audit = audit or AuditLog(tracker.state_dir)
        self._report = report
        self._sleep = sleep
        self._context = context
        self._extra_checks = list(extra_checks)
        self._only_extra = only_extra_checks
        self._sandbox = EphemeralSandbox(config.sandbox)
        self._health_file = tracker.state_dir / "health_checks.json"

    # -- building the sweep ----------------------------------------------------

    def _command_check(self, spec: CheckSpec) -> SandboxCheck:
        if reason := blocked_reason(spec.command, self.config.guardrails.extra_denylist):
            raise RunError(f"The check `{spec.name}` is blocked: it {reason}")
        return SandboxCheck(
            spec.name, lambda cwd: run_check(spec.name, spec.command, cwd, spec.timeout_seconds), spec.command
        )

    def build_checks(self) -> list[SandboxCheck]:
        """Collect every check for this run: tests, fuzzing, and saved health checks."""
        specs = list(self._extra_checks)
        if self._only_extra:
            return [self._command_check(spec) for spec in specs]
        project = self.config.project
        specs += project.checks or detect_checks(self.root)
        checks = [self._command_check(spec) for spec in specs]
        for target in project.fuzz_targets:
            checks.append(SandboxCheck(f"fuzz: {target}", lambda cwd, t=target: fuzz_cli(t, cwd)))  # type: ignore[misc]
        checks += [self._command_check(CheckSpec(h["name"], h["command"], 120)) for h in self._health_checks()]
        return checks

    def _live_checks(self) -> list[Callable[[], list[CheckOutcome]]]:
        """Collect checks against running sites and devices. A copy of the code cannot stand in for these."""
        if self._only_extra:
            return []
        project = self.config.project
        live: list[Callable[[], list[CheckOutcome]]] = []
        for web in project.web_targets:
            live.append(lambda w=web: [self._web_check(w)])  # type: ignore[misc]
        for port in project.serial_ports:
            live.append(lambda p=port: [monitor(p.port, p.baud, p.seconds)])  # type: ignore[misc]
        if project.android or project.ios:
            live.append(lambda: check_connected_devices(android=project.android, ios=project.ios))
        return live

    def _web_check(self, web: WebTarget) -> CheckOutcome:
        try:
            report = visit(web.url, steps=web.steps, explore_pages=web.explore_pages, fuzz_forms=web.allow_form_fuzz)
        except BrowserError as exc:
            # Not a fault in the project, so do not ask the AI to fix it.
            raise RunError(str(exc)) from exc
        return report.to_outcome(f"web: {web.name}")

    def _health_checks(self) -> list[dict[str, str]]:
        if not self._health_file.is_file():
            return []
        saved: list[dict[str, str]] = json.loads(self._health_file.read_text(encoding="utf-8"))
        return saved

    def _add_health_check(self, name: str, command: str) -> None:
        saved = self._health_checks()
        if all(item["command"] != command for item in saved):
            saved.append({"name": name, "command": command})
            atomic_write(self._health_file, json.dumps(saved, indent=2) + "\n")

    # -- main loop ---------------------------------------------------------------

    def run(self) -> RunSummary:
        """Loop until three consecutive clean passes, or until a person is needed."""
        checks, live = self.build_checks(), self._live_checks()
        if not checks and not live:
            raise RunError(
                'There is nothing to check. Add `project.checks` to your config, or pass --check "<command>".'
            )
        ensure_state_dir(self.tracker.state_dir)
        integrity = IntegritySnapshot(self.root)
        required = self.config.stability.required_clean_passes
        clean = iterations = 0
        attempts: Counter[str] = Counter()
        failed_ideas: dict[str, list[str]] = {}
        pending: list[_Pending] = []
        hardened = not self.config.project.harden_tests or self._only_extra

        def finish(success: bool, message: str, unresolved: Sequence[str] = ()) -> RunSummary:
            resolved = []
            if success:
                resolved = [self._confirm(item).id for item in pending]
            summary = RunSummary(
                success,
                clean,
                iterations,
                message,
                self.git.branch,
                resolved,
                list(dict.fromkeys(unresolved)),
            )
            self._audit.write("run_finished", project=self.root.name, **summary.to_dict())
            self._report(message)
            return summary

        while iterations < self.config.stability.max_iterations:
            iterations += 1
            faults = self._sweep(checks, live)
            if problems := integrity.violations():
                return finish(False, f"Stopped: tests were weakened during the run ({problems[0]}).")
            if not faults:
                clean += 1
                self._report(f"Clean pass {clean} of {required}")
                if clean == 1 and not hardened:
                    hardened = True
                    if self._harden():
                        integrity.accept_new()
                        clean = 0
                        continue
                if clean >= required:
                    return finish(True, f"Stable: {required} clean passes in a row.")
                self._sleep(self.config.stability.pass_interval_seconds)
                continue

            if clean:
                self._report("A fault appeared, so the clean-pass count is back to 0")
            clean = 0
            fault = faults[0]
            card = self.tracker.record(fault)
            self._report(f"{card.id}: {fault.title}")
            if attempts[card.signature] >= self.config.stability.max_fix_attempts:
                self.tracker.set_status(card.id, "needs_human")
                return finish(False, f"{card.id} still fails after {attempts[card.signature]} attempts.", [card.id])
            attempts[card.signature] += 1
            outcome, note = self._fix(fault, card, checks, failed_ideas.setdefault(card.signature, []), pending)
            integrity.accept_new()
            if outcome == "fixed":
                continue
            if outcome == "failed":
                failed_ideas[card.signature].append(note)
                self._report(f"{card.id}: that fix did not work ({note})")
                continue
            self.tracker.set_status(card.id, "needs_human")
            return finish(False, f"{card.id} needs a person: {note}", [card.id])
        return finish(False, f"Stopped after {iterations} rounds without {required} clean passes in a row.")

    def _sweep(self, checks: Sequence[SandboxCheck], live: Sequence[Callable[[], list[CheckOutcome]]]) -> list[Fault]:
        faults: list[Fault] = []
        for check in checks:
            outcome = check.run(self.root)
            self._report(f"  {'ok  ' if outcome.passed else 'FAIL'} {outcome.name}")
            if outcome.fault:
                faults.append(outcome.fault)
        for probe in live:
            for outcome in probe():
                self._report(f"  {'ok  ' if outcome.passed else 'FAIL'} {outcome.name}")
                if outcome.fault:
                    faults.append(outcome.fault)
        return faults

    # -- one fix -------------------------------------------------------------------

    def _diagnose(self, fault: Fault, recall: Recall | None, tried: Sequence[str]) -> Diagnosis:
        """Reuse a proven patch if it still applies. Otherwise ask the local model."""
        if recall and recall.kind == "exact" and not tried:
            saved = self.tracker.saved_patches(recall.card.id)
            try:
                plan_patches(self.root, [Patch(**item) for item in saved])
            except PatchError:
                pass  # The code has moved on. Fall through to a fresh analysis with the case card.
            else:
                self._report(f"Known issue {recall.card.id}: reusing the proven fix, no AI needed")
                rca = TechnicalRCA(recall.card.summary, recall.card.root_cause)
                return Diagnosis(rca, "", confidence=1.0, fix_kind="patch", patches=saved)
        if self._analyzer is None:
            raise LLMError("no local AI model is available")
        advisories = self._intel.for_log(fault.log, self.root) if self._intel else []
        return self._analyzer.analyze_fault(
            fault,
            self.root,
            case_card=recall.card.for_prompt() if recall else "",
            advisories=[item.line() for item in advisories],
            previous_attempts=tried,
            context=self._context,
        )

    def _fix(
        self,
        fault: Fault,
        card: CaseCard,
        checks: Sequence[SandboxCheck],
        tried: Sequence[str],
        pending: list[_Pending],
    ) -> tuple[Outcome, str]:
        if problem := self.git.problem():
            return "manual", problem
        # Look in memory before spending any tokens.
        recall = self.tracker.recall(fault)
        try:
            diagnosis = self._diagnose(fault, recall, tried)
        except LLMError as exc:
            return "manual", str(exc)
        rca = diagnosis.technical_rca
        self._report(f"Root cause: {rca.root_cause}")
        self.tracker.set_status(card.id, "open", root_cause=rca.root_cause)
        if diagnosis.fix_kind != "patch" or not diagnosis.patches:
            return "manual", f"no safe code change was found. Likely cause: {rca.root_cause}"

        patches = [Patch(**item) for item in diagnosis.patches]
        try:
            planned = plan_patches(self.root, patches)
        except PatchError as exc:
            return "failed", str(exc)
        test_plan: dict[Path, str] = {}
        if diagnosis.regression_test:
            try:
                test_plan = check_regression_test(self.root, **diagnosis.regression_test)
            except PatchError as exc:
                self._report(f"Regression test left out: {exc}")

        sandboxed: SandboxResult | None = None
        if self.config.capabilities.sandbox_replay:
            sandboxed = self._replay(fault, patches, checks)
            self._report(f"Sandbox ({sandboxed.backend}): {sandboxed.status}. {sandboxed.detail[:200]}")
            if sandboxed.status == "failed":
                return "failed", f"it failed in the sandbox: {sandboxed.detail[-300:]}"

        detail = f"Root cause: {rca.root_cause}\n\n{render_diff(self.root, {**planned, **test_plan})}"
        warning = ""
        if sandboxed is not None:
            warning = (
                sandboxed.detail if sandboxed.status == "passed" else f"Not tested in a sandbox: {sandboxed.detail}"
            )
        request = ApprovalRequest(f"{card.id}: {rca.summary or fault.title}", detail, str(self.root), warning)
        decision = self._approve(request)
        self._audit.write(
            "code_change",
            issue=card.id,
            approved=decision.approved,
            by=decision.by,
            files=[p.path for p in patches],
        )
        if not decision.approved:
            return "declined", "the change was not approved"
        self.git.begin()
        return self._apply(fault, card, diagnosis, planned, test_plan, checks, pending)

    def _replay(self, fault: Fault, patches: Sequence[Patch], checks: Sequence[SandboxCheck]) -> SandboxResult:
        relevant = [c for c in checks if c.command == fault.command or c.name == fault.target] or list(checks)
        known = failing_tests(fault.log)

        def tolerant(check: SandboxCheck) -> SandboxCheck:
            # Other known failures may stay red. New failures, or the same set, may not.
            def run(cwd: Path) -> CheckOutcome:
                outcome = check.run(cwd)
                if outcome.fault and _is_progress(known, failing_tests(outcome.fault.log)):
                    return CheckOutcome(check.name, True, detail="fewer failures than before")
                return outcome

            return SandboxCheck(check.name, run, check.command)

        def change(copy: Path) -> None:
            for path, content in plan_patches(copy, patches).items():
                atomic_write(path, content)

        return self._sandbox.replay_project(self.root, change, [tolerant(check) for check in relevant])

    def _apply(
        self,
        fault: Fault,
        card: CaseCard,
        diagnosis: Diagnosis,
        planned: dict[Path, str],
        test_plan: dict[Path, str],
        checks: Sequence[SandboxCheck],
        pending: list[_Pending],
    ) -> tuple[Outcome, str]:
        test_change: AppliedChange | None = None
        if test_plan:
            test_change = AppliedChange(test_plan)
            if self._run_test_file(test_change.files[0]) is not False:
                self._report("Regression test left out: it does not fail without the fix")
                test_change.rollback()
                test_change = None
        change = AppliedChange(planned)

        def undo(reason: str) -> tuple[Outcome, str]:
            self.git.unstage([*change.files, *(test_change.files if test_change else [])])
            change.rollback()
            if test_change:
                test_change.rollback()
            return "failed", reason

        if test_change and self._run_test_file(test_change.files[0]) is not True:
            self._report("Regression test left out: it still fails with the fix")
            test_change.rollback()
            test_change = None

        original = next((c for c in checks if c.command and c.command == fault.command), None) or next(
            (c for c in checks if c.name in {fault.target, f"fuzz: {fault.target}"}), None
        )
        if original is None:
            return undo("the failing check cannot be run again")
        after = original.run(self.root)
        if after.fault and not _is_progress(failing_tests(fault.log), failing_tests(after.fault.log)):
            same = fingerprint(after.fault.log, after.fault.exit_code) == card.signature
            return undo("the same fault is still there" if same else f"it caused: {after.fault.title}")

        files = [*change.files, *(test_change.files if test_change else [])]
        try:
            self.git.commit(files, _commit_message(card, diagnosis))
        except RunError as exc:
            return undo(str(exc))
        if test_change:
            self._report(f"Added regression test {files[-1].relative_to(self.root).as_posix()}")
        elif fault.source == "fuzz":
            self._add_health_check(f"{card.id} stays fixed", self._no_crash_command(fault.command))
        fix = Fix(
            "patch",
            diagnosis.technical_rca.summary or diagnosis.technical_rca.root_cause,
            files=[path.relative_to(self.root).as_posix() for path in files],
        )
        pending.append(_Pending(card, diagnosis, fix, original.name, diagnosis.patches))
        self._report(f"{card.id}: fix committed to {self.git.branch}")
        return "fixed", ""

    @staticmethod
    def _no_crash_command(command: str) -> str:
        """Build a saved check that passes unless the program crashes on this exact input."""
        return subprocess.list2cmdline([sys.executable, "-m", "sentinelloop", "no-crash", json.dumps(command)])

    def _run_test_file(self, path: Path) -> bool | None:
        """Run one new test file. Returns None if this project type has no single-file runner."""
        if path.suffix != ".py":
            return None
        relative = path.relative_to(self.root).as_posix()
        command = f'{project_python(self.root)} -m pytest -q "{relative}"'
        result = run_process(command, cwd=self.root, timeout=120)
        # pytest: 0 = passed, 1 = tests failed. Other codes mean the file itself is broken.
        return {0: True, 1: False}.get(result.exit_code)

    def _confirm(self, item: _Pending) -> CaseCard:
        """Store a fix as proven. Only called after three consecutive clean passes."""
        rca = item.diagnosis.technical_rca
        return self.tracker.resolve(
            item.card.id,
            summary=rca.summary,
            root_cause=rca.root_cause,
            fix=item.fix,
            verification=f"{item.check}: {self.config.stability.required_clean_passes} clean passes in a row",
            patches=item.patches,
        )

    # -- test hardening --------------------------------------------------------------

    def _harden(self) -> bool:
        """Add tests for documented functions that have none. Returns True if any were added."""
        if self._analyzer is None or self.git.problem():
            return False
        added = False
        for name, path in coverage_gaps(self.root)[: self.config.project.max_hardening_tests]:
            relative = path.relative_to(self.root).as_posix()
            try:
                proposal = self._analyzer.propose_test(name, relative, path.read_text(encoding="utf-8"))
                plan = check_regression_test(self.root, proposal["path"], proposal["code"])
            except (LLMError, PatchError) as exc:
                self._report(f"No test added for {name}: {exc}")
                continue
            request = ApprovalRequest(f"Add a test for {name}", render_diff(self.root, plan), str(self.root))
            if not self._approve(request).approved:
                continue
            self.git.begin()
            change = AppliedChange(plan)
            if self._run_test_file(change.files[0]) is not True:
                change.rollback()
                self._report(f"No test added for {name}: the proposed test does not pass")
                continue
            try:
                self.git.commit(change.files, f"test: cover {name} in {relative}")
            except RunError as exc:
                self.git.unstage(change.files)
                change.rollback()
                self._report(f"No test added for {name}: {exc}")
                continue
            self._report(f"Added a test for {name}")
            added = True
        return added


def _is_progress(before: set[str], after: set[str]) -> bool:
    """Return True if some failures went away and no new ones appeared."""
    return bool(after) and after < before


def _commit_message(card: CaseCard, diagnosis: Diagnosis) -> str:
    rca = diagnosis.technical_rca
    subject = re.sub(r"\s+", " ", rca.summary or card.title).rstrip(".")
    subject = subject if len(subject) <= 60 else subject[:59].rstrip() + "…"
    whys = "\n".join(f"{number}. {why}" for number, why in enumerate(rca.five_whys, 1))
    return f"fix: {subject} ({card.id})\n\nRoot cause: {rca.root_cause}\n" + (f"\nFive whys:\n{whys}\n" if whys else "")
