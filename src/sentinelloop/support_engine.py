"""Remote AI Support Engineer: diagnose a host, get approval, fix it, and prove it."""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Protocol

import httpx

from sentinelloop.ai_analyzer import Analyzer, Diagnosis, LLMError, TechnicalRCA
from sentinelloop.audit import AuditLog
from sentinelloop.config import Config, HealthCheck, Playbook, Remediation
from sentinelloop.guardrails import ApprovalRequest, Approver, Risk, classify
from sentinelloop.intel_lookup import IntelLookup, UnsafeQuery
from sentinelloop.issue_tracker import Fix, IssueTracker
from sentinelloop.models import CommandResult, Fault, HostExecutor, utc_now
from sentinelloop.privacy import redact_secrets
from sentinelloop.sandbox import EphemeralSandbox, SandboxResult, container_command, output_matches
from sentinelloop.triage import SYMPTOMS
from sentinelloop.ux_formatter import EndUserView, UserState, format_end_user
from sentinelloop.watch.monitor import NewsWatch, TicketFacts

TicketStatus = Literal[
    "new",
    "investigating",
    "awaiting_approval",
    "fixing",
    "verifying",
    "resolved",
    "physical_action",
    "needs_human",
]
_PARAM_VALUE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$")
_PLACEHOLDER = re.compile(r"\{\{(\w+)\}\}")
_ERROR_LINE = re.compile(r"(?i)error|fail|fatal|refused|denied|timed? ?out|unavailable|exception|oom|stopped")
MAX_VERIFY_ROUNDS = 9

GENERIC_DIAGNOSTICS: dict[str, list[str]] = {
    "linux": [
        "uptime",
        "df -h",
        "free -m",
        "systemctl list-units --state=failed --no-pager",
        "journalctl -p err -n 60 --no-pager",
        "ps aux --sort=-%cpu | head -n 12",
    ],
    "macos": ["uptime", "df -h", "vm_stat", "ps aux | head -n 15"],
    "windows": [
        "Get-CimInstance -ClassName Win32_OperatingSystem | Select-Object Caption,Version,FreePhysicalMemory | Format-List",
        "Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free",
        "Get-Service | Where-Object {$_.Status -eq 'Stopped' -and $_.StartType -eq 'Automatic'} | Select-Object Name,Status",
        "Get-WinEvent -LogName System -MaxEvents 100 | Where-Object {$_.LevelDisplayName -eq 'Error'} "
        "| Select-Object -First 15 TimeCreated,ProviderName,Id,Message | Format-List",
        "Get-Process | Sort-Object -Property CPU -Descending | Select-Object -First 12 Id,ProcessName,CPU,WorkingSet",
    ],
}


class SandboxReplayer(Protocol):
    """Runs a container replay on the machine that hosts the container."""

    def __call__(self, container: str, fix: str, checks: Sequence[HealthCheck]) -> SandboxResult: ...


@dataclass
class Proposal:
    """A fix waiting for a decision."""

    description: str
    command: str
    origin: Literal["playbook", "memory", "ai"]
    remediation_id: str = ""
    end_user_approvable: bool = False


@dataclass
class Ticket:
    """One support request, from intake to proof."""

    id: str = field(default_factory=lambda: f"T-{uuid.uuid4().hex[:8].upper()}")
    status: TicketStatus = "new"
    symptom: str = ""
    note: str = ""
    complaint: str = ""
    target: str = ""
    host: str = ""
    os_family: str = ""
    params: dict[str, str] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)
    playbook: str = ""
    issue_id: str = ""
    rca: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    proposal: Proposal | None = None
    sandbox: dict[str, Any] = field(default_factory=dict)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    clean_passes: int = 0
    rechecks: int = 0
    approved_by: str = ""
    view: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, str]] = field(default_factory=list)
    created: str = field(default_factory=utc_now)
    updated: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not self.view:
            self.view = format_end_user(UserState.WORKING).to_dict()

    def log(self, text: str) -> None:
        self.events.append({"time": utc_now(), "text": redact_secrets(text)})
        self.updated = utc_now()

    def show(self, view: EndUserView) -> None:
        self.view = view.to_dict()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Ticket:
        values = dict(data)
        if values.get("proposal"):
            values["proposal"] = Proposal(**values["proposal"])
        return cls(**values)


def fill(template: str, params: dict[str, str]) -> str:
    """Insert playbook parameters. Values are restricted so they can never add shell syntax."""

    def value(match: re.Match[str]) -> str:
        text = params.get(match.group(1), "")
        if not text:
            raise ValueError(f"the playbook needs a value for `{match.group(1)}`")
        if not _PARAM_VALUE.fullmatch(text):
            raise ValueError(f"`{match.group(1)}` has characters that are not allowed")
        return text

    return _PLACEHOLDER.sub(value, template)


def _filled(template: str, params: dict[str, str]) -> str:
    """Return the filled template, or an empty string if a value is missing or not allowed."""
    try:
        return fill(template, params)
    except ValueError:
        return ""


def match_playbook(playbooks: dict[str, Playbook], complaint: str, symptom: str, os_family: str) -> str:
    """Pick the playbook whose keywords fit the complaint best. Returns an empty string for none."""
    text = complaint.lower().replace("’", "'")
    best, best_score = "", 0.0
    for name, playbook in playbooks.items():
        if playbook.os != os_family:
            continue
        hits = [k for k in playbook.keywords if re.search(rf"(?<!\w){re.escape(k.lower())}(?!\w)", text)]
        # Longer phrases say more than single words. The symptom tile only breaks ties.
        score = sum(1 + 0.5 * (len(k.split()) - 1) for k in hits)
        if score and symptom in playbook.symptoms:
            score += 0.5
        if score > best_score:
            best, best_score = name, score
    return best


class SupportEngine:
    """Drives tickets through investigation, approval, remediation, and verification."""

    def __init__(
        self,
        config: Config,
        tracker: IssueTracker,
        *,
        analyzer: Analyzer | None = None,
        intel: IntelLookup | None = None,
        audit: AuditLog | None = None,
        news: NewsWatch | None = None,
        on_update: Callable[[Ticket], None] = lambda _ticket: None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.tracker = tracker
        self.audit = audit or AuditLog(tracker.state_dir)
        self._analyzer = analyzer
        self._intel = intel
        self._news = news
        self._on_update = on_update
        self._sleep = sleep

    # -- step 1: investigate -----------------------------------------------------

    def investigate(
        self,
        ticket: Ticket,
        executor: HostExecutor,
        *,
        image: str = "",
        replayer: SandboxReplayer | None = None,
    ) -> Ticket:
        """Diagnose the host with read-only commands and prepare a fix for approval."""
        ticket.host, ticket.os_family = executor.name, executor.os_family
        ticket.proposal, ticket.sandbox, ticket.clean_passes = None, {}, 0
        ticket.show(format_end_user(UserState.WORKING))
        self._move(ticket, "investigating", "Investigation started")
        name = ticket.playbook or match_playbook(
            self.config.playbooks, ticket.complaint, ticket.symptom, executor.os_family
        )
        playbook = self.config.playbooks.get(name)
        ticket.playbook = name if playbook else ""
        params = {**(playbook.params if playbook else {}), **ticket.params}
        news = self._news.facts_for(ticket.host, ticket.complaint) if self._news else TicketFacts()
        for fact in news.for_admin:
            self._note(ticket, fact)
        self._note(ticket, f"Playbook: {name}" if playbook else "No playbook matches, so general checks are used")
        try:
            commands = [fill(c, params) for c in playbook.diagnostics] if playbook else []
            health = self._health_checks(playbook, params)
        except ValueError as exc:
            return self._escalate(ticket, f"Cannot start: {exc}")
        commands = commands or GENERIC_DIAGNOSTICS.get(executor.os_family, [])

        results = self._diagnose_host(ticket, executor, commands)
        if results and all(r.exit_code == 255 for r in results):
            return self._escalate(ticket, f"The host cannot be reached: {results[0].stderr[:200]}")
        for number, check in enumerate(health, 1):
            result = executor.run(check.command, timeout=60)
            state = "healthy" if output_matches(result, check) else "UNHEALTHY"
            self._note(ticket, f"Health check {number} is {state}")
            results.append(CommandResult(f"{check.command}  # health check: {state}", result.exit_code, result.output))

        evidence = "\n\n".join(f"$ {r.command}\n(exit {r.exit_code})\n{r.output[-4000:]}" for r in results)
        fault = self._fault(ticket, playbook, params, evidence)
        card = self.tracker.record(fault, summary=ticket.complaint)
        ticket.issue_id = card.id

        # Memory comes first. An exact match needs no model at all.
        recall = self.tracker.recall(fault)
        if recall and recall.kind == "exact" and recall.card.fix.kind == "command":
            known = recall.card
            ticket.rca = TechnicalRCA(known.summary, known.root_cause, diagnostics=[known.verification]).to_dict()
            ticket.confidence = 1.0
            vetted = playbook.remediations.get(known.fix.remediation_id) if playbook else None
            ticket.proposal = Proposal(
                known.fix.description,
                known.fix.command,
                "memory",
                known.fix.remediation_id,
                # The playbook may have changed since. Only the exact vetted command is safe for the person to approve.
                bool(vetted and vetted.end_user_approvable and known.fix.command == _filled(vetted.command, params)),
            )
            self._note(ticket, f"Known issue {known.id}: offering the proven fix, no AI needed")
            return self._offer(ticket, playbook, "", replayer)

        case_card = recall.card.for_prompt() if recall else ""
        if recall:
            self._note(ticket, f"Similar past issue: {recall.card.id} (match {recall.score:.0%})")
        diagnosis = self._analyze(ticket, executor, playbook, evidence, case_card, image, news.for_ai)
        ticket.rca = diagnosis.technical_rca.to_dict()
        ticket.confidence = diagnosis.confidence
        self.tracker.set_status(card.id, "open", root_cause=diagnosis.technical_rca.root_cause)
        self._note(ticket, f"Root cause: {diagnosis.technical_rca.root_cause}")

        if diagnosis.fix_kind == "physical":
            ticket.show(
                format_end_user(
                    UserState.PHYSICAL_ACTION,
                    ai_message=diagnosis.end_user_message,
                    steps=diagnosis.user_steps,
                )
            )
            return self._move(ticket, "physical_action", "Waiting for the person to do a physical step")
        try:
            ticket.proposal = self._proposal(diagnosis, playbook, params)
        except ValueError as exc:
            return self._escalate(ticket, f"The suggested fix cannot be used: {exc}")
        if ticket.proposal is None:
            return self._escalate(ticket, "No safe fix was found")
        return self._offer(ticket, playbook, diagnosis.end_user_message, replayer)

    def _diagnose_host(self, ticket: Ticket, executor: HostExecutor, commands: Sequence[str]) -> list[CommandResult]:
        results = []
        for command in commands:
            result = executor.run(command, timeout=60)
            results.append(result)
            ticket.diagnostics.append(
                {
                    "command": command,
                    "exit_code": result.exit_code,
                    "output": redact_secrets(result.output[-8000:]),
                }
            )
            self.audit.write("diagnostic", ticket=ticket.id, host=executor.name, command=command, exit=result.exit_code)
        self._note(ticket, f"Ran {len(results)} read-only check(s) on {executor.name}")
        return results

    def _fault(self, ticket: Ticket, playbook: Playbook | None, params: dict[str, str], evidence: str) -> Fault:
        """Build a fault whose signature depends on the cause, not on ever-changing diagnostic output."""
        lines = [f"playbook error: {ticket.playbook or 'general'}"]
        if playbook:
            lines += [f"param error: {key}={params[key]}" for key in sorted(params)]
            lines += [f"rule error: {r.match}" for r in playbook.rules if re.search(r.match, evidence, re.I | re.M)]
        else:
            lines += [f"complaint error: {ticket.symptom} {ticket.note.lower()}"]
            lines += [line for line in evidence.splitlines() if _ERROR_LINE.search(line)][:20]
        title = playbook.title if playbook else (SYMPTOMS.get(ticket.symptom) or ticket.complaint or "Support request")
        # The signature uses only the stable lines above. The evidence is stored with the ticket.
        return Fault("support", title.splitlines()[0], "\n".join(lines), target=ticket.host)

    def _analyze(
        self,
        ticket: Ticket,
        executor: HostExecutor,
        playbook: Playbook | None,
        evidence: str,
        case_card: str,
        image: str,
        news: Sequence[str] = (),
    ) -> Diagnosis:
        fallback = self._rule_based(playbook, evidence)
        if self._analyzer is None:
            self._note(ticket, "No local AI model is available, so playbook rules are used")
            return fallback
        facts = f"Name: {executor.name}\nSystem: {ticket.context.get('os', executor.os_family)}"
        if metrics := ticket.context.get("metrics"):
            facts += f"\nMetrics: {metrics}"
        if errors := ticket.context.get("recent_errors"):
            evidence += f"\n\nRecent errors on the person's device:\n{str(errors)[:3000]}"
        hint = _playbook_hint(playbook, fallback)
        advisories = [*news, *self._advisories(ticket)]
        try:
            diagnosis = self._analyzer.analyze_support(
                ticket.complaint,
                facts,
                evidence,
                hint,
                case_card=case_card,
                advisories=advisories,
                image=image,
            )
            extra = [c for c in diagnosis.extra_diagnostics if self._is_read_only(c, executor.os_family)]
            if extra and diagnosis.fix_kind == "none":
                more = self._diagnose_host(ticket, executor, extra)
                evidence += "\n\n" + "\n\n".join(
                    f"$ {r.command}\n(exit {r.exit_code})\n{r.output[-3000:]}" for r in more
                )
                diagnosis = self._analyzer.analyze_support(
                    ticket.complaint, facts, evidence, hint, case_card=case_card, advisories=advisories
                )
        except LLMError as exc:
            self._note(ticket, f"The local AI model could not help ({exc}), so playbook rules are used")
            return fallback
        return diagnosis

    def _is_read_only(self, command: str, os_family: str) -> bool:
        return classify(command, os_family, self.config.guardrails.extra_denylist).risk is Risk.READ_ONLY

    def _advisories(self, ticket: Ticket) -> list[str]:
        if self._intel is None or not self._intel.enabled:
            return []
        notes: list[str] = []
        try:
            notes += [a.line() for a in self._intel.os_releases(ticket.os_family)]
        except (UnsafeQuery, httpx.HTTPError, KeyError):
            self._note(ticket, "Online release notes were not available")
        if ticket.symptom == "device" and ticket.target:
            try:
                notes += [a.line() for a in self._intel.product_advisories(ticket.target)]
            except (UnsafeQuery, httpx.HTTPError, KeyError):
                self._note(ticket, "The device name was not looked up online")
        return notes

    @staticmethod
    def _rule_based(playbook: Playbook | None, evidence: str) -> Diagnosis:
        for rule in playbook.rules if playbook else []:
            if match := re.search(rule.match, evidence, re.IGNORECASE | re.MULTILINE):
                rca = TechnicalRCA(rule.root_cause, rule.root_cause, diagnostics=[f"Matched: {match.group(0).strip()}"])
                kind: Literal["command", "none"] = "command" if rule.remediation else "none"
                return Diagnosis(rca, "", confidence=0.6, fix_kind=kind, remediation_id=rule.remediation)
        cause = "The checks did not show a known cause."
        return Diagnosis(TechnicalRCA(cause, cause), "")

    def _proposal(self, diagnosis: Diagnosis, playbook: Playbook | None, params: dict[str, str]) -> Proposal | None:
        remediation: Remediation | None = None
        if playbook and diagnosis.remediation_id:
            remediation = playbook.remediations.get(diagnosis.remediation_id)
        if remediation:
            return Proposal(
                remediation.description,
                fill(remediation.command, params),
                "playbook",
                diagnosis.remediation_id,
                remediation.end_user_approvable,
            )
        if diagnosis.fix_kind == "command" and diagnosis.custom_command:
            # Written by the model, so only an administrator may approve it.
            return Proposal("Run a command suggested by the AI", diagnosis.custom_command, "ai")
        return None

    def _offer(
        self, ticket: Ticket, playbook: Playbook | None, ai_message: str, replayer: SandboxReplayer | None
    ) -> Ticket:
        proposal = ticket.proposal
        assert proposal is not None
        verdict = classify(proposal.command, ticket.os_family, self.config.guardrails.extra_denylist)
        if verdict.risk is Risk.BLOCKED:
            ticket.proposal = None
            self.audit.write("blocked_proposal", ticket=ticket.id, command=proposal.command, reason=verdict.reason)
            return self._escalate(ticket, f"The suggested fix is blocked: it {verdict.reason}")
        if self.config.capabilities.sandbox_replay:
            result = self._replay(playbook, proposal, replayer)
            ticket.sandbox = result.to_dict()
            self._note(ticket, f"Sandbox: {result.status}. {result.detail[:200]}")
            if result.status == "failed":
                ticket.proposal = None
                return self._escalate(ticket, "The fix did not work in the sandbox, so it was not offered")
        if proposal.end_user_approvable:
            ticket.show(format_end_user(UserState.NEEDS_APPROVAL, ai_message=ai_message))
        else:
            ticket.show(format_end_user(UserState.WAITING_FOR_IT))
        return self._move(ticket, "awaiting_approval", f"Fix ready for approval: {proposal.description}")

    def _replay(self, playbook: Playbook | None, proposal: Proposal, replayer: SandboxReplayer | None) -> SandboxResult:
        remediation = playbook.remediations.get(proposal.remediation_id) if playbook else None
        if remediation is None or not remediation.container:
            return SandboxResult(
                "unavailable", "none", detail="This fix acts on the host itself, which cannot be cloned"
            )
        if replayer is None:
            return SandboxResult("unavailable", "none", detail="The host has no way to run a sandbox")
        return replayer(remediation.container, proposal.command, remediation.container_checks)

    # -- step 2: remediate ---------------------------------------------------------

    def remediate(self, ticket: Ticket, executor: HostExecutor, approved_by: str) -> Ticket:
        """Apply the approved fix, then require three consecutive clean health checks."""
        proposal = ticket.proposal
        if ticket.status != "awaiting_approval" or proposal is None:
            raise ValueError("This ticket has no fix waiting for approval")
        if not approved_by:
            raise ValueError("A fix needs an approver")
        ticket.approved_by = approved_by
        ticket.show(format_end_user(UserState.FIXING))
        self._move(ticket, "fixing", f"Approved by {approved_by}")
        playbook = self.config.playbooks.get(ticket.playbook)
        remediation = playbook.remediations.get(proposal.remediation_id) if playbook else None
        command = proposal.command
        if remediation and remediation.container:
            command = container_command(remediation.container, command, executor.os_family)
        result = executor.run(command, timeout=300, approved_by=approved_by)
        self.audit.write(
            "remediation",
            ticket=ticket.id,
            host=executor.name,
            command=command,
            by=approved_by,
            exit=result.exit_code,
        )
        if not result.ok:
            self._forget(ticket)
            return self._escalate(ticket, f"The fix failed: {result.output[-400:] or f'exit code {result.exit_code}'}")
        self._note(ticket, "The fix was applied")

        params = {**(playbook.params if playbook else {}), **ticket.params}
        checks = self._health_checks(playbook, params)
        if not checks:
            return self._escalate(
                ticket, "The fix ran, but no health check exists to prove it, so a person must confirm"
            )
        self._move(ticket, "verifying", "Checking that the fix holds")
        if not self._verify(ticket, executor, checks):
            self._forget(ticket)
            return self._escalate(ticket, "The fix ran, but the health checks did not stay clean")
        self.tracker.resolve(
            ticket.issue_id,
            summary=ticket.rca.get("summary", ""),
            root_cause=ticket.rca.get("root_cause", ""),
            fix=Fix("command", proposal.description, proposal.command, ticket.os_family, proposal.remediation_id),
            verification="; ".join(check.command for check in checks),
        )
        ticket.show(format_end_user(UserState.FIXED, app_name=ticket.target))
        return self._move(ticket, "resolved", f"Resolved after {ticket.clean_passes} clean checks in a row")

    def _verify(self, ticket: Ticket, executor: HostExecutor, checks: Sequence[HealthCheck]) -> bool:
        """Apply the 3-pass rule: any failure sets the count back to zero."""
        required = self.config.stability.required_clean_passes
        ticket.clean_passes = 0
        for round_number in range(1, max(MAX_VERIFY_ROUNDS, required * 3) + 1):
            if round_number > 1:
                self._sleep(self.config.stability.pass_interval_seconds)
            failed = next((c for c in checks if not output_matches(executor.run(c.command, timeout=60), c)), None)
            if failed is None:
                ticket.clean_passes += 1
                self._note(ticket, f"Clean check {ticket.clean_passes} of {required}")
                if ticket.clean_passes >= required:
                    return True
            else:
                ticket.clean_passes = 0
                self._note(ticket, f"Not healthy yet, so the count is back to 0: {failed.command}")
        return False

    def recheck(self, ticket: Ticket, executor: HostExecutor) -> Ticket:
        """Look again after a person did a physical step."""
        if ticket.status != "physical_action":
            raise ValueError("This ticket is not waiting for a physical step")
        ticket.rechecks += 1
        ticket.show(format_end_user(UserState.WORKING))
        playbook = self.config.playbooks.get(ticket.playbook)
        checks = self._health_checks(playbook, {**(playbook.params if playbook else {}), **ticket.params})
        if checks:
            self._move(ticket, "verifying", "Checking again after the physical step")
            if self._verify(ticket, executor, checks):
                self.tracker.set_status(ticket.issue_id, "resolved")
                ticket.show(format_end_user(UserState.FIXED, app_name=ticket.target))
                return self._move(ticket, "resolved", f"Resolved after {ticket.clean_passes} clean checks in a row")
        if ticket.rechecks >= 2:
            return self._escalate(ticket, "The physical steps did not help")
        return self.investigate(ticket, executor)

    def reject(self, ticket: Ticket, by: str) -> Ticket:
        """Turn down the proposed fix and hand the ticket to a person."""
        if ticket.status != "awaiting_approval":
            raise ValueError("This ticket has no fix waiting for approval")
        ticket.proposal = None
        self.audit.write("rejected", ticket=ticket.id, by=by)
        return self._escalate(ticket, f"The fix was turned down by {by}")

    def handle(
        self,
        ticket: Ticket,
        executor: HostExecutor,
        approver: Approver,
        *,
        image: str = "",
        replayer: SandboxReplayer | None = None,
    ) -> Ticket:
        """Run the whole flow for a caller that can wait for the answer, such as the CLI."""
        self.investigate(ticket, executor, image=image, replayer=replayer)
        if ticket.status != "awaiting_approval" or ticket.proposal is None:
            return ticket
        warning = ""
        if ticket.proposal.origin == "ai":
            warning = "This command was written by the AI and is not part of a vetted playbook."
        elif ticket.sandbox.get("status") == "unavailable":
            warning = f"Not tested in a sandbox: {ticket.sandbox.get('detail')}"
        decision = approver(
            ApprovalRequest(ticket.proposal.description, ticket.proposal.command, executor.name, warning)
        )
        if not decision.approved:
            return self.reject(ticket, decision.by or "operator")
        return self.remediate(ticket, executor, decision.by)

    # -- helpers -------------------------------------------------------------------

    def _health_checks(self, playbook: Playbook | None, params: dict[str, str]) -> list[HealthCheck]:
        if playbook is None:
            return []
        return [HealthCheck(fill(c.command, params), c.expect, c.reject) for c in playbook.health_checks]

    def _forget(self, ticket: Ticket) -> None:
        """A remembered fix that failed must not be offered again."""
        if ticket.issue_id:
            self.tracker.set_status(ticket.issue_id, "needs_human")

    def _note(self, ticket: Ticket, text: str) -> None:
        ticket.log(text)
        self._on_update(ticket)

    def _move(self, ticket: Ticket, status: TicketStatus, text: str) -> Ticket:
        ticket.status = status
        self._note(ticket, text)
        return ticket

    def _escalate(self, ticket: Ticket, reason: str) -> Ticket:
        ticket.show(format_end_user(UserState.ESCALATED))
        if ticket.issue_id and self.tracker.get(ticket.issue_id).status == "open":
            self.tracker.set_status(ticket.issue_id, "needs_human")
        return self._move(ticket, "needs_human", reason)


def _playbook_hint(playbook: Playbook | None, fallback: Diagnosis) -> str:
    if playbook is None:
        return "No playbook matches this request. There are no vetted remediations."
    lines = [f"Title: {playbook.title}", "Vetted remediations:"]
    lines += [f"- {key}: {item.description}" for key, item in playbook.remediations.items()] or ["- none"]
    if fallback.confidence:
        rule = f"Rule match: {fallback.technical_rca.root_cause}"
        lines.append(rule + (f" Suggested remediation: {fallback.remediation_id}" if fallback.remediation_id else ""))
    return "\n".join(lines)


def local_replayer(config: Config) -> SandboxReplayer:
    """Replay containers with the Docker daemon on this machine."""

    def replay(container: str, fix: str, checks: Sequence[HealthCheck]) -> SandboxResult:
        return EphemeralSandbox(config.sandbox).replay_container(container, fix, checks)

    return replay
