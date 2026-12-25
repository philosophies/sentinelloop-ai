"""Command line entry point: run, hub, agent, issues, init-config, and doctor."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shlex
import sys
from collections.abc import Sequence
from pathlib import Path

from sentinelloop import __version__
from sentinelloop.adapters.cli_adapter import LocalExecutor, is_crash, run_process
from sentinelloop.adapters.remote_adapter import HubExecutor, RemoteError, direct_executor
from sentinelloop.ai_analyzer import Analyzer, LocalLLM
from sentinelloop.config import CheckSpec, Config, ConfigError, default_config_text, load_config
from sentinelloop.guardrails import Approver, ConsoleApprover, auto_approve, deny_all
from sentinelloop.intel_lookup import IntelLookup
from sentinelloop.issue_tracker import IssueTracker
from sentinelloop.models import HostExecutor
from sentinelloop.orchestrator import Orchestrator, RunError
from sentinelloop.sandbox import docker_available
from sentinelloop.support_engine import SupportEngine, Ticket, local_replayer
from sentinelloop.triage import (
    MODES,
    IntakeReport,
    advanced_intake,
    clean_note,
    collect_context,
    concierge_intake,
    select_mode,
)
from sentinelloop.ux_formatter import UserState

EXIT_OK, EXIT_UNRESOLVED, EXIT_USAGE = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelloop", description="Local-first autonomous QA and Tier-3 IT support."
    )
    parser.add_argument("--version", action="version", version=f"sentinelloop {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    run = commands.add_parser("run", help="get help, search for bugs, or work on a support request")
    run.add_argument("--mode", choices=list(MODES), help="skip the mode question")
    run.add_argument("--config", help="configuration file (default: ./sentinelloop.yaml)")
    run.add_argument("--path", default=".", help="project folder for bug search (default: current folder)")
    run.add_argument("--advanced", action="store_true", help="intake: answer seven technical questions")
    run.add_argument("--check", action="append", default=[], metavar="CMD", help="a command that must succeed")
    run.add_argument("--complaint", help="support: what the person reported")
    run.add_argument("--host", help="support: agent ID or a name from remote_hosts (default: this computer)")
    run.add_argument("--hub-url", help="support: reach --host through this Hub (needs SENTINELLOOP_ADMIN_TOKEN)")
    run.add_argument("--playbook", default="", help="support: use this playbook instead of matching one")
    run.add_argument("--param", action="append", default=[], metavar="NAME=VALUE", help="support: playbook value")
    run.add_argument("--technical", action="store_true", help="show technical details (for IT)")
    run.add_argument("--no-ai", action="store_true", help="use only playbook rules and past fixes")
    run.add_argument(
        "--auto-remediate", action="store_true", help="apply fixes without asking (the denylist still applies)"
    )

    hub = commands.add_parser("hub", help="start the central Hub")
    hub.add_argument("--config")
    hub.add_argument("--host", help="address to listen on (default: 127.0.0.1)")
    hub.add_argument("--port", type=int)
    hub.add_argument("--tls-cert")
    hub.add_argument("--tls-key")
    hub.add_argument("--public-url", help="address people use to reach the Hub")
    hub.add_argument("--show-tokens", action="store_true", help="print the admin and agent tokens, then exit")

    agent = commands.add_parser("agent", help="connect this computer to a Hub")
    agent.add_argument("--config")
    agent.add_argument("--hub-url")
    agent.add_argument("--token", default="", help="visible to other local users; prefer --token-file")
    agent.add_argument("--token-file", default="")
    agent.add_argument("--id", default="", help="name shown on the Hub (default: this computer's name)")
    agent.add_argument("--state-dir", default="", help="where to keep the agent's identity and audit log")
    agent.add_argument("--ca-file", default="", help="certificate authority for a private Hub certificate")
    agent.add_argument("--read-only", action="store_true", help="refuse every state-changing command")
    agent.add_argument("--allow-http", action="store_true", help="allow an unencrypted Hub address")

    issues = commands.add_parser("issues", help="browse remembered issues and proven fixes")
    issues.add_argument("--config")
    issue_commands = issues.add_subparsers(dest="issues_command", required=True, metavar="ACTION")
    listing = issue_commands.add_parser("list", help="list issues")
    listing.add_argument("--status", choices=["open", "resolved", "needs_human"])
    listing.add_argument("--json", action="store_true")
    show = issue_commands.add_parser("show", help="show one issue")
    show.add_argument("id")
    show.add_argument("--logs", action="store_true", help="include the latest log")
    export = issue_commands.add_parser("export", help="write all issues to a .json or .zip file")
    export.add_argument("output")
    export.add_argument("--include-logs", action="store_true", help=".zip only")

    init = commands.add_parser("init-config", help="create sentinelloop.yaml")
    init.add_argument("--output", default="sentinelloop.yaml")
    init.add_argument("--force", action="store_true", help="replace an existing file")

    doctor = commands.add_parser("doctor", help="check the local AI model, Docker, and settings")
    doctor.add_argument("--config")

    no_crash = commands.add_parser("no-crash", help="succeed unless a command crashes (used by saved health checks)")
    no_crash.add_argument("target", help="the command, as a JSON string")
    return parser


# ---------------------------------------------------------------------------
# Shared set-up
# ---------------------------------------------------------------------------


def make_tracker(config: Config, state_dir: Path, llm: LocalLLM) -> IssueTracker:
    return IssueTracker(
        state_dir,
        semantic=config.capabilities.semantic_recall,
        embedder=llm.embed,
        min_similarity=config.embeddings.min_similarity,
        min_similarity_tfidf=config.embeddings.min_similarity_tfidf,
    )


def make_analyzer(config: Config, llm: LocalLLM, *, disabled: bool = False) -> Analyzer | None:
    """Return an analyzer if the local model is ready. Otherwise say why not."""
    if disabled:
        return None
    if problem := llm.problem():
        print(f"Local AI is off: {problem}\nPlaybook rules and past fixes still work.", file=sys.stderr)
        return None
    return Analyzer(config, llm)


def choose_approver(auto_remediate: bool) -> Approver:
    if auto_remediate:
        return auto_approve
    if sys.stdin.isatty():
        return ConsoleApprover(os.environ.get("USERNAME") or os.environ.get("USER") or "local operator")
    print("No terminal is attached, so changes will be proposed but not applied.", file=sys.stderr)
    return deny_all


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    mode = args.mode or select_mode()
    if mode == "general":
        return _run_project(args, config, context="", checks=args.check, targeted=False)
    if mode == "intake":
        report = advanced_intake() if args.advanced else concierge_intake()
        checks = args.check or ([report.repro_command] if report.repro_command else [])
        if checks:
            return _run_project(args, config, context=report.complaint(), checks=checks, targeted=True)
        return _run_support(args, config, report)
    complaint = args.complaint or input("What did the person report? ")
    note = clean_note(complaint)
    if not note:
        print("A support request needs a description. Use --complaint.", file=sys.stderr)
        return EXIT_USAGE
    context = {} if args.host else collect_context()
    return _run_support(args, config, IntakeReport(note=note, context=context))


def _run_project(
    args: argparse.Namespace, config: Config, *, context: str, checks: Sequence[str], targeted: bool
) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"There is no folder at {root}", file=sys.stderr)
        return EXIT_USAGE
    llm = LocalLLM(config)
    tracker = make_tracker(config, root / config.state_dir, llm)
    orchestrator = Orchestrator(
        root,
        config,
        tracker,
        approver=choose_approver(args.auto_remediate),
        analyzer=make_analyzer(config, llm, disabled=args.no_ai),
        intel=IntelLookup(config.online_intel),
        report=print,
        context=context,
        extra_checks=[CheckSpec(f"check {n}", command) for n, command in enumerate(checks, 1)],
        only_extra_checks=targeted,
    )
    summary = orchestrator.run()
    if summary.branch:
        print(f"Changes are on the branch {summary.branch}. Review and merge them when you are ready.")
    if summary.resolved:
        print(f"Resolved: {', '.join(summary.resolved)}")
    return EXIT_OK if summary.success else EXIT_UNRESOLVED


def _pick_executor(args: argparse.Namespace, config: Config) -> HostExecutor:
    denylist = config.guardrails.extra_denylist
    if not args.host:
        return LocalExecutor(extra_denylist=denylist)
    if args.hub_url:
        token = os.environ.get("SENTINELLOOP_ADMIN_TOKEN", "")
        if not token:
            raise RemoteError("Set SENTINELLOOP_ADMIN_TOKEN to use --hub-url")
        return HubExecutor(args.hub_url, token, args.host, extra_denylist=denylist)
    if args.host in config.remote_hosts:
        return direct_executor(args.host, config.remote_hosts[args.host], denylist)
    raise RemoteError(f"{args.host} is not in remote_hosts. Add it there, or pass --hub-url.")


def _parse_params(items: Sequence[str]) -> dict[str, str]:
    params = {}
    for item in items:
        name, separator, value = item.partition("=")
        if not separator or not name:
            raise ConfigError(f"--param needs NAME=VALUE, not {item!r}")
        params[name] = value
    return params


def _run_support(args: argparse.Namespace, config: Config, report: IntakeReport) -> int:
    if args.playbook and args.playbook not in config.playbooks:
        raise ConfigError(f"No playbook is named {args.playbook!r}")
    executor = _pick_executor(args, config)
    llm = LocalLLM(config)
    tracker = make_tracker(config, Path(config.state_dir).resolve(), llm)
    technical = args.technical or args.advanced or args.mode == "support"
    shown = 0

    def progress(ticket: Ticket) -> None:
        nonlocal shown
        if technical:
            for event in ticket.events[shown:]:
                print(f"  {event['text']}")
            shown = len(ticket.events)

    engine = SupportEngine(
        config,
        tracker,
        analyzer=make_analyzer(config, llm, disabled=args.no_ai),
        intel=IntelLookup(config.online_intel),
        on_update=progress,
    )
    ticket = Ticket(
        symptom=report.symptom,
        note=report.note,
        complaint=report.complaint(),
        target=report.target,
        playbook=args.playbook,
        params=_parse_params(args.param),
        context=report.context,
    )
    replayer = local_replayer(config) if not args.host else None
    engine.handle(ticket, executor, choose_approver(args.auto_remediate), replayer=replayer)
    if technical and ticket.rca:
        print(f"\n{ticket.issue_id} root cause: {ticket.rca.get('root_cause')}")
        for number, why in enumerate(ticket.rca.get("five_whys", []), 1):
            print(f"  {number}. {why}")
    message = ticket.view["message"]
    if ticket.view["state"] == UserState.ESCALATED.value:
        # Without a Hub nobody is notified, so the Hub's wording would be untrue here.
        saved = f" We saved the details as {ticket.issue_id}, so you can show them." if ticket.issue_id else ""
        message = f"This one needs a person to look at it. Please ask someone who knows computers.{saved}"
    print(f"\n{message}")
    for number, step in enumerate(ticket.view["steps"], 1):
        print(f"  {number}. {step}")
    return EXIT_OK if ticket.status == "resolved" else EXIT_UNRESOLVED


# ---------------------------------------------------------------------------
# hub and agent
# ---------------------------------------------------------------------------


def cmd_hub(args: argparse.Namespace) -> int:
    try:
        from sentinelloop.hub.server import Hub, HubSecrets, serve
    except ImportError as exc:
        print(f"The Hub needs extra packages ({exc.name}): pip install 'sentinelloop[hub]'", file=sys.stderr)
        return EXIT_USAGE
    config = load_config(args.config)
    for name in ("host", "port", "tls_cert", "tls_key", "public_url"):
        if (value := getattr(args, name)) is not None:
            setattr(config.hub, name, value)
    state_dir = Path(config.state_dir).resolve()
    secrets = HubSecrets.load(state_dir, dict(os.environ))
    if args.show_tokens:
        print(f"Admin token (dashboard): {secrets.admin_token}\nAgent token (enrolment): {secrets.agent_token}")
        return EXIT_OK
    if bool(config.hub.tls_cert) != bool(config.hub.tls_key):
        raise ConfigError("Set both hub.tls_cert and hub.tls_key, or neither")
    scheme = "https" if config.hub.tls_cert else "http"
    if scheme == "http" and config.hub.host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "Warning: the Hub is reachable from the network without encryption. "
            "Add --tls-cert and --tls-key, or put it behind an HTTPS proxy.",
            file=sys.stderr,
        )
    llm = LocalLLM(config)
    hub = Hub(
        config,
        state_dir,
        secrets,
        make_tracker(config, state_dir, llm),
        # Always attached: the model server may start after the Hub.
        analyzer=Analyzer(config, llm),
        intel=IntelLookup(config.online_intel),
    )
    if problem := llm.problem():
        print(f"Local AI is off for now: {problem}\nPlaybook rules and past fixes still work.", file=sys.stderr)
    print(
        f"SentinelLoop Hub ({config.tier}) on {scheme}://{config.hub.host}:{config.hub.port}\n"
        "Run `sentinelloop hub --show-tokens` to see the tokens."
    )
    serve(hub)
    return EXIT_OK


def cmd_agent(args: argparse.Namespace) -> int:
    from sentinelloop.agent.daemon import AgentDaemon, AgentError, read_token

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = load_config(args.config)
    hub_url = args.hub_url or config.agent.hub_url or os.environ.get("SENTINELLOOP_HUB_URL", "")
    if not hub_url:
        print("The agent needs a Hub address. Use --hub-url.", file=sys.stderr)
        return EXIT_USAGE
    state_dir = Path(args.state_dir or config.state_dir).resolve()
    try:
        daemon = AgentDaemon(
            config,
            state_dir,
            read_token(args.token, args.token_file),
            hub_url=hub_url,
            agent_id=args.id,
            allow_http=args.allow_http,
            ca_file=args.ca_file,
            read_only=args.read_only,
        )
    except AgentError as exc:
        print(exc, file=sys.stderr)
        return EXIT_USAGE
    asyncio.run(daemon.run_forever())
    return EXIT_OK


# ---------------------------------------------------------------------------
# issues, init-config, doctor, no-crash
# ---------------------------------------------------------------------------


def cmd_issues(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    state_dir = Path(config.state_dir)
    if not (state_dir / "issues").is_dir():
        print("No issues have been recorded here yet.")
        return EXIT_OK
    tracker = IssueTracker(state_dir)
    if args.issues_command == "list":
        cards = [card for card in tracker.cards() if not args.status or card.status == args.status]
        if args.json:
            print(json.dumps([card.to_dict() for card in cards], indent=2))
            return EXIT_OK
        for card in cards:
            print(f"{card.id}  {card.status.replace('_', ' '):<12} seen {card.occurrences:>3}x  {card.title}")
        if not cards:
            print("No matching issues.")
        return EXIT_OK
    if args.issues_command == "show":
        try:
            card = tracker.get(args.id)
        except KeyError as exc:
            print(exc.args[0], file=sys.stderr)
            return EXIT_UNRESOLVED
        print(json.dumps(card.to_dict(), indent=2, ensure_ascii=False))
        if args.logs and (logs := tracker.logs(card.id)):
            print(f"\n{logs[-1].read_text(encoding='utf-8')}")
        return EXIT_OK
    output = Path(args.output)
    if output.suffix.lower() not in {".json", ".zip"}:
        print("Export to a .json or .zip file.", file=sys.stderr)
        return EXIT_USAGE
    tracker.export(output, include_logs=args.include_logs)
    print(f"Exported {len(tracker.cards())} issue(s) to {output}")
    return EXIT_OK


def cmd_init_config(args: argparse.Namespace) -> int:
    path = Path(args.output)
    if path.exists() and not args.force:
        print(f"{path} already exists. Use --force to replace it.", file=sys.stderr)
        return EXIT_USAGE
    path.write_text(default_config_text(), encoding="utf-8")
    print(f"Created {path}")
    return EXIT_OK


def cmd_doctor(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    problem = LocalLLM(config).problem()
    print(f"Configuration   ok ({config.tier})")
    print(f"Local AI        {problem or f'ok ({config.llm.provider}, {config.llm.model})'}")
    print(f"Docker sandbox  {'ok' if docker_available() else 'not available (the workspace sandbox still works)'}")
    print(f"Online lookups  {'on' if config.online_intel.enabled else 'off'}")
    return EXIT_UNRESOLVED if problem else EXIT_OK


def cmd_no_crash(args: argparse.Namespace) -> int:
    result = run_process(shlex.split(json.loads(args.target)), timeout=60)
    if result.exit_code == 127 or is_crash(result):
        print(result.output)
        return EXIT_UNRESOLVED
    return EXIT_OK


COMMANDS = {
    "run": cmd_run,
    "hub": cmd_hub,
    "agent": cmd_agent,
    "issues": cmd_issues,
    "init-config": cmd_init_config,
    "doctor": cmd_doctor,
    "no-crash": cmd_no_crash,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line interface and return an exit code."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (ConfigError, RemoteError, RunError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.", file=sys.stderr)
        return 130
