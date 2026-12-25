from __future__ import annotations

import json
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from sentinelloop.issue_tracker import Fix, IssueTracker, fingerprint, normalize_log
from sentinelloop.models import Fault

LINUX_LOG = """2026-01-02T03:04:05.123Z worker[4121]: ERROR pid=4121 object at 0x7f3a2c1b9d10
Traceback (most recent call last):
  File "/home/alice/app/worker.py", line 42, in run
    connect("10.0.0.5:5432")
ConnectionError: Connection refused"""
WINDOWS_LOG = """2026-05-06 07:08:09,999 worker[99]: ERROR pid=99 object at 0x55d0c0ffee00
Traceback (most recent call last):
  File "D:\\srv\\app\\worker.py", line 57, in run
    connect("192.168.7.9:5432")
ConnectionError: Connection refused"""


def fault(log: str = LINUX_LOG, title: str = "Worker crashed", code: int | None = 1) -> Fault:
    return Fault("cli", title, log, target="worker", exit_code=code)


def solve(tracker: IssueTracker, issue_id: str, cause: str = "The database was down") -> None:
    fix = Fix("command", "Restart the database", "systemctl restart db", "linux")
    tracker.resolve(issue_id, summary="Worker cannot reach the database", root_cause=cause, fix=fix, verification="3x")


def test_signature_ignores_time_process_address_path_and_line() -> None:
    assert fingerprint(LINUX_LOG, 1) == fingerprint(WINDOWS_LOG, 1)


def test_signature_depends_on_the_error_and_exit_code() -> None:
    assert fingerprint(LINUX_LOG, 1) != fingerprint(LINUX_LOG, 2)
    assert fingerprint(LINUX_LOG, 1) != fingerprint(LINUX_LOG.replace("refused", "reset"), 1)


def test_windows_error_codes_survive_normalization() -> None:
    assert "0x80070005" in normalize_log("failed with 0x80070005")
    assert "0xC0000005" in normalize_log("exception 0xC0000005 at 0x00007ff612345678")
    assert "7ff6" not in normalize_log("exception 0xC0000005 at 0x00007ff612345678")
    assert fingerprint("error 0x80070005") != fingerprint("error 0x80070002")


def test_ids_are_sequential_and_repeats_are_counted(tracker: IssueTracker) -> None:
    first = tracker.record(fault())
    again = tracker.record(fault(WINDOWS_LOG))
    other = tracker.record(fault("KeyError: 'x'"))
    assert (first.id, again.id, other.id) == ("SL-0001", "SL-0001", "SL-0002")
    assert again.occurrences == 2
    assert len(tracker.logs("SL-0001")) == 2


def test_parallel_recording_never_reuses_an_id(tracker: IssueTracker) -> None:
    logs = [f"ValueError: kind-{chr(97 + n)}" for n in range(20)]
    with ThreadPoolExecutor(8) as pool:
        ids = list(pool.map(lambda text: tracker.record(fault(text)).id, logs))
    assert len(set(ids)) == 20
    assert len(tracker.cards()) == 20


def test_exact_recall_only_offers_proven_fixes(tracker: IssueTracker) -> None:
    card = tracker.record(fault())
    assert tracker.recall(fault()) is None
    solve(tracker, card.id)
    recall = tracker.recall(fault(WINDOWS_LOG))
    assert recall is not None and recall.kind == "exact"
    assert recall.card.fix.command == "systemctl restart db"


def test_a_fix_that_stops_working_is_forgotten(tracker: IssueTracker) -> None:
    card = tracker.record(fault())
    solve(tracker, card.id)
    tracker.set_status(card.id, "needs_human")
    assert tracker.recall(fault()) is None
    assert tracker.get(card.id).fix.kind == "none"


def test_case_card_stays_small_whatever_goes_in(tracker: IssueTracker) -> None:
    card = tracker.record(fault(title="x" * 5000), summary="s " * 5000)
    huge = "word " * 5000
    tracker.resolve(
        card.id, summary=huge, root_cause=huge, fix=Fix("command", huge, "systemctl restart db"), verification=huge
    )
    assert len(tracker.get(card.id).for_prompt()) / 4 <= 350  # about four characters per token


def test_secrets_never_reach_the_disk(tracker: IssueTracker) -> None:
    tracker.record(fault("ERROR login failed password=hunter2 token: abc123def Authorization: Bearer abcdefgh12345678"))
    stored = "".join(p.read_text(encoding="utf-8") for p in tracker.state_dir.rglob("*") if p.is_file())
    assert "hunter2" not in stored and "abc123def" not in stored and "abcdefgh12345678" not in stored


def test_semantic_recall_finds_reworded_errors_with_tfidf(tmp_path: Path) -> None:
    tracker = IssueTracker(tmp_path / "s", semantic=True, embedder=lambda _text: None)
    card = tracker.record(fault("ERROR: database connection refused by postgres server", "Database connection refused"))
    solve(tracker, card.id, "The postgres database server was stopped")
    unrelated = tracker.record(fault("ERROR: printer out of paper tray two", "Printer has no paper"))
    solve(tracker, unrelated.id, "The paper tray was empty")
    match = tracker.recall(
        fault("FATAL: cannot connect to postgres database: connection failed", "Postgres is unreachable")
    )
    assert match is not None and match.kind == "semantic" and match.card.id == card.id
    assert tracker.recall(fault("SyntaxError: unexpected indent", "Import failed")) is None


def test_semantic_recall_uses_embeddings_when_available(tmp_path: Path) -> None:
    def embed(text: str) -> list[float]:
        return [1.0, 0.1] if "postgres" in text.lower() or "db" in text.lower() else [0.0, 1.0]

    tracker = IssueTracker(tmp_path / "s", semantic=True, embedder=embed)
    card = tracker.record(fault("ERROR postgres refused", "postgres down"))
    solve(tracker, card.id, "postgres stopped")
    match = tracker.recall(fault("FATAL db unreachable", "db gone"))
    assert match is not None and match.score > 0.99
    assert (tracker.issues_dir / card.id / "embedding.json").is_file()
    assert tracker.recall(fault("printer error", "printer")) is None


def test_standard_tier_has_no_semantic_recall(tracker: IssueTracker) -> None:
    card = tracker.record(fault("ERROR: database connection refused by postgres server"))
    solve(tracker, card.id)
    assert tracker.recall(fault("ERROR: database connection refused by the postgres server today")) is None


def test_ledger_and_exports(tracker: IssueTracker, tmp_path: Path) -> None:
    card = tracker.record(fault(title="A | B"))
    solve(tracker, card.id)
    ledger = (tracker.state_dir / "ISSUE_LEDGER.md").read_text(encoding="utf-8")
    assert "SL-0001" in ledger and "A \\| B" in ledger and "Restart the database" in ledger
    data = json.loads(tracker.export(tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data[0]["id"] == "SL-0001"
    with zipfile.ZipFile(tracker.export(tmp_path / "out.zip", include_logs=True)) as archive:
        assert "SL-0001/case_card.json" in archive.namelist()
        assert any(name.startswith("SL-0001/logs/") for name in archive.namelist())


def test_issue_ids_cannot_escape_the_folder(tracker: IssueTracker) -> None:
    with pytest.raises(KeyError):
        tracker.get("../../etc/passwd")


def test_a_damaged_card_does_not_hide_the_others(tracker: IssueTracker) -> None:
    tracker.record(fault())
    second = tracker.record(fault("KeyError: 'x'"))
    (tracker.issues_dir / "SL-0001" / "case_card.json").write_text("{broken", encoding="utf-8")
    assert [card.id for card in tracker.cards()] == [second.id]
    assert tracker.record(fault("OSError: new")).id == "SL-0003"
