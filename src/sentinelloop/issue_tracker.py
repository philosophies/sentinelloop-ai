"""Issue memory: error fingerprints, compact case cards, and a readable ledger.

Layout on disk::

    .sentinelloop/
      ISSUE_LEDGER.md
      issues/SL-0001/
        case_card.json      about 300 tokens; the only part an LLM ever re-reads
        fix.json            full patch text, when the fix is a code change
        embedding.json      optional vector for semantic recall
        logs/               redacted raw logs, one per recorded occurrence
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import threading
import zipfile
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from sentinelloop.models import Fault, atomic_write, ensure_state_dir, utc_now
from sentinelloop.privacy import redact_secrets

Embedder = Callable[[str], "list[float] | None"]
Status = Literal["open", "resolved", "needs_human"]

MAX_LOGS_PER_ISSUE = 20
_ISSUE_ID = re.compile(r"^SL-\d{4,}$")

_NORMALIZERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\x1b\[[0-9;?]*[A-Za-z]"), ""),
    (
        re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:\s?(?:Z|UTC|[+-]\d{2}:?\d{2}))?"),
        "<TIME>",
    ),
    (re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?"), "<TIME>"),
    (re.compile(r"\d{1,2}/\d{1,2}/\d{2,4},? \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?", re.IGNORECASE), "<TIME>"),
    (
        re.compile(
            r"\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\w*,? )?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2}"
            r"(?: \d{4})?,? \d{2}:\d{2}:\d{2}"
        ),
        "<TIME>",
    ),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b"), "<TIME>"),
    (re.compile(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"), "<ID>"),
    # Windows HRESULT and NTSTATUS codes look like addresses but carry the diagnosis. Keep them.
    (re.compile(r"(?i)\b0x(?!(?:8007|8000|8004|8024|c000)[0-9a-f]{4}\b)[0-9a-f]{4,16}\b"), "<ADDR>"),
    (re.compile(r"(?i)\b(pid|process|ppid|tid|thread)([ =:#]*)\d+"), r"\1\2<PID>"),
    (re.compile(r"(?<=[\w)-])\[\d+\]"), "[<PID>]"),
    (re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/\"'<>]+"), "<URL>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"(?i)\b[a-z]:[\\/](?:[^\\/\r\n\"'<>|:*?]+[\\/])*([^\\/\s\"'<>|:*?]+)"), r"<PATH>/\1"),
    (re.compile(r"(?<![\w<>.])~?/(?:[\w.@+-]+/)+([\w.@+-]+)"), r"<PATH>/\1"),
    (re.compile(r"\bline \d+"), "line <N>"),
    (re.compile(r"(\.\w{1,5}):\d+(?::\d+)?"), r"\1:<N>"),
    (re.compile(r"\b\d+(?:\.\d+)? ?(?:ms|s|sec|seconds|minutes)\b"), "<DURATION>"),
    (re.compile(r"={3,}|-{3,}|_{3,}"), "--"),
    (re.compile(r"[ \t]+"), " "),
)
_SIGNAL_LINE = re.compile(
    r"(?i)error|exception|fail|fatal|panic|traceback|refused|denied|timed? ?out|unable|cannot|not found|abort|"
    r"segmentation|killed|oom|stopped|locked|^\s*(?:File |at )|\bassert"
)


def normalize_log(text: str) -> str:
    """Strip everything that differs between two occurrences of the same fault."""
    text = redact_secrets(text)
    for pattern, replacement in _NORMALIZERS:
        text = pattern.sub(replacement, text)
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def fingerprint(log: str, exit_code: int | None = None) -> str:
    """Return a deterministic 16-character signature for a fault."""
    lines = normalize_log(log).splitlines()
    signal = [line for line in lines if _SIGNAL_LINE.search(line)] or lines
    unique = list(dict.fromkeys(signal))[:40]
    payload = f"exit={exit_code}\n" + "\n".join(unique)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _shorten(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", redact_secrets(text)).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


@dataclass
class Fix:
    """A fix that passed verification."""

    kind: Literal["none", "command", "patch"] = "none"
    description: str = ""
    command: str = ""
    os_family: str = ""
    remediation_id: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class CaseCard:
    """The compact memory of one issue."""

    id: str
    signature: str
    title: str
    summary: str = ""
    root_cause: str = ""
    fix: Fix = field(default_factory=Fix)
    verification: str = ""
    status: Status = "open"
    occurrences: int = 0
    source: str = ""
    targets: list[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CaseCard:
        values = dict(data)
        values["fix"] = Fix(**values.get("fix", {}))
        return cls(**values)

    def for_prompt(self) -> str:
        """Return the card as compact JSON, without empty or bookkeeping fields."""
        data = self.to_dict()
        for key in ("signature", "first_seen", "last_seen", "targets"):
            data.pop(key, None)
        data["fix"] = {k: v for k, v in data["fix"].items() if v}
        return json.dumps({k: v for k, v in data.items() if v}, ensure_ascii=False, separators=(",", ":"))

    def search_text(self) -> str:
        return " ".join((self.title, self.summary, self.root_cause))


@dataclass(frozen=True)
class Recall:
    """A past, resolved issue that matches the current fault."""

    card: CaseCard
    kind: Literal["exact", "semantic"]
    score: float


_WORD = re.compile(r"[A-Za-z][a-z]+|[A-Z]{2,}|\d{3,}")
_STOP_WORDS = frozenset(
    [
        "the",
        "a",
        "an",
        "and",
        "or",
        "of",
        "to",
        "in",
        "on",
        "for",
        "with",
        "is",
        "was",
        "were",
        "be",
        "been",
        "it",
        "its",
        "this",
        "that",
        "at",
        "by",
        "from",
        "as",
        "not",
        "no",
        "line",
        "file",
        "path",
        "time",
        "addr",
        "pid",
        "url",
        "ip",
        "id",
    ]
)


def _terms(text: str) -> Counter[str]:
    words = (word.lower() for word in _WORD.findall(text))
    return Counter(re.sub(r"(?:ing|ed|es|s)$", "", w) if len(w) > 4 else w for w in words if w not in _STOP_WORDS)


def tfidf_scores(query: str, documents: Sequence[str]) -> list[float]:
    """Score each document against the query with TF-IDF cosine similarity."""
    counts = [_terms(doc) for doc in documents]
    query_terms = _terms(query)
    total = len(documents) + 1
    frequency = Counter(term for doc in (*counts, query_terms) for term in doc)

    def weigh(terms: Counter[str]) -> dict[str, float]:
        return {t: (1 + math.log(n)) * (math.log((1 + total) / (1 + frequency[t])) + 1) for t, n in terms.items()}

    query_vector = weigh(query_terms)
    return [_sparse_cosine(query_vector, weigh(doc)) for doc in counts]


def _sparse_cosine(a: dict[str, float], b: dict[str, float]) -> float:
    dot = sum(value * b.get(term, 0.0) for term, value in a.items())
    norm = math.sqrt(sum(v * v for v in a.values())) * math.sqrt(sum(v * v for v in b.values()))
    return dot / norm if norm else 0.0


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    """Return cosine similarity, or 0 for vectors that cannot be compared."""
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0


class IssueTracker:
    """Reads and writes issue memory. Safe to share between threads."""

    def __init__(
        self,
        state_dir: Path,
        *,
        semantic: bool = False,
        embedder: Embedder | None = None,
        min_similarity: float = 0.80,
        min_similarity_tfidf: float = 0.35,
    ) -> None:
        self.state_dir = ensure_state_dir(state_dir)
        self.issues_dir = self.state_dir / "issues"
        self.issues_dir.mkdir(exist_ok=True)
        self._semantic = semantic
        self._embedder = embedder
        self._min_similarity = min_similarity
        self._min_similarity_tfidf = min_similarity_tfidf
        self._lock = threading.RLock()

    # -- reading -----------------------------------------------------------

    def _folder(self, issue_id: str) -> Path:
        if not _ISSUE_ID.match(issue_id):
            raise KeyError(f"Not an issue ID: {issue_id}")
        return self.issues_dir / issue_id

    def get(self, issue_id: str) -> CaseCard:
        path = self._folder(issue_id.upper()) / "case_card.json"
        if not path.is_file():
            raise KeyError(f"No issue {issue_id}")
        return CaseCard.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def cards(self) -> list[CaseCard]:
        with self._lock:
            cards = []
            for path in self.issues_dir.glob("SL-*/case_card.json"):
                try:
                    cards.append(CaseCard.from_dict(json.loads(path.read_text(encoding="utf-8"))))
                except (json.JSONDecodeError, TypeError, KeyError):
                    continue  # A damaged card must not hide the healthy ones.
            return sorted(cards, key=lambda card: int(card.id.split("-")[1]))

    def logs(self, issue_id: str) -> list[Path]:
        return sorted((self._folder(issue_id.upper()) / "logs").glob("*.log"))

    def saved_patches(self, issue_id: str) -> list[dict[str, str]]:
        path = self._folder(issue_id) / "fix.json"
        if not path.is_file():
            return []
        patches: list[dict[str, str]] = json.loads(path.read_text(encoding="utf-8"))["patches"]
        return patches

    def recall(self, fault: Fault) -> Recall | None:
        """Find a resolved issue for this fault. Call this before any LLM request."""
        signature = fingerprint(fault.log, fault.exit_code)
        cards = [c for c in self.cards() if c.status == "resolved" and c.fix.kind != "none"]
        for card in cards:
            if card.signature == signature:
                return Recall(card, "exact", 1.0)
        if not self._semantic or not cards:
            return None
        return self._semantic_recall(fault, cards)

    def _semantic_recall(self, fault: Fault, cards: Sequence[CaseCard]) -> Recall | None:
        query = f"{fault.title}\n{_signal_excerpt(fault.log)}"
        vector = self._embedder(query) if self._embedder else None
        if vector:
            scored = [(cosine(vector, stored), card) for card in cards if (stored := self._embedding(card))]
            if scored:
                score, card = max(scored, key=lambda pair: pair[0])
                return Recall(card, "semantic", round(score, 3)) if score >= self._min_similarity else None
        documents = [f"{card.search_text()} {self._excerpt(card.id)}" for card in cards]
        scores = tfidf_scores(query, documents)
        best = max(range(len(cards)), key=scores.__getitem__)
        if scores[best] < self._min_similarity_tfidf:
            return None
        return Recall(cards[best], "semantic", round(scores[best], 3))

    def _excerpt(self, issue_id: str) -> str:
        logs = self.logs(issue_id)
        return _signal_excerpt(logs[-1].read_text(encoding="utf-8")) if logs else ""

    def _embedding(self, card: CaseCard) -> list[float] | None:
        path = self._folder(card.id) / "embedding.json"
        if path.is_file():
            stored: list[float] = json.loads(path.read_text(encoding="utf-8"))["vector"]
            return stored
        vector = self._embedder(f"{card.search_text()}\n{self._excerpt(card.id)}") if self._embedder else None
        if vector:
            atomic_write(path, json.dumps({"vector": vector}))
        return vector

    # -- writing -----------------------------------------------------------

    def record(self, fault: Fault, *, summary: str = "") -> CaseCard:
        """Create an issue for this fault, or count another occurrence of a known one."""
        signature = fingerprint(fault.log, fault.exit_code)
        with self._lock:
            card = next((c for c in self.cards() if c.signature == signature), None)
            if card is None:
                card = CaseCard(
                    id=self._allocate_id(),
                    signature=signature,
                    title=_shorten(fault.title, 120),
                    summary=_shorten(summary, 240),
                    source=fault.source,
                    first_seen=utc_now(),
                )
            card.occurrences += 1
            card.last_seen = utc_now()
            target = _shorten(fault.target, 60)
            if target and target not in card.targets:
                card.targets = [*card.targets, target][-5:]
            self._archive_log(card, fault)
            self._save(card)
            return card

    def resolve(
        self,
        issue_id: str,
        *,
        summary: str,
        root_cause: str,
        fix: Fix,
        verification: str,
        patches: Sequence[dict[str, str]] = (),
    ) -> CaseCard:
        """Store a fix that has passed the 3-pass rule."""
        with self._lock:
            card = self.get(issue_id)
            card.summary = _shorten(summary, 240) or card.summary
            card.root_cause = _shorten(root_cause, 400)
            fix.description = _shorten(fix.description, 200)
            card.fix = fix
            card.verification = _shorten(verification, 200)
            card.status = "resolved"
            if patches:
                atomic_write(self._folder(card.id) / "fix.json", json.dumps({"patches": list(patches)}, indent=2))
            (self._folder(card.id) / "embedding.json").unlink(missing_ok=True)
            self._save(card)
            return card

    def set_status(self, issue_id: str, status: Status, *, root_cause: str = "") -> CaseCard:
        """Change the status. Leaving `resolved` also forgets the fix, because it stopped working."""
        with self._lock:
            card = self.get(issue_id)
            if card.status == "resolved" and status != "resolved":
                card.fix = Fix()
                card.verification = ""
            card.status = status
            if root_cause:
                card.root_cause = _shorten(root_cause, 400)
            self._save(card)
            return card

    def export(self, destination: Path, *, include_logs: bool = False) -> Path:
        """Write all issues to a .json or .zip file."""
        cards = self.cards()
        if destination.suffix.lower() == ".zip":
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("ISSUE_LEDGER.md", self._ledger_text(cards))
                for card in cards:
                    archive.writestr(f"{card.id}/case_card.json", json.dumps(card.to_dict(), indent=2))
                    for log in self.logs(card.id) if include_logs else ():
                        archive.write(log, f"{card.id}/logs/{log.name}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(buffer.getvalue())
        else:
            atomic_write(destination, json.dumps([card.to_dict() for card in cards], indent=2) + "\n")
        return destination

    def _allocate_id(self) -> str:
        numbers = [int(p.name[3:]) for p in self.issues_dir.glob("SL-*") if _ISSUE_ID.match(p.name)]
        number = max(numbers, default=0) + 1
        while True:
            issue_id = f"SL-{number:04d}"
            try:
                # mkdir is atomic, so two processes can never claim the same ID.
                (self.issues_dir / issue_id).mkdir()
                return issue_id
            except FileExistsError:
                number += 1

    def _archive_log(self, card: CaseCard, fault: Fault) -> None:
        logs = self._folder(card.id) / "logs"
        header = f"# {utc_now()} source={fault.source} exit={fault.exit_code} target={fault.target}\n"
        atomic_write(logs / f"{card.occurrences:06d}.log", header + redact_secrets(fault.log).rstrip() + "\n")
        for old in sorted(logs.glob("*.log"))[:-MAX_LOGS_PER_ISSUE]:
            old.unlink(missing_ok=True)

    def _save(self, card: CaseCard) -> None:
        path = self._folder(card.id) / "case_card.json"
        atomic_write(path, json.dumps(card.to_dict(), indent=2, ensure_ascii=False) + "\n")
        atomic_write(self.state_dir / "ISSUE_LEDGER.md", self._ledger_text(self.cards()))

    @staticmethod
    def _ledger_text(cards: Sequence[CaseCard]) -> str:
        def cell(text: str) -> str:
            return text.replace("|", "\\|") or "-"

        rows = [
            f"| {c.id} | {c.status.replace('_', ' ')} | {c.occurrences} | {cell(c.title)} | {cell(c.root_cause)} "
            f"| {cell(c.fix.description)} | {c.last_seen} |"
            for c in reversed(cards)
        ]
        header = (
            "# Issue ledger\n\nWritten by SentinelLoop. Changes made here are overwritten.\n\n"
            "| ID | Status | Seen | Problem | Root cause | Proven fix | Last seen |\n"
            "| --- | --- | --- | --- | --- | --- | --- |\n"
        )
        return header + "\n".join(rows) + ("\n" if rows else "")


def _signal_excerpt(log: str, limit: int = 1200) -> str:
    lines = [line for line in normalize_log(log).splitlines() if _SIGNAL_LINE.search(line)]
    return "\n".join(dict.fromkeys(lines))[:limit]
