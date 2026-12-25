"""Append-only record of every command, approval, and ticket decision."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from sentinelloop.models import ensure_state_dir, utc_now
from sentinelloop.privacy import redact_secrets


class AuditLog:
    """Writes one JSON object per line. Secrets are redacted before they are stored."""

    def __init__(self, state_dir: Path) -> None:
        self.path = ensure_state_dir(state_dir) / "audit.jsonl"
        self._lock = threading.Lock()

    def write(self, event: str, **details: Any) -> None:
        clean = {key: redact_secrets(value) if isinstance(value, str) else value for key, value in details.items()}
        line = json.dumps({"time": utc_now(), "event": event, **clean}, ensure_ascii=False, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")

    def tail(self, count: int = 100) -> list[dict[str, Any]]:
        """Return the most recent entries, newest first."""
        if not self.path.is_file():
            return []
        with self._lock:
            lines = self.path.read_text(encoding="utf-8").splitlines()[-count:]
        return [json.loads(line) for line in reversed(lines)]
