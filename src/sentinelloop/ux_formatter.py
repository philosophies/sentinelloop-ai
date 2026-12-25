"""Turn AI output into calm, jargon-free messages with as few steps as possible.

The language model is asked to write plainly, but nothing it writes reaches a
non-technical person unless it passes the checks here. Text that fails is replaced
with a pre-written message instead of being patched up.
"""

from __future__ import annotations

import enum
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

MAX_PHYSICAL_STEPS = 2
MAX_GRADE_LEVEL = 6.9  # "6th grade" covers 6.0 up to 6.9
MAX_MESSAGE_WORDS = 60
MAX_STEP_WORDS = 16

FIX_BUTTON = "Fix It Now"
CHECK_BUTTON = "Check Again"


class UserState(str, enum.Enum):
    """What the person who asked for help should see."""

    WORKING = "working"
    FIXING = "fixing"
    FIXED = "fixed"
    NEEDS_APPROVAL = "needs_approval"
    WAITING_FOR_IT = "waiting_for_it"
    PHYSICAL_ACTION = "physical_action"
    ESCALATED = "escalated"


@dataclass(frozen=True)
class EndUserView:
    """Everything a non-technical screen may show outside the IT-only drawer."""

    state: UserState
    message: str
    steps: list[str] = field(default_factory=list)
    button: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["state"] = self.state.value
        return data


_FALLBACKS: dict[UserState, str] = {
    UserState.WORKING: "Thanks for telling us. We are looking into it now. You do not need to do anything.",
    UserState.FIXING: "We are fixing it now. This should only take a minute.",
    UserState.NEEDS_APPROVAL: "Good news! We found the problem and have a safe fix ready. "
    "Press the button and we will do the rest.",
    UserState.WAITING_FOR_IT: "We found the problem. Your IT team is looking over the fix now. "
    "You do not need to do anything.",
    UserState.PHYSICAL_ACTION: "We need a little help from you. Please try this, then press the button.",
    UserState.ESCALATED: "This one needs a person to look at it. We sent your IT team all the details. "
    "You do not need to do anything.",
}
_FALLBACK_STEPS = ["Make sure the device is turned on.", "Check that its cable is pushed in all the way."]

_JARGON = re.compile(
    r"""(?ix)\b(
    api|app\ pool|application\ pool|backend|bandwidth|binary|boot(?:loader)?|buffer|bug|cache|cached|certificate|cli|
    command(?:\ line)?|compile[drs]?|config(?:uration)?s?|console|container|cpu|credentials?|cron|crash\ dump|daemon|
    database|debug(?:ger|ging)?|dependency|dependencies|deploy(?:ed|ment)?|dhcp|directory|dll|dns|docker|domain|driver|
    endpoint|exception|exit\ code|firewall|firmware|gateway|git|gpu|host(?:name)?|https?|iis|instance|
    ip(?:\ address)?|javascript|journal|json|kernel|kill(?:ed)?|latency|ldap|localhost|log\ files?|logs|malware|
    memory\ leak|middleware|mutex|nginx|node|null|oom|parameter|patch(?:ed)?|payload|permissions?|pid|pipeline|
    playwright|pod|port|powershell|process(?:es)?|protocol|proxy|python|query|ram|recycle|registry|regression|
    remediat\w*|repo(?:sitory)?|restart\ policy|root\ cause|runtime|sandbox|script|segfault|server|service\ account|
    shell|socket|sql|ssh|ssl|stack(?:\ trace)?|stderr|stdout|subnet|sudo|syntax|sysadmin|systemctl|systemd|tcp|
    terminal|thread|timeout|tls|token|traceback|udp|upstream|url|variable|vm|vpn|winrm|xml|yaml
    )\b"""
)
_TECHNICAL_TEXT: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("code formatting", re.compile(r"[`{}<>|\\$#]|\[\w+\]|&&|::|==|=>|->")),
    ("a file path or web address", re.compile(r"(?i)\b[a-z]:[\\/]|(?<!\w)~?/\w+/|\b\w+://|\bwww\.")),
    (
        "a file name",
        re.compile(r"(?i)\b[\w-]+\.(py|js|ts|log|conf|cfg|ini|exe|dll|json|ya?ml|sh|ps1|sys|xml|db)\b"),
    ),
    ("a network address", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")),
    (
        "an error code",
        re.compile(r"(?i)\b0x[0-9a-f]+\b|\b(?:error|code|status)\s*:?\s*\d+\b|\bHTTP\b|\b[45]\d\d\b"),
    ),
    ("an error name", re.compile(r"\b[A-Z][a-z]+[A-Z]\w*|\b\w+_\w+\b|\b\w+\(\)")),
    ("a command-line flag", re.compile(r"(?<!\w)--?[a-z][\w-]+")),
)
_CLAIMS_FIXED = re.compile(
    r"(?i)\b(all fixed|(?:is|it's|been|are|now) (?:now )?(?:fixed|resolved|solved|repaired|working (?:again|normally))"
    r"|we (?:have )?fixed)\b"
)


def _syllables(word: str) -> int:
    word = re.sub(r"[^a-z]", "", word.lower())
    if not word:
        return 1
    count = len(re.findall(r"[aeiouy]+", word))
    if word.endswith("e") and not word.endswith(("le", "ee")) and count > 1:
        count -= 1
    if word.endswith("ed") and not word.endswith(("ted", "ded")) and count > 1:
        count -= 1
    return max(1, count)


def reading_grade(text: str) -> float:
    """Return the Flesch-Kincaid grade level of a text."""
    words = re.findall(r"[A-Za-z']+", text)
    if not words:
        return 0.0
    sentences = max(1, len(re.findall(r"[.!?]+(?:\s|$)", text)))
    syllables = sum(_syllables(word) for word in words)
    return round(0.39 * len(words) / sentences + 11.8 * syllables / len(words) - 15.59, 1)


def find_problems(text: str, *, may_claim_fixed: bool = False, max_words: int = MAX_MESSAGE_WORDS) -> list[str]:
    """List every reason a text is not fit for a non-technical reader."""
    problems: list[str] = []
    stripped = text.strip()
    if not stripped:
        return ["is empty"]
    if "\n" in stripped:
        problems.append("has several lines")
    if len(stripped.split()) > max_words:
        problems.append(f"is longer than {max_words} words")
    if match := _JARGON.search(stripped):
        problems.append(f"uses jargon: {match.group(0)}")
    problems.extend(f"contains {label}" for label, pattern in _TECHNICAL_TEXT if pattern.search(stripped))
    if reading_grade(stripped) > MAX_GRADE_LEVEL:
        problems.append("is above a 6th-grade reading level")
    if not may_claim_fixed and _CLAIMS_FIXED.search(stripped):
        problems.append("says the problem is fixed before it was checked")
    return problems


def friendly_name(name: str, default: str = "app") -> str:
    """Return a product name that is safe to show, or a plain word instead."""
    cleaned = re.sub(r"\s+", " ", name).strip(" .")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 '&-]{0,39}", cleaned) or _JARGON.search(cleaned):
        return default
    if len(cleaned.split()) > 4:
        return default
    return cleaned


def format_end_user(
    state: UserState,
    *,
    ai_message: str = "",
    steps: Iterable[str] = (),
    app_name: str = "",
) -> EndUserView:
    """Build the only text a non-technical person sees, with step limits enforced."""
    if state is UserState.FIXED:
        return EndUserView(state, f"All fixed! Your {friendly_name(app_name)} is working normally again.")

    usable = bool(ai_message) and not find_problems(ai_message)
    if state is UserState.PHYSICAL_ACTION:
        good = [step.strip() for step in steps if not find_problems(step, max_words=MAX_STEP_WORDS)]
        message = ai_message.strip() if usable and good else _FALLBACKS[state]
        return EndUserView(state, message, (good or _FALLBACK_STEPS)[:MAX_PHYSICAL_STEPS], CHECK_BUTTON)

    # A progress or hand-off message must be true whatever the AI wrote, so only the
    # approval screen, where a cause is known, may use the AI's own words.
    if state is UserState.NEEDS_APPROVAL:
        return EndUserView(state, ai_message.strip() if usable else _FALLBACKS[state], [], FIX_BUTTON)
    return EndUserView(state, _FALLBACKS[state])
