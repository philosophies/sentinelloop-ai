from __future__ import annotations

import pytest

from sentinelloop.ux_formatter import (
    _FALLBACK_STEPS,
    _FALLBACKS,
    MAX_GRADE_LEVEL,
    UserState,
    find_problems,
    format_end_user,
    friendly_name,
    reading_grade,
)


@pytest.mark.parametrize("text", [*_FALLBACKS.values(), *_FALLBACK_STEPS])
def test_built_in_messages_follow_their_own_rules(text: str) -> None:
    assert find_problems(text) == []
    assert reading_grade(text) <= MAX_GRADE_LEVEL


@pytest.mark.parametrize(
    "text",
    [
        "The nginx proxy returned a 502.",
        "Please open a terminal and try again.",
        "Run `systemctl restart app`.",
        "Look in C:\\Logs for the file.",
        "The file /var/log/syslog is full.",
        "Open app.log and look for the word bad.",
        "We saw a NullPointerException.",
        "The server at 10.0.0.5 is down.",
        "We saw error 503.",
        "Use the --force option.",
        "The process was killed.",
        "The authentication infrastructure is experiencing intermittent communication difficulties affecting availability.",
        "All fixed! It is working again.",
        "Line one.\nLine two.",
        "",
        "word " * 80,
    ],
)
def test_technical_or_untrue_text_is_rejected(text: str) -> None:
    assert find_problems(text)


def test_plain_text_is_accepted() -> None:
    assert find_problems("The website went to sleep. We can wake it up for you.") == []


def test_fixed_message_has_no_steps_and_exact_wording() -> None:
    view = format_end_user(UserState.FIXED, app_name="Outlook", steps=["Do this"])
    assert view.message == "All fixed! Your Outlook is working normally again."
    assert view.steps == [] and view.button is None


@pytest.mark.parametrize("name", ["", "nginx server", "../../etc", "a b c d e f", "<b>x</b>", "x" * 90])
def test_unsafe_names_become_a_plain_word(name: str) -> None:
    assert friendly_name(name) == "app"


def test_approval_is_one_click() -> None:
    view = format_end_user(UserState.NEEDS_APPROVAL, ai_message="We found it. We can fix it for you now.", steps=["x"])
    assert view.button == "Fix It Now" and view.steps == []
    assert view.message == "We found it. We can fix it for you now."
    assert "nginx" not in format_end_user(UserState.NEEDS_APPROVAL, ai_message="Restart nginx.").message


def test_physical_steps_are_limited_to_two() -> None:
    steps = ["Run sudo reboot.", "Turn on the printer.", "Push the cable in.", "Wait one minute."]
    view = format_end_user(UserState.PHYSICAL_ACTION, ai_message="Your printer looks off.", steps=steps)
    assert view.steps == ["Turn on the printer.", "Push the cable in."]
    assert view.button == "Check Again"


def test_physical_state_always_has_a_step() -> None:
    assert 1 <= len(format_end_user(UserState.PHYSICAL_ACTION, steps=["sudo x"]).steps) <= 2


@pytest.mark.parametrize("state", [UserState.WORKING, UserState.ESCALATED, UserState.WAITING_FOR_IT])
def test_status_messages_ignore_ai_text(state: UserState) -> None:
    assert format_end_user(state, ai_message="It will be done in one hour.").message == _FALLBACKS[state]
