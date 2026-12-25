"""Simulate an end user in a real browser and collect everything that goes wrong."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urldefrag, urlsplit

import httpx

from sentinelloop.models import CheckOutcome, Fault

_ERROR_TEXT = re.compile(
    r"Internal Server Error|Application error|Bad Gateway|Service Unavailable|Gateway Time-?out|Traceback \(most recent"
    r"|Unhandled Runtime Error|Something went wrong|Cannot (?:GET|POST) /",
    re.IGNORECASE,
)
_EDGE_VALUES = ("", " ", "A" * 2000, "héllo 世界 🙂", "-1", "'\"><b>x</b>", "1e309")
_ACTIONS = {"goto", "click", "fill", "press", "expect_text", "expect_visible", "wait"}


class BrowserError(RuntimeError):
    """The browser on this computer cannot run. This says nothing about the site."""


@dataclass
class WebReport:
    """What a simulated visit found."""

    url: str
    engine: str
    pages: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    screenshot: str = ""

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_outcome(self, name: str) -> CheckOutcome:
        if self.ok:
            return CheckOutcome(name, True, detail=f"{len(self.pages)} page(s) clean via {self.engine}")
        log = "\n".join(self.problems)
        fault = Fault("web", f"{name}: {self.problems[0][:90]}", log, target=self.url, screenshot=self.screenshot)
        return CheckOutcome(name, False, fault)


def http_check(url: str, *, timeout: float = 15, transport: httpx.BaseTransport | None = None) -> WebReport:
    """Check a page without a browser: status code and visible error text only."""
    report = WebReport(url, "http")
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, transport=transport) as client:
            response = client.get(url)
    except httpx.HTTPError as exc:
        report.problems.append(f"The page did not load: {type(exc).__name__}: {exc}")
        return report
    report.pages.append(str(response.url))
    if response.status_code >= 400:
        report.problems.append(f"HTTP {response.status_code} from {url}")
    if match := _ERROR_TEXT.search(response.text):
        report.problems.append(f"Error text on the page: {match.group(0)}")
    return report


def _launch(playwright: Any) -> Any:
    """Use Playwright's own Chromium, or an installed Edge or Chrome."""
    from playwright.sync_api import Error

    failures = []
    for options in ({}, {"channel": "msedge"}, {"channel": "chrome"}):
        try:
            return playwright.chromium.launch(headless=True, **options)
        except Error as exc:
            failures.append(str(exc).splitlines()[0])
    raise BrowserError(f"No browser is installed. Run `playwright install chromium`. ({failures[0]})")


@contextmanager
def _playwright() -> Iterator[Any]:
    """Start Playwright, explaining a driver that cannot run (for example, a missing system library)."""
    from playwright.sync_api import sync_playwright

    manager = sync_playwright()
    try:
        playwright = manager.__enter__()
    except Exception as exc:  # Playwright raises a bare Exception when its driver exits
        raise BrowserError(
            f"The browser driver did not start. Run `playwright install --with-deps chromium`. ({exc})"
        ) from exc
    try:
        yield playwright
    finally:
        manager.__exit__(None, None, None)


def browser_available() -> bool:
    """Return True if the Playwright package is installed."""
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return True


def _run_step(page: Any, step: dict[str, Any], timeout_ms: float) -> None:
    action = step.get("action")
    if action not in _ACTIONS:
        raise ValueError(f"Unknown web step {action!r}. Use one of: {', '.join(sorted(_ACTIONS))}")
    selector, value = str(step.get("selector", "")), str(step.get("value", ""))
    if action == "goto":
        page.goto(value, timeout=timeout_ms)
    elif action == "click":
        page.click(selector, timeout=timeout_ms)
    elif action == "fill":
        page.fill(selector, value, timeout=timeout_ms)
    elif action == "press":
        page.press(selector or "body", value, timeout=timeout_ms)
    elif action == "expect_text":
        page.get_by_text(value).first.wait_for(state="visible", timeout=timeout_ms)
    elif action == "expect_visible":
        page.wait_for_selector(selector, state="visible", timeout=timeout_ms)
    else:
        page.wait_for_timeout(min(float(value or 500), 10_000))


def _fuzz_fields(page: Any) -> None:
    """Type edge-case values into every text field, without submitting anything."""
    selector = "input:not([type]), input[type=text], input[type=search], input[type=email], textarea"
    for element in page.query_selector_all(selector)[:10]:
        if element.is_visible() and element.is_enabled() and element.is_editable():
            for value in _EDGE_VALUES:
                element.fill(value)
            element.evaluate("node => node.blur()")
            element.fill("")


def visit(
    url: str,
    *,
    steps: Sequence[dict[str, Any]] = (),
    explore_pages: int = 1,
    fuzz_forms: bool = False,
    timeout: float = 15,
) -> WebReport:
    """Open a site like a person would, follow the steps, then look around the same site."""
    if urlsplit(url).scheme not in {"http", "https"}:
        return WebReport(url, "none", problems=["Only http and https addresses can be checked"])
    if not browser_available():
        report = http_check(url, timeout=timeout)
        if steps:
            report.problems.append(
                "These steps need a browser. Install the `web` extra: pip install 'sentinelloop[web]'"
            )
        return report

    from playwright.sync_api import Error

    report = WebReport(url, "browser")
    timeout_ms = timeout * 1000
    origin = urlsplit(url)[:2]
    with _playwright() as playwright:
        browser = _launch(playwright)
        try:
            page = browser.new_page()

            def note(problem: str) -> None:
                if problem not in report.problems and len(report.problems) < 50:
                    report.problems.append(problem)

            page.on("pageerror", lambda error: note(f"Script error: {error}"))
            page.on("console", lambda m: note(f"Console error: {m.text}") if m.type == "error" else None)
            page.on("response", lambda r: note(f"HTTP {r.status} from {r.url}") if r.status >= 500 else None)
            page.on("dialog", lambda dialog: dialog.dismiss())

            def inspect() -> None:
                report.pages.append(page.url)
                if match := _ERROR_TEXT.search(page.inner_text("body", timeout=timeout_ms)):
                    note(f"Error text on the page: {match.group(0)}")
                if fuzz_forms:
                    _fuzz_fields(page)

            try:
                response = page.goto(url, timeout=timeout_ms, wait_until="load")
                if response is not None and response.status >= 400:
                    note(f"HTTP {response.status} from {url}")
                for number, step in enumerate(steps, 1):
                    try:
                        _run_step(page, step, timeout_ms)
                    except (Error, ValueError) as exc:
                        note(f"Step {number} ({step.get('action')}) failed: {str(exc).splitlines()[0]}")
                        break
                inspect()
                queue = _same_site_links(page, origin)
                seen = {urldefrag(url)[0], urldefrag(page.url)[0]}
                while queue and len(report.pages) < explore_pages:
                    link = queue.pop(0)
                    if link in seen:
                        continue
                    seen.add(link)
                    response = page.goto(link, timeout=timeout_ms, wait_until="load")
                    if response is not None and response.status >= 400:
                        note(f"HTTP {response.status} from {link}")
                    inspect()
                    queue.extend(_same_site_links(page, origin))
            except Error as exc:
                note(f"The page did not load: {str(exc).splitlines()[0]}")
            if report.problems:
                try:
                    report.screenshot = base64.b64encode(page.screenshot(timeout=timeout_ms)).decode("ascii")
                except Error:
                    report.screenshot = ""
        finally:
            browser.close()
    return report


def _same_site_links(page: Any, origin: tuple[str, str]) -> list[str]:
    """Return same-origin links, leaving out ones whose address suggests a side effect."""
    links = page.eval_on_selector_all("a[href]", "nodes => nodes.map(n => n.href)")
    risky = re.compile(r"(?i)log-?out|sign-?out|delete|remove|unsubscribe|cancel|destroy")
    return [
        clean
        for clean in dict.fromkeys(urldefrag(str(link))[0] for link in links)
        if urlsplit(clean)[:2] == origin and not risky.search(clean)
    ]
