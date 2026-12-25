from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import httpx
import pytest

from sentinelloop.adapters.cli_adapter import LocalExecutor, fuzz_cli, is_crash, run_process
from sentinelloop.adapters.device_adapter import monitor
from sentinelloop.adapters.mobile_adapter import AndroidBridge, IosBridge
from sentinelloop.adapters.remote_adapter import RemoteError, SshExecutor, resolve_executor
from sentinelloop.adapters.web_adapter import BrowserError, _launch, _playwright, http_check, visit
from sentinelloop.config import HealthCheck, RemoteHost, SandboxConfig
from sentinelloop.models import CheckOutcome, CommandResult
from sentinelloop.sandbox import EphemeralSandbox, SandboxCheck, container_command, docker_available

PY = sys.executable


def test_output_is_captured_and_streamed() -> None:
    lines: list[str] = []
    result = run_process(
        [PY, "-c", "import sys; print('héllo'); print('bad', file=sys.stderr); sys.exit(3)"], on_line=lines.append
    )
    assert (result.exit_code, result.stdout.strip(), result.stderr.strip()) == (3, "héllo", "bad")
    assert sorted(lines) == ["bad", "héllo"]


def test_timeout_stops_the_whole_process_tree(tmp_path: Path) -> None:
    marker = tmp_path / "alive"
    child = f"import time, pathlib; time.sleep(3); pathlib.Path({str(marker)!r}).touch()"
    parent = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {child!r}]); time.sleep(30)"
    started = time.monotonic()
    result = run_process([PY, "-c", parent], timeout=1.5)
    assert result.timed_out and time.monotonic() - started < 10
    time.sleep(2.5)
    assert not marker.exists()


def test_missing_program_is_reported() -> None:
    assert run_process(["no-such-program-xyz"]).exit_code == 127


def test_crashes_are_told_apart_from_polite_errors() -> None:
    assert not is_crash(CommandResult("x", 2, stderr="usage: x [-h]\nx: error: bad value"))
    assert is_crash(CommandResult("x", 1, stderr="Traceback (most recent call last):\nValueError"))
    assert is_crash(CommandResult("x", 139))
    assert is_crash(CommandResult("x", 124, timed_out=True))


def test_fuzzing_finds_a_crash_and_accepts_a_robust_program(tmp_path: Path) -> None:
    (tmp_path / "weak.py").write_text("import sys\nint(sys.argv[1])\n", encoding="utf-8")
    (tmp_path / "solid.py").write_text("import argparse\nargparse.ArgumentParser().parse_args()\n", encoding="utf-8")
    weak = fuzz_cli("python -m weak", tmp_path)
    assert not weak.passed and weak.fault is not None and "ValueError" in weak.fault.log
    assert fuzz_cli("python -m solid", tmp_path).passed


def test_local_executor_enforces_guardrails(tmp_path: Path) -> None:
    executor = LocalExecutor()
    target = tmp_path / "made"
    command = f"New-Item -ItemType File -Path '{target}'" if os.name == "nt" else f"touch '{target}'"
    assert executor.run(command).blocked and not target.exists()
    assert executor.run(command, approved_by="admin").ok and target.exists()
    assert executor.run("rm -rf /", approved_by="admin").blocked
    assert executor.run("whoami").ok


@pytest.mark.skipif(os.name != "nt", reason="PowerShell only")
def test_a_failing_cmdlet_has_a_failing_exit_code() -> None:
    assert not LocalExecutor().run("Get-Service -Name no-such-service-xyz").ok


# -- web -----------------------------------------------------------------------------


class Site(BaseHTTPRequestHandler):
    pages: ClassVar[dict[str, str]] = {
        "/": "<a href='/ok'>ok</a> <a href='/broken'>broken</a> <a href='/logout'>out</a> <h1>Welcome</h1>",
        "/ok": "<button onclick=\"document.body.append('Saved')\">Save</button><input>",
        "/broken": "<script>nope()</script>",
        "/logout": "<script>stop()</script>",
    }

    def do_GET(self) -> None:
        body = self.pages.get(self.path)
        self.send_response(200 if body else 204 if self.path == "/favicon.ico" else 500)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if self.path != "/favicon.ico":
            self.wfile.write((body or "Internal Server Error").encode())

    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture(scope="module")
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def browser_installed() -> bool:
    try:
        with _playwright() as playwright:
            _launch(playwright).close()
        return True
    except (ImportError, RuntimeError):
        return False


needs_browser = pytest.mark.skipif(not browser_installed(), reason="no browser")


def test_http_check(site: str) -> None:
    assert http_check(site).ok
    assert "HTTP 500" in http_check(f"{site}/missing").problems[0]
    down = httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ConnectError("refused")))
    assert "did not load" in http_check(site, transport=down).problems[0]


@pytest.mark.browser
@needs_browser
def test_browser_follows_steps(site: str) -> None:
    steps = [
        {"action": "goto", "value": f"{site}/ok"},
        {"action": "click", "selector": "button"},
        {"action": "expect_text", "value": "Saved"},
    ]
    assert visit(site, steps=steps, fuzz_forms=True).ok
    failed = visit(site, steps=[{"action": "expect_text", "value": "Not there"}], timeout=2)
    assert "Step 1 (expect_text) failed" in failed.problems[0] and failed.screenshot


@pytest.mark.browser
@needs_browser
def test_browser_explores_and_finds_script_errors(site: str) -> None:
    report = visit(site, explore_pages=5)
    assert any("nope is not defined" in problem for problem in report.problems)
    assert not any(page.endswith("/logout") for page in report.pages)


def test_a_browser_driver_that_cannot_start_is_explained(monkeypatch: pytest.MonkeyPatch) -> None:
    api = pytest.importorskip("playwright.sync_api")

    class Broken:
        def __enter__(self) -> None:
            raise Exception("Connection closed while reading from the driver")

    monkeypatch.setattr(api, "sync_playwright", Broken)
    with pytest.raises(BrowserError, match="browser driver did not start"):
        visit("http://127.0.0.1:9/")


def test_only_web_addresses_are_visited() -> None:
    assert not visit("file:///etc/passwd").ok


# -- devices ---------------------------------------------------------------------------


class FakeSerial:
    def __init__(self, lines: list[str]) -> None:
        self._lines = [line.encode() + b"\n" for line in lines]
        self.closed = False

    def readline(self) -> bytes:
        return self._lines.pop(0) if self._lines else b""

    def close(self) -> None:
        self.closed = True


def ticking() -> float:
    ticking.now += 0.05  # type: ignore[attr-defined]
    return ticking.now  # type: ignore[attr-defined]


ticking.now = 0.0  # type: ignore[attr-defined]


def test_serial_monitor() -> None:
    good, bad = (
        FakeSerial(["boot", "ready"]),
        FakeSerial(["boot", "Guru Meditation Error: Core 0 panic'ed", "Backtrace: 0x1"]),
    )
    assert monitor("COM1", seconds=1, opener=lambda *_a: good, clock=ticking).passed
    outcome = monitor("COM1", seconds=1, opener=lambda *_a: bad, clock=ticking)
    assert outcome.fault is not None and "Guru Meditation" in outcome.fault.title and "Backtrace" in outcome.fault.log
    assert good.closed and bad.closed


def test_serial_monitor_with_real_pyserial_loopback() -> None:
    pytest.importorskip("serial")
    assert monitor("loop://", seconds=0.5).passed
    assert not monitor("NO-SUCH-PORT", seconds=0.5).passed


def test_android_bridge() -> None:
    calls: list[list[str]] = []
    log = "E/AndroidRuntime( 1): FATAL EXCEPTION: main\nE/AndroidRuntime( 1): java.lang.IllegalStateException: boom\n"

    def runner(argv, _timeout):
        calls.append(list(argv))
        if argv[1] == "devices":
            return CommandResult("", 0, "List of devices attached\nABC123 device model:Pixel_9\nXYZ unauthorized\n")
        return CommandResult("", 0, log if "logcat" in argv else "")

    bridge = AndroidBridge(runner)
    assert [(d.id, d.state, d.model) for d in bridge.devices()] == [
        ("ABC123", "device", "Pixel_9"),
        ("XYZ", "unauthorized", ""),
    ]
    outcome = bridge.recent_faults("ABC123")
    assert outcome.fault is not None and "IllegalStateException" in outcome.fault.title
    bridge.type_text("ABC123", "hello world")
    assert calls[-1][-1] == "hello%sworld"
    for unsafe in ("a; reboot", "$(id)", "a && b", "`id`"):
        with pytest.raises(ValueError):
            bridge.type_text("ABC123", unsafe)
    with pytest.raises(ValueError):
        bridge.launch("ABC123", "com.x; reboot")
    with pytest.raises(ValueError):
        bridge.connect("--help")


def test_ios_bridge_reads_the_newest_crash() -> None:
    def runner(argv, _timeout):
        if argv[0] == "idevicecrashreport":
            Path(argv[-1], "Shop-2026-01-01.ips").write_text("EXC_BAD_ACCESS", encoding="utf-8")
        return CommandResult("", 0, "UDID1\n" if argv[0] == "idevice_id" else "iPad14,1")

    bridge = IosBridge(runner)
    assert bridge.devices()[0].model == "iPad14,1"
    outcome = bridge.recent_faults("UDID1")
    assert outcome.fault is not None and outcome.fault.title == "Shop crashed"


# -- remote -----------------------------------------------------------------------------


class Channel:
    def __init__(self, online: bool) -> None:
        self.online = online

    def is_online(self, _agent_id: str) -> bool:
        return self.online

    def os_family(self, _agent_id: str) -> str:
        return "linux"

    def request_sync(self, _agent_id, op, payload, _timeout):
        return {"exit_code": 0, "stdout": f"{op}:{payload['approved_by']}"}


def test_agent_first_then_ssh_fallback() -> None:
    hosts = {"web-01": RemoteHost("ssh", "10.0.0.9", "support", 2222)}
    agent = resolve_executor("web-01", Channel(True), hosts)
    assert agent.run("uptime").stdout == "exec:"
    assert agent.run("rm -rf /", approved_by="admin").blocked
    ssh = resolve_executor("web-01", Channel(False), hosts)
    assert isinstance(ssh, SshExecutor)
    argv = ssh.argv("uptime")
    assert argv[-4:] == ["2222", "--", "support@10.0.0.9", "uptime"] and "BatchMode=yes" in argv
    assert ssh.run("reboot").blocked
    with pytest.raises(RemoteError):
        resolve_executor("unknown", Channel(False), hosts)
    with pytest.raises(RemoteError):
        SshExecutor("x", RemoteHost("ssh", "-oProxyCommand=calc"))


# -- sandbox ------------------------------------------------------------------------------


def test_workspace_sandbox_never_touches_the_original(project: Path) -> None:
    def fix(copy: Path) -> None:
        assert copy != project and not (copy / ".git").exists()
        (copy / "calc.py").write_text("fixed", encoding="utf-8")

    runs: list[Path] = []

    def check(cwd: Path) -> CheckOutcome:
        runs.append(cwd)
        return CheckOutcome("c", (cwd / "calc.py").read_text(encoding="utf-8") == "fixed")

    sandbox = EphemeralSandbox(SandboxConfig(backend="workspace"))
    result = sandbox.replay_project(project, fix, [SandboxCheck("c", check)])
    assert result.status == "passed" and result.passes == 3 and len(runs) == 3
    assert "a - b" in (project / "calc.py").read_text(encoding="utf-8")
    assert not runs[0].exists()
    assert sandbox.replay_project(project, lambda _c: None, [SandboxCheck("c", check)]).status == "failed"


def test_container_commands_are_quoted() -> None:
    assert container_command("app", "echo 'a b'", "linux") == "docker exec app sh -c 'echo '\"'\"'a b'\"'\"''"
    with pytest.raises(ValueError):
        container_command("app; reboot", "x", "linux")


@pytest.mark.docker
@pytest.mark.skipif(not docker_available() or os.environ.get("CI") == "true", reason="needs Docker")
def test_container_replay_leaves_the_live_container_alone() -> None:
    name = "sentinelloop-pytest"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    subprocess.run(
        ["docker", "run", "-d", "--name", name, "python:3.12-slim-bookworm", "sleep", "120"],
        check=True,
        capture_output=True,
    )
    try:
        sandbox = EphemeralSandbox(SandboxConfig())
        checks = [HealthCheck("cat /state", expect="^good")]
        good = sandbox.replay_container(name, "echo good > /state", checks, settle_seconds=0.2)
        assert good.status == "passed" and good.passes == 3, good
        assert sandbox.replay_container(name, "echo bad > /state", checks, settle_seconds=0.2).status == "failed"
        assert sandbox.replay_container(name, "rm -rf /", checks).status == "failed"
        live = subprocess.run(["docker", "exec", name, "ls", "/state"], capture_output=True)
        assert live.returncode != 0
        left = subprocess.run(
            ["docker", "ps", "-aq", "--filter", "name=sentinelloop-replay"], capture_output=True, text=True
        )
        assert left.stdout.strip() == ""
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@pytest.mark.docker
@pytest.mark.skipif(not docker_available() or os.environ.get("CI") == "true", reason="needs Docker")
def test_docker_project_sandbox_has_no_network(project: Path) -> None:
    sandbox = EphemeralSandbox(SandboxConfig(backend="docker", image="python:3.12-slim-bookworm"))

    def fix(copy: Path) -> None:
        (copy / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    def check(command: str) -> SandboxCheck:
        return SandboxCheck("c", lambda _cwd: CheckOutcome("c", False), command)

    works = check(f'"{sys.executable}" -c "import calc; assert calc.add(1, 1) == 2"')
    assert sandbox.replay_project(project, fix, [works]).status == "passed"
    assert sandbox.replay_project(project, lambda _c: None, [works]).status == "failed"
    online = check("python -c \"import socket; socket.create_connection(('1.1.1.1', 443), 3)\"")
    assert sandbox.replay_project(project, fix, [online]).status == "failed"
