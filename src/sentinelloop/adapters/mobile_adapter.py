"""Bridges to Android (adb) and iOS or iPadOS (libimobiledevice)."""

from __future__ import annotations

import re
import shutil
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from sentinelloop.adapters.cli_adapter import run_process
from sentinelloop.models import CheckOutcome, CommandResult, Fault

Runner = Callable[[Sequence[str], float], CommandResult]

_ANDROID_FAULT = re.compile(r"FATAL EXCEPTION|\bANR in\b|Fatal signal \d+|Force finishing activity")
_SERIAL = re.compile(r"^[\w.:-]{1,64}$")
_WIRELESS = re.compile(r"^[\w.-]{1,253}:\d{2,5}$")
_PACKAGE = re.compile(r"^[A-Za-z]\w*(\.\w+)+$")


@dataclass(frozen=True)
class MobileDevice:
    id: str
    platform: str
    state: str
    model: str = ""


def _default_runner(argv: Sequence[str], timeout: float) -> CommandResult:
    return run_process(list(argv), timeout=timeout)


def _checked(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not pattern.match(value):
        raise ValueError(f"Not a valid {label}: {value!r}")
    return value


class AndroidBridge:
    """Reads logs from, and simulates touches on, a phone in developer mode."""

    def __init__(self, runner: Runner = _default_runner) -> None:
        self._run = runner

    @staticmethod
    def available() -> bool:
        return shutil.which("adb") is not None

    def _adb(self, serial: str, *args: str, timeout: float = 30) -> CommandResult:
        return self._run(["adb", "-s", _checked(serial, _SERIAL, "device serial"), *args], timeout)

    def devices(self) -> list[MobileDevice]:
        found = []
        for line in self._run(["adb", "devices", "-l"], 15).stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                model = next((p.split(":", 1)[1] for p in parts if p.startswith("model:")), "")
                found.append(MobileDevice(parts[0], "android", parts[1], model))
        return found

    def connect(self, address: str) -> CommandResult:
        """Connect over Wi-Fi to `host:port`. The phone must already trust this computer."""
        return self._run(["adb", "connect", _checked(address, _WIRELESS, "wireless address")], 20)

    def recent_faults(self, serial: str, lines: int = 2000) -> CheckOutcome:
        """Scan recent logs for app crashes and freezes."""
        name = f"android: {serial}"
        result = self._adb(serial, "logcat", "-d", "-v", "brief", "-t", str(lines), "*:E")
        if not result.ok:
            fault = Fault("mobile", "Cannot read the phone's log", result.output, target=serial)
            return CheckOutcome(name, False, fault)
        rows = result.stdout.splitlines()
        for index, row in enumerate(rows):
            if _ANDROID_FAULT.search(row):
                context = "\n".join(rows[index : index + 40])
                title = next((r.split(": ", 1)[-1] for r in rows[index + 1 : index + 4] if "Exception" in r), row)
                return CheckOutcome(name, False, Fault("mobile", title[:110], context, target=serial))
        return CheckOutcome(name, True, detail="no crashes in the recent log")

    def tap(self, serial: str, x: int, y: int) -> CommandResult:
        return self._adb(serial, "shell", "input", "tap", str(int(x)), str(int(y)))

    def swipe(self, serial: str, start: tuple[int, int], end: tuple[int, int], ms: int = 300) -> CommandResult:
        points = [str(int(v)) for v in (*start, *end, ms)]
        return self._adb(serial, "shell", "input", "swipe", *points)

    def type_text(self, serial: str, text: str) -> CommandResult:
        """Type plain text. The phone's shell sees this value, so only safe characters are allowed."""
        if not re.fullmatch(r"[\w .,@+-]{1,200}", text, re.ASCII):
            raise ValueError("Only letters, digits, spaces, and . , @ + - can be typed")
        return self._adb(serial, "shell", "input", "text", text.replace(" ", "%s"))

    def launch(self, serial: str, package: str) -> CommandResult:
        package = _checked(package, _PACKAGE, "package name")
        return self._adb(serial, "shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1")

    def exercise(self, serial: str, package: str, events: int = 300) -> CheckOutcome:
        """Send random touches to one app. System keys are off so nothing else is affected."""
        package = _checked(package, _PACKAGE, "package name")
        result = self._adb(
            serial, "shell", "monkey", "-p", package, "--pct-syskeys", "0", "--throttle", "50",
            "-s", "42", str(int(events)), timeout=events * 0.2 + 30,
        )  # fmt: skip
        if result.ok and "CRASH" not in result.output and "NOT RESPONDING" not in result.output:
            return CheckOutcome(f"android app: {package}", True, detail=f"{events} touches, no crashes")
        fault = Fault("mobile", f"{package} crashed under random touches", result.output, target=serial)
        return CheckOutcome(f"android app: {package}", False, fault)


class IosBridge:
    """Reads device details and crash reports through libimobiledevice."""

    def __init__(self, runner: Runner = _default_runner) -> None:
        self._run = runner

    @staticmethod
    def available() -> bool:
        return shutil.which("idevice_id") is not None

    def devices(self) -> list[MobileDevice]:
        found = []
        for udid in self._run(["idevice_id", "-l"], 15).stdout.split():
            if _SERIAL.match(udid):
                model = self._run(["ideviceinfo", "-u", udid, "-k", "ProductType"], 15)
                found.append(MobileDevice(udid, "ios", "device" if model.ok else "untrusted", model.stdout.strip()))
        return found

    def recent_faults(self, udid: str) -> CheckOutcome:
        """Copy crash reports to a temporary folder (leaving the originals) and read the newest one."""
        name = f"ios: {udid}"
        _checked(udid, _SERIAL, "device ID")
        with tempfile.TemporaryDirectory(prefix="sentinelloop-ios-") as folder:
            result = self._run(["idevicecrashreport", "-u", udid, "-k", folder], 120)
            if not result.ok:
                fault = Fault("mobile", "Cannot read the device's crash reports", result.output, target=udid)
                return CheckOutcome(name, False, fault)
            reports = sorted(Path(folder).rglob("*.ips"), key=lambda path: path.stat().st_mtime)
            if not reports:
                return CheckOutcome(name, True, detail="no crash reports")
            newest = reports[-1]
            text = newest.read_text(encoding="utf-8", errors="replace")[:20_000]
            app = newest.name.split("-")[0]
            return CheckOutcome(name, False, Fault("mobile", f"{app} crashed", text, target=udid))


def check_connected_devices(*, android: bool, ios: bool) -> list[CheckOutcome]:
    """Scan every connected phone or tablet for recent crashes."""
    outcomes: list[CheckOutcome] = []
    for enabled, bridge, label in ((android, AndroidBridge(), "android"), (ios, IosBridge(), "ios")):
        if not enabled:
            continue
        tool = "adb" if label == "android" else "libimobiledevice"
        if not bridge.available():
            fault = Fault("mobile", f"{tool} is not installed", f"Install {tool} to check {label} devices.")
            outcomes.append(CheckOutcome(label, False, fault))
            continue
        ready = [device for device in bridge.devices() if device.state == "device"]
        if not ready:
            fault = Fault("mobile", f"No {label} device is connected and trusted", "Connect and unlock the device.")
            outcomes.append(CheckOutcome(label, False, fault))
        outcomes += [bridge.recent_faults(device.id) for device in ready]
    return outcomes
