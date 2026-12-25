"""Watch serial hardware for crash and reset messages. Reads only, never writes."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from typing import Any

from sentinelloop.models import CheckOutcome, Fault

_DEVICE_FAULT = re.compile(
    r"(?i)guru meditation|kernel panic|\bpanic\b|hard ?fault|bus ?fault|usage ?fault|mem(?:ory)?manage fault"
    r"|stack (?:overflow|smashing)|brown-?out|watchdog|wdt reset|assert(?:ion)? failed|abort\(\)|out of memory"
    r"|\berror\b|\bfatal\b"
)


def _open_serial(port: str, baud: int) -> Any:
    try:
        import serial
    except ImportError as exc:
        raise RuntimeError("Serial monitoring needs the `device` extra: pip install 'sentinelloop[device]'") from exc
    return serial.serial_for_url(port, baudrate=baud, timeout=0.25)


def list_ports() -> list[dict[str, str]]:
    """List serial ports on this machine."""
    try:
        from serial.tools import list_ports as tools
    except ImportError:
        return []
    return [{"port": p.device, "description": p.description or ""} for p in tools.comports()]


def monitor(
    port: str,
    baud: int = 115200,
    seconds: float = 10,
    *,
    opener: Callable[[str, int], Any] = _open_serial,
    clock: Callable[[], float] = time.monotonic,
) -> CheckOutcome:
    """Read a serial stream for a fixed time and report the first fault with its context."""
    name = f"serial: {port}"
    try:
        connection = opener(port, baud)
    except (OSError, RuntimeError, ValueError) as exc:
        fault = Fault("device", f"Cannot open {port}", str(exc), target=port)
        return CheckOutcome(name, False, fault)
    lines: list[str] = []
    fault_at: int | None = None
    deadline = clock() + seconds
    try:
        while clock() < deadline:
            raw = connection.readline()
            if not raw:
                continue
            lines.append(raw.decode("utf-8", "replace").rstrip())
            if fault_at is None and _DEVICE_FAULT.search(lines[-1]):
                fault_at = len(lines) - 1
            if fault_at is not None and len(lines) - fault_at >= 30:
                break
    except OSError as exc:
        fault = Fault("device", f"{port} disconnected", f"{exc}\n" + "\n".join(lines[-20:]), target=port)
        return CheckOutcome(name, False, fault)
    finally:
        connection.close()
    if fault_at is None:
        return CheckOutcome(name, True, detail=f"{len(lines)} lines, no faults")
    context = "\n".join(lines[max(0, fault_at - 10) : fault_at + 30])
    return CheckOutcome(name, False, Fault("device", f"{port}: {lines[fault_at][:90]}", context, target=port))
