"""List the installed apps and the Windows build on this computer. Reads only, and only when the Hub asks.

Names, versions, and publishers are reported. User names, folders, and app data are not.
"""

from __future__ import annotations

import platform
import plistlib
import re
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from sentinelloop.adapters.cli_adapter import current_os, run_process
from sentinelloop.privacy import redact_secrets

MAX_APPS = 5000
MAX_TEXT = 120
_UNPRINTABLE = re.compile(r"[^\S ]|[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def clean_text(value: object, limit: int = MAX_TEXT) -> str:
    """Return one short line with no control, invisible, or text-direction characters."""
    return re.sub(r" +", " ", _UNPRINTABLE.sub(" ", str(value or ""))).strip()[:limit]


def clean_inventory(data: dict[str, Any]) -> dict[str, Any]:
    """Keep only the expected fields. The Hub runs this too, because any agent could send anything."""
    system = data.get("system") if isinstance(data.get("system"), dict) else {}
    rows = data.get("apps") if isinstance(data.get("apps"), list) else []
    apps: dict[tuple[str, str], dict[str, str]] = {}
    for row in rows or []:
        if len(apps) >= MAX_APPS:
            break
        if isinstance(row, dict) and (name := clean_text(redact_secrets(str(row.get("name") or "")))):
            app = {
                "name": name,
                "version": clean_text(row.get("version"), 60),
                "publisher": clean_text(row.get("publisher")),
            }
            apps.setdefault((name.lower(), app["version"]), app)

    def number(key: str) -> int:
        value = (system or {}).get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**7 else 0

    return {
        "system": {
            "build": number("build"),
            "revision": number("revision"),
            "server": (system or {}).get("server") is True,
        },
        "apps": sorted(apps.values(), key=lambda app: app["name"].lower()),
    }


def collect_inventory() -> dict[str, Any]:
    """Return the apps and the operating system build of this computer."""
    family = current_os()
    system: dict[str, Any] = {}
    if family == "windows":
        system, apps = _windows_build(), list(_windows_apps())
    elif family == "macos":
        apps = list(_macos_apps(Path("/Applications")))
    else:
        apps = _linux_packages()
        apps.append({"name": "linux-kernel", "version": platform.release()})
    return clean_inventory({"system": system, "apps": apps})


def _linux_packages() -> list[dict[str, str]]:
    # `ii` means installed. Removed packages can stay in the list with other states.
    result = run_process(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\n"], timeout=30)
    if result.exit_code == 0:
        rows = [line.split("\t") for line in result.stdout.splitlines() if line.startswith("ii")]
        return [{"name": row[1], "version": row[2]} for row in rows if len(row) == 3]
    result = run_process(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], timeout=30)
    if result.exit_code != 0:
        raise RuntimeError("This system has neither dpkg nor rpm, so its apps cannot be listed")
    rows = [line.split("\t") for line in result.stdout.splitlines()]
    return [{"name": row[0], "version": row[1]} for row in rows if len(row) == 2]


def _macos_apps(folder: Path) -> Iterator[dict[str, str]]:
    for path in sorted(folder.glob("*.app")):
        try:
            with (path / "Contents" / "Info.plist").open("rb") as stream:
                info = plistlib.load(stream)
        except (OSError, ValueError, plistlib.InvalidFileException):
            info = {}
        yield {"name": path.stem, "version": str(info.get("CFBundleShortVersionString", ""))}


if sys.platform == "win32":
    import winreg

    _UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

    def _values(key: Any, names: Iterable[str]) -> dict[str, Any]:
        found = {}
        for name in names:
            try:
                found[name] = winreg.QueryValueEx(key, name)[0]
            except OSError:
                continue
        return found

    def _subkeys(key: Any) -> Iterator[str]:
        for index in range(winreg.QueryInfoKey(key)[0]):
            try:
                yield winreg.EnumKey(key, index)
            except OSError:
                return

    def _windows_build() -> dict[str, Any]:
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, access
        ) as key:
            info = _values(key, ("CurrentBuildNumber", "UBR", "InstallationType"))
        build = str(info.get("CurrentBuildNumber", ""))
        return {
            "build": int(build) if build.isdigit() else 0,
            "revision": info.get("UBR", 0),
            "server": str(info.get("InstallationType", "")).startswith("Server"),
        }

    def _windows_apps() -> Iterator[dict[str, str]]:
        """Read the uninstall lists. `Win32_Product` is avoided, because asking for it repairs every package."""
        places = [
            (winreg.HKEY_LOCAL_MACHINE, _UNINSTALL, winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, _UNINSTALL, winreg.KEY_WOW64_32KEY),
        ]
        # Apps installed for one person. Only the people signed in now have their list loaded.
        with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
            places += [(winreg.HKEY_USERS, rf"{sid}\{_UNINSTALL}", 0) for sid in _subkeys(users)]
        for root, path, view in places:
            try:
                folder = winreg.OpenKey(root, path, 0, winreg.KEY_READ | view)
            except OSError:
                continue
            with folder:
                for name in list(_subkeys(folder)):
                    try:
                        with winreg.OpenKey(folder, name) as key:
                            info = _values(
                                key, ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName")
                            )
                    except OSError:
                        continue
                    if info.get("DisplayName") and info.get("SystemComponent") != 1 and not info.get("ParentKeyName"):
                        yield {
                            "name": str(info["DisplayName"]),
                            "version": str(info.get("DisplayVersion", "")),
                            "publisher": str(info.get("Publisher", "")),
                        }

else:

    def _windows_build() -> dict[str, Any]:
        raise RuntimeError("Windows only")

    def _windows_apps() -> Iterator[dict[str, str]]:
        raise RuntimeError("Windows only")
