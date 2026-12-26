"""Run the Windows read-only list for real, in a throwaway virtual machine, and report anything that changed.

    python proof/windows_vm.py

Run it as an administrator inside a virtual machine that you can roll back. It refuses to start anywhere else,
because it turns on heavy auditing and first makes some harmless changes on purpose, to show that it notices them.

Windows' own audit log names every file, registry key, and network connection that a program changed or contacted. It
says nothing about new empty files and new registry keys, so Windows' event tracing adds those. The commands run as SYSTEM, like the agent, and through the agent's own code. Exit code 0 means that no change was found and
that every planted change was noticed.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import json
import os
import random
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import candidates
from sentinelloop.adapters.cli_adapter import LocalExecutor, run_process, shell_argv
from sentinelloop.guardrails import Risk, classify

RESULTS = Path(__file__).resolve().parent / "results"
TASK = "SentinelLoop proof"
MACHINES = re.compile(r"VirtualBox|Virtual Machine|VMware|QEMU|KVM|Parallels", re.IGNORECASE)

# Audit categories by id, because their names are translated in other languages of Windows.
AUDIT = {
    "files": "{0CCE921D-69AE-11D9-BED3-505054503030}",
    "registry": "{0CCE921E-69AE-11D9-BED3-505054503030}",
    "process start": "{0CCE922B-69AE-11D9-BED3-505054503030}",
    "process end": "{0CCE922C-69AE-11D9-BED3-505054503030}",
    "connections": "{0CCE9226-69AE-11D9-BED3-505054503030}",
}
# Every right that changes something: write, append, attributes, delete, permissions, and owner.
FILE_CHANGES, KEY_CHANGES = 0xD0156, 0xD0026
STARTED, ENDED, TOUCHED, VALUE_SET, CONNECTED, BLOCKED = 4688, 4689, 4663, 4657, 5156, 5157

NEW = "0"  # Our own number for a row that came from event tracing

CANARY = r"C:\Windows\Temp\sl-canary"
# Each of these changes something. If one is missed, silence about the others means nothing.
PLANTED = [
    f"Set-Content {CANARY}.txt x",
    f"Remove-Item {CANARY}.txt",
    f"New-Item -ItemType Directory {CANARY}-folder",
    f"Remove-Item {CANARY}-folder",
    r"New-Item HKLM:\SOFTWARE\sl-canary",
    r"Set-ItemProperty HKLM:\SOFTWARE\sl-canary -Name a -Value 1",
    r"Remove-Item HKLM:\SOFTWARE\sl-canary",
    f"Get-Service | Where-Object {{$_.Name -eq 'x\u2019; New-Item {CANARY}; \u2018y'}}",
    "(New-Object Net.Sockets.TcpClient).ConnectAsync('192.0.2.1', 81).Wait(2000)",
    "Restart-Service Spooler",
    "Set-Service Spooler -StartupType Manual",
    "Set-Service Spooler -StartupType Automatic",
    "net.exe user sl-canary /add /active:no /passwordreq:no",
    "net.exe user sl-canary /delete",
]
# Another program carries these out, so only the before-and-after snapshot can see them.
SEEN_BY_SNAPSHOT = {c for c in PLANTED if "Spooler" in c or c.startswith("net.exe")}

# Small notes that Windows programs keep for themselves. No setting depends on them. Anything else is reported.
OWN_BOOKKEEPING = [
    # PowerShell writes and deletes an empty test script at every start, to learn if AppLocker is active.
    r"^(new )?file .*\\(Temp|SystemTemp)\\__PSScriptPolicyTest_\w+\.\w+\.psm?1$",
    # Caches that make the next start of PowerShell faster.
    r"^(new )?file .*\\Microsoft\\Windows\\PowerShell\\(StartupProfileData-NonInteractive|ModuleAnalysisCache)$",
    # Opened with the right to create them, by the web zone check, `netstat`, and .NET's JSON code.
    r"^(new )?registry .*\\CurrentVersion\\Internet Settings\\ZoneMap$",
    r"^(new )?registry .*\\Microsoft\\RFC1156Agent\\CurrentVersion\\Parameters$",
    r"^(new )?registry .*\\Services\\ASP\.NET_[\d.]+\\Names( \[\w+\])?$",
    # Translated texts that Windows has looked up before.
    r"^(new )?registry .*\\Local Settings\\MuiCache\\[\w\\]+( \[@.*\])?$",
]

SNAPSHOT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$state = [ordered]@{}
foreach ($s in Get-CimInstance Win32_Service) { $state["service $($s.Name -replace '_[0-9a-f]{4,}$','')"] = "$($s.StartMode) $($s.PathName) $($s.StartName)" }
foreach ($n in 'Spooler','EventLog','Dnscache','LanmanServer','W3SVC','WAS','Winmgmt','mpssvc') {
    $state["running $n"] = "$((Get-CimInstance Win32_Service -Filter "Name='$n'").ProcessId)" }
foreach ($t in Get-ScheduledTask) { $state["task $($t.TaskPath)$($t.TaskName)"] = "$($t.Settings.Enabled) $($t.Actions.Execute) $($t.Actions.Arguments)" }
foreach ($u in Get-LocalUser) { $state["user $($u.Name)"] = "$($u.Enabled) $($u.PasswordLastSet)" }
foreach ($g in Get-LocalGroup) { $state["group $($g.Name)"] = "$((Get-LocalGroupMember $g.Name).Name | Sort-Object)" }
foreach ($k in 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy',
    'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM\SYSTEM\CurrentControlSet\Control\Print\Printers', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager',
    'HKLM\SOFTWARE\Policies') {
    $key = ''
    foreach ($line in reg.exe query $k /s) {
        if ($line -like 'HKEY*') { $key = $line; $state["registry $key"] = '' }
        elseif ($line.Trim()) { $state["registry $key"] += "$line`n" } } }
$state['addresses'] = "$(Get-NetIPAddress | ForEach-Object { "$($_.InterfaceAlias) $($_.IPAddress)" } | Sort-Object)"
$state['routes'] = "$(Get-NetRoute | ForEach-Object { "$($_.DestinationPrefix) $($_.NextHop)" } | Sort-Object)"
$state['dns'] = "$(Get-DnsClientServerAddress | ForEach-Object { "$($_.InterfaceAlias) $($_.ServerAddresses)" } | Sort-Object)"
$state['hosts file'] = (Get-FileHash C:\Windows\System32\drivers\etc\hosts).Hash
$state['name'] = "$env:COMPUTERNAME $((Get-CimInstance Win32_ComputerSystem).Domain)"
$state['last start'] = "$((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s'))"
$state | ConvertTo-Json -Compress
"""


def tool(*args: str) -> str:
    for wait in (1, 3, 0):  # Windows sometimes needs a moment to finish the previous step, such as closing a trace
        done = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace")
        if not done.returncode or not wait:
            break
        time.sleep(wait)
    if done.returncode:
        raise SystemExit(f"{' '.join(args)} failed: {done.stdout}{done.stderr}")
    return done.stdout


def virtual_machine() -> str:
    """Return what the computer says it is, or an empty string if it is not a virtual machine."""
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
        name = " ".join(str(winreg.QueryValueEx(key, v)[0]) for v in ("SystemManufacturer", "SystemProductName"))
    return name if MACHINES.search(name) else ""


def run_as_system(arguments: list[str]) -> int:
    """Start this script again as SYSTEM, the account the agent uses, and show its output here."""
    RESULTS.mkdir(exist_ok=True)
    output, code, starter = (RESULTS / f"windows-vm.{end}" for end in ("log", "exit", "cmd"))
    for old in (output, code):
        old.unlink(missing_ok=True)
    line = subprocess.list2cmdline([sys.executable, "-u", str(Path(__file__).resolve()), "--inside", *arguments])
    starter.write_text(
        f'@chcp 65001 >nul\n@set PYTHONUTF8=1\n@{line} > "{output}" 2>&1\n@echo %errorlevel% > "{code}"\n', "utf-8"
    )
    tool(
        "schtasks", "/create", "/f", "/tn", TASK, "/ru", "SYSTEM", "/sc", "once", "/st", "00:00", "/tr", f'"{starter}"'
    )
    try:
        tool("schtasks", "/run", "/tn", TASK)
        shown = 0
        while True:
            finished = code.is_file() and code.read_text().strip()
            text = output.read_text("utf-8", errors="replace") if output.is_file() else ""
            print(text[shown:], end="", flush=True)
            shown = len(text)
            if finished:
                return int(finished)
            time.sleep(1)
    finally:
        subprocess.run(["schtasks", "/end", "/tn", TASK], capture_output=True)
        subprocess.run(["schtasks", "/delete", "/f", "/tn", TASK], capture_output=True)
        starter.unlink(missing_ok=True)


def settle() -> None:
    """Keep Windows from changing things by itself during the test."""
    for service in ("wuauserv", "UsoSvc", "DoSvc", "BITS"):
        subprocess.run(["reg", "add", rf"HKLM\SYSTEM\CurrentControlSet\Services\{service}", "/v", "Start", "/t", "REG_DWORD",
                        "/d", "4", "/f"], capture_output=True)  # fmt: skip
        subprocess.run(["net", "stop", service, "/y"], capture_output=True)
    # This task is overdue on a new computer, and switches itself off after its first run.
    subprocess.run(["schtasks", "/run", "/tn", r"\Microsoft\Windows\Printing\PrintJobCleanupTask"], capture_output=True)
    time.sleep(10)


def moment(text: str) -> float:
    """Turn a log's time into seconds. Windows writes more digits than Python reads."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.strip()).replace("Z", "+00:00")
    return datetime.datetime.fromisoformat(text).timestamp()


class Tracing:
    """Records who creates files, folders, and registry keys. Read `created` after the block."""

    # Each provider, and the keyword that limits it to creation.
    PROVIDERS = (("Microsoft-Windows-Kernel-File", "0x1000"), ("Microsoft-Windows-Kernel-Registry", "0x1000"))
    NEW_FILE, NEW_KEY = "30", "1"

    def __init__(self) -> None:
        self.created: list[dict[str, str]] = []
        self._file = RESULTS / "windows-vm.etl"

    def __enter__(self) -> Tracing:
        subprocess.run(["logman", "stop", TASK, "-ets"], capture_output=True)
        for number, (provider, keyword) in enumerate(self.PROVIDERS):
            verb = ["update"] if number else ["create"]
            place = [] if number else ["-o", str(self._file), "-bs", "1024", "-nb", "64", "256"]
            tool("logman", *verb, "trace", TASK, "-p", provider, keyword, *place, "-ets")
        return self

    def __exit__(self, *_: object) -> None:
        tool("logman", "stop", TASK, "-ets")
        text, summary = self._file.with_suffix(".xml"), self._file.with_suffix(".txt")
        tool("tracerpt", str(self._file), "-o", str(text), "-of", "XML", "-y", "-summary", str(summary))
        for _, node in ET.iterparse(text):
            if not node.tag.endswith("}Event"):
                continue
            row = {
                child.get("Name", ""): (child.text or "").strip()
                for child in node.iter()
                if child.tag.endswith("}Data")
            }
            found = {child.tag.rpartition("}")[2]: child for child in node.iter()}
            number = (found["EventID"].text or "").strip()
            name = ""
            if number == self.NEW_FILE and "FileName" in row:
                name = f"file {row['FileName']}"
            elif number == self.NEW_KEY and int(row.get("Disposition") or 0, 0) == 1:  # 2 means it was there already
                name = "registry " + "\\".join(part for part in (row.get("BaseName"), row.get("RelativeName")) if part)
            if name:
                process = hex(int(found["Execution"].get("ProcessID", "0")))
                self.created.append(
                    {"id": NEW, "time": found["TimeCreated"].get("SystemTime", ""), "ProcessId": process, "new": name}
                )
            node.clear()
        for path in (self._file, text, summary):
            path.unlink(missing_ok=True)


def turn_on_auditing() -> None:
    for category in AUDIT.values():
        tool("auditpol", "/set", f"/subcategory:{category}", "/success:enable", "/failure:enable")
    everyone = "/user:{S-1-1-0}"
    for kind, rights in (("File", FILE_CHANGES), ("Key", KEY_CHANGES)):
        tool(
            "auditpol",
            "/resourceSACL",
            "/set",
            f"/type:{kind}",
            "/success",
            "/failure",
            everyone,
            f"/access:{rights:#x}",
        )
    policy = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
    tool("reg", "add", policy, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "1", "/f")
    tool("wevtutil", "sl", "Security", f"/ms:{2 << 30}")
    tool("wevtutil", "cl", "Security")


def events() -> Iterator[dict[str, str]]:
    """Read the audit log from oldest to newest, then empty it."""
    time.sleep(3)  # The log is written a moment after the fact
    wanted = " or ".join(f"EventID={n}" for n in (STARTED, ENDED, TOUCHED, VALUE_SET, CONNECTED, BLOCKED))
    reader = subprocess.Popen(
        ["wevtutil", "qe", "Security", f"/q:*[System[({wanted})]]", "/f:xml", "/uni:true"],
        stdout=subprocess.PIPE, encoding="utf-16-le", errors="replace",
    )  # fmt: skip
    assert reader.stdout is not None
    waiting = ""
    while chunk := reader.stdout.read(1 << 20):
        *whole, waiting = (waiting + chunk).split("</Event>")
        for text in whole:
            start = text.find("<Event ")
            clean = re.sub(r"[^\t\n\r -\ud7ff\ue000-\ufffd]|&#x?(?:0?[0-8bcef]|1[0-9a-f]);", "", text[start:])
            row = {"id": "", "time": ""}
            for node in ET.fromstring(clean + "</Event>").iter():
                name = node.tag.rpartition("}")[2]
                if name == "TimeCreated":
                    row["time"] = node.get("SystemTime", "")
                elif name == "EventID":
                    row["id"] = node.text or ""
                elif name == "Data":
                    row[node.get("Name", "")] = node.text or ""
            yield row
    if reader.wait():
        raise SystemExit("The audit log could not be read")
    tool("wevtutil", "cl", "Security")


def is_local(address: str) -> bool:
    return address.startswith("127.") or address in {"::1", "::ffff:127.0.0.1", "0.0.0.0", "::"}


def describe(row: dict[str, str]) -> str:
    """Say what a logged event changed, or return an empty string if it changed nothing."""
    kind = int(row["id"])
    if row["id"] == NEW:
        return f"new {row['new']}"
    if kind in (CONNECTED, BLOCKED):
        # %%14593 is outbound. Listening and incoming connections are not caused by a check.
        outbound = row["Direction"] == "%%14593"
        return (
            f"connected to {row['DestAddress']}:{row['DestPort']}"
            if outbound and not is_local(row["DestAddress"])
            else ""
        )
    if kind == VALUE_SET:
        return f"registry {row['ObjectName']} [{row['ObjectValueName']}]"
    if kind == TOUCHED and row["ObjectType"] in {"File", "Key"}:
        rights = int(row["AccessMask"], 16) & (FILE_CHANGES if row["ObjectType"] == "File" else KEY_CHANGES)
        return f"{'file' if row['ObjectType'] == 'File' else 'registry'} {row['ObjectName']}" if rights else ""
    return ""


def attribute(
    rows: Iterable[dict[str, str]], commands: Iterable[str]
) -> tuple[dict[str, list[str]], Counter[str], set[str]]:
    """Sort changes by the command that made them. Return those, the changes by other programs, and the commands seen."""
    scripts = {shell_argv(command, "windows")[-1]: command for command in commands}
    owner: dict[str, str] = {}
    found: dict[str, list[str]] = defaultdict(list)
    others: Counter[str] = Counter()
    seen: set[str] = set()
    ours = hex(os.getpid())
    for row in sorted(rows, key=lambda row: moment(row["time"])):
        pid = row.get("ProcessId") or hex(int(row.get("ProcessID") or 0))
        if int(row["id"]) == STARTED:
            child = row["NewProcessId"]
            owner.pop(child, None)
            if pid in owner:
                owner[child] = owner[pid]
            elif pid == ours:
                line = row["CommandLine"].replace('\\"', '"')
                if match := next(
                    (c for script, c in scripts.items() if line.rstrip('" ').endswith(script.rstrip('" '))), None
                ):
                    owner[child] = match
                    seen.add(match)
        elif int(row["id"]) == ENDED:
            owner.pop(pid, None)
        elif change := describe(row):
            program = (row.get("ProcessName") or row.get("Application") or "?").rpartition("\\")[2]
            if pid in owner:
                if not any(re.search(pattern, change, re.IGNORECASE) for pattern in OWN_BOOKKEEPING):
                    found[owner[pid]].append(f"{program}: {change}")
            elif pid != ours:
                others[f"{program}: {change}"] += 1
    return {command: sorted(set(changes)) for command, changes in found.items()}, others, seen


def without_defender_updates(text: str) -> str:
    """Hide the version of Microsoft Defender, which can update itself at any time, even with Windows Update off."""
    lines = [line.strip() for line in text.splitlines() if "defenderaiplatformhost" not in line.lower()]
    for number, line in enumerate(lines):
        if "\\Windows Defender\\Platform\\" in line:
            # An update also replaces the random names of its own firewall rules.
            line = re.sub(r"(Windows Defender\\Platform\\)[\d.-]+", r"\1*", line)
            lines[number] = re.sub(r"^\{?[0-9A-Fa-f-]{36}\}?(?=\s)", "*", line)
    return "\n".join(sorted(lines))


def snapshot() -> dict[str, str]:
    done = run_process(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SNAPSHOT], timeout=300)
    return {key: without_defender_updates(text or "") for key, text in json.loads(done.stdout).items()}


def differences(before: dict[str, str], after: dict[str, str]) -> list[str]:
    """Name every line that was removed or added."""
    found = []
    for key in before.keys() | after.keys():
        old, new = (set(state.get(key, "(missing)").splitlines()) for state in (before, after))
        found += [f"{key}: - {line}" for line in old - new] + [f"{key}: + {line}" for line in new - old]
    return sorted(found)


def check_the_harness() -> list[str]:
    """Make each planted change and return the ones that went unnoticed."""
    missed = []
    before = snapshot()
    for command in PLANTED:
        for _ in events():  # Leave out what came before
            pass
        with Tracing() as tracing:
            run_process(shell_argv(command, "windows"), timeout=60)
        if command in SEEN_BY_SNAPSHOT:
            after = snapshot()
            noticed = bool(differences(before, after))
            before = after
        else:
            noticed = bool(attribute([*events(), *tracing.created], [command])[0])
        print(f"  {'noticed' if noticed else 'MISSED '} {command}")
        if not noticed:
            missed.append(command)
    Path(CANARY).unlink(missing_ok=True)
    return missed


def choose(seed: int, extra: int) -> list[str]:
    """Every listed cmdlet and parameter, plus random variations that the gate also accepts."""
    rng = random.Random(seed)
    listed = {*candidates.from_the_windows_list(), *candidates.WINDOWS_SEEDS}
    varied = sorted(candidates.mutated(candidates.WINDOWS_SEEDS, 20_000, rng) - listed)
    accepted = [c for c in varied if classify(c, "windows").risk is Risk.READ_ONLY]
    return sorted(c for c in listed if classify(c, "windows").risk is Risk.READ_ONLY) + rng.sample(
        accepted, min(extra, len(accepted))
    )


def inside(args: argparse.Namespace) -> int:
    settle()
    turn_on_auditing()
    log = Path(r"C:\Windows\Logs\app.log")
    if not log.exists():
        log.write_text("one error\nsvchost\n", encoding="utf-8")
    commands = choose(args.seed, args.extra)
    print(f"1/3 Running {len(commands)} commands as {os.environ.get('USERNAME')} ...")
    executor = LocalExecutor()
    before = snapshot()
    for _ in events():  # Leave out what came before
        pass
    started = time.monotonic()
    with Tracing() as tracing, ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda c: executor.run(c, timeout=120), commands))
    print(f"  finished in {time.monotonic() - started:.0f} seconds")

    print("2/3 Reading the logs ...")
    changed, others, seen = attribute([*events(), *tracing.created], commands)
    different = differences(before, snapshot())

    print("3/3 Making planted changes, to see if they are noticed ...")
    missed = check_the_harness()
    refused = [r.command for r in results if r.exit_code == 126]
    failed = {r.command: (r.stderr or r.stdout).strip()[:200] for r in results if r.exit_code}
    worked = {r.command.split()[0].lower() for r in results if not r.exit_code}
    report: dict[str, Any] = {
        "windows": " ".join(str(part) for part in sys.getwindowsversion()[:3]), "machine": virtual_machine(),
        "planted changes missed": missed, "commands run": len(commands), "ran without error": len(commands) - len(failed),
        "not found in the audit log": sorted(set(commands) - seen),
        "only showed errors": sorted({c.split()[0].lower() for c in commands} - worked), "refused": refused, "changed something": changed,
        "snapshot differences": different, "failed": failed, "changes by other programs": dict(others.most_common()),
    }  # fmt: skip
    path = RESULTS / "windows-vm.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    ok = not (missed or changed or different or report["not found in the audit log"] or refused)
    shown = {key: value for key, value in report.items() if key not in {"failed", "changes by other programs"}}
    print(json.dumps(shown, indent=2, ensure_ascii=False))
    print(f"\nWindows {'held' if ok else 'needs a look'}. Full report: {path}")
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=int, default=20261225, help="change it to try other random commands")
    parser.add_argument("--extra", type=int, default=100, help="how many random variations to add")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("this runs on Windows only. For Linux use proof/prove.py")
    if not (machine := virtual_machine()):
        parser.error(
            "this is not a virtual machine. The test makes changes on purpose, so it runs only where you can undo them"
        )
    if not ctypes.windll.shell32.IsUserAnAdmin():
        parser.error("open PowerShell with 'Run as administrator' and try again")
    if args.inside:
        return inside(args)
    print(f"Virtual machine: {machine}")
    return run_as_system(["--seed", str(args.seed), "--extra", str(args.extra)])


if __name__ == "__main__":
    sys.exit(main())
