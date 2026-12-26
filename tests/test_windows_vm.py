"""The part of the Windows test that decides which command made a change. The rest needs a real Windows computer."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proof"))

import windows_vm
from sentinelloop.adapters.cli_adapter import shell_argv


def started(pid: str, parent: str, line: str = "") -> dict[str, str]:
    return {"id": "4688", "ProcessId": parent, "NewProcessId": pid, "CommandLine": line}


def wrote(pid: str, path: str, rights: str = "0x2") -> dict[str, str]:
    return {
        "id": "4663",
        "ProcessId": pid,
        "ObjectType": "File",
        "ObjectName": path,
        "AccessMask": rights,
        "ProcessName": "a.exe",
    }


def test_changes_are_credited_to_the_right_command() -> None:
    line = " ".join(shell_argv("Get-Date", "windows"))
    rows = [
        started("0x10", hex(os.getpid()), line),
        started("0x20", "0x10"),
        wrote("0x20", "C:\\bad"),
        wrote("0x20", "C:\\only-read", "0x1"),
        wrote("0x99", "C:\\someone-else"),
        wrote("0x10", "C:\\Windows\\SystemTemp\\__PSScriptPolicyTest_abc.def.ps1"),
        {"id": "5156", "ProcessID": "16", "Direction": "%%14593", "DestAddress": "192.0.2.1", "DestPort": "81"},
        {"id": "5156", "ProcessID": "16", "Direction": "%%14593", "DestAddress": "127.0.0.1", "DestPort": "80"},
        {"id": "4689", "ProcessId": "0x20"},
        started("0x20", "0x99"),  # Windows uses numbers again
        wrote("0x20", "C:\\also-someone-else"),
    ]
    rows = [{**row, "time": f"2026-12-26T03:00:{second:02}.1234567Z"} for second, row in enumerate(rows)]
    rows.append(
        {"id": windows_vm.NEW, "time": "2026-12-26T03:00:01.5000000Z", "ProcessId": "0x10", "new": "registry a\\b"}
    )
    found, others, seen = windows_vm.attribute(rows, ["Get-Date"])
    assert found == {"Get-Date": ["?: connected to 192.0.2.1:81", "?: new registry a\\b", "a.exe: file C:\\bad"]}
    assert set(others) == {"a.exe: file C:\\someone-else", "a.exe: file C:\\also-someone-else"}
    assert seen == {"Get-Date"}


def test_every_listed_cmdlet_is_run() -> None:
    from sentinelloop.read_only import _FILTERS, _SOURCES

    words = {word.lower() for command in windows_vm.choose(1, 0) for word in command.split()}
    assert words >= {*_SOURCES, *_FILTERS}


def test_a_defender_update_is_not_a_change_but_a_new_rule_is() -> None:
    rule = "    {{{0}}}    REG_SZ    v2|Action=Allow|App=C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\{1}\\MsMpEng.exe|"
    old = rule.format("00F79A4D-051F-45A0-A66D-3FB5923F3AE8", "4.18.26100.4-0")
    new = rule.format("65C39DDE-F2F2-4082-A878-AC8A7F503023", "4.18.26110.10-0")
    clean = windows_vm.without_defender_updates
    assert not windows_vm.differences({"rules": clean(old)}, {"rules": clean(new)})
    changed = windows_vm.differences({"rules": clean(old)}, {"rules": clean(new.replace("Allow", "Block"))})
    assert len(changed) == 2
    assert windows_vm.differences({}, {"user x": "True"}) == ["user x: + True", "user x: - (missing)"]
