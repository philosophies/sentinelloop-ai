"""The read-only list: known holes stay shut, useful commands still work, and small changes are refused."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sentinelloop.guardrails import Risk, classify, refuse
from sentinelloop.read_only import _FILTERS, _LINUX, _MACOS, _SOURCES, why_not_read_only

# Nearly all of these ran without approval in version 0.1.0. The rest were found while tightening the list.
LINUX_HOLES = [
    "sort --outpu=/etc/hosts /etc/passwd",
    "sort --compress-prog=/tmp/x /var/log/syslog",
    "dmesg --clea",
    "ss --kil dst 10.0.0.1",
    "journalctl --rotat",
    "journalctl --vacuum-s=1K",
    "systemctl status -H admin@evil nginx",
    "systemctl show --host=evil nginx",
    "lsof -Db",
    "nginx -t",
    "nginx",
    "adb devices",
    "curl http://127.0.0.1:8080/admin/restart",
    "curl http://127.0.0.1/?action=delete",
    "head /dev/watchdog",
    "cat /home/alice/notes.txt",
    "lpstat -h evil:631 -t",
    "ip -b /tmp/commands addr",
    "ip link -br",
    "tail -f /var/log/syslog",
]
WINDOWS_HOLES = [
    "Get-Service | Where-Object {$_.Name -eq 'x\u2019; Restart-Computer; \u2018y'}",
    "Get-Service | Where-Object {$_.Name -eq 'x & shutdown /r & y'}",
    "Get-Service \u2013ComputerName evil",
    "Get-Service -Comp evil",
    "Get-Process -Computer evil",
    "Get-Content //evil/share/x.log",
    "Get-Content D:\\x.log",
    "Get-Content C:\\Windows\\..\\Users\\a\\x.log",
    "Test-ComputerSecureChannel -Repair",
    "Test-ComputerSecureChannel -Rep",
    "Get-CimInstance -ClassName Win32_Product",
    "Get-CimInstance Win32_Product",
    "Get-PackageProvider -Name NuGet -ForceBootstrap",
    "Get-WindowsUpdateLog",
    "Get-Service | Get-Content",
    "tasklist -s evil",
]


@pytest.mark.parametrize("command", LINUX_HOLES)
def test_holes_in_the_first_linux_list_stay_shut(command: str) -> None:
    for family in ("linux", "macos"):
        assert classify(command, family).risk is not Risk.READ_ONLY
        assert refuse(command, family) is not None


@pytest.mark.parametrize("command", WINDOWS_HOLES)
def test_holes_in_the_first_windows_list_stay_shut(command: str) -> None:
    assert classify(command, "windows").risk is not Risk.READ_ONLY
    assert refuse(command, "windows") is not None


LINUX_USEFUL = [
    "uname -a", "uptime", "id", "hostname", "echo ok", "df -h", "df -P /", "du -sh /var/log", "du -h --max-depth=1 /var",
    "free -m", "vmstat 1 3", "ps aux", "ps -ef", "ps aux --sort=-%mem | head -n 15", "ps -e -o pid,comm | head -5",
    "pgrep -a nginx", "ls -la /var/log", "stat /etc/hosts", "ss -ltnp", "netstat -tuln", "lsof -nP -iTCP:80 -sTCP:LISTEN",
    "ip addr", "ip addr show eth0", "ip -br addr", "ip route", "curl -fsS -m 10 -o /dev/null http://127.0.0.1:80/",
    "curl -sI http://localhost:8080/healthz", "systemctl status nginx", "systemctl status app --no-pager --lines=30",
    "systemctl is-active app@1.service", "systemctl show app -p NRestarts -p Result", "systemctl --failed",
    "systemctl list-units --state=failed --no-pager", "journalctl -u nginx -n 80 --no-pager", "journalctl -xe",
    "journalctl -p err -n60", "journalctl --since=today -u a -u b -n 5 -p err --no-pager", "ps aux | grep '|' | wc -l", "journalctl -u app --since '1 hour ago' --no-pager", "journalctl -k -b", "dmesg -T",
    "dmesg -T | tail -n 20", "docker ps -a", "docker logs web --tail 100", "docker logs --tail=5 web 2>&1 | tail -3",
    "cat /etc/os-release", "tail -n 80 /var/log/nginx/error.log", "tail -50 /var/log/syslog",
    "grep -i -A3 error /var/log/syslog", "grep -c 'timed out' /var/log/app.log", "ps aux | grep nginx | wc -l",
    "cat /var/log/dpkg.log | cut -d' ' -f1 | sort -n -k1 | uniq -c",
]  # fmt: skip
WINDOWS_USEFUL = [
    "Get-Service", "get-service spooler", "Get-Service -Name 'Print Spooler'", "Get-Process -Id 4",
    "Get-Process | Sort-Object CPU -Descending | Select-Object -First 5", "Get-Date", "hostname", "whoami /groups",
    "Get-CimInstance Win32_LogicalDisk | Format-Table -AutoSize", "Get-WinEvent -LogName System -MaxEvents 50 | Format-List *",
    "Get-EventLog -LogName System -Newest 20 -EntryType Error", "Get-NetTCPConnection -State Listen",
    "Get-Content C:\\inetpub\\logs\\app.log -Tail 50 | Select-String -Pattern 'error'", "Test-Path C:\\inetpub",
    "Test-NetConnection -ComputerName localhost -Port 443", "Test-ComputerSecureChannel", "ipconfig /all",
    "netstat -ano", "tasklist /svc", "sc.exe query Spooler", "Get-Service | ConvertTo-Json -Depth 2",
    "Get-Service | Where-Object {$_.Status -eq 'Stopped'} | Measure-Object",
]  # fmt: skip


@pytest.mark.parametrize("command", LINUX_USEFUL)
def test_useful_linux_checks_run_without_approval(command: str) -> None:
    assert why_not_read_only(command, "linux") == ""


@pytest.mark.parametrize("command", WINDOWS_USEFUL)
def test_useful_windows_checks_run_without_approval(command: str) -> None:
    assert why_not_read_only(command, "windows") == ""


@pytest.mark.parametrize(
    "command", ["ps aux | head -n 15", "vm_stat", "df -h", "sw_vers", "tail -n 5 /var/log/system.log"]
)
def test_useful_mac_checks_run_without_approval(command: str) -> None:
    assert why_not_read_only(command, "macos") == ""


@pytest.mark.parametrize(
    ("command", "os_family", "reason"),
    [
        ("cat /etc/hosts\u00a0", "linux", "hidden syntax"),
        ("cat a; reboot", "linux", "shell features"),
        ("uptime || reboot", "linux", "shell features"),
        ("cat /var/log/*", "linux", "wildcards"),
        ("echo 'x", "linux", "shell features"),
        ("uptime | ", "linux", "empty pipeline step"),
        ("reboot", "linux", "`reboot` is not on"),
        ("uptime --x", "linux", "`uptime` has arguments"),
        ("sudo -n uptime", "linux", "`sudo` is not on"),
        ("sw_vers", "linux", "`sw_vers` is not on"),
        ("systemctl status x", "macos", "`systemctl` is not on"),
        ("Get-Service || calc", "windows", "shell features"),
        ("Get-Service | ", "windows", "empty pipeline step"),
        ("Get-Service (calc)", "windows", "shell features"),
        ("Get-Service | Where-Object {calc}", "windows", "script block"),
        ("Where-Object {$_.a -eq 1}", "windows", "shell features"),
        ("Restart-Computer", "windows", "`Restart-Computer` is not on"),
        ("Get-Service | Get-Process", "windows", "`Get-Process` is not on"),
        ("Get-Service -Exclude a", "windows", "`Get-Service` has arguments"),
        ("sc.exe stop x", "windows", "`sc.exe` is not on"),
    ],
)
def test_the_reason_says_what_is_wrong(command: str, os_family: str, reason: str) -> None:
    assert reason in why_not_read_only(command, os_family)


@pytest.mark.parametrize(
    "command",
    [
        "systemctl is-active",
        "head -n",
        "head -n x",
        "head --lines= /etc/hosts",
        "journalctl --lines=x",
        "journalctl -nx",
        "du",
        "docker logs",
        "docker ps web",
        "pgrep",
        "ip",
        "ip addr show eth0 up",
        "curl",
        "curl -o /tmp/x http://127.0.0.1/",
        "curl http://127.0.0.1/ http://127.0.0.1/",
        "curl https://127.0.0.1.evil.example/",
        "cat /etc/hosts /etc/passwd",
        "cat /var/log/../../root/x",
        "ls /dev",
        "stat /dev/sda",
        "grep",
        "grep x /home/a",
        "tr",
        "vmstat 1 100",
        "uptime now",
        "systemctl status /etc/x.service",
        "systemctl show nginx -p a -p b --evil",
        "journalctl -n 5 -u nginx -n 5 --evil",
        "uptime | head -n 5 | reboot",
        "ps aux | grep a | grep b | reboot",
        "grep '|' /var/log/syslog | reboot",
        "ss=1",
        "df -=h",
        "systemctl status --lines==5 nginx",
        "journalctl --since /tmp/x",
        "journalctl -o export",
        "ps -o 'pid comm'",
        "systemctl show nginx -p a/b",
        "dmesg -l /x",
    ],
)
def test_missing_and_extra_arguments_need_approval(command: str) -> None:
    assert why_not_read_only(command, "linux") != ""


@pytest.mark.parametrize(
    "command",
    [
        "Get-CimInstance",
        "Get-WinEvent",
        "Get-Content",
        "Test-Path",
        "Get-Service a b",
        "Get-Service C:/x",
        "Get-Service -Name",
        "Get-WinEvent -LogName System -MaxEvents x",
        "Get-Content C:\\Users\\a\\x.log",
        "Get-Content C:\\Windows\\win.ini",
        "Test-Path C:\\a\\..\\b",
        "Get-Service | Select-String",
        "Get-Service | Select-Object -First",
        "netstat a",
        "Test-NetConnection -ComputerName localhost.evil",
        "Test-NetConnection",
        "Test-NetConnection -Port 80",
        "Get-Service | Where-Object {$_.a -eq 1; calc}",
        "Get-Service | Where-Object {$_.a -replace 1}",
        "Get-Service'x'",
        "Get-NetTCPConnection -LocalPort http",
        "Get-Process -Id 1,x",
        "Get-Service | Select-Object -Property C:/x",
        "Get-Website -Name 'C:/x'",
        "Get-Date | Out-String -Width wide",
        "Get-Service | Sort-Object -Descending -Evil",
        "Get-Service | Sort-Object Name -Descending Evil,/x",
        "Get-Service -Name a -Evil b",
        "Get-Service -Name a -DisplayName b -Evil",
        "Get-Service | Where-Object {$_.a -eq 1} | Restart-Service",
        "Get-Service | Where-Object {$_.a -eq 1} | Select-Object a | Restart-Service",
        "sc.exe query Spooler | Restart-Service",
        "sc.exe query Spooler stop",
        "Get-Service XXXX XXXX",
        "Get-Service | Get-Service | Where-Object {$_.a -eq 1}",
    ],
)
def test_missing_and_extra_windows_arguments_need_approval(command: str) -> None:
    assert why_not_read_only(command, "windows") != ""


def test_only_matching_quotes_are_removed_from_windows_values() -> None:
    assert why_not_read_only('Get-Service -Name "Print Spooler"', "windows") == ""
    assert why_not_read_only("Get-Service -Name 'a'", "windows") == ""
    assert why_not_read_only("Get-Service -Name ''", "windows") != ""
    assert why_not_read_only("Get-Content 'C:\\Windows\\x.log'", "windows") == ""
    assert why_not_read_only("Get-Content 'D:\\Windows\\x.log'", "windows") != ""


# -- generated commands --------------------------------------------------------------------

LONG_OPTIONS = sorted(
    {
        (program, option)
        for table in (_LINUX, _MACOS)
        for program, forms in table.items()
        for form in forms
        for option in (*form.flags, *form.valued)
        if option.startswith("--")
    }
)


def test_no_shortened_option_is_accepted() -> None:
    for program, option in LONG_OPTIONS:
        listed = {o for form in _LINUX[program] for o in (*form.flags, *form.valued)}
        for end in range(3, len(option)):
            if (short := option[:end]) in listed:
                continue
            for tail in ("", "=1", " 1"):
                for operand in ("", " show", " logs", " ps", " list-units"):
                    assert why_not_read_only(f"{program}{operand} {short}{tail}", "linux"), f"{program} {short}"


def test_no_shortened_powershell_parameter_is_accepted() -> None:
    for table, before in ((_SOURCES, ""), (_FILTERS, "Get-Service | ")):
        for name, cmdlet in table.items():
            listed = {*cmdlet.parameters, *cmdlet.switches}
            for option in listed:
                for end in range(2, len(option)):
                    if option[:end] not in listed:
                        assert why_not_read_only(f"{before}{name} {option[:end]} 1", "windows"), (
                            f"{name} {option[:end]}"
                        )


def _inside_quotes(command: str, place: int) -> bool:
    return command[:place].count("'") % 2 == 1


@settings(max_examples=1500, deadline=None)
@given(
    st.sampled_from(LINUX_USEFUL),
    st.integers(0, 80),
    st.sampled_from([";", "&", "`", "<", ">", "\n", "$", "(", ")", "{", "}", "\\", "*", "?", "[", "||", "\x00", "\u2019", "\u00a0"]),
)  # fmt: skip
def test_shell_syntax_anywhere_needs_approval(command: str, place: int, piece: str) -> None:
    changed = command[:place] + piece + command[place:]
    if changed.strip() != command and not (piece == "||" and _inside_quotes(command, place)):
        assert classify(changed, "linux").risk is not Risk.READ_ONLY


@settings(max_examples=1500, deadline=None)
@given(st.sampled_from(WINDOWS_USEFUL), st.integers(0, 90), st.sampled_from(list("();&`<>\n$@%^\u2018\u2019\u201c\u201d\u2013\u2014\u2015")))  # fmt: skip
def test_powershell_syntax_anywhere_needs_approval(command: str, place: int, piece: str) -> None:
    changed = command[:place] + piece + command[place:]
    if changed.strip() != command and not (piece in "()@" and _inside_quotes(command, place)):
        assert classify(changed, "windows").risk is not Risk.READ_ONLY


@settings(max_examples=1500, deadline=None)
@given(st.sampled_from(LINUX_USEFUL), st.from_regex(r"--[a-z]{2,12}(-[a-z]{2,8})?(=[a-z0-9/.]{1,12})?", fullmatch=True))
def test_an_unlisted_long_option_needs_approval(command: str, option: str) -> None:
    program = command.split(" | ")[-1].split()[0]
    listed = {o for form in _LINUX[program] for o in (*form.flags, *form.valued)}
    if option.partition("=")[0] not in listed and program != "echo":
        assert classify(f"{command} {option}", "linux").risk is not Risk.READ_ONLY
