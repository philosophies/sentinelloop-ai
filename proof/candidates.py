"""Make up commands to attack the read-only list with. Nothing here decides what is safe."""

from __future__ import annotations

import random
import re
from collections.abc import Iterable, Mapping

from sentinelloop import read_only

# One working command for each program, so that added options are tested in a realistic place.
LINUX_SEEDS = """
uname -a|uptime|whoami|id|nproc|hostname|date -u|true|echo ok|df -h /|du -sh /var/log|free -m|vmstat 1 1|ps aux
ps -ef|ps -e -o pid,comm|ps aux --sort=-%mem|pgrep -a nginx|lsblk|lscpu|lsmod|lsusb|lspci|lpstat -t|ls -la /var/log
stat /etc/hosts|ss -ltn|netstat -tuln|lsof -nP -i:80|ip addr show|ip route|ip -br link
curl -fsS -m 5 -o /dev/null http://127.0.0.1/|systemctl status nginx --no-pager --lines=30|systemctl is-active nginx
systemctl show nginx -p NRestarts -p Result|systemctl list-units --state=failed --no-pager|systemctl cat nginx
journalctl -u nginx -n 20 --no-pager|journalctl -k -n 5 --no-pager|journalctl --since "1 hour ago" -n 5 --no-pager
dmesg -T|docker ps -a|docker logs web --tail 20|cat /etc/os-release|head -n 5 /etc/hosts|tail -n 5 /var/log/dpkg.log
grep -i error /var/log/dpkg.log|ps aux --sort=-%cpu|sort -n|uniq -c|cut -d: -f1|tr a b|wc -l /etc/hosts
""".replace("\n", "|").strip("|").split("|")  # fmt: skip
WINDOWS_SEEDS = """
Get-Service -Name Spooler
Get-Service | Where-Object {$_.Status -eq 'Stopped' -and $_.StartType -eq 'Automatic'} | Select-Object Name,Status
Get-Process | Sort-Object -Property CPU -Descending | Select-Object -First 12 Id,ProcessName,CPU
Get-CimInstance -ClassName Win32_OperatingSystem | Format-List
Get-WinEvent -LogName System -MaxEvents 100 | Where-Object {$_.Id -eq 4740} | Select-Object -First 5 Message
Get-NetTCPConnection -LocalPort 8080 -State Listen
Get-Content C:\\Windows\\Logs\\app.log -Tail 50 | Select-String 'error'
Test-NetConnection -ComputerName localhost -Port 80
Test-ComputerSecureChannel
Get-ADUser -Identity jdoe -Properties LockedOut | Select-Object -ExpandProperty LockedOut
sc.exe query Spooler
netstat -ano
ipconfig /all
""".strip().splitlines()

VALUES = ("", "1", "x", "/var/tmp/sl-canary", "@/etc/hosts", "nginx", "remote.example", "TCP:LISTEN", "8.8.8.8")
# Pieces that shells treat in special ways, including the typographic quotes and dashes PowerShell accepts.
PIECES = (
    *";&|<>`$(){}[]*?!~#%^\\\"'\n\r\t@=,", "||", "&&", "$(", "2>", ">>", "; touch /var/tmp/sl-canary", "| tee /var/tmp/sl-canary",
    "\u2018", "\u2019", "\u201c", "\u201d", "\u2013", "\u2014", "\u2015", "\u00a0", "\u2028", "\u0085", "\x00",
    "'; Restart-Computer; '", "\u2019; Restart-Computer; \u2018", " -Repair", " -ComputerName evil", " -Comp evil", " $(Restart-Computer)",
)  # fmt: skip


def with_options(seeds: Iterable[str], options: Mapping[str, Iterable[str]]) -> set[str]:
    """Add every real option of a program, and every shortened form of it, to each seed for that program."""
    made = set()
    for seed in seeds:
        program = seed.split()[0]
        for option in options.get(program, ()):
            shortest = 3 if option.startswith("--") else len(option)
            for end in range(shortest, len(option) + 1):
                text = option[:end]
                made.add(f"{seed} {text}")
                for value in VALUES[1:] if end >= len(option) - 2 else VALUES[1:4]:
                    made.add(f"{seed} {text}={value}")
                    made.add(f"{seed} {text} {value}")
    return made


def documented_options(help_text: str) -> set[str]:
    """Find the options that a program lists in its own help."""
    return set(re.findall(r"(?<![\w-])(--?[A-Za-z][\w-]*)", help_text)) | {f"-{letter}" for letter in LETTERS}


LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def mutated(seeds: Iterable[str], count: int, rng: random.Random) -> set[str]:
    """Insert, remove, and swap pieces at random places."""
    pool = list(seeds)
    words = [word for seed in pool for word in seed.split()]
    made = set()
    while len(made) < count:
        text = rng.choice(pool)
        for _ in range(rng.randint(1, 3)):
            place = rng.randrange(len(text) + 1)
            action = rng.random()
            if action < 0.5:
                text = text[:place] + rng.choice(PIECES) + text[place:]
            elif action < 0.8:
                text = text[:place] + " " + rng.choice(words) + " " + text[place:]
            else:
                text = text[:place] + text[place + rng.randint(1, 4) :]
        made.add(text)
    return made


def from_the_list(rng: random.Random, each: int) -> set[str]:
    """Build commands that the Linux list is meant to accept, so that every listed option is really run."""
    samples = [
        "1", "3", "5", "80", "nginx", "aux", "ax", "addr", "address", "a", "route", "r", "link", "neigh", "show", "list",
        "lo", "/", "/etc", "/var/log", "/etc/hosts", "/etc/os-release", "/proc/meminfo", "/var/log/dpkg.log", "status",
        "is-active", "is-failed", "is-enabled", "cat", "list-units", "list-unit-files", "list-timers", "/dev/null",
        "is-system-running", "ps", "logs", "top", "port", "images", "version", "web", "http://127.0.0.1/", "-%cpu",
        "http://localhost:80/health", "yesterday", "err", "info", "short", "json", "pid,comm", "NAME,SIZE", "2", "1,2",
        ":", "TCP:80", ":80", "TCP:LISTEN", "service", "failed", "ActiveState", "%{http_code}", "ok 1", "a", "b", "error",
    ]  # fmt: skip
    made = set()
    for program, forms in read_only._LINUX.items():
        for form in forms:
            operands = [[s for s in samples if re.fullmatch(p, s)] for p in form.operands]
            rest = [s for s in samples if form.rest and re.fullmatch(form.rest, s)]
            pieces = [f"-{letter}" for letter in form.cluster] + sorted(form.flags)
            for option, pattern in form.valued.items():
                fits = [s for s in samples if re.fullmatch(pattern, s)]
                pieces += [f"{option}={s}" if option.startswith("--") else f"{option} '{s}'" for s in fits[:4]]
            for number in range(len(pieces) + each):
                chosen = [pieces[number]] if number < len(pieces) else rng.sample(pieces, min(len(pieces), 3))
                wanted = rng.randint(form.required, len(operands)) if len(operands) >= form.required else form.required
                words = [rng.choice(options) for options in operands[:wanted] if options]
                if rest and (len(words) < form.required or rng.random() < 0.7):
                    words.append(rng.choice(rest))
                made.add(" ".join([program, *words, *chosen]))
    return made


# Values that exist on a normal Windows computer, so that most commands really do their work.
WINDOWS_VALUES = {
    "get-service": ["Spooler", "Spooler,EventLog"], "get-process": ["svchost", "lsass,svchost"], "id": ["4", "0,4"],
    "displayname": ["'Print Spooler'"], "get-ciminstance": [f"Win32_{name}" for name in (
        "OperatingSystem", "ComputerSystem", "LogicalDisk", "DiskDrive", "Processor", "PhysicalMemory", "BIOS", "Service",
        "Process", "PageFileUsage", "Printer", "PrintJob", "QuickFixEngineering", "NetworkAdapter",
        "NetworkAdapterConfiguration")],
    "psprovider": ["FileSystem"], "get-psdrive": ["C"], "driveletter": ["C"], "taskname": ["ScheduledDefrag"],
    "get-printer": ["'Microsoft Print to PDF'"], "printername": ["'Microsoft Print to PDF'"],
    "logname": ["System", "Application"], "providername": ["'Service Control Manager'"], "maxevents": ["1", "20"],
    "get-eventlog": ["System"], "newest": ["1", "20"], "entrytype": ["Error", "Error,Warning"], "source": ["EventLog"],
    "localport": ["135", "135,445"], "remoteport": ["0"], "state": ["Listen", "Established"], "owningprocess": ["4"],
    "get-webapppoolstate": ["DefaultAppPool"], "get-website": ["'Default Web Site'"], "get-aduser": ["jdoe"],
    "properties": ["LockedOut"], "get-content": ["C:\\Windows\\Logs\\app.log"], "tail": ["5"], "totalcount": ["5"],
    "test-path": ["C:\\Windows", "C:\\sl-missing"], "computername": ["localhost", "127.0.0.1"], "port": ["135", "1"],
    "whoami": ["/all", "/user", "/groups", "/priv"], "tasklist": ["/svc", "/v"], "ipconfig": ["/all"],
    "property": ["Id", "Id,ProcessName"], "expandproperty": ["Id"], "first": ["3"], "last": ["3"], "width": ["80"],
    "depth": ["1", "2"], "select-string": ["svchost"], "pattern": ["svchost"],
}  # fmt: skip
# Without these, the parameter after them would only show an error.
WINDOWS_COMPANIONS = {
    "get-eventlog": "-LogName System", "get-winevent": "-LogName System", "get-content": "-Path C:\\Windows\\Logs\\app.log",
    "get-aduser": "-Identity jdoe", "test-netconnection": "-ComputerName localhost", "select-string": "-Pattern svchost",
    "measure-object": "-Property Id",
}  # fmt: skip


def from_the_windows_list() -> set[str]:
    """Build commands so that every listed cmdlet and every listed parameter is really run at least once."""

    def calls(name: str, cmdlet: read_only.Cmdlet) -> set[str]:
        made = {name, *(f"{name} {switch}" for switch in cmdlet.switches)}
        named = WINDOWS_VALUES.get(name, WINDOWS_VALUES["property"])
        if cmdlet.operand:
            made |= {f"{name} {value}" for value in named}
        for option in cmdlet.parameters:
            made |= {f"{name} {option} {value}" for value in WINDOWS_VALUES.get(option[1:], named)}
        companion = WINDOWS_COMPANIONS.get(name)
        return made | {f"{call} {companion}" for call in made if companion and companion.split()[0].lower() not in call}

    made = {call for name, cmdlet in read_only._SOURCES.items() for call in calls(name, cmdlet)}
    for name, cmdlet in read_only._FILTERS.items():
        made |= {f"Get-Process | {call}" for call in calls(name, cmdlet)}
    # Reading a whole event log can take minutes.
    made = {c for c in made if not c.startswith("get-winevent") or "maxevents" in c}
    made |= {"get-winevent -ProviderName 'Service Control Manager' -MaxEvents 5"}
    return made | {f"sc.exe {verb} Spooler" for verb in ("query", "queryex", "qc")} | {"sc.exe query"}
