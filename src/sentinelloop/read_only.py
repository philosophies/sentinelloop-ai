"""The complete list of commands that may run without a person's approval.

Each entry names one program and the exact options and operands it may have. Anything
else needs approval, including shortened options: GNU tools and PowerShell both accept
an unambiguous prefix (`sort --outpu=FILE`), so a list of forbidden options cannot be
complete. A command must meet four rules to be listed here:

1. No listed option or operand can change, start, or stop anything.
2. It contacts no other computer, except a domain controller for `Get-ADUser`.
3. Options are matched in full, never by prefix.
4. The text is printable ASCII. PowerShell treats typographic quotes and dashes as
   syntax, so they can end a string or start an option that a reader does not see.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field, replace

_NOT_PROVABLE = "uses shell features that cannot be proven read-only"
_ASCII = re.compile(r"[\t -~]*")


@dataclass(frozen=True)
class Form:
    """One accepted way to call a program.

    `cluster` holds short options that take no value, so any mix of them is safe.
    `valued` maps an option to the pattern its value must match in full.
    `operands` lists the patterns for the first operands. `rest` covers any after those.
    `options_first` refuses options after an operand, for programs that read those differently.
    """

    cluster: str = ""
    flags: frozenset[str] = frozenset()
    valued: Mapping[str, str] = field(default_factory=dict)
    operands: tuple[str, ...] = ()
    rest: str = ""
    required: int = 0
    options_first: bool = False

    def accepts(self, args: list[str]) -> bool:
        """Return True only if every argument is listed."""
        operands: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            name, equals, value = arg.partition("=")
            index += 1
            if operands and self.options_first and arg.startswith("-"):
                return False
            if arg in self.flags:
                continue
            if arg in self.valued:
                if index >= len(args) or not re.fullmatch(self.valued[arg], args[index]):
                    return False
                index += 1
            elif equals and name.startswith("--") and name in self.valued:
                if not re.fullmatch(self.valued[name], value):
                    return False
            elif re.match(r"-[A-Za-z]", arg) and arg[:2] in self.valued:
                if not re.fullmatch(self.valued[arg[:2]], arg[2:]):
                    return False
            elif self.cluster and re.fullmatch(rf"-[{self.cluster}]+", arg):
                continue
            elif arg.startswith("-"):
                return False
            else:
                operands.append(arg)
        if len(operands) < self.required:
            return False
        for position, operand in enumerate(operands):
            pattern = self.operands[position] if position < len(self.operands) else self.rest
            if not pattern or not re.fullmatch(pattern, operand):
                return False
        return True


def _form(
    *operands: str,
    cluster: str = "",
    flags: str = "",
    rest: str = "",
    required: int = 0,
    options_first: bool = False,
    **valued: str,
) -> Form:
    """Build a Form. Keyword `n` means `-n`, and `max_depth` means `--max-depth`."""
    options = {(f"-{k}" if len(k) == 1 else f"--{k.replace('_', '-')}"): v for k, v in valued.items()}
    return Form(cluster, frozenset(flags.split()), options, operands, rest, required, options_first)


# ---------------------------------------------------------------------------
# Linux and macOS
# ---------------------------------------------------------------------------

_COUNT = r"\d{1,6}"
_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,127}"
_WORDS = r"[A-Za-z0-9_%,-]{1,128}"
_WHEN = r"[A-Za-z0-9 :+-]{1,40}"
_PATH = r"/(?!dev(/|$))(?!.*\.\.)[\w./@:+-]*"
_READABLE = (
    r"(?!.*\.\.)(/var/log/[\w./@:+-]+|/proc/(meminfo|cpuinfo|loadavg|mounts|uptime|version)"
    r"|/etc/(os-release|hostname|hosts|resolv\.conf|fstab))"
)
_ANYTHING = r"[^-].*|"
_LOCAL_URL = r"http://(127\.0\.0\.1|localhost)(:\d{1,5})?(/|/health|/healthz|/healthcheck|/ready|/readyz|/livez)?"

_GREP = _form(
    _ANYTHING, cluster="ivcnEFwoxqsaHh", flags="--color=never", rest=_READABLE, required=1,
    A=_COUNT, B=_COUNT, C=_COUNT, m=_COUNT,
)  # fmt: skip
_STATUS = "--no-pager -l --full --all -a -q --quiet --failed --plain --no-legend"

# A program may have several forms, one for each subcommand.
_LINUX: dict[str, tuple[Form, ...]] = {
    "uname": (_form(cluster="asnrvmpio"),),
    "uptime": (_form(cluster="ps"),),
    "whoami": (_form(),),
    "id": (_form(cluster="unGg"),),
    "nproc": (_form(flags="--all"),),
    "hostname": (_form(),),
    "date": (_form(cluster="uR"),),
    "true": (_form(),),
    "echo": (_form(rest=r"(?s).*"),),
    # Machine state
    "df": (_form(cluster="hHPTiakl", rest=_PATH),),
    "du": (_form(cluster="shxcak", rest=_PATH, required=1, d=_COUNT, max_depth=_COUNT),),
    "free": (_form(cluster="hmgkbtw"),),
    "vmstat": (_form(_COUNT, r"\d{1,2}", cluster="swa"),),
    "ps": (_form(r"(aux|auxf|auxww|ax|axu|ef)", cluster="efFAlwH", sort=r"[+-]?[a-z%]{1,16}", o=_WORDS, C=_NAME),),
    "pgrep": (_form(r"[\w./@:-]{1,128}", cluster="alfxc", required=1),),
    "lsblk": (_form(cluster="fampl", o=_WORDS),),
    "lscpu": (_form(),),
    "lsmod": (_form(),),
    "lsusb": (_form(),),
    "lspci": (_form(cluster="kn"),),
    "lpstat": (_form(cluster="tpars"),),
    "ls": (_form(cluster="lahtrSdRi1", rest=_PATH, required=1),),
    "stat": (_form(rest=_PATH, required=1),),
    # Network state
    "ss": (_form(cluster="altunpswoemi46"),),
    "netstat": (_form(cluster="tulnpaers"),),
    "lsof": (_form(cluster="nP", flags="-i", i=r"(TCP|UDP)?(:\d{1,5})?", s=r"TCP:LISTEN"),),
    "ip": (
        _form(r"(addr|address|a|route|r|link|neigh)", r"(show|list)", r"[\w.@-]{1,15}", required=1, cluster="46s",
              flags="-br -brief", options_first=True),
    ),
    "curl": (
        _form(_LOCAL_URL, cluster="fsSIv", flags="--fail --silent --show-error --head", required=1,
              m=_COUNT, o="/dev/null", w=r"[\w %.-]*", max_time=_COUNT, connect_timeout=_COUNT),
    ),
    # Services and logs
    "systemctl": (
        _form(r"(status|is-active|is-failed|is-enabled|show|cat)", rest=_NAME, required=2, flags=_STATUS,
              n=_COUNT, lines=_COUNT, p=_WORDS, property=_WORDS),
        _form(r"(list-units|list-unit-files|list-timers|status|is-system-running)", flags=_STATUS,
              t=_WORDS, type=_WORDS, state=_WORDS),
    ),
    "journalctl": (
        _form(cluster="kbxerq", flags="--no-pager --no-hostname --utc --disk-usage", u=_NAME, unit=_NAME, n=_COUNT,
              lines=_COUNT, p=r"[a-z0-9.]{1,16}", priority=r"[a-z0-9.]{1,16}", S=_WHEN, since=_WHEN, U=_WHEN,
              until=_WHEN, o=r"(short|short-iso|cat|json)", output=r"(short|short-iso|cat|json)", t=_NAME),
    ),
    "dmesg": (_form(flags="-T --ctime", l=r"[a-z,]{1,64}", level=r"[a-z,]{1,64}"),),
    "docker": (
        _form(r"ps", flags="-a --all -q -s --no-trunc", required=1),
        _form(r"logs", _NAME, required=2, flags="-t --timestamps", n=_COUNT, tail=_COUNT, since=r"[\w:.+-]{1,40}"),
        _form(r"(top|port)", _NAME, required=2),
        _form(r"images", flags="-a -q", required=1),
        _form(r"version", required=1),
    ),
    # Files and filters. They read a listed file or the previous command, and write only to the next one.
    "cat": (_form(cluster="n", rest=_READABLE),),
    "head": (_form(cluster=r"\d", rest=_READABLE, n=_COUNT, lines=_COUNT, c=_COUNT),),
    "tail": (_form(cluster=r"\d", rest=_READABLE, n=_COUNT, lines=_COUNT, c=_COUNT),),
    "grep": (_GREP,),
    "egrep": (_GREP,),
    "wc": (_form(cluster="lwcm", rest=_READABLE),),
    "sort": (_form(cluster="nrhgfuVbM", k=r"[\d.,nrhbfgMV]{1,16}", t=r"[^\\]"),),
    "uniq": (_form(cluster="cdui"),),
    "cut": (_form(d=r"[^\\]", f=r"[\d,-]{1,32}", c=r"[\d,-]{1,32}"),),
    "tr": (_form(r"[\w :,.-]{1,64}", r"[\w :,.-]{1,64}", cluster="ds", required=1),),
}  # fmt: skip

# BSD tools give some letters another meaning, so macOS has its own short list.
_MACOS: dict[str, tuple[Form, ...]] = {
    **{name: _LINUX[name] for name in ("whoami", "true", "echo", "cat", "head", "tail", "grep", "wc", "uniq")},
    "uname": (_form(cluster="asnrvmp"),),
    "uptime": (_form(),),
    "hostname": (_form(),),
    "date": (_form(cluster="uR"),),
    "sw_vers": (_form(),),
    "vm_stat": (_form(),),
    "df": (_form(cluster="hHPik", rest=_PATH),),
    "ps": (_form(r"(aux|ax)", cluster="efA"),),
    "netstat": (_form(cluster="anr"),),
    "lsof": _LINUX["lsof"],
    "curl": _LINUX["curl"],
}


def _split_pipeline(command: str) -> list[str] | None:
    """Split on single pipes that are outside quotes and braces. Return None for `||` or an open quote."""
    parts, current, quote, depth = [], "", "", 0
    index = 0
    while index < len(command):
        char = command[index]
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == "|" and depth == 0:
            if command[index + 1 : index + 2] == "|":
                return None
            parts.append(current)
            current = ""
            index += 1
            continue
        current += char
        index += 1
    if quote or depth:
        return None
    parts.append(current)
    return [part.strip() for part in parts]


def _posix(command: str, programs: Mapping[str, tuple[Form, ...]]) -> str:
    text = re.sub(r"\s2>(&1|\s?/dev/null)(?=\s|$)", " ", command.strip())
    if re.search(r"[;&`<>\n\r$(){}\\]", text):
        return _NOT_PROVABLE
    if re.search(r"[*?\[]", text):
        return "uses wildcards, which could match private files"
    segments = _split_pipeline(text)
    if not segments:
        return _NOT_PROVABLE
    for segment in segments:
        try:
            tokens = shlex.split(segment)
        except ValueError:
            return "has unbalanced quotes"
        if not tokens:
            return "has an empty pipeline step"
        forms = programs.get(tokens[0])
        if forms is None:
            return f"`{tokens[0]}` is not on the read-only list"
        if not any(form.accepts(tokens[1:]) for form in forms):
            return f"`{tokens[0]}` has arguments that are not on the read-only list"
    return ""


# ---------------------------------------------------------------------------
# Windows PowerShell
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Cmdlet:
    """The parameters a cmdlet may have. Names are lower case and matched in full.

    `needs` names one parameter that must be there, for a cmdlet whose default is not safe.
    """

    parameters: Mapping[str, str] = field(default_factory=dict)
    switches: frozenset[str] = frozenset()
    operand: str = ""
    required: bool = False
    needs: str = ""

    def accepts(self, args: list[str]) -> bool:
        """Return True only if every argument is listed."""
        if self.needs and self.needs not in {arg.lower() for arg in args}:
            return False
        index, given = 0, False
        operand = self.operand
        while index < len(args):
            arg = args[index]
            index += 1
            if arg.lower() in self.switches:
                continue
            if arg.lower() in self.parameters:
                if index >= len(args) or not re.fullmatch(self.parameters[arg.lower()], _unquote(args[index])):
                    return False
                index += 1
                given = True
            elif operand and not arg.startswith("-") and re.fullmatch(operand, _unquote(arg)):
                operand, given = "", True  # One operand at most
            else:
                return False
        return given or not self.required


def _unquote(token: str) -> str:
    return token[1:-1] if len(token) >= 2 and token[0] in "\"'" and token[-1] == token[0] else token


def _cmdlet(operand: str = "", switches: str = "", required: bool = False, **parameters: str) -> Cmdlet:
    return Cmdlet(
        {f"-{name.lower()}": pattern for name, pattern in parameters.items()},
        frozenset(f"-{name}" for name in switches.lower().split()),
        operand,
        required,
    )


_WORD = r"[A-Za-z0-9_][\w.-]{0,127}"
_TITLE = r"[A-Za-z0-9_][\w .()/-]{0,127}"
_TITLES = rf"{_TITLE}(,{_TITLE}){{0,15}}"
_PROPS = r"[\w*]{1,64}(,[\w*]{1,64}){0,31}"
_NUMBER = r"\d{1,6}"
_NUMBERS = r"\d{1,6}(,\d{1,6}){0,15}"
_WINDOWS_PATH = r"[Cc]:\\(?!.*\.\.)([\w .()-]+\\)*[\w .()-]*"
_WINDOWS_LOG = r"[Cc]:\\(?!.*\.\.)(Windows|inetpub|ProgramData)\\([\w .()-]+\\)*[\w .()-]+\.log"
# Win32_Product is left out on purpose: asking for it makes Windows Installer check and repair every package.
_WMI = (
    r"(?i)(win32|cim)_(operatingsystem|computersystem|logicaldisk|diskdrive|processor|physicalmemory|bios|service"
    r"|process|pagefileusage|printer|printjob|quickfixengineering|networkadapter|networkadapterconfiguration)"
)

_SOURCES: dict[str, Cmdlet] = {
    "get-service": _cmdlet(_TITLES, name=_TITLES, displayname=_TITLES),
    "get-process": _cmdlet(_TITLES, name=_TITLES, id=_NUMBERS),
    "get-ciminstance": _cmdlet(_WMI, required=True, classname=_WMI),
    "get-psdrive": _cmdlet(psprovider="(?i)filesystem", name="[A-Za-z]"),
    "get-volume": _cmdlet(driveletter="[A-Za-z]"),
    "get-disk": _cmdlet(),
    "get-physicaldisk": _cmdlet(),
    "get-partition": _cmdlet(driveletter="[A-Za-z]"),
    "get-date": _cmdlet(),
    "get-hotfix": _cmdlet(),
    "get-computerinfo": _cmdlet(),
    "get-scheduledtask": _cmdlet(taskname=_TITLE),
    "get-printer": _cmdlet(name=_TITLE),
    "get-printjob": _cmdlet(required=True, printername=_TITLE),
    "get-winevent": _cmdlet(required=True, logname=_TITLES, maxevents=_NUMBER, providername=_TITLES),
    "get-eventlog": _cmdlet(
        _TITLE, required=True, logname=_TITLE, newest=_NUMBER, entrytype="[A-Za-z,]{1,64}", source=_TITLES
    ),
    "get-nettcpconnection": _cmdlet(localport=_NUMBERS, remoteport=_NUMBERS, state="[A-Za-z]+", owningprocess=_NUMBER),
    "get-netudpendpoint": _cmdlet(localport=_NUMBERS, owningprocess=_NUMBER),
    "get-netipaddress": _cmdlet(),
    "get-netipconfiguration": _cmdlet(),
    "get-netadapter": _cmdlet(),
    "get-dnsclientserveraddress": _cmdlet(),
    "get-webapppoolstate": _cmdlet(_TITLE, name=_TITLE),
    "get-website": _cmdlet(_TITLE, name=_TITLE),
    "get-aduser": _cmdlet(_WORD, required=True, identity=_WORD, properties=_PROPS),
    "get-content": _cmdlet(
        _WINDOWS_LOG, required=True, path=_WINDOWS_LOG, literalpath=_WINDOWS_LOG, tail=_NUMBER, totalcount=_NUMBER
    ),
    "test-path": _cmdlet(_WINDOWS_PATH, required=True, path=_WINDOWS_PATH, literalpath=_WINDOWS_PATH),
    # Without a computer name it contacts a test server at Microsoft.
    "test-netconnection": replace(
        _cmdlet(computername=r"(?i)(localhost|127\.0\.0\.1)", port=_NUMBER), needs="-computername"
    ),
    # No parameters: -Repair would reset the computer's domain password.
    "test-computersecurechannel": _cmdlet(),
    "hostname": _cmdlet(),
    "whoami": _cmdlet(r"(?i)/(all|groups|user|priv)"),
    "systeminfo": _cmdlet(),
    "tasklist": _cmdlet(r"(?i)/(svc|v)"),
    "netstat": _cmdlet(switches="a n o an ano r"),
    "ipconfig": _cmdlet(r"(?i)/all"),
    "quser": _cmdlet(),
}
# A later pipeline step must be a filter. Another source could take its target from the objects it receives.
_FILTERS: dict[str, Cmdlet] = {
    "select-object": _cmdlet(_PROPS, "unique", property=_PROPS, expandproperty=_PROPS, first=_NUMBER, last=_NUMBER),
    "sort-object": _cmdlet(_PROPS, "descending unique", property=_PROPS),
    "group-object": _cmdlet(_PROPS, "noelement", property=_PROPS),
    "measure-object": _cmdlet(_PROPS, "sum average maximum minimum line", property=_PROPS),
    "format-list": _cmdlet(_PROPS, property=_PROPS),
    "format-table": _cmdlet(_PROPS, "autosize wrap hidetableheaders", property=_PROPS),
    "format-wide": _cmdlet(_PROPS, property=_PROPS),
    "out-string": _cmdlet(width=_NUMBER),
    "convertto-json": _cmdlet(switches="compress", depth=r"\d{1,2}"),
    "convertto-csv": _cmdlet(switches="notypeinformation"),
    "select-string": _cmdlet(r"[^$`]{1,128}", "simplematch casesensitive notmatch", True, pattern=r"[^$`]{1,128}"),
}
# SSH may hand the command to cmd.exe, which acts on these characters even inside single quotes.
_QUOTED = r"[^'\"$`{}&|<>^%;]"
_COMPARISON = (
    r"\$_\.\w+\s+-(eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains)"
    rf"\s+('{_QUOTED}*'|\d+|\$true|\$false)"
)
_WHERE = re.compile(rf"\{{\s*{_COMPARISON}(\s+-(and|or)\s+{_COMPARISON})*\s*\}}", re.IGNORECASE)
_PS_TOKEN = rf"'{_QUOTED}*'|\"{_QUOTED}*\"|[A-Za-z0-9_*/-][\w.,:*/\\-]*"
_PS_SEGMENT = re.compile(rf"({_PS_TOKEN})(\s+({_PS_TOKEN}))*")
_SC_QUERY = re.compile(rf"sc\.exe\s+(query|queryex|qc)(\s+{_WORD})?", re.IGNORECASE)


def _powershell(command: str) -> str:
    segments = _split_pipeline(command.strip())
    if not segments:
        return _NOT_PROVABLE
    for number, segment in enumerate(segments):
        if not segment:
            return "has an empty pipeline step"
        name, _, rest = segment.partition(" ")
        if number and name.lower() == "where-object":
            if not _WHERE.fullmatch(rest.strip()):
                return "has a script block that cannot be proven read-only"
            continue
        if not number and _SC_QUERY.fullmatch(segment):
            continue
        if not _PS_SEGMENT.fullmatch(segment):
            return _NOT_PROVABLE
        tokens = re.findall(_PS_TOKEN, segment)
        cmdlet = (_FILTERS if number else _SOURCES).get(tokens[0].lower())
        if cmdlet is None:
            return f"`{tokens[0]}` is not on the read-only list"
        if not cmdlet.accepts(tokens[1:]):
            return f"`{tokens[0]}` has arguments that are not on the read-only list"
    return ""


def why_not_read_only(command: str, os_family: str) -> str:
    """Return why a command needs approval, or an empty string if it is on the read-only list."""
    if not _ASCII.fullmatch(command):
        return "has characters that a shell may read as hidden syntax"
    if os_family == "windows":
        return _powershell(command)
    return _posix(command, _MACOS if os_family == "macos" else _LINUX)
