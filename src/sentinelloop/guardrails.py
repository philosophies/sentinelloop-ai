"""Blast-radius guardrails: denylist, read-only proof, and approval gates.

Three rules hold everywhere, on the Hub and again on each Agent:

1. A command on the denylist never runs, whoever approves it.
2. A command runs without approval only if it is *provably* read-only. The check is
   an allowlist, so anything it does not recognise counts as state-changing.
3. Everything else needs a named human approver, or an explicit --auto-remediate.

The denylist is a safety net against mistakes and bad AI output. It is not a sandbox
and cannot stop a determined administrator who already controls the host.
"""

from __future__ import annotations

import enum
import ntpath
import posixpath
import re
import shlex
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from sentinelloop.models import CommandResult


class Risk(str, enum.Enum):
    READ_ONLY = "read_only"
    STATE_CHANGING = "state_changing"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class Verdict:
    risk: Risk
    reason: str = ""


# ---------------------------------------------------------------------------
# Denylist
# ---------------------------------------------------------------------------

_DENY_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bmkfs(\.\w+)?\b|\bmke2fs\b|\bmkswap\b", "formats a file system"),
    (r"\bformat-volume\b|\bclear-disk\b|\binitialize-disk\b|\bremove-partition\b", "erases a disk"),
    (r"\bformat(\.com|\.exe)?\s+(/\S+\s+)*[a-z]:", "formats a drive"),
    (
        r"\bdiskpart\b|\bwipefs\b|\bblkdiscard\b|\bsgdisk\b|\bsfdisk\b|\bfdisk\s+/dev/",
        "changes disk partitions",
    ),
    (r"\bdd\b[^|;&\n]*\b(if|of)=", "writes raw disk data"),
    (r"\bshred\b|\bsdelete\b|\bcipher(\.exe)?\s+/w", "destroys data beyond recovery"),
    (r">\s*/dev/(sd|hd|vd|xvd|nvme|mmcblk|disk|mem|kmem)", "overwrites a device"),
    (r":\s*\(\s*\)\s*\{.*\|.*&\s*\}\s*;\s*:", "is a fork bomb"),
    (r"\breg(\.exe)?\s+(delete|import|restore|unload)\b", "bulk-edits the registry"),
    (
        r"\b(remove-item|ri|rm|del|erase|rd|rmdir|clear-item)\b[^|;\n]*\b(hklm|hkcu|hkcr|hku|hkcc|registry|hkey_\w+):{1,2}",
        "wipes registry keys",
    ),
    (
        r"\bvssadmin(\.exe)?\s+(delete|resize)\b|\bwbadmin(\.exe)?\s+delete\b|\bwmic(\.exe)?\s+shadowcopy\s+delete\b",
        "deletes backups",
    ),
    (
        r"\bremove-(computerrestorepoint|vm|vmsnapshot|storagepool|virtualdisk)\b",
        "deletes storage or backups",
    ),
    (r"\bbcdedit\b[^|;\n]*/(set|delete|import)|\bbootrec\b", "changes boot settings"),
    (r"\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b", "erases audit logs"),
    (r"\bauditctl\s+-(e\s*0|d)\b|\bhistory\s+-c\b", "turns off auditing"),
    (
        r"\bset-mppreference\b[^|;\n]*-disable|\badd-mppreference\b[^|;\n]*-exclusion",
        "weakens malware protection",
    ),
    (
        r"\badvfirewall\s+set\s+\w+\s+state\s+off|\bset-netfirewallprofile\b[^|;\n]*-enabled\s+\$?false|\bufw\s+disable\b",
        "turns off the firewall",
    ),
    (
        r"\b(curl|wget|fetch)\b[^;\n]*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(ba|z|k|da|c)?sh\b",
        "runs code from the internet",
    ),
    (
        r"\b(curl|wget)\b[^;\n]*\|\s*(sudo\s+(-\S+\s+)*)?(\S*/)?(python|perl|ruby|node|php)\d*\b",
        "runs code from the internet",
    ),
    (r"\b(iex|invoke-expression)\b", "runs generated code"),
    (r"\b(powershell|pwsh)(\.exe)?\b[^|;\n]*\s-e(nc|ncodedcommand|c)?\s", "hides its code"),
    (r"\bbase64\b[^;\n]*(-d|--decode)\b[^;\n]*\|\s*\S*(sh|python\d*|perl)\b", "hides its code"),
    (
        r"\bch(mod|own)\b(?=[^|;\n]*\s-\w*r|[^|;\n]*--recursive)[^|;\n]*\s/(\*|etc|usr|bin|lib|boot|var)?/?(\s|$)",
        "changes permissions across the system",
    ),
    (r"\bdrop\s+(database|schema)\b|\btruncate\s+table\b", "deletes a database"),
    (r"\bmv\b[^|;\n]*\s/dev/null\b", "discards files"),
    (r"--no-preserve-root", "removes the root file system"),
)
_DENY = tuple((re.compile(p, re.IGNORECASE | re.DOTALL), why) for p, why in _DENY_PATTERNS)

_PROTECTED_POSIX = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/mnt", "/media", "/opt",
    "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/sbin",
    "/var", "/var/lib", "/var/log", "/users", "/library", "/system", "/applications", "/private",
}  # fmt: skip
_PROTECTED_WINDOWS = {
    "\\", "\\windows", "\\windows\\system32", "\\users", "\\program files", "\\program files (x86)",
    "\\programdata", "\\inetpub",
}  # fmt: skip
_HOME_ALIASES = {"~", "$home", "${home}", "$env:userprofile", "%userprofile%", "$env:systemdrive", "%systemdrive%",
                 "$env:systemroot", "%systemroot%", "$env:windir", "%windir%", ".", "..", "*"}  # fmt: skip
_DELETE_NAMES = {"rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"}
_RECURSIVE_FLAG = re.compile(r"^(-[a-z]*r[a-z]*|--recursive|/s)$")


def _variants(command: str) -> list[str]:
    """Return the command as written and with common quoting tricks undone."""
    text = re.sub(r"\$\{?IFS\}?", " ", command)
    text = re.sub(r"\\\r?\n|`\r?\n", " ", text)
    no_quotes = re.sub(r"[\"'`^]", "", text)
    no_escapes = re.sub(r"\\(?=[A-Za-z])", "", no_quotes)
    return [re.sub(r"[ \t]+", " ", item) for item in dict.fromkeys((text, no_quotes, no_escapes))]


def _is_protected_target(raw: str) -> bool:
    target = raw.strip("\"'").lower()
    target = re.sub(r"[\\/]\*(\.\*)?$", "", target) if target not in {"/*", "\\*"} else "/"
    if target == "":
        return True
    if target.rstrip("/\\") in _HOME_ALIASES:
        return True
    if re.match(r"^[a-z]:", target):
        tail = ntpath.normpath(target[2:].replace("/", "\\") or "\\")
        return tail in _PROTECTED_WINDOWS or tail == "."
    if target.startswith("/"):
        path = posixpath.normpath(re.sub(r"^/+", "/", target))
        return path in _PROTECTED_POSIX
    return False


def _deletes_protected_path(command: str) -> bool:
    for segment in re.split(r"[;|&\n(){}]+", command):
        tokens = segment.split()
        for index, token in enumerate(tokens):
            name = re.split(r"[\\/]", token.lower())[-1]
            name = name.removesuffix(".exe")
            rest = [t.lower() for t in tokens[index + 1 :]]
            if name == "find" and "-delete" in rest and rest and _is_protected_target(rest[0]):
                return True
            if name not in _DELETE_NAMES:
                continue
            recursive = any(_RECURSIVE_FLAG.match(t) for t in rest)
            targets = [
                t for t in rest if not re.match(r"^-\w", t) and not t.startswith("--") and not re.match(r"^/[a-z]$", t)
            ]
            if recursive and any(_is_protected_target(part) for t in targets for part in t.split(",")):
                return True
    return False


def blocked_reason(command: str, extra_patterns: Iterable[str] = ()) -> str:
    """Return why a command is blocked, or an empty string if it is not."""
    if "\x00" in command:
        return "contains a null byte"
    extras = [(re.compile(p, re.IGNORECASE), "matches your extra_denylist") for p in extra_patterns]
    for variant in _variants(command):
        for pattern, why in (*_DENY, *extras):
            if pattern.search(variant):
                return why
        if _deletes_protected_path(variant):
            return "deletes a protected folder"
        first = re.split(r"[\\/]", variant.split()[0].lower())[-1] if variant.split() else ""
        if first == "dd":
            return "writes raw disk data"
    return ""


# ---------------------------------------------------------------------------
# Read-only proof
# ---------------------------------------------------------------------------

_SENSITIVE_PATH = re.compile(
    r"(?i)/etc/(g?shadow|sudoers)|\.ssh\b|id_(rsa|dsa|ecdsa|ed25519)|\.(pem|key|pfx|p12|kdbx|jks)\b|(^|[\\/\s])\.env\b"
    r"|\.aws\b|\.kube\b|\.docker[\\/]config|\.netrc|\.pgpass|credentials?\b|\\config\\(sam|security|system)\b"
    r"|ntds\.dit|hub_secrets|agent_identity|agent\.env|/proc/\S*environ|\benv:|_history\b|consolehost_history"
)
_LOOPBACK_URL = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?(/[\w./?=&%~+-]*)?$")


def _only_flags(allowed: str) -> Callable[[list[str]], bool]:
    """Accept only clustered short flags drawn from `allowed`, and no positionals."""
    return lambda args: all(re.fullmatch(rf"-[{allowed}]+", arg) for arg in args)


def _without(*forbidden: str) -> Callable[[list[str]], bool]:
    """Accept any arguments except the given flags (and their --flag=value forms)."""

    def check(args: list[str]) -> bool:
        for arg in args:
            name = arg.split("=", 1)[0]
            for flag in forbidden:
                if name == flag or (len(flag) == 2 and re.match(rf"-\w*{flag[1]}", arg) and not arg.startswith("--")):
                    return False
        return True

    return check


def _subcommand(*allowed: str, bad_flags: tuple[str, ...] = ()) -> Callable[[list[str]], bool]:
    def check(args: list[str]) -> bool:
        words = [arg for arg in args if not arg.startswith("-")]
        return bool(words) and words[0] in allowed and args[0] == words[0] and not set(args) & set(bad_flags)

    return check


def _curl_ok(args: list[str]) -> bool:
    urls: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in {"-m", "--max-time", "--connect-timeout", "-w", "--write-out"}:
            if arg in {"-w", "--write-out"} and index + 1 < len(args) and args[index + 1].startswith("@"):
                return False
            index += 1
        elif arg == "-o":
            index += 1
            if index >= len(args) or args[index] != "/dev/null":
                return False
        elif not (re.fullmatch(r"-[fsSIikv]+", arg) or arg in {"--fail", "--silent", "--head", "--insecure"}):
            urls.append(arg)
        index += 1
    return len(urls) == 1 and bool(_LOOPBACK_URL.match(urls[0]))


def _ip_ok(args: list[str]) -> bool:
    words = [arg for arg in args if not arg.startswith("-")]
    objects = {"addr", "address", "a", "route", "r", "link", "neigh"}
    return bool(words) and words[0] in objects and (len(words) == 1 or words[1] in {"show", "list"})


def _anything(_args: list[str]) -> bool:
    return True


_POSIX_READ_ONLY: dict[str, Callable[[list[str]], bool]] = {
    "uname": _anything, "uptime": _anything, "whoami": _anything, "id": _anything, "nproc": _anything,
    "hostname": _only_flags("fsiIdA"), "date": lambda a: all(x.startswith("+") or x in {"-u", "-R"} for x in a),
    "df": _anything, "du": _anything, "free": _anything, "ps": _anything, "pgrep": _anything,
    "ss": _without("-K", "--kill", "-D", "--diag"), "netstat": _anything, "lsof": _anything,
    "lsblk": _anything, "lscpu": _anything, "lsusb": _anything, "lspci": _anything, "lsmod": _anything,
    "vmstat": _anything, "iostat": _anything, "cat": _anything, "head": _anything, "tail": _anything,
    "grep": _without("-r", "-R", "--recursive", "--dereference-recursive", "-f", "--file"), "egrep": _without("-r", "-R", "--recursive", "--dereference-recursive", "-f", "--file"), "zgrep": _anything, "wc": _anything, "cut": _anything,
    "tr": _anything, "ls": _anything, "stat": _anything, "true": _anything, "echo": _anything,
    "sort": lambda a: _without("-o", "--output", "-T", "--compress-program")(a),
    "uniq": lambda a: all(x.startswith("-") for x in a), "lpstat": _anything,
    "dmesg": _without("-c", "-C", "-D", "-E", "-n", "--clear", "--read-clear", "--console-off", "--console-on",
                      "--console-level"),
    "systemctl": lambda a: _subcommand("status", "is-active", "is-failed", "is-enabled", "show", "list-units",
                                       "list-unit-files", "list-timers", "cat")([x for x in a if x != "--no-pager"]),
    "journalctl": lambda a: not any(re.match(r"--(vacuum|rotate|flush|sync|relinquish|smart|setup|update|cursor-file)",
                                             x) for x in a),
    "docker": _subcommand("ps", "logs", "top", "version", "images", "port"),
    "ip": _ip_ok, "curl": _curl_ok, "nginx": lambda a: a in (["-t"], ["-v"], ["-V"]),
    "adb": lambda a: a in (["devices"], ["devices", "-l"]) or (a[:1] == ["logcat"] and "-d" in a and "-f" not in a),
    "sw_vers": _anything, "vm_stat": _anything,
}  # fmt: skip

_WINDOWS_READ_ONLY_EXE: dict[str, Callable[[list[str]], bool]] = {
    "hostname": lambda a: not a,
    "whoami": _anything,
    "systeminfo": lambda a: not any(x.lower().startswith("/s") for x in a),
    "tasklist": lambda a: not any(x.lower() == "/s" for x in a),
    "netstat": _anything,
    "ipconfig": lambda a: not a or [x.lower() for x in a] == ["/all"],
    "sc.exe": lambda a: bool(a) and a[0].lower() in {"query", "queryex", "qc"},
    "quser": lambda a: not a,
    "echo": _anything,
}

_PS_READ_ONLY = re.compile(
    r"(?i)^(get-(?!credential|clipboard|secret|gpp|psreadline|variable)\w+|select-object|select-string|sort-object"
    r"|where-object|measure-object|group-object|format-(table|list|wide)|out-string|convertto-(json|csv)"
    r"|test-(path|netconnection|connection|computersecurechannel|wsman))$"
)
_PS_SCRIPT_BLOCK = re.compile(
    r"^\s*\$_\.\w+\s+-\w+\s+('[^'$`]*'|\d+|\$true|\$false)"
    r"(\s+-(and|or)\s+\$_\.\w+\s+-\w+\s+('[^'$`]*'|\d+|\$true|\$false))*\s*$",
    re.IGNORECASE,
)
_PS_NETWORK = re.compile(r"(?i)^(test-(netconnection|connection|wsman)|resolve-dnsname)$")


def _split_pipeline(command: str) -> list[str] | None:
    """Split on unquoted single pipes. Return None if `||` appears."""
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


def _posix_read_only(command: str) -> str:
    text = re.sub(r"\s2>(&1|\s?/dev/null)(?=\s|$)", " ", command.strip())
    if re.search(r"[;&`<>\n\r$(){}\\]", text):
        return "uses shell features that cannot be proven read-only"
    if re.search(r"[*?\[]", text):
        return "uses wildcards, which could match private files"
    segments = _split_pipeline(text)
    if not segments:
        return "uses shell features that cannot be proven read-only"
    for segment in segments:
        try:
            tokens = shlex.split(segment)
        except ValueError:
            return "has unbalanced quotes"
        if tokens[:2] == ["sudo", "-n"]:
            tokens = tokens[2:]
        if not tokens:
            return "has an empty pipeline step"
        check = _POSIX_READ_ONLY.get(tokens[0])
        if check is None:
            return f"`{tokens[0]}` is not on the read-only list"
        if not check(tokens[1:]):
            return f"`{tokens[0]}` has arguments that may change something"
    return ""


def _powershell_read_only(command: str) -> str:
    text = command.strip()
    if "\\\\" in text:
        return "reaches a network share"
    if re.search(r"(?i)-(recurse|include|filter)\b", text) and re.search(r"(?i)get-content|select-string", text):
        return "searches the contents of many files"
    blocks = re.findall(r"\{([^{}]*)\}", text)
    outside = re.sub(r"\{[^{}]*\}", "{}", text)
    if re.search(r"[;&`<>\n\r()=@]", outside) or re.search(r"\$(?!true\b|false\b|null\b)", outside, re.IGNORECASE):
        return "uses shell features that cannot be proven read-only"
    if any(not _PS_SCRIPT_BLOCK.match(block) for block in blocks):
        return "has a script block that cannot be proven read-only"
    segments = _split_pipeline(text)
    if not segments:
        return "uses shell features that cannot be proven read-only"
    for segment in segments:
        words = segment.split()
        if not words:
            return "has an empty pipeline step"
        name = words[0]
        if "{" in segment and name.lower() != "where-object":
            return "has a script block that cannot be proven read-only"
        remote = re.search(r"(?i)-(computername|cimsession|session|server)\b[\s:]+(\S+)", segment)
        if remote and remote.group(2).strip("\"'").lower() not in {"localhost", "127.0.0.1", "."}:
            return "contacts another computer"
        if _PS_NETWORK.match(name) and not remote:
            return "contacts another computer"
        if _PS_READ_ONLY.match(name):
            continue
        check = _WINDOWS_READ_ONLY_EXE.get(name.lower())
        if check is None or not check(words[1:]):
            return f"`{name}` is not on the read-only list"
    return ""


def classify(command: str, os_family: str = "linux", extra_patterns: Iterable[str] = ()) -> Verdict:
    """Decide whether a command is blocked, provably read-only, or state-changing."""
    if not command.strip():
        return Verdict(Risk.BLOCKED, "is empty")
    if reason := blocked_reason(command, extra_patterns):
        return Verdict(Risk.BLOCKED, reason)
    if _SENSITIVE_PATH.search(command):
        return Verdict(Risk.STATE_CHANGING, "reads a sensitive file")
    prover = _powershell_read_only if os_family == "windows" else _posix_read_only
    if reason := prover(command):
        return Verdict(Risk.STATE_CHANGING, reason)
    return Verdict(Risk.READ_ONLY)


def refuse(
    command: str,
    os_family: str,
    approved_by: str = "",
    extra_patterns: Iterable[str] = (),
    *,
    read_only: bool = False,
) -> CommandResult | None:
    """Return a refusal if the command may not run now, or None if it may.

    Every executor calls this immediately before running anything, on both the Hub
    and the Agent, so no single code path can skip the guardrails.
    """
    verdict = classify(command, os_family, extra_patterns)
    if verdict.risk is Risk.READ_ONLY:
        return None
    if verdict.risk is Risk.BLOCKED:
        message = f"Blocked: this command {verdict.reason}."
    elif read_only:
        message = "Refused: this agent is in read-only mode."
    elif not approved_by:
        message = f"Needs approval: this command {verdict.reason}."
    else:
        return None
    return CommandResult(command, 126, stderr=message, blocked=True)


# ---------------------------------------------------------------------------
# Approval
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovalRequest:
    """One state-changing action waiting for a yes or no."""

    title: str
    detail: str
    target: str = ""
    warning: str = ""


@dataclass(frozen=True)
class Approval:
    approved: bool
    by: str = ""


Approver = Callable[[ApprovalRequest], Approval]


def deny_all(_request: ApprovalRequest) -> Approval:
    """Refuse everything. The safe default for non-interactive runs."""
    return Approval(False, "no approver")


def auto_approve(_request: ApprovalRequest) -> Approval:
    """Approve everything that is not blocked. Used only for --auto-remediate."""
    return Approval(True, "auto-remediate")


class ConsoleApprover:
    """Ask `[y/N]` in the terminal. Anything but yes means no."""

    def __init__(
        self,
        name: str = "local operator",
        ask: Callable[[str], str] = input,
        show: Callable[[str], None] = print,
    ) -> None:
        self._name = name
        self._ask = ask
        self._show = show

    def __call__(self, request: ApprovalRequest) -> Approval:
        self._show(f"\nApproval needed: {request.title}")
        if request.target:
            self._show(f"  Where: {request.target}")
        if request.warning:
            self._show(f"  Note:  {request.warning}")
        self._show("\n".join(f"    {line}" for line in request.detail.splitlines()))
        try:
            answer = self._ask("Apply this change? [y/N] ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        return Approval(answer.strip().lower() in {"y", "yes"}, self._name)
