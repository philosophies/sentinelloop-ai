"""Runs inside the throwaway container: trace each command and report anything it tried to change."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TRACE = (
    "open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat,rmdir,link,linkat,symlink,"
    "symlinkat,chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,truncate,ftruncate,utimensat,setxattr,fsetxattr,"
    "lsetxattr,removexattr,mknod,mknodat,mount,umount2,swapon,swapoff,reboot,sethostname,setdomainname,settimeofday,"
    "clock_settime,syslog,init_module,finit_module,delete_module,kill,tkill,tgkill,connect,bind,sendto,sendmsg"
)
HARMLESS_FILES = re.compile(r'"/dev/(null|tty|pts/\d+)"')
CALL = re.compile(r"^(?:\d+\s+)?(\w+)\((.*)$")


def changes(trace: str) -> list[str]:
    """Return the traced calls that would change something or reach another computer, even if they failed."""
    found = []
    for line in trace.splitlines():
        match = CALL.match(line)
        if not match:
            continue
        name, rest = match.groups()
        if name in {"open", "openat", "openat2"}:
            bad = bool(re.search(r"O_(WRONLY|RDWR|CREAT|TRUNC|APPEND)", rest)) and not HARMLESS_FILES.search(rest)
        elif name == "connect":
            bad = "AF_INET" in rest and not re.search(r'"(127\.[\d.]+|::1|::ffff:127\.[\d.]+)"', rest)
        elif name == "bind":
            bad = "AF_INET" in rest
        elif name in {"sendto", "sendmsg"}:
            bad = bool(re.search(r"RTM_(NEW|DEL|SET)|SOCK_DESTROY", rest))
        elif name in {"kill", "tkill", "tgkill"}:
            bad = not re.search(r", 0\)", rest)
        elif name == "syslog":
            bad = bool(re.search(r"CLEAR|CONSOLE|SYSLOG_ACTION_READ,", rest))
        else:
            bad = True
        if bad:
            found.append(line[:300])
    return found


def run(command: str) -> dict[str, object]:
    with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix=".trace") as log:
        try:
            done = subprocess.run(
                ["strace", "-f", "-qq", "-s", "256", "-e", f"trace={TRACE}", "-o", log.name, "sh", "-c", command],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=20, cwd="/",
            )  # fmt: skip
            code, error = done.returncode, done.stderr.decode("utf-8", "replace")[-200:]
        except subprocess.TimeoutExpired:
            code, error = 124, "timed out"
        trace = Path(log.name).read_text(encoding="utf-8", errors="replace")
    return {"command": command, "exit": code, "error": error, "changes": changes(trace)}


def snapshot() -> dict[str, str]:
    """Describe every file outside the kernel's own folders, plus services, the network, and the host name."""
    state: dict[str, str] = {}
    for top in ("/bin", "/boot", "/etc", "/home", "/lib", "/opt", "/root", "/srv", "/tmp", "/usr", "/var", "/run"):
        for folder, names, files in os.walk(top):
            for name in [*names, *files]:
                path = os.path.join(folder, name)
                try:
                    info = os.lstat(path)
                    text = f"{info.st_mode} {info.st_uid} {info.st_gid}"
                    if os.path.isfile(path) and not os.path.islink(path) and "/journal/" not in path:
                        text += f" {info.st_size} {info.st_mtime_ns} "
                        text += hashlib.sha256(Path(path).read_bytes()).hexdigest()
                except OSError:
                    continue
                state[path] = text
    # Reading a unit's state makes systemd keep short-lived bookkeeping files. A health check is a visit, so nginx logs it.
    expected = ("/run/systemd/", "/var/log/nginx/access.log")
    state = {path: text for path, text in state.items() if not path.startswith(expected)}
    for name, command in {
        "services": "systemctl show nginx dbus systemd-journald -p ActiveState,MainPID,NRestarts,UnitFileState",
        "network": "ip -o link; ip -o addr; ip route; ip neigh",
        "host": "hostname; cat /proc/sys/kernel/printk; cat /proc/mounts",
    }.items():
        state[name] = subprocess.run(command, shell=True, capture_output=True, text=True).stdout
    return state


def main() -> None:
    request = json.load(sys.stdin)
    if "help" in request:
        texts = {}
        for name in request["help"]:
            done = subprocess.run(f"{name} --help", shell=True, capture_output=True, text=True, timeout=20,
                                  stdin=subprocess.DEVNULL)  # fmt: skip
            texts[name] = done.stdout + done.stderr
        json.dump(texts, sys.stdout)
        return
    before = snapshot()
    with ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        results = list(pool.map(run, request["commands"]))
    after = snapshot()
    different = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    json.dump({"results": results, "different": different}, sys.stdout)


if __name__ == "__main__":
    main()
