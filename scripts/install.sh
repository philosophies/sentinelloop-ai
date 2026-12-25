#!/usr/bin/env bash
# Install SentinelLoop from this checkout on Linux or macOS.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  ./scripts/install.sh --role standalone
  sudo ./scripts/install.sh --role agent --hub-url https://hub.example:8787 --token TOKEN

Options:
  --role standalone|agent   standalone: everything on this computer, for the current user
                            agent: background service that connects to a Hub (Linux with systemd)
  --hub-url URL             address of the Hub (agent)
  --token TOKEN             agent token from `sentinelloop hub --show-tokens`
                            (or set SENTINELLOOP_AGENT_TOKEN, which keeps it out of shell history)
  --allow-restart A,B       services the agent may restart after approval (agent)
  --read-only               the agent refuses every state-changing command
  --allow-http              allow an unencrypted Hub address on a network you trust
  --prefix DIR              install folder (default: ~/.local/share/sentinelloop or /opt/sentinelloop)
  --help                    show this help
USAGE
}

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

role="" hub_url="" token="${SENTINELLOOP_AGENT_TOKEN:-}" restart="" read_only="" allow_http="" prefix=""
while [ $# -gt 0 ]; do
  case "$1" in
    --role | --hub-url | --token | --allow-restart | --prefix)
      [ $# -ge 2 ] || fail "$1 needs a value"
      case "$1" in
        --role) role="$2" ;;
        --hub-url) hub_url="$2" ;;
        --token) token="$2" ;;
        --allow-restart) restart="$2" ;;
        --prefix) prefix="$2" ;;
      esac
      shift 2
      ;;
    --read-only) read_only=1; shift ;;
    --allow-http) allow_http=1; shift ;;
    --help | -h) usage; exit 0 ;;
    *) usage >&2; fail "unknown option $1" ;;
  esac
done

source_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -f "$source_dir/pyproject.toml" ] || fail "run this script from a SentinelLoop checkout"

find_python() {
  local candidate
  for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
    if command -v "$candidate" >/dev/null 2>&1 &&
      "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
      command -v "$candidate"
      return
    fi
  done
  fail "Python 3.10 or newer is needed"
}

make_venv() { # folder, extras
  local python
  python="$(find_python)"
  say "Installing SentinelLoop to $1"
  mkdir -p "$1"
  "$python" -m venv "$1/venv" || fail "cannot create a virtual environment (on Debian or Ubuntu: apt install python3-venv)"
  "$1/venv/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade "$source_dir$2"
}

install_standalone() {
  local folder="${prefix:-$HOME/.local/share/sentinelloop}" bin="$HOME/.local/bin" config="$HOME/.config/sentinelloop/config.yaml"
  make_venv "$folder" "[hub,web,device]"
  mkdir -p "$bin" "$(dirname "$config")"
  ln -sf "$folder/venv/bin/sentinelloop" "$bin/sentinelloop"
  [ -f "$config" ] || "$bin/sentinelloop" init-config --output "$config"
  say ""
  say "Installed. Next steps:"
  case ":$PATH:" in *":$bin:"*) ;; *) say "  Add $bin to your PATH" ;; esac
  command -v ollama >/dev/null 2>&1 || say "  Install a local AI server: https://ollama.com/download or https://lmstudio.ai"
  say "  sentinelloop doctor      check the local AI model"
  say "  sentinelloop run         get help or search for bugs"
  say "  sentinelloop hub         start the web dashboard"
}

install_agent() {
  [ "$(uname -s)" = Linux ] || fail "the agent service needs Linux with systemd. On macOS, run 'sentinelloop agent' yourself"
  command -v systemctl >/dev/null 2>&1 || fail "systemd was not found"
  [ "$(id -u)" -eq 0 ] || fail "the agent role installs a system service, so run it with sudo"
  [ -n "$token" ] || fail "--token is needed"
  [[ "$hub_url" =~ ^https?://[A-Za-z0-9.:-]+/?$ ]] || fail "--hub-url must look like https://hub.example:8787"
  if [[ "$hub_url" =~ ^http:// ]] && [ -z "$allow_http" ] && ! [[ "$hub_url" =~ ^http://(127\.0\.0\.1|localhost)(:|/|$) ]]; then
    fail "this Hub address is not encrypted. Use https, or pass --allow-http on a network you trust"
  fi
  [ -z "$restart" ] || [[ "$restart" =~ ^[A-Za-z0-9_.@-]+(,[A-Za-z0-9_.@-]+)*$ ]] || fail "--allow-restart needs service names separated by commas"
  [ -z "$restart" ] || [ -z "$read_only" ] || fail "--allow-restart and --read-only cannot be combined"

  local folder="${prefix:-/opt/sentinelloop}" flags="" group
  make_venv "$folder" "[device]"
  id sentinelloop >/dev/null 2>&1 ||
    useradd --system --home-dir /var/lib/sentinelloop --shell /usr/sbin/nologin sentinelloop
  # Log access without root.
  for group in systemd-journal adm; do
    if getent group "$group" >/dev/null; then usermod -aG "$group" sentinelloop; fi
  done
  install -d -m 0750 -o root -g sentinelloop /etc/sentinelloop
  install -d -m 0700 -o sentinelloop -g sentinelloop /var/lib/sentinelloop
  (umask 077 && printf '%s\n' "$token" >/etc/sentinelloop/agent.token)
  chown root:sentinelloop /etc/sentinelloop/agent.token
  chmod 0640 /etc/sentinelloop/agent.token

  local hardening="NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/sentinelloop"
  rm -f /etc/sudoers.d/sentinelloop
  if [ -n "$restart" ]; then
    command -v sudo >/dev/null 2>&1 || fail "--allow-restart needs sudo to be installed"
    local rules="" service systemctl_path
    systemctl_path="$(command -v systemctl)"
    for service in ${restart//,/ }; do
      rules+="${rules:+, }$systemctl_path restart $service"
    done
    local draft
    draft="$(mktemp)"
    printf 'sentinelloop ALL=(root) NOPASSWD: %s\n' "$rules" >"$draft"
    visudo -cqf "$draft" || { rm -f "$draft"; fail "the sudo rule is not valid"; }
    install -m 0440 -o root -g root "$draft" /etc/sudoers.d/sentinelloop
    rm -f "$draft"
    # sudo cannot work under NoNewPrivileges, so these limits apply only without --allow-restart.
    hardening="ProtectHome=read-only"
  fi
  [ -z "$read_only" ] || flags+=" --read-only"
  [ -z "$allow_http" ] || flags+=" --allow-http"

  cat >/etc/systemd/system/sentinelloop-agent.service <<UNIT
[Unit]
Description=SentinelLoop host agent
After=network-online.target
Wants=network-online.target

[Service]
User=sentinelloop
Group=sentinelloop
WorkingDirectory=/var/lib/sentinelloop
ExecStart=$folder/venv/bin/sentinelloop agent --hub-url $hub_url --token-file /etc/sentinelloop/agent.token --state-dir /var/lib/sentinelloop$flags
Restart=always
RestartSec=5
PrivateTmp=yes
$hardening

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --quiet sentinelloop-agent.service
  systemctl restart sentinelloop-agent.service
  say ""
  say "The agent is installed and starts with this computer."
  say "  systemctl status sentinelloop-agent"
  say "  journalctl -u sentinelloop-agent -f"
  say "  Help link for this computer's user: sudo cat /var/lib/sentinelloop/help_link.txt"
}

case "$role" in
  standalone) install_standalone ;;
  agent) install_agent ;;
  *) usage >&2; fail "--role must be standalone or agent" ;;
esac
