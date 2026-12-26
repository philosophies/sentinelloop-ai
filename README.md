# SentinelLoop AI

SentinelLoop finds and fixes software bugs and computer problems with an AI model that runs on your own hardware. It investigates, explains the root cause, asks before it changes anything, applies the fix, and closes the case only after **three clean checks in a row**.

Code, logs, and employee data stay on your network. The AI runs in [Ollama](https://ollama.com) or [LM Studio](https://lmstudio.ai), and SentinelLoop refuses to send data to a model server on the public internet unless you turn that on.

> **Status: alpha (0.1.0).** Try it on test machines first. See [what has been tested](#what-has-been-tested).

## What it does

| Mode | Who it is for | What happens |
| --- | --- | --- |
| `intake` | Anyone with a problem | Four tiles and one optional sentence. No jargon, and at most two steps to do. Add `--advanced` for a seven-question technical form. |
| `general` | Developers | Runs your tests, fuzzes command-line tools, and visits your web pages. Fixes each fault on its own Git branch and adds a regression test. |
| `support` | IT teams | Diagnoses a Windows or Linux computer with read-only commands, finds the root cause, and offers a fix for approval. |

Each solved problem is saved as a small case card. When the same fault returns, SentinelLoop offers the proven fix straight away, without using the AI.

## Quick start

You need Python 3.10 or newer and a local model:

```bash
ollama pull qwen2.5-coder:14b
```

**Linux or macOS**

```bash
git clone https://github.com/philosophies/sentinelloop-ai.git && cd sentinelloop-ai && ./scripts/install.sh --role standalone
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/philosophies/sentinelloop-ai.git; cd sentinelloop-ai; powershell -ExecutionPolicy Bypass -File scripts\install.ps1 --role standalone
```

Then:

```bash
sentinelloop doctor                       # check the model and settings
sentinelloop run                          # choose a mode
sentinelloop run --mode general --path ~/code/my-app
sentinelloop run --mode support --complaint "The website shows 502 bad gateway" --param backend=my-app
```

For LM Studio, set `llm.provider: lmstudio` and `llm.base_url: http://127.0.0.1:1234` in the config file.

## Support a whole team: Hub and agents

```mermaid
flowchart LR
  person["Person with a problem<br/>/help or /mobile"] --> hub
  admin["IT admin<br/>dashboard at /"] --> hub
  subgraph server["Hub server"]
    hub["SentinelLoop Hub"] --> llm["Ollama or LM Studio"]
    hub --> memory["Case cards<br/>and audit log"]
  end
  linux["Linux agent"] -- "outbound WebSocket" --> hub
  windows["Windows agent"] -- "outbound WebSocket" --> hub
  hub -. "SSH or WinRM fallback" .-> other["Computer without an agent"]
```

**1. Start the Hub** on the computer that runs your model:

```bash
sentinelloop hub --host 0.0.0.0 --tls-cert hub.crt --tls-key hub.key
sentinelloop hub --show-tokens
```

Or run Ollama and the Hub together with Docker. This publishes the Hub on `127.0.0.1:8787` only, so put an HTTPS proxy in front of it to accept other computers:

```bash
docker compose up -d
docker compose exec hub sentinelloop hub --config /etc/sentinelloop/config.yaml --show-tokens
```

**2. Install an agent** on each computer. Agents only connect outward and never open a port.

```bash
# Linux: a systemd service with its own user
sudo ./scripts/install.sh --role agent --hub-url https://hub.example:8787 --token <TOKEN> --allow-restart nginx,my-app
```

```powershell
# Windows: a startup task (administrator PowerShell, Python installed for all users)
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 --role agent --hub-url https://hub.example:8787 --token <TOKEN>
```

On Linux the agent has no root access. `--allow-restart` lets it restart only the services you name. On Windows it runs as SYSTEM so that it can restart services. Add `--read-only` on either system to refuse every change.

**3. Give people their help link.** Copy it from **Computers** in the dashboard. The link tells the Hub which computer the person is using. Requests without a valid link go to your team and never run anything.

## News and outage alerts

The Hub can warn you when a bad Windows update, an outage, or a security hole under attack affects a computer it protects. It is off until you turn it on:

```yaml
watch:
  enabled: true
  collect_apps: true         # ask agents once a day for installed apps and the Windows build
  services: [github, slack]  # also watch these, even if no computer has their app
```

| Source | What it warns about | Read |
| --- | --- | --- |
| Microsoft's Windows release health pages | Updates with known issues, matched to the exact Windows build | Every 4 hours |
| CISA's list of exploited vulnerabilities | Security holes added in the last 30 days, compared with every installed app | Every 4 hours |
| Status pages of 16 services, such as Slack, Google Workspace, GitHub, and Azure | Open incidents | Every 5 minutes |

Alerts appear on the dashboard under **News & outages**, with the computers to check and a link to the notice. A ticket also says so if the person's computer depends on a service that is down.

- **It only warns.** It cannot run, suggest, or approve a command.
- **It says when it cannot see.** A source that stops answering is shown as failing. The dashboard lists every installed app and says which have no status feed.
- **It cannot tell if your version is safe** from a security hole. It tells you which computers to check.
- **Matching goes by name.** About 50 common apps have exact patterns. For the rest, the vendor and product must agree, so an app that CISA names differently can be missed.
- **It misses some things.** Vendors often post late. Outages of Microsoft 365, Teams, and Zoom are not covered. On Windows, apps that a person installed only for themselves appear while that person is signed in. Flatpak apps installed for one person, and programs copied without an installer, are not listed.

## Tiers

Set `tier` in the config file.

| | `standard` | `enterprise_hub` |
| --- | --- | --- |
| Fault handling | One at a time | Up to `hub.max_parallel_jobs` computers at once |
| Recall of past fixes | Exact match | Exact match, then similar meaning (local embeddings, or TF-IDF) |
| Before asking for approval | Shows the change | Tries it on a copy first and needs three clean passes there. Code changes need `sandbox.image` and Docker for this. |
| Screenshots and photos | Not used | Read by a local vision model, if `vision.enabled` is on |

Embeddings need `ollama pull nomic-embed-text`. The sandbox can copy a code project or a Docker container. A fix that acts on the host itself, such as restarting a service, cannot be copied, and the approval screen says so.

## Safety

- **Nothing changes without a yes.** A command runs without approval only if the program and every one of its options are on a [short list](src/sentinelloop/read_only.py) of checks that change nothing. `--auto-remediate` skips the question, but never the denylist. We [try to break this rule](proof/RESULTS.md) with every change. The Linux list has been run for real. The Windows list has only been checked with PowerShell's parser, and the macOS list has not been run.
- **Some commands never run**, whoever approves them: wiping disks, deleting system folders, bulk registry changes, clearing audit logs, turning off security tools, and running code from the internet. The Hub and each agent check this separately.
- **People can press "Fix It Now" only for vetted playbook fixes** marked `end_user_approvable`. Commands written by the AI always need an admin on the Hub.
- **Code fixes are reversible.** Each run works on an `auto-fix/run-<timestamp>` branch with one commit per fix. SentinelLoop stops if you have uncommitted work.
- **The AI cannot cheat.** It may not edit, delete, or skip existing tests or test settings. A new regression test is kept only if it fails without the fix and passes with it.
- **Any fault resets the count.** Three clean passes means three in a row.

The denylist guards against mistakes. It is not a security boundary. Read [SECURITY.md](SECURITY.md) before you deploy agents.

## Privacy

Agents report processor, memory, and disk use, uptime, computer name, and operating system. On request they also send recent system errors. If you turn on `watch.collect_apps`, they send the names, versions, and publishers of installed apps, and the Windows build, once a day. The list stays on the Hub. Set `agent.share_app_list: false` on a computer to refuse. Agents never collect keystrokes, screens, file contents, or browsing history. They work without prompting the person at the computer, so tell your staff before you install them.

Passwords, tokens, and keys are removed from logs before they are saved or shown to the model.

Online lookups are off by default. With `online_intel.enabled: true`, SentinelLoop asks [OSV](https://osv.dev), NVD, kernel.org, and endoflife.date about public package versions, product names, and OS releases. It cancels any lookup that contains something like a host name, address, path, or user name. List internal package names under `private_packages`.

News alerts are separate, and also off by default. The Hub reads every source on its fixed list, whether or not you use the product, so the sites cannot tell which apps you have. They do see your internet address.

## Configuration

```bash
sentinelloop init-config
```

This creates `sentinelloop.yaml` with every setting explained. [config.example.yaml](config.example.yaml) includes five playbooks:

| Playbook | Problem |
| --- | --- |
| `linux_web_502_proxy` | Website gateway errors behind nginx or another proxy |
| `linux_service_crash_resource` | Services that crash or run out of memory or disk |
| `windows_iis_app_pool` | Stopped IIS application pools |
| `windows_auth_ad_lockout` | Locked Active Directory accounts |
| `windows_service_port_conflict` | Services blocked by a port that is in use |

Add your own under `playbooks`. They are merged with the ones above.

## Past issues

```bash
sentinelloop issues list
sentinelloop issues show SL-0001 --logs
sentinelloop issues export issues.zip
```

Files are kept in `.sentinelloop/`, which ignores itself in Git.

## Phones, web pages, and hardware

| Target | Needs | Checks |
| --- | --- | --- |
| Web pages | `pip install 'sentinelloop[web]'` and Chromium, Edge, or Chrome | Script errors, failed requests, error pages, and your own click-through steps |
| Serial devices | `pip install 'sentinelloop[device]'` | Crash and reset messages. Reads only. |
| Android | `adb` and a trusted phone | Crashes and freezes in the log, plus simulated touches |
| iPhone and iPad | `libimobiledevice` and a trusted device | Crash reports |
| Any phone | A browser | `/mobile` on the Hub. Nothing to install. |

## What has been tested

| Tested for real | Tested only with stand-ins |
| --- | --- |
| Windows 11 with Python 3.13, Debian 12 with Python 3.10 and 3.11 | macOS (automated tests only) |
| Bug fixing and support with Ollama and `qwen2.5-coder:14b` | LM Studio, embedding models, and vision models |
| Linux agent on systemd repairing a real 502 error | Windows agent startup task, and running the Windows read-only list |
| Docker sandbox, Docker image, and headless browser checks | Full `docker compose up` with model download |
| Public lookups against OSV, NVD, kernel.org, and endoflife.date | Physical phones and serial devices, SSH, and WinRM |

The Windows playbooks have been checked for safety, but not against a live IIS server or Active Directory domain.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Released under the [MIT License](LICENSE).
