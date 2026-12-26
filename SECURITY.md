# Security

## Report a problem

Please use **Report a vulnerability** on this repository's Security tab. Do not open a public issue.

## What you are trusting

SentinelLoop runs commands on other computers. Treat the Hub like any other remote administration server.

| Secret | Who holds it | What it allows |
| --- | --- | --- |
| Admin token | IT staff | Everything on the dashboard, including approved commands on every agent |
| Agent token | Installed on each agent | Enrolling a computer. It gives no access to the dashboard or to other agents. |
| Help link | The person at that computer | Opening tickets for that computer and approving fixes marked `end_user_approvable` |

Someone who has the admin token controls every agent within the limits below.

## What limits the damage

- **Denylist.** Destructive commands are blocked on the Hub and again on each agent. It matches known patterns, so a determined attacker with the admin token can get around it. It protects against mistakes and bad AI output.
- **Least privilege.** The Linux agent runs as its own user and can restart only the services you name. The Windows agent runs as SYSTEM unless you pass `--read-only`.
- **Agent identity.** The Hub remembers each agent's own secret from its first connection, so another machine cannot take over its name.
- **Prompt injection.** Logs, screenshots, and tickets can contain text written to mislead the AI. The model has no direct access to a shell. It can only suggest read-only diagnostics, which must match a list of exact commands and options, and fixes, which need approval. See the [threat model](THREAT_MODEL.md).
- **Audit log.** The Hub and each agent record commands and approvals in `.sentinelloop/audit.jsonl`.

## Before you deploy

- Use HTTPS. Agents refuse an unencrypted Hub unless you pass `--allow-http`, because anyone on the network path could read the token or change commands.
- Keep the Hub off the public internet.
- Protect the Hub's `.sentinelloop` folder. `hub_secrets.json` is readable only by its owner on Linux and macOS. On Windows it has the permissions of the folder it is in.
- Read every command marked "Written by the AI" before you approve it.
- To replace a leaked token, stop the Hub, delete `hub_secrets.json`, start it again, and install the new agent token. Old help links stop working too.

## Sandbox limits

On `enterprise_hub`, code written by the AI is tried before you approve it, so by default that happens only in Docker, with no network. Set `sandbox.image` to turn it on. If you choose `backend: workspace` instead, that unapproved code runs with your permissions. Your project's own tests always run on the computer that runs SentinelLoop.

A container replay copies the container's own files, not its volumes or network. The copy can hold secrets from the original for as long as the test lasts, and is then deleted.
