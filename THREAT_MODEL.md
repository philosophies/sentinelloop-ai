# Threat model: "nothing changes without a yes"

This page covers one promise: no command changes a computer without a person's approval, unless `--auto-remediate` is on.

```mermaid
flowchart LR
  text["Logs, tickets, photos<br/>(anyone can write these)"] --> ai["Local AI"]
  ai -- "suggested checks" --> gate{"On the read-only list?"}
  ai -- "suggested fix" --> person{"Person approves?"}
  gate -- "yes" --> host["Computer"]
  gate -- "no" --> refuse["Not run"]
  person -- "yes" --> host
```

The Hub checks each command, and the agent checks it again. The dangerous arrow is the one from text that anyone can write, through the AI, to a check that runs with no approval.

| STRIDE | Threat | Defence | What is left |
| --- | --- | --- | --- |
| **Spoofing** | A machine or page pretends to be the Hub, an agent, or the person | Tokens, a secret for each agent, a signed help link, HTTPS | **The agent believes the Hub when it says "approved by". Whoever controls the Hub can approve anything that is not on the denylist.** `--read-only` agents refuse it. |
| **Tampering** | Text in a log or ticket makes the AI suggest a change dressed up as a check | Exact list of programs and options in `read_only.py`, plain ASCII only | A program on the list could behave differently on a system we have not tested |
| **Tampering** | A remembered fix is altered, or its playbook changes | "Fix It Now" works only if the command equals today's vetted one | Someone who can write to `.sentinelloop` can change what an admin is shown |
| **Tampering** | A news source is hacked, and its text tries to steer the AI or the dashboard | News can only become an alert. The AI gets a line built from fixed names, dates, and levels, never the source's own words. The dashboard shows text, not HTML, and links only to the listed sites. | A false notice could still worry an admin or talk them into a bad change |
| **Repudiation** | Nobody knows who approved a change | `audit.jsonl` on the Hub and the agent | A local administrator can edit the file |
| **Information disclosure** | The AI reads private files and repeats them | Only system logs and a few system files can be read without approval. Secrets are removed. | Logs can hold personal details |
| **Information disclosure** | News lookups or app lists reveal what a company uses | Every Hub asks for the same pages. App lists stay on the Hub, and both are off by default. | Someone who can read `.sentinelloop` on the Hub can see each computer's apps |
| **Denial of service** | A check is slow or endless | Time limits, and no "follow" options | Heavy checks can still slow a busy computer |
| **Elevation of privilege** | Code written by the AI runs before approval in the sandbox | Docker with no network by default. `workspace` must be chosen. | A flaw in Docker itself |
| **Elevation of privilege** | The person is talked into approving a bad command | The exact command is shown, with a warning if the AI wrote it. Only vetted fixes have a button for the person who asked. | A tired admin can still say yes |

## Outside the promise

- `general` mode runs your project's own tests and opens the pages you list. Starting it is your approval.
- SentinelLoop writes its own records to `.sentinelloop`.
- A health check that opens a local web page leaves a line in that web server's log.
- Someone who already controls the computer can replace the programs on the list.
