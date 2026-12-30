# vibecodingnonsense
For other people who want to save time vibecoding and use templates of stuff I had claude code for days

## Templates

| folder | what it is | status |
|---|---|---|
| [`lazarus/`](lazarus/) | **Dead-lead reactivation engine.** Text old leads, sort the replies, hand warm ones to sales, never text anyone who said stop. Durable SQLite state machine, compliance-first send policy, reply classifier with a human review queue, optional Claude assist, Twilio/SMTP, signed CRM webhooks, fault-injecting simulator. | Working and tested (251 tests; independent adversarial review: 38 of 39 findings confirmed and fixed). Twilio/SMTP/Claude adapters built against official specs but not live-tested. Read `lazarus/docs/EVALUATION.md` before trusting the reply classifier unattended. |
| [`server-setup/`](server-setup/) | **Paste-ready prompts for a new server, run in order.** `01-AI_INSTRUCTIONS.md`: the AI builds a system-wide instruction file and a complete prompt/response/command/output history that every later AI must read and keep writing to. `02-UBUNTU_BASELINE.md`: the AI turns a fresh Ubuntu 26.04 LTS install into a standard maintained server (UFW, AppArmor, safe SSH, unattended-upgrades, APT maintenance on every boot and every midnight, health checks, `server-health`). | Prompts only; nothing to install. What gets built depends on the server and the AI. |

Each template has its own README with install steps, a quickstart that needs no credentials, and a
paste-ready prompt for setting it up with Claude Code.
