# server-setup

Paste-ready prompts for an AI (Claude Code or any other agent) that has terminal access to a new
server. Nothing to install: copy a file's contents into the AI's session on the server.

Run them in order:

| # | file | what it makes the AI do |
|---|---|---|
| 1 | [`01-AI_INSTRUCTIONS.md`](01-AI_INSTRUCTIONS.md) | Build a system-wide instruction file and a full history of every AI interaction (prompts, responses, commands, output, changes) that every later AI must read first and keep writing to. Tested before any other work. |
| 2 | [`02-UBUNTU_BASELINE.md`](02-UBUNTU_BASELINE.md) | Turn a fresh Ubuntu 26.04 LTS install into a standard maintained server: audit, updates, admin tools, Chrony, UFW, AppArmor, safe SSH hardening, unattended-upgrades, APT maintenance on every boot and every midnight via systemd timers, journald limits, health checks, a `server-health` command, and `/root/UBUNTU-BASELINE.md`. |

What actually gets built depends on the server and the AI you paste them into. Review what the AI
reports before relying on it, especially SSH and firewall changes on a machine you reach remotely.
