# Lab scripts

## Lab setup / telemetry helpers (Day 1 — verified 2026-12-20)

| Script | Runs on | What it does |
|---|---|---|
| `vm-audit-rules.sh` | Ubuntu VM (`sudo bash -s < scripts/vm-audit-rules.sh`) | Installs auditd, writes `/etc/audit/rules.d/99-soc-lab.rules` (11 rules: `identity`, `sshd`, `persistence`, `exec_cmd`), reloads with `augenrules --load` |
| `apply-agent-telemetry.sh` | Mac host (Wazuh stack running) | Pushes central agent config to the manager's `default` group: auditd log source + realtime FIM with content diffs on sensitive files and `/opt/soc-lab` |
| `verify-telemetry.sh [minutes]` | Mac host (Wazuh stack running) | Read-only indexer query: event counts per integration/category in the last N minutes + latest FIM events (password read from git-ignored `config/credentials/indexer.env`, never printed) |

## Attack simulation scripts (Week 2 — planned)

**Scope: own lab only.** These scripts exist to generate benign, controlled test activity against the Ubuntu VM on my local machine's virtual network.

Rules for every script in this folder:

1. It must refuse to run unless the target is an explicitly configured lab VM IP (never a hostname, never a public address).
2. No destructive actions, no persistence outside the VM, no data exfiltration, no real credential use.
3. Each script documents which detection scenario it exercises and which incident report it feeds.
4. Default behavior is a dry-run / help message unless a `--lab-target <ip>` flag is supplied.

Planned (Week 2):

- `simulate-ssh-bruteforce.sh` — repeated failed SSH logins using a throwaway lab account
- `simulate-user-sudo.sh` — create/delete a local test user, add/remove from sudo group
- `simulate-cron-persistence.sh` — add/remove a harmless cron entry that writes a timestamp to `/tmp`
- `simulate-curl-bash.sh` — host a trivial "hello" script on the Mac and fetch+execute it in the VM
- `simulate-obfuscated-cmd.sh` — run a base64-decoded harmless command in the VM
- `simulate-fim-tamper.sh` — make and revert a harmless change to a monitored file (e.g. append a comment)
