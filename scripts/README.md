# Lab scripts

Reproducibility helpers for the Mini-SOC lab. Everything here targets only my own local VMs/containers; nothing is sent to external systems.

## Lab setup / telemetry helpers (Day 1 — verified 2026-12-20)

| Script | Runs on | What it does |
|---|---|---|
| `vm-audit-rules.sh` | Ubuntu VM (`sudo bash -s < scripts/vm-audit-rules.sh`) | Installs auditd, writes `/etc/audit/rules.d/99-soc-lab.rules` (11 rules: `identity`, `sshd`, `persistence`, `exec_cmd`), reloads with `augenrules --load` |
| `apply-agent-telemetry.sh` | Mac host (Wazuh stack running) | Pushes central agent config to the manager's `default` group: auditd log source + realtime FIM with content diffs on sensitive files and `/opt/soc-lab` |
| `verify-telemetry.sh [minutes]` | Mac host (Wazuh stack running) | Read-only indexer query: event counts per integration/category in the last N minutes + latest FIM events (password read from git-ignored `config/credentials/indexer.env`, never printed) |

## Wazuh 5.0 detection management helpers

| Script | Runs on | What it does |
|---|---|---|
| `wazuh-api.sh <GET\|POST\|PUT\|DELETE> <path> [body-file]` | Mac host (Wazuh stack running) | Calls the Wazuh 5.0 Indexer REST API: Content Manager (`/_plugins/_content_manager/...`), Security Analytics / Ruleset Management (`/_plugins/_security_analytics/...`) and index searches. The admin password is read from the git-ignored credentials file and piped to curl inside the indexer container via stdin; it is never printed. Body can be a file or stdin. |
| `sync-wazuh-detector.sh [--integration mini-soc-lab] [--interval 2]` | Mac host (Wazuh stack running) | Creates or updates the Security Analytics detector for a **custom** integration. Reads the integration and its rule IDs from the `custom` space, then POSTs or PUTs `/_plugins/_security_analytics/detectors`. Idempotent — re-run after adding rules to the integration. |

## Scenario 01 — SSH brute force (verified 2026-12-21)

| Script | Runs on | What it does |
|---|---|---|
| `vm-ssh-bruteforce-target.sh` | Ubuntu VM as root (`multipass exec soc-ubuntu -- sudo bash -s < scripts/vm-ssh-bruteforce-target.sh`) | Creates/resets the throwaway account `soclab` (random password, never printed or stored) and writes `/etc/ssh/sshd_config.d/99-soc-lab-bruteforce.conf`, enabling password auth **only** for `soclab`; the cloud-image default (`PasswordAuthentication no`) remains for `ubuntu` and everyone else. Validates with `sshd -t`, reloads ssh, prints effective settings. `--cleanup` removes the account and drop-in and reloads ssh. |
| `simulate-ssh-bruteforce.sh --lab-target <ip>` | Mac host | Benign SSH brute-force simulation. Mandatory `--lab-target` must be RFC1918, must not be this Mac, and must match the running Multipass `soc-ubuntu` VM IP (checked live). Sends random wrong passwords only via `expect`; no command runs on the target. Writes evidence JSON to git-ignored `lab/simulations/`. Options: `--attempts` (default 12, max 36), `--max-per-conn` (default/max 6 = sshd `MaxAuthTries`), `--delay`, `--dry-run`, `-h/--help`. |

Reproduce Scenario 01:

```bash
# 0. Help / dry run (no traffic sent)
scripts/simulate-ssh-bruteforce.sh --help
scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2 --dry-run

# 1. Prepare the throwaway target in the VM (once)
multipass exec soc-ubuntu -- sudo bash -s < scripts/vm-ssh-bruteforce-target.sh

# 2. Generate live telemetry: 12 failed passwords = 2 connections x MaxAuthTries (6)
scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2

# 3. Confirm events (findings appear after the ~2 min detector cycle)
scripts/verify-telemetry.sh 10

# 4. Clean up the throwaway account and scoped sshd override
multipass exec soc-ubuntu -- sudo bash -s -- --cleanup < scripts/vm-ssh-bruteforce-target.sh
```

The matching rule is [`detections/wazuh/T1110-ssh-bruteforce.yml`](../detections/wazuh/T1110-ssh-bruteforce.yml) (custom integration `mini-soc-lab`, promoted to `custom` via Content Manager and evaluated by the `mini-soc-lab` detector synced with `scripts/sync-wazuh-detector.sh`). Exact evidence and queries are in [`incidents/IR-001-ssh-bruteforce.md`](../incidents/IR-001-ssh-bruteforce.md).

## Attack simulation scripts (Week 2 — in progress)

**Scope: own lab only.** These scripts exist to generate benign, controlled test activity against the Ubuntu VM on my local machine's virtual network.

Rules for every simulation script in this folder:

1. It must refuse to run unless the target is an explicitly configured lab VM IP (never a hostname, never a public address).
2. No destructive actions, no persistence outside the VM, no data exfiltration, no real credential use.
3. Each script documents which detection scenario it exercises and which incident report it feeds.
4. Default behavior is a dry-run / help message unless a `--lab-target <ip>` flag is supplied.

Implemented / planned (Week 2):

- [x] `simulate-ssh-bruteforce.sh` + `vm-ssh-bruteforce-target.sh` — Scenario 01, verified 2026-12-21 → [IR-001](../incidents/IR-001-ssh-bruteforce.md)
- [ ] `simulate-user-sudo.sh` — create/delete a local test user, add/remove from sudo group
- [ ] `simulate-cron-persistence.sh` — add/remove a harmless cron entry that writes a timestamp to `/tmp`
- [ ] `simulate-curl-bash.sh` — host a trivial "hello" script on the Mac and fetch+execute it in the VM
- [ ] `simulate-obfuscated-cmd.sh` — run a base64-decoded harmless command in the VM
- [ ] `simulate-fim-tamper.sh` — make and revert a harmless change to a monitored file (e.g. append a comment)
