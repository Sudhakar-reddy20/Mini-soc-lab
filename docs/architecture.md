# Architecture

## Goals

1. Practice **SOC L1** skills on telemetry I generate and control: log collection → detection → triage → report.
2. Keep everything **free**, **local**, and **ARM64-native** on a 16 GB Apple Silicon MacBook Air.
3. Be **reproducible**: another person should be able to rebuild the lab from `docs/lab-setup.md`.

## Components

| Component | Role | Notes |
|---|---|---|
| Wazuh 5.0 single-node (Docker Desktop) | SIEM: manager (normalization), indexer (storage + detection engine), dashboard | Native arm64; official min 4 CPUs / 8 GB RAM; exposed on `https://localhost`; measured ~4.4 GiB RAM in use |
| Multipass Ubuntu 24.04 LTS (arm64) VM (`soc-ubuntu`) | Monitored endpoint | Headless; 2 vCPU / 2 GB RAM / 20 GB disk; Wazuh agent 5.0.0 + auditd + realtime FIM; ~276 MB RAM used |
| macOS host | Attack source (own lab only) | `nmap`, `hydra`, `nc`, `curl` against the VM only |
| Chainsaw + Sigma CLI | Offline Windows telemetry analysis | macOS arm64 binaries + Python `sigma-cli`; public EVTX datasets |

## Network & ports

- Wazuh dashboard: `https://localhost` (port 443, self-signed cert)
- Wazuh agent connection: `1517/tcp` (Wazuh 5.x enrollment token flow)
- Legacy 4.x agent ports 1514/1515 and manager API 55000 are published by the stack; keep them local
- The Ubuntu VM (`192.168.252.2` on Multipass's host-only network) reaches the Wazuh manager via the host's LAN IP (`10.235.146.167`, network-dependent — both are DHCP/assigned). Nothing is port-forwarded or exposed to the internet.

## Data flow (Wazuh 5.0)

1. **Collect** — the Wazuh agent on `soc-ubuntu` ships: journald (`system-auth`: sshd, sudo), auditd records from `/var/log/audit/audit.log` (`log_format audit`: file watches + `execve`), and realtime FIM events (`syscheck`). Agent config is pushed centrally via `shared/default/agent.conf`.
2. **Normalize** — the manager's normalization engine decodes events into the **Wazuh Common Schema** (WCS) and writes them to `wazuh-events-v5-<category>` data streams (e.g. `system-activity`, `security`).
3. **Detect** — the indexer's detection engine evaluates Sigma-based Wazuh rules on a schedule; matches become **findings** in `wazuh-findings-v5-<category>`.
4. **Triage** — I review findings in the dashboard, capture raw evidence (event JSON + original log line), and write an incident report in `incidents/`.
5. **Offline Windows telemetry** — Sigma rules for EVTX are validated against public datasets with Chainsaw.

## Resource budget (16 GB Mac)

| Item | Budget | Measured (2026-12-20) |
|---|---|---|
| Docker Desktop VM (Wazuh stack) | ~8 GB limit | **~4.4 GiB**: indexer 3.2 GiB, manager 1.0 GiB, dashboard 0.2 GiB |
| Multipass Ubuntu VM (`soc-ubuntu`) | 2 GB | **~276 MB** used (276 MB of 1.9 GiB) |
| macOS + apps | remainder | — |

When not in use: `docker compose stop` and `multipass stop soc-ubuntu` to free RAM.

## Version pinning

- **Wazuh `v5.0.0`** — pin one release; do not mix with 4.x tutorials. 5.0 changed: cert + credential helper scripts, one-time enrollment tokens (port 1517), manager config at `/etc/wazuh-manager/wazuh-manager.conf`, events normalized to WCS, detection engine in the indexer running Sigma-based rules (`wazuh-findings-v5-*`). 4.x XML rules are not loaded; custom content is managed in Ruleset Management spaces (`draft` → `test` → `custom`).
- Ubuntu: 24.04.5 LTS arm64.
