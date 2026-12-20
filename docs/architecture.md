# Architecture

## Goals

1. Practice **SOC L1** skills on telemetry I generate and control: log collection → detection → triage → report.
2. Keep everything **free**, **local**, and **ARM64-native** on a 16 GB Apple Silicon MacBook Air.
3. Be **reproducible**: another person should be able to rebuild the lab from `docs/lab-setup.md`.

## Components

| Component | Role | Notes |
|---|---|---|
| Wazuh 5.0 single-node (Docker Desktop) | SIEM: manager, indexer, dashboard | Native arm64; official min 4 CPUs / 8 GB RAM; exposed on `https://localhost` |
| Multipass Ubuntu 24.04 LTS (arm64) VM | Monitored endpoint | Headless; 2 vCPU / 2 GB RAM / 20 GB disk; Wazuh agent + auditd + FIM |
| macOS host | Attack source (own lab only) | `nmap`, `hydra`, `nc`, `curl` against the VM only |
| Chainsaw + Sigma CLI | Offline Windows telemetry analysis | macOS arm64 binaries + Python `sigma-cli`; public EVTX datasets |

## Network & ports

- Wazuh dashboard: `https://localhost` (port 443, self-signed cert)
- Wazuh agent connection: `1517/tcp` (Wazuh 5.x enrollment token flow)
- Legacy 4.x agent ports 1514/1515 and manager API 55000 are published by the stack; keep them local
- The Ubuntu VM reaches the Wazuh manager via the host's LAN IP; only reachable from the local machine/network. Nothing is port-forwarded or exposed to the internet.

## Data flow

1. Wazuh agent on the Ubuntu VM ships logs (auth.log, auditd, FIM events) to the manager.
2. Manager decoders + rules raise alerts; alerts are indexed by the Wazuh indexer.
3. I triage alerts in the dashboard, capture raw evidence, and write an incident report in `incidents/`.
4. Windows-side Sigma rules are validated offline against public EVTX datasets using Chainsaw.

## Resource budget (16 GB Mac)

| Item | Budget |
|---|---|
| Docker Desktop VM (Wazuh stack) | ~8 GB limit (already configured) |
| Multipass Ubuntu VM | 2 GB |
| macOS + apps | remainder |

When not in use: `docker compose stop` and `multipass stop soc-ubuntu` to free RAM.

## Version pinning

- **Wazuh:** pin one release (target `v5.0.0`) — 5.x uses certificate + credential scripts and one-time enrollment tokens; do not mix with 4.x tutorials.
- Ubuntu: 24.04 LTS arm64.
