# mini-soc-lab

> A home SOC lab that detects simulated attacks end-to-end — from telemetry to alert to incident report.

**Status:** 🚧 In progress — Week 1 (foundation) complete and verified; Week 2 (live Linux detections) underway: **Scenario 01 (SSH brute force) verified and documented**. Nothing is marked done until it actually runs and the evidence is in this repo.

---

## What this is

A reproducible, self-hosted Security Operations Center (SOC) lab for practicing **L1 analyst** work:

- Collect real telemetry from a Linux endpoint (auditd, file integrity monitoring, auth logs)
- Detect activity with **Sigma** rules — custom Wazuh 5.0 detections in the SIEM and offline Sigma rules for Windows EVTX — mapped to **MITRE ATT&CK**
- Investigate alerts and write **incident reports** (triage → evidence → timeline → response)
- Enrich indicators with a small offline Python tool (`ioc-triage`)

Every attack is simulated **in my own lab** (or analyzed from public, legal datasets). No external systems are ever tested.

---

## Architecture (being built)

```
┌──────────────────────────────┐      logs (1517/tcp)     ┌──────────────────────────────────┐
│  Multipass Ubuntu 24.04 VM   │ ───────────────────────▶ │  Wazuh 5.0 single-node (Docker)  │
│  arm64 · 2 GB RAM            │                          │  manager + indexer + dashboard   │
│  Wazuh agent · auditd · FIM  │                          │  https://localhost               │
└──────────────▲───────────────┘                          └──────────────▲───────────────────┘
               │ benign attack scripts (own lab only)                    │
┌──────────────┴───────────────┐                          ┌──────────────┴───────────────────┐
│  macOS host (Apple Silicon)  │                          │  Public EVTX / Sysmon datasets   │
│  Hydra · Nmap · nc · curl    │                          │  analyzed with Chainsaw + Sigma  │
└──────────────────────────────┘                          └──────────────────────────────────┘
```

- Host: MacBook Air, Apple Silicon (arm64), 16 GB RAM
- SIEM: Wazuh 5.0.x single-node in Docker Desktop (native arm64)
- Endpoint: Ubuntu 24.04 LTS Server (arm64) in Multipass
- Windows telemetry: public EVTX datasets, offline analysis with Chainsaw + Sigma

Details: [docs/architecture.md](docs/architecture.md) · Rebuild steps: [docs/lab-setup.md](docs/lab-setup.md)

---

## Verified so far (Week 1 — 2026-12-20)

| Check | Evidence |
|---|---|
| Wazuh 5.0.0 single-node | manager · indexer · dashboard all `healthy`, native **arm64**; `https://localhost/app/login` → HTTP 200; cluster green |
| Endpoint VM | Multipass `soc-ubuntu` — Ubuntu 24.04.5 LTS **aarch64**, 2 vCPU / 2 GB / 20 GB |
| Wazuh agent | `5.0.0-1 arm64`, enrolled with a one-time token → `id 001`, `active` on the manager API |
| Kernel telemetry | 11 auditd rules loaded in the VM (`identity`, `sshd`, `persistence`, `exec_cmd`) |
| Central config | manager pushes the auditd log source + 10 real-time FIM directories (content diffs enabled) to the `default` group |
| Telemetry | **846 events / 60 min** in `wazuh-events-v5-*`: `auditd` 611 · `system-auth` 102 · `wazuh-fim` 5 · inventory/SCA/other 128 |
| FIM evidence | real-time `created` → `modified` (hash/size change) → `deleted` chain on `/opt/soc-lab/note.txt`; `/etc/sudoers.d/99-soc-lab-test` create/delete |
| Findings | stock detection engine produces findings in `wazuh-findings-v5-*` (152 in 24 h: 1 high, 53 medium, 35 low, 63 informational) |
| Footprint | Wazuh stack ~4.4 GiB of the 7.75 GiB Docker VM; endpoint VM ~276 MB RAM |
| Reproduce | [docs/lab-setup.md](docs/lab-setup.md) + `scripts/vm-audit-rules.sh`, `scripts/apply-agent-telemetry.sh`, `scripts/verify-telemetry.sh` |

Screenshots live in `media/screenshots/` (added as the lab grows).

---

## Verified so far (Week 2 — Scenario 01, 2026-12-21)

| Check | Evidence |
|---|---|
| Simulation (own lab) | 12 random wrong SSH passwords from the Mac host to throwaway account `soclab` on `soc-ubuntu` (2 connections × sshd `MaxAuthTries` 6); no successful login, no commands executed, account and scoped sshd drop-in removed afterwards |
| Custom rule | [`detections/wazuh/T1110-ssh-bruteforce.yml`](detections/wazuh/T1110-ssh-bruteforce.yml) — custom integration `mini-soc-lab`, level `medium`, ATT&CK `T1110.001`; `logtest/detection` positive (1 match) and negative (0 matches); promoted `draft → test → custom` via Content Manager API |
| Detector | Security Analytics detector `mini-soc-lab` (`qDjFmqIBkhn34EI1zzXv`) on `wazuh-events-v5-system-activity`, 1 custom rule, every 2 min; created/synced with `scripts/sync-wazuh-detector.sh` |
| Finding | **2 medium findings** in `.ds-wazuh-findings-v5-system-activity-000001` — one per connection that hit `MaxAuthTries`; title resolved to `…for soclab from 192.168.252.1`; stock low rule fired 44 times for the same 12 guesses (auditd 24 + system-auth 20) |
| Verification | After detector-sync script update, a 6-attempt connection produced 1 more medium finding; cleanup verified `soclab` removed and effective `PasswordAuthentication no` for `ubuntu`/`root` |
| Reproduce | `scripts/vm-ssh-bruteforce-target.sh`, `scripts/simulate-ssh-bruteforce.sh`, `scripts/wazuh-api.sh`, `scripts/sync-wazuh-detector.sh` + [scripts/README.md](scripts/README.md) |
| Incident report | [`incidents/IR-001-ssh-bruteforce.md`](incidents/IR-001-ssh-bruteforce.md) — raw journald lines, normalized event JSON, finding JSON, timeline, triage, response, lessons |

Detector creation note: in Wazuh 5.0.0 this lab, promoting a custom integration/rule to `custom` did not create a detector automatically, and events before the detector existed were not backfilled. The first simulation run therefore produced only stock low findings; fresh events were generated after creating the detector. Details are in the [incident report](incidents/IR-001-ssh-bruteforce.md) and [`detections/wazuh/README.md`](detections/wazuh/README.md).

---

## Roadmap — Week 1 (foundation)

- [x] Repo scaffold + templates
- [x] Verify Docker Desktop (arm64) works
- [x] Wazuh 5.0 single-node stack healthy on `https://localhost` (verified 2026-12-20)
- [x] Ubuntu 24.04 arm64 VM created (Multipass `soc-ubuntu`: 2 vCPU / 2 GB / 20 GB)
- [x] Wazuh agent enrolled with a one-time enrollment token (agent `001`, `active`)
- [x] auditd + File Integrity Monitoring telemetry visible in the dashboard (events + realtime FIM verified in the indexer, 2026-12-20)
- [x] Architecture diagram v1 + sanitized setup notes

## Roadmap — Week 2 (live Linux detections)

- [x] Scenario 01 — SSH brute force → custom rule + finding + [IR-001](incidents/IR-001-ssh-bruteforce.md) (verified 2026-12-21)
- [ ] Scenario 02 — new user / added to sudo group
- [ ] Scenario 03 — cron persistence
- [ ] Scenario 04 — `curl | bash` download & execute
- [ ] Scenario 05 — base64-obfuscated command
- [ ] Scenario 06 — sensitive file tamper (`/etc/passwd`, `/etc/sudoers`)

Each scenario follows the same flow: benign simulation script → live telemetry → custom Wazuh 5.0 Sigma rule (`draft → test → custom`) → detector sync → finding observed → incident report.

## Later weeks (planned)

- **Week 3:** Windows EVTX analysis with Chainsaw + Sigma (encoded PowerShell, scheduled task, LSASS access, PsExec) + `ioc-triage` CLI with tests
- **Week 4:** README polish, demo video, resume bullets, LinkedIn post

---

## Repo layout

```
mini-soc-lab/
├── docs/            architecture, lab setup, detection matrix
├── detections/
│   ├── wazuh/       custom Wazuh 5.0 Sigma-based rules (Ruleset Management)
│   └── sigma/       Sigma rules tested with Chainsaw
├── incidents/       IR-00X incident reports (simulated lab / public dataset)
├── templates/       incident report + lab note templates
├── scripts/         benign attack simulations for my own lab only
├── tools/ioc-triage/ Python IOC enrichment CLI + tests
├── datasets/        dataset notes + links (raw files are NOT committed)
├── media/           screenshots and diagrams
└── lab/             running Wazuh deployment (git-ignored: contains certs/credentials)
```

---

## Detection matrix

See [docs/detection-matrix.md](docs/detection-matrix.md) — maps each scenario → log source → rule → ATT&CK technique → incident report.

## Incidents

See [incidents/README.md](incidents/README.md).

---

## Safety & scope

- Tests run only against VMs and containers I own and control on my own machine.
- All simulations are benign and local (host-only / local network). Nothing is exposed to the internet.
- No real credentials, victim data, or third-party systems appear in this repo.
- Public datasets used here are published for defensive training; sources are cited in [datasets/README.md](datasets/README.md).

---

## Author

**Onteddu Sudhakar Reddy** — Cybersecurity enthusiast · Aspiring SOC Analyst
[Portfolio](https://sudhakar-reddy20.github.io/sudhakar-portfolio/) · [LinkedIn](https://linkedin.com/in/sudhakar-reddy1920) · [GitHub](https://github.com/Sudhakar-reddy20)
