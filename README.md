# mini-soc-lab

> A home SOC lab that detects simulated attacks end-to-end — from telemetry to alert to incident report.

**Status:** 🚧 In progress — Week 1 (foundation). Nothing is marked done until it actually runs and the evidence is in this repo.

---

## What this is

A reproducible, self-hosted Security Operations Center (SOC) lab for practicing **L1 analyst** work:

- Collect real telemetry from a Linux endpoint (auditd, file integrity monitoring, auth logs)
- Detect activity with custom **Wazuh** rules and **Sigma** rules, mapped to **MITRE ATT&CK**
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

## Roadmap — Week 1 (foundation)

- [x] Repo scaffold + templates
- [x] Verify Docker Desktop (arm64) works
- [x] Wazuh 5.0 single-node stack healthy on `https://localhost` (verified 2026-12-20)
- [ ] Ubuntu 24.04 arm64 VM created (Multipass)
- [ ] Wazuh agent enrolled with a one-time enrollment token
- [ ] auditd + File Integrity Monitoring telemetry visible in the dashboard
- [x] Architecture diagram v1 + sanitized setup notes

## Later weeks (planned)

- **Week 2:** 5–6 live Linux detection scenarios (SSH brute force, sudo group change, cron persistence, `curl | bash`, base64 obfuscation, sensitive-file tamper) → custom Wazuh rules + incident reports
- **Week 3:** Windows EVTX analysis with Chainsaw + Sigma (encoded PowerShell, scheduled task, LSASS access, PsExec) + `ioc-triage` CLI with tests
- **Week 4:** README polish, demo video, resume bullets, LinkedIn post

---

## Repo layout

```
mini-soc-lab/
├── docs/            architecture, lab setup, detection matrix
├── detections/
│   ├── wazuh/       custom Wazuh rules (IDs 100100–100199)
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
