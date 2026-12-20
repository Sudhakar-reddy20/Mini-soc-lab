# Datasets

Raw datasets are **never committed** (see `datasets/raw/` in `.gitignore`). This file records sources used and how to fetch them.

## Planned public datasets (Week 3)

| Dataset | Content | Source |
|---|---|---|
| EVTX-ATTACK-SAMPLES | Windows event logs (EVTX) of ATT&CK techniques | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES |
| Mordor | Pre-recorded security events mapped to ATT&CK | https://github.com/OTRF/mordor |
| Splunk BOTS v3 | Boss of the SOC capture-the-read logs (public) | https://github.com/splunk/botsv3 |

## Usage notes

- Download into `datasets/raw/<dataset-name>/` (git-ignored)
- Cite dataset + sample filename in every incident report
- These are published defensive/training datasets; no third-party systems are touched
