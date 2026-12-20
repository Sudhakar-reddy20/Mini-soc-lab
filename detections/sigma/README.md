# Sigma rules

Portable detection rules, validated offline against public Windows EVTX datasets using **Chainsaw** + **sigma-cli**.

- Naming: `<attack-technique>-<short-name>.yml` (e.g. `T1059.001-encoded-powershell.yml`)
- Each rule: title, id, status, description, logsource, detection, falsepositives, level, tags (`attack.tXXXX`)
- Validation evidence (Chainsaw hit output) goes into the matching incident report

## Planned rules

| Technique | Rule | Dataset |
|---|---|---|
| T1059.001 / T1027 | Encoded PowerShell | EVTX-ATTACK-SAMPLES |
| T1053.005 | Scheduled task persistence | EVTX-ATTACK-SAMPLES |
| T1003.001 | LSASS access | EVTX-ATTACK-SAMPLES / Mordor |
| T1021.002 / T1569.002 | PsExec lateral movement | EVTX-ATTACK-SAMPLES |
