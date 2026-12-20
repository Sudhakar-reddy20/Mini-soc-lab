# Detection matrix

One row per detection. Filled in during Weeks 2–3.

| # | Scenario | Data source | Rule (file) | ATT&CK technique | Severity | Incident report | Status |
|---|---|---|---|---|---|---|---|
| 01 | SSH brute force | auth.log | TODO | T1110 | TBD | TODO | Planned |
| 02 | New user / added to sudo group | auth.log, auditd | TODO | T1136.001 / T1548.003 | TBD | TODO | Planned |
| 03 | Cron persistence | auditd | TODO | T1053.003 | TBD | TODO | Planned |
| 04 | `curl \| bash` download & execute | auditd | TODO | T1105 / T1059.004 | TBD | TODO | Planned |
| 05 | Base64-obfuscated command | auditd | TODO | T1027 / T1059.004 | TBD | TODO | Planned |
| 06 | Sensitive file tamper (`/etc/passwd`, `/etc/sudoers`) | Wazuh FIM | TODO | T1098 / T1222 | TBD | TODO | Planned |
| 07 | Encoded PowerShell | Sysmon EVTX (public) | TODO | T1059.001 / T1027 | TBD | TODO | Planned |
| 08 | Scheduled task persistence | Sysmon EVTX (public) | TODO | T1053.005 | TBD | TODO | Planned |
| 09 | LSASS access / credential dumping | Sysmon EVTX (public) | TODO | T1003.001 | TBD | TODO | Planned |
| 10 | PsExec lateral movement | Sysmon EVTX (public) | TODO | T1021.002 / T1569.002 | TBD | TODO | Planned |

## Conventions

- **Wazuh custom rule IDs:** `100100–100199` (local rules, one file per scenario, descriptive `<rule id>` + `<mitre>` block)
- **Sigma files:** `detections/sigma/<technique-id>-<short-name>.yml`
- **Incident reports:** `incidents/IR-00X-<slug>.md`
- **Evidence labels:** `Simulated in my own lab` or `Public dataset analysis: <source>`
