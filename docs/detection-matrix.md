# Detection matrix

One row per detection. Filled in during Weeks 2–3.

> **Wazuh 5.0 note (updated 2026-12-20):** Wazuh 5.0 replaced 4.x XML rules with **Sigma-based rules** (YAML with `detection`, `logsource`, `metadata`, optional `mitre`) evaluated by the indexer's detection engine. Matches become **findings** in `wazuh-findings-v5-*`. The 10 scenarios below are unchanged; both halves of the lab now use Sigma-format rules. See `detections/wazuh/README.md`.

| # | Scenario | Data source | Rule (file) | ATT&CK technique | Severity | Incident report | Status |
|---|---|---|---|---|---|---|---|
| 01 | SSH brute force | journald `system-auth` (sshd) + auditd | [`T1110-ssh-bruteforce.yml`](../detections/wazuh/T1110-ssh-bruteforce.yml) | T1110.001 | Medium | [IR-001](../incidents/IR-001-ssh-bruteforce.md) | ✅ Verified 2026-12-21 (own-lab simulation) |
| 02 | New user / added to sudo group | auditd (`identity`), journald, FIM | TODO | T1136.001 / T1548.003 | TBD | TODO | Planned |
| 03 | Cron persistence | auditd (`persistence`), FIM | TODO | T1053.003 | TBD | TODO | Planned |
| 04 | `curl \| bash` download & execute | auditd (`exec_cmd`), FIM | TODO | T1105 / T1059.004 | TBD | TODO | Planned |
| 05 | Base64-obfuscated command | auditd (`exec_cmd`) | TODO | T1027 / T1059.004 | TBD | TODO | Planned |
| 06 | Sensitive file tamper (`/etc/passwd`, `/etc/sudoers`) | Wazuh FIM (`wazuh-fim`) + auditd file watch | TODO | T1098 / T1222 | TBD | TODO | Planned |
| 07 | Encoded PowerShell | Sysmon EVTX (public) | TODO | T1059.001 / T1027 | TBD | TODO | Planned |
| 08 | Scheduled task persistence | Sysmon EVTX (public) | TODO | T1053.005 | TBD | TODO | Planned |
| 09 | LSASS access / credential dumping | Sysmon EVTX (public) | TODO | T1003.001 | TBD | TODO | Planned |
| 10 | PsExec lateral movement | Sysmon EVTX (public) | TODO | T1021.002 / T1569.002 | TBD | TODO | Planned |

## Conventions

- **Wazuh 5.0 rules (live telemetry):** Sigma-format YAML, one file per scenario in `detections/wazuh/<Txxxx>-<short-name>.yml`; authored and tested in Ruleset Management (`draft` → `test` space) and promoted to `custom`. `id` is a UUID assigned by Wazuh; each rule carries `metadata`, `level`, `status`, `logsource`, `detection`, `mitre` (and `tags` / `falsepositives`). Fields used in `detection` must exist in the Wazuh Common Schema.

  **Scenario 01 setup (verified):** rule `41ccf754-eba2-4f84-889d-3c0253e132bd` in custom integration `mini-soc-lab` (category `system-activity`), evaluated by Security Analytics detector `mini-soc-lab` (`qDjFmqIBkhn34EI1zzXv`) on `wazuh-events-v5-system-activity` every 2 minutes. `wazuh.rule.id` in findings is Wazuh's internal custom-rule ID (`2b085f47-…`), not the Ruleset Management UUID. The rule fires once per SSH connection that hits `MaxAuthTries` (medium); stock low findings still fire for each individual failure.
- **Sigma rules (offline EVTX):** `detections/sigma/<technique-id>-<short-name>.yml`, validated with Chainsaw / sigma-cli.
- **Incident reports:** `incidents/IR-00X-<slug>.md`
- **Evidence labels:** `Simulated in my own lab` or `Public dataset analysis: <source>`
