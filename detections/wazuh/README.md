# Wazuh custom detections (Wazuh 5.0)

Custom detection content for the Wazuh 5.0 lab, mapped to MITRE ATT&CK.

## How detection works in Wazuh 5.0 (different from 4.x)

Wazuh 5.0 replaced the 4.x XML ruleset (and its `100000–120000` custom rule-ID range) with a new pipeline:

1. The manager's **normalization engine** decodes events (auditd, FIM, journald, syslog, …) into the **Wazuh Common Schema (WCS)**.
2. The **indexer's detection engine** evaluates events against **Sigma-based rules** and writes matches as **findings** (`wazuh-findings-v5-<category>`).
3. Detection content is managed in **Ruleset Management** on the dashboard, in spaces:
   - `standard` — Wazuh CTI content (read-only)
   - `draft` — author and edit custom rules
   - `test` — run rules against sample logs
   - `custom` — promoted content active in production

4.x XML rule files placed in a manager rules directory are **not loaded** by 5.0. Content Manager REST API (`/_plugins/_content_manager/`) on the indexer is the documented programmatic route.

## Rule format

A Wazuh 5.0 rule is YAML with the Sigma structure plus Wazuh extensions:

```yaml
metadata:
  title: <short human title>
  description: <what it detects and why it matters>
  author: Onteddu Sudhakar Reddy
  references: []
id: <UUIDv4 — Wazuh replaces this with its own on creation>
status: test            # experimental | test | stable | deprecated | unsupported
level: medium           # informational | low | medium | high | critical
enabled: true
tags:
  - attack.<tactic>
  - attack.t<technique>
logsource:
  product: <integration title, e.g. linux>
  category: <authentication | process_creation | file_event | …>
  service: <optional, e.g. sshd>
detection:
  selection:
    <WCS field>: <value>
  condition: selection
falsepositives:
  - <known benign cause>
mitre:
  tactic:
    id: [TA0006]
    name: [Credential Access]
  technique:
    id: [T1110]
    name: [Brute Force]
  subtechnique:
    id: []
    name: []
```

- Fields in `detection` are validated against the WCS; a non-existent field is rejected with a structured error.
- Modifiers: `contains`, `startswith`, `endswith`, `re`, `cidr`, `exists`, `all`, `lt/lte/gt/gte`, `base64`, `windash`, … (`field|modifier: value`).
- Every custom rule needs real lab telemetry to test against in the `test` space before promotion.

## Planned rule files

One file per scenario, named `<Txxxx>-<short-name>.yml` (tested and exported once verified in the lab):

| Scenario | Planned file | Data source (integration) |
|---|---|---|
| SSH brute force | `T1110-ssh-bruteforce.yml` | `system-auth` (sshd) / auditd |
| New user / sudo group change | `T1136.001-user-creation.yml` | auditd `identity`, FIM, `system-auth` |
| Cron persistence | `T1053.003-cron-persistence.yml` | auditd `persistence`, FIM |
| `curl \| bash` download & execute | `T1105-curl-pipe-shell.yml` | auditd (`exec_cmd`) |
| Base64-obfuscated command | `T1027-base64-command.yml` | auditd (`exec_cmd`) |
| Sensitive file tamper | `T1098-sensitive-file-tamper.yml` | `wazuh-fim`, auditd file watch |

## Checklist per rule

- [ ] Written in `draft` space and tested against captured lab events in `test` space
- [ ] Promoted to `custom` space; finding observed in the dashboard / `wazuh-findings-v5-*`
- [ ] YAML exported to this folder with the same logic
- [ ] Row updated in `docs/detection-matrix.md`
- [ ] Evidence (finding JSON + raw event) saved in the matching `incidents/IR-00X-*.md`
