# Wazuh custom detections (Wazuh 5.0)

Custom detection content for the Wazuh 5.0 lab, mapped to MITRE ATT&CK. Each rule is authored in the `draft` space, tested against real captured lab telemetry, promoted to `custom`, and evaluated by a Security Analytics detector. Findings are written to `wazuh-findings-v5-<category>`.

## How detection works in Wazuh 5.0 (different from 4.x)

Wazuh 5.0 replaced the 4.x XML ruleset (and its `100000–120000` custom rule-ID range) with a new pipeline:

1. The manager's **normalization engine** decodes events (auditd, FIM, journald, syslog, …) into the **Wazuh Common Schema (WCS)**.
2. The **indexer's detection engine** evaluates events against **Sigma-based rules** and writes matches as **findings** (`wazuh-findings-v5-<category>`).
3. Detection content is managed in **Ruleset Management** on the dashboard, in spaces:
   - `standard` — Wazuh CTI content (read-only)
   - `draft` — author and edit custom rules
   - `test` — validate rules against captured events
   - `custom` — promoted content active in production

4.x XML rule files placed in a manager rules directory are **not loaded** by 5.0. The Content Manager REST API (`/_plugins/_content_manager/`) on the indexer is the documented programmatic route.

**Two objects are required for a live custom detection:**

- **Ruleset Management content** — a custom integration + Sigma rule(s), promoted to `custom`. The integration's `metadata.title` becomes the log-type / `logsource.product`.
- **A Security Analytics detector** — evaluates the custom integration's rules on a schedule against the `wazuh-events-v5-<category>` index. In this 5.0.0 lab, promoting to `custom` left `detector: null` on the integration; the detector was created explicitly via `/_plugins/_security_analytics/detectors` (see `scripts/sync-wazuh-detector.sh`).

A rule-only custom integration needs no decoder of its own if its events are already normalized by the standard space (e.g. sshd events normalized by standard `system-auth`). The detector simply reads the category index those events land in.

## Rule format

A Wazuh 5.0 rule is YAML with the Sigma structure plus Wazuh extensions:

```yaml
metadata:
  title: <short human title; supports {{field}} placeholders>
  description: <what it detects and why it matters>
  author: Onteddu Sudhakar Reddy
  references: []
status: test            # experimental | test | stable | deprecated | unsupported
level: medium           # informational | low | medium | high | critical
enabled: true
tags:
  - attack.<tactic>
  - attack.t<technique>
logsource:
  product: <integration title, e.g. mini-soc-lab>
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
    id: [T1110.001]
    name: ["Brute Force: Password Guessing"]
```

- `id` is omitted when submitting to Content Manager; Wazuh generates the Ruleset Management UUID and returns it in `message`.
- `logsource.product` must equal the **integration's `metadata.title`** or the rule will not produce findings.
- Fields in `detection` are validated against the WCS; a non-existent field is rejected with a structured error.
- Modifiers: `contains`, `startswith`, `endswith`, `re`, `cidr`, `exists`, `all`, `lt/lte/gt/gte`, `base64`, `windash`, … (`field|modifier: value`).
- `{{user.name}}`, `{{source.ip}}`, etc. in `metadata.title` are replaced in the finding title; `{{agent.name}}` does not resolve in 5.0.0 (use `wazuh.agent.name` if needed).
- Sigma aggregation conditions such as `count() by source.ip > 10` are not supported by this detector pipeline in 5.0.0. Use a per-event rule plus an Alerting monitor for cross-event thresholds.
- The `wazuh.rule.id` shown in findings is Wazuh's internal Security Analytics custom-rule ID; it differs from the Ruleset Management UUID used by Content Manager. Both are recorded in `docs/detection-matrix.md` and the incident reports.

## Verified scenario workflow (Scenario 01)

Commands below use `scripts/wazuh-api.sh` (keeps the admin password in the git-ignored credentials file; never printed).

1. **Create the custom integration in `draft`** (only once per title):

   ```bash
   scripts/wazuh-api.sh POST '/_plugins/_content_manager/integrations' lab/content/draft-integration.json
   # body: {"resource":{"metadata":{"title":"mini-soc-lab","author":"...","description":"..."},"category":"system-activity","enabled":true}}
   ```

2. **Create the rule in `draft`** with `logsource.product` = integration title:

   ```bash
   # body: {"integration":"<integration-uuid>","resource": <rule YAML as JSON>}; omit "id"
   scripts/wazuh-api.sh POST '/_plugins/_content_manager/rules' lab/content/draft-rule.json
   ```

3. **Validate in `test`** against a captured normalized event using `POST /_plugins/_content_manager/logtest/detection` with `{"space":"test","integration":"<uuid>","input":<captured event _source>}`. Check one positive event (expect `rules_matched: 1`) and one negative event (expect `rules_matched: 0`). Plain `POST /logtest` needs a normalization environment; a rule-only integration has none, so `logtest/detection` on events decoded by the standard space is the right check.

4. **Promote one space at a time** using the exact preview changes:

   ```bash
   scripts/wazuh-api.sh GET '/_plugins/_content_manager/promote?space=draft'   # preview
   # POST /promote with {"space":"draft","changes":<preview changes>}  -> test
   # then preview space=test and POST {"space":"test","changes":...}   -> custom
   ```

5. **Create/update the detector** (after content is in `custom`):

   ```bash
   scripts/sync-wazuh-detector.sh --integration mini-soc-lab --interval 2
   ```

   This reads the custom integration's rule IDs and PUTs/POSTs a Security Analytics detector with `custom_rules: [{"id": ...}]`, `pre_packaged_rules: []`, and index `wazuh-events-v5-<category>`. Re-run it whenever a rule is added to the integration. The detector only accepts rules from one space (all custom here).

6. **Generate events after the detector exists**, wait one detector cycle (~2 min), and query `wazuh-findings-v5-*`. Events indexed before the detector existed are not backfilled.

## Rule files

One file per scenario, named `<Txxxx>-<short-name>.yml` (logic matches the promoted rule in `custom`):

| Scenario | File | Status | Data source (integration) | Custom rule ID (Ruleset Management) | Finding rule ID |
|---|---|---|---|---|---|
| SSH brute force | [`T1110-ssh-bruteforce.yml`](T1110-ssh-bruteforce.yml) | ✅ Verified 2026-12-21 — 2 medium findings from 12 wrong passwords (2 connections × MaxAuthTries 6); [IR-001](../../incidents/IR-001-ssh-bruteforce.md) | `system-auth` (sshd) journald | `41ccf754-eba2-4f84-889d-3c0253e132bd` | `2b085f47-ca83-4718-a476-6758f62cd3ee` |
| New user / sudo group change | `T1136.001-user-creation.yml` (planned) | Planned | auditd `identity`, FIM, `system-auth` | — | — |
| Cron persistence | `T1053.003-cron-persistence.yml` (planned) | Planned | auditd `persistence`, FIM | — | — |
| `curl \| bash` download & execute | `T1105-curl-pipe-shell.yml` (planned) | Planned | auditd (`exec_cmd`) | — | — |
| Base64-obfuscated command | `T1027-base64-command.yml` (planned) | Planned | auditd (`exec_cmd`) | — | — |
| Sensitive file tamper | `T1098-sensitive-file-tamper.yml` (planned) | Planned | `wazuh-fim`, auditd file watch | — | — |

## Checklist per rule

- [x] Written in `draft` space and tested against captured lab events in `test` space *(Scenario 01: positive + negative via `logtest/detection`)*
- [x] Promoted to `custom` space; detector synced; finding observed in `wazuh-findings-v5-*` *(Scenario 01: 2 medium findings; verification run after detector sync produced 1 more)*
- [x] YAML exported to this folder with the same logic
- [x] Row updated in `docs/detection-matrix.md`
- [x] Evidence (finding JSON + raw event + timeline) saved in the matching `incidents/IR-00X-*.md`

*Checklist is marked for Scenario 01 (the only rule promoted so far); use it for every new rule.*
