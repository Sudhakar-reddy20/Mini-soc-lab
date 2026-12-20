# Wazuh custom rules

Local detection rules for this lab.

- Rule IDs: **100100–100199** (reserved for this lab — outside Wazuh's default ruleset range)
- One XML file per scenario: `1001xx-<short-name>.xml`
- Each rule must include: description, level, `if_sid`/`match`/`field`, and a `<mitre>` block
- Every rule gets a row in `docs/detection-matrix.md` and at least one screenshot in `media/screenshots/`
- Test evidence (alert JSON + raw log line) goes into the matching `incidents/IR-00X-*.md`

## How rules are deployed (to be documented once tested)

> TODO — copy rule file into the manager container's `/var/ossec/etc/rules/` (or the 5.x equivalent path), set ownership, restart the manager, verify with `wazuh-logtest` / dashboard.
