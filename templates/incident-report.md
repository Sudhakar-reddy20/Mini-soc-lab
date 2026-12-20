# IR-00X: <Short descriptive title>

| Field | Value |
|---|---|
| Incident ID | IR-00X |
| Date (UTC) | YYYY-MM-DD |
| Analyst | Onteddu Sudhakar Reddy |
| Environment | Own lab — Wazuh 5.0 single-node + Ubuntu 24.04 arm64 VM |
| Data source | `Simulated in my own lab` / `Public dataset analysis: <name + link>` |
| Severity | Low / Medium / High / Critical |
| Status | Draft / Final |

> Label every report honestly. If it came from a public dataset, say so. If it was a simulation in my own lab, say so.

---

## 1. Summary

Two or three sentences: what happened, how it was detected, what the outcome was.

## 2. Detection

- **Rule:** `<rule id>` — `<rule description>` (`detections/wazuh/...` or `detections/sigma/...`)
- **Log source:** e.g. `/var/log/auth.log`, auditd `EXECVE`, Sysmon Event ID 1, etc.
- **Alert level / severity:**
- **ATT&CK:** `Txxxx.yyy` — technique name (tactic)

## 3. Evidence

Raw log lines or alert JSON (keep it exact — timestamps, users, paths, hashes). Use code blocks.

```
<paste raw telemetry here>
```

Screenshots (if any): `media/screenshots/IR-00X-*.png`

## 4. Timeline (UTC)

| Time (UTC) | Event | Source |
|---|---|---|
| hh:mm:ss | First signal | auth.log |
| hh:mm:ss | … | … |

## 5. Triage & analysis

- Is this a true positive or false positive? Why?
- What did the actor do, step by step?
- What is the likely impact if this were real?

## 6. False-positive analysis

- What legitimate activity could produce this alert?
- How was it ruled out (or not)?
- Tuning ideas to reduce noise.

## 7. Response recommendations

- **Containment:**
- **Eradication:**
- **Recovery:**
- **Detection improvement:**

## 8. Lessons learned

Short, honest notes: what was hard, what I got wrong, what I would do differently.
