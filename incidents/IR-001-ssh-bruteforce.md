# IR-001: SSH brute force against throwaway account `soclab` (own-lab simulation)

| Field | Value |
|---|---|
| Incident ID | IR-001 |
| Date (UTC) | 2026-12-21 |
| Analyst | Onteddu Sudhakar Reddy |
| Environment | Own lab — Wazuh 5.0.0 single-node + Ubuntu 24.04.5 arm64 Multipass VM (`soc-ubuntu`) |
| Data source | `Simulated in my own lab` |
| Severity | Medium (Wazuh rule level `medium`) |
| Status | Final |

> **Data label:** `Simulated in my own lab`. The "attacker" was the macOS host on the local Multipass virtual network sending random wrong passwords to a throwaway account created for this test. No real credential was used and no external system was touched.

---

## 1. Summary

On 2026-12-21 between 22:43:09Z and 22:43:51Z, a benign simulation from the Mac host (`192.168.252.1` as seen by the VM) opened two SSH connections to `soc-ubuntu` (`192.168.252.2`) and sent six wrong passwords per connection (12 attempts total) against the throwaway account `soclab`.

Both connections exhausted sshd's `MaxAuthTries` (6). Wazuh's standard `system-auth` integration normalized each `error: maximum authentication attempts exceeded` line into a failed authentication event, and the custom detection rule `T1110-ssh-bruteforce` raised one **medium** finding per connection (**2 findings**). No login succeeded and no command ran on the target.

The stock low-severity rule `Failed authentication attempt - soclab` also fired **44 times** for the same 12 password guesses (24 events from `auditd` + 20 from `system-auth`), which shows why the custom per-connection rule is useful: it converts a noisy stream of single failures into two actionable "this session hit MaxAuthTries" signals.

## 2. Detection

- **Rule:** Ruleset Management rule ID `41ccf754-eba2-4f84-889d-3c0253e132bd` (integration `mini-soc-lab`, space `custom`) — *"SSH brute force - maximum authentication attempts exceeded for `{{user.name}}` from `{{source.ip}}`"*; exported as [`detections/wazuh/T1110-ssh-bruteforce.yml`](../detections/wazuh/T1110-ssh-bruteforce.yml).
  - In findings the rule is represented by Wazuh's Security Analytics custom-rule ID `2b085f47-ca83-4718-a476-6758f62cd3ee` (`wazuh.rule.id`).
  - Detector: `mini-soc-lab` (`qDjFmqIBkhn34EI1zzXv`), source index `wazuh-events-v5-system-activity`, every 2 minutes, 1 custom rule.
- **Log source:** journald → Wazuh agent `001` (`soc-ubuntu`) → manager normalization (`system-auth` integration; decoders `core-wazuh-message`, `syslog`, `system-auth`) → `wazuh-events-v5-system-activity` → detector writes enriched findings to `.ds-wazuh-findings-v5-system-activity-*`.
- **Alert level / severity:** `medium`
- **ATT&CK:** `T1110.001` — Brute Force: Password Guessing (tactic `TA0006` Credential Access); parent technique `T1110` Brute Force.

Detection logic (exact rule stored in `custom`):

```yaml
logsource:
  product: mini-soc-lab
  category: authentication
  service: sshd
detection:
  selection:
    wazuh.integration.name: system-auth
    process.name: sshd
    event.kind: event
    event.category|contains: authentication
    event.action: authentication-failure
    event.outcome: failure
    message|contains: maximum authentication attempts exceeded
  condition: selection
```

The rule is intentionally per-event: it fires on the sshd line written when one connection reaches `MaxAuthTries`, not once per wrong password. Thresholding across many connections is listed as a detection improvement in §7.

## 3. Evidence

### 3.1 Lab setup (what made the test safe)

`scripts/vm-ssh-bruteforce-target.sh` created the throwaway local account `soclab` with a random password that was never printed or stored, and wrote `/etc/ssh/sshd_config.d/99-soc-lab-bruteforce.conf`:

```
Match User soclab
    PasswordAuthentication yes
Match all
```

Effective sshd settings were verified before the run: `soclab` → `PasswordAuthentication yes`; `ubuntu` → `PasswordAuthentication no`. `soclab` has no sudo rights. The account and drop-in were removed after evidence collection (`--cleanup`).

### 3.2 Simulation record

File: `lab/simulations/20261221T224309Z-ssh-bruteforce.json` (git-ignored working directory):

```json
{
  "scenario": "01-ssh-bruteforce",
  "data_source": "Simulated in my own lab",
  "target": "192.168.252.2",
  "port": 22,
  "account": "soclab",
  "source_host_ip": "10.235.146.167",
  "started_utc": "2026-12-21T22:43:09Z",
  "finished_utc": "2026-12-21T22:43:51Z",
  "attempts_requested": 12,
  "attempts_per_connection": 6,
  "connections": 2,
  "password_prompts_answered": 12,
  "ssh_exit_codes": [
    0,
    0
  ],
  "notes": "Random wrong passwords only; no successful login, no command execution."
}
```

### 3.3 Raw logs on the VM (`journalctl -u ssh`)

VM local time is IST (UTC+5:30). Two connections were logged: PID `11823` on source port `50244` and PID `11825` on source port `50268`. Each logged one `pam_unix` failure, six `Failed password` lines, then:

```
2026-12-22T04:13:09+05:30 soc-ubuntu sshd[11823]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.252.1  user=soclab
2026-12-22T04:13:29+05:30 soc-ubuntu sshd[11823]: error: maximum authentication attempts exceeded for soclab from 192.168.252.1 port 50244 ssh2 [preauth]
2026-12-22T04:13:29+05:30 soc-ubuntu sshd[11823]: Disconnecting authenticating user soclab 192.168.252.1 port 50244: Too many authentication failures [preauth]
2026-12-22T04:13:29+05:30 soc-ubuntu sshd[11823]: PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.252.1  user=soclab
2026-12-22T04:13:31+05:30 soc-ubuntu sshd[11825]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.252.1  user=soclab
2026-12-22T04:13:51+05:30 soc-ubuntu sshd[11825]: error: maximum authentication attempts exceeded for soclab from 192.168.252.1 port 50268 ssh2 [preauth]
2026-12-22T04:13:51+05:30 soc-ubuntu sshd[11825]: Disconnecting authenticating user soclab 192.168.252.1 port 50268: Too many authentication failures [preauth]
2026-12-22T04:13:51+05:30 soc-ubuntu sshd[11825]: PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.252.1  user=soclab
```

Six `Failed password for soclab from 192.168.252.1 port 50244 ssh2` lines were logged by PID `11823` between 04:13:12 and 04:13:28 IST (22:43:12–22:43:28 UTC), and six more on port `50268` by PID `11825` between 04:13:33 and 04:13:50 IST (22:43:33–22:43:50 UTC). Both `maximum authentication attempts exceeded` lines appear verbatim above; no `Accepted` line exists for `soclab`.

### 3.4 Normalized Wazuh event (first connection)

Index `.ds-wazuh-events-v5-system-activity-000001`, `_id` `GPNmKsZyl5rmY4Hz_8duosx5JXg`:

```json
{
  "@timestamp": "2026-12-21T22:43:30.138004180Z",
  "event": {
    "original": "Dec 21 22:43:29 soc-ubuntu sshd[11823]: error: maximum authentication attempts exceeded for soclab from 192.168.252.1 port 50244 ssh2 [preauth]",
    "start": "2026-12-21T22:43:29.000Z",
    "kind": "event",
    "dataset": "system-auth",
    "action": "authentication-failure",
    "category": ["authentication"],
    "outcome": "failure",
    "type": ["info"]
  },
  "process": { "pid": 11823, "name": "sshd" },
  "message": "error: maximum authentication attempts exceeded for soclab from 192.168.252.1 port 50244 ssh2 [preauth]",
  "host": { "hostname": "soc-ubuntu" },
  "related": {
    "hosts": ["soc-ubuntu"],
    "user": ["soclab"],
    "ip": ["192.168.252.1"]
  },
  "user": { "name": "soclab" },
  "source": { "port": 50244, "ip": "192.168.252.1", "address": "192.168.252.1" },
  "wazuh": {
    "protocol": { "queue": 49, "location": "journald" },
    "agent": {
      "groups": ["default"],
      "host": {
        "architecture": "aarch64",
        "hostname": "soc-ubuntu",
        "os": { "name": "Ubuntu", "platform": "ubuntu", "type": "linux", "version": "24.04.5 LTS (Noble Numbat)" }
      },
      "id": "001",
      "name": "soc-ubuntu",
      "version": "v5.0.0"
    },
    "cluster": { "name": "wazuh", "node": "manager" },
    "event": { "id": "26027d8e-9efa-4fd2-82d3-acea9b3ae31d" },
    "integration": {
      "category": "system-activity",
      "name": "system-auth",
      "decoders": [
        "decoder/core-wazuh-message/0",
        "decoder/syslog/0",
        "decoder/system-auth/0"
      ]
    },
    "space": { "name": "standard" }
  }
}
```

Before promoting the rule, the exact rule logic was run through the Content Manager `logtest/detection` endpoint on the `test` space: it matched the max-attempts event above (`rules_evaluated: 1`, `rules_matched: 1`) and did **not** match a plain `Failed password for soclab …` event (`rules_matched: 0`).

### 3.5 Custom finding (first connection)

Index `.ds-wazuh-findings-v5-system-activity-000001`, `_id` `Bwxohii4T55jkoqrHvOoiQ`:

```json
{
  "@timestamp": "2026-12-21T22:43:30.138004180Z",
  "event": {
    "original": "Dec 21 22:43:29 soc-ubuntu sshd[11823]: error: maximum authentication attempts exceeded for soclab from 192.168.252.1 port 50244 ssh2 [preauth]",
    "start": "2026-12-21T22:43:29.000Z",
    "kind": "event",
    "dataset": "system-auth",
    "action": "authentication-failure",
    "category": ["authentication"],
    "outcome": "failure",
    "type": ["info"],
    "index": ".ds-wazuh-events-v5-system-activity-000001",
    "doc_id": "GPNmKsZyl5rmY4Hz_8duosx5JXg"
  },
  "user": { "name": "soclab" },
  "source": { "address": "192.168.252.1", "port": 50244, "ip": "192.168.252.1" },
  "process": { "name": "sshd", "pid": 11823 },
  "wazuh": {
    "rule": {
      "level": "medium",
      "id": "2b085f47-ca83-4718-a476-6758f62cd3ee",
      "title": "SSH brute force - maximum authentication attempts exceeded for soclab from 192.168.252.1",
      "status": "test",
      "tags": ["medium", "mini-soc-lab", "attack.credential-access", "attack.t1110", "attack.t1110.001"],
      "mitre": {
        "tactic": { "id": ["TA0006"], "name": ["Credential Access"] },
        "technique": { "id": ["T1110"], "name": ["Brute Force"] },
        "subtechnique": { "id": ["T1110.001"], "name": ["Brute Force: Password Guessing"] }
      }
    },
    "integration": {
      "name": "system-auth",
      "category": "system-activity",
      "decoders": ["decoder/core-wazuh-message/0", "decoder/syslog/0", "decoder/system-auth/0"]
    },
    "agent": { "id": "001", "name": "soc-ubuntu", "version": "v5.0.0", "groups": ["default"] }
  }
}
```

Second finding (second connection): `_id` `iG4khZeet-4xEsen6jbCWg`, `@timestamp` `2026-12-21T22:44:00.321899888Z`, source event `doc_id` `GPNmMcypZb1cfREtSOON5UFbIFY` (port `50268`, PID `11825`, original log line at `22:43:51`), same rule ID, level `medium`, resolved title `…for soclab from 192.168.252.1`.

### 3.6 Stock findings for comparison (same run, 22:43:20Z–22:44:00Z)

| Rule | Level | Count | Integration source |
|---|---|---|---|
| `SSH brute force - maximum authentication attempts exceeded for soclab from 192.168.252.1` (custom) | medium | **2** | `system-auth` |
| `Failed authentication attempt - soclab` (stock) | low | 44 | `auditd` 24 + `system-auth` 20 |
| `Sudo command executed - ubuntu` (stock) | low | 3 | `auditd` (routine baseline during the same window) |

## 4. Timeline (UTC)

| Time (UTC) | Event | Source |
|---|---|---|
| by 22:36:08 | Lab VM prepared: `soclab` created, scoped sshd drop-in written and reloaded; FIM records `/etc/passwd`, `/etc/group`, `/etc/shadow` changes | VM journald / Wazuh FIM |
| 22:36:34–22:37:15 | First 12-attempt simulation run (2 connections) — **before** the custom detector existed; only stock low findings were produced, no backfill after the detector was added | simulation evidence / Wazuh findings |
| 22:38:57–22:39:19 | Integration `mini-soc-lab` and rule `T1110-ssh-bruteforce` created in `draft` with Content Manager API | Content Manager API |
| before 22:43:04 | Rule validated with `logtest/detection` in `test` (positive + negative event: 1 match and 0 matches), then promoted `draft → test → custom`; `logtest` against the test space showed no normalization environment because the rule-only integration has no decoder, so detection-only logtest was used on captured normalized events | Content Manager API |
| 22:43:04 | Security Analytics detector `mini-soc-lab` (`qDjFmqIBkhn34EI1zzXv`) created: `wazuh-events-v5-system-activity`, every 2 min, custom rules `[41ccf754-…]` | Indexer log / Security Analytics API |
| 22:43:09 | Second simulation run starts from Mac host | simulation evidence |
| 22:43:29 | Connection 1 (PID 11823, port 50244) logs `maximum authentication attempts exceeded` after six failures | VM journald |
| 22:43:30.138 | First max-attempts event normalized and indexed in `wazuh-events-v5-system-activity` | Wazuh event JSON |
| 22:43:51 | Connection 2 (PID 11825, port 50268) logs `maximum authentication attempts exceeded`; simulation run finishes | VM journald / simulation evidence |
| 22:44:00.322 | Second max-attempts event normalized and indexed | Wazuh event JSON |
| by 22:45:35 | Detector cycle completes: **2 medium custom findings** + 44 low stock failed-auth findings visible in `wazuh-findings-v5-*` | Indexer query |
| 22:47:49 | Triage queries confirm 2 custom findings and stock breakdown (auditd 24, system-auth 20) | Indexer query |
| 22:49:33 | `scripts/sync-wazuh-detector.sh` updates the existing detector in place (same ID, monitor rescheduled, `enabled_time` unchanged) | Indexer log |
| 22:49:44–22:50:04 | Verification run after the sync: 6 wrong passwords in 1 connection (port 50549); at 22:51:28 the detector had produced 1 more medium custom finding (`_id` `BTINPLeBET9pyHXxd97zzA`, `@timestamp` `22:50:12.019060504Z`) | simulation evidence / Indexer query |
| after 22:51 | Cleanup: removed `soclab` and drop-in; `id soclab` → no such user; `ubuntu`/`root` effective `PasswordAuthentication no`; ssh active | VM verification |

## 5. Triage & analysis

- **True positive or false positive?** True positive for the rule: the log lines prove that two SSH connections each failed six password attempts and were disconnected by `MaxAuthTries`. The activity itself was a deliberate, authorized test in my own lab, so it is labelled `Simulated in my own lab`; in a production SOC this exact pattern from an unexpected source would be treated as a real brute-force attempt.
- **What happened step by step:**
  1. The Mac host (`192.168.252.1` from the VM's perspective) connected to TCP/22 on `soc-ubuntu`.
  2. It sent six random wrong passwords for `soclab` on the first connection (PID 11823, source port 50244).
  3. sshd logged six `Failed password` lines, then `error: maximum authentication attempts exceeded … [preauth]` and disconnected the session.
  4. About 20 seconds later a second connection (PID 11825, source port 50268) repeated the same pattern.
  5. sshd never logged an `Accepted` line; no shell or command execution occurred.
  6. Wazuh normalized the max-attempts lines and the custom detector produced one finding per connection.
- **Why 2 findings and not 12:** the rule watches the end-of-session `MaxAuthTries` event, so each exhausted connection becomes one medium finding. A slow attacker using fewer than six attempts per connection would not trigger this rule; stock low findings (or a future threshold monitor) cover that gap.
- **Impact if real:** `soclab` is a non-privileged local account with a valid shell. If its password were weak, an attacker could log in, use the host as a foothold, and attempt privilege escalation or lateral movement. The source address is on the internal lab network, so in a real environment this could also indicate an already-compromised internal host. Twelve failures in 42 seconds is small compared with internet botnets, but the `MaxAuthTries` signal is deterministic and low-noise.

## 6. False-positive analysis

- **Legitimate causes:** a user repeatedly mistyping a password six times in one SSH session; an automation script or backup job with a stale password; a monitoring/jump host misconfigured for the account.
- **How it was ruled out here:** the source was the Mac host in my lab, the target was a freshly created throwaway account, and the simulation evidence file records the exact 12 random wrong-password attempts. No legitimate user or automation uses `soclab`.
- **Tuning ideas:**
  - Exclude known automation/jump-host IPs (e.g. a lab allowlist) only after confirming they are trusted.
  - Add a second rule for **"successful login after repeated failures"** (`Accepted password|publickey` for the same user/source within a short window) — higher severity.
  - Add an alerting threshold across connections (e.g. more than 3 max-attempt events from the same `source.ip` in 10 minutes) using a Wazuh Alerting monitor, since Sigma `count() by` aggregation is not supported by this detector pipeline in 5.0.0.
  - Consider raising severity when `source.ip` is outside RFC1918 ranges or the targeted user is privileged (`root`, `ubuntu`, sudo group).

## 7. Response recommendations

- **Containment:** block the source IP at the host firewall / network ACL if the source is not an authorized scanner; temporarily lock the targeted account or restrict it to key-only auth; rate-limit SSH with `MaxStartups`/firewall rules.
- **Eradication:** confirm no success from the same source (`journalctl -u ssh` / Wazuh search for `Accepted` for `soclab` from `192.168.252.1`), rotate the account password, remove unused accounts (`soclab`) and scoped password-auth overrides. In this lab cleanup was run with `multipass exec soc-ubuntu -- sudo bash -s -- --cleanup < scripts/vm-ssh-bruteforce-target.sh`; verification showed `id soclab` → `no such user`, the drop-in removed, effective `PasswordAuthentication no` for both `ubuntu` and `root`, and `ssh` active.
- **Recovery:** verify no unexpected sessions, processes, authorized_keys, or cron entries were created; return the host to normal monitoring and watch for repeat attempts.
- **Detection improvement:** create the cross-connection threshold Alerting monitor and the "success after failures" rule; add a dashboard/alerting trigger for the custom medium findings; keep the stock low findings for visibility but not for paging.

## 8. Lessons learned

- **Wazuh 5.0 needs two objects, not one.** A Sigma rule promoted to `custom` produces nothing until a Security Analytics detector references its rule ID and points at the right `wazuh-events-v5-<category>` index. Ruleset Management promotion alone is not enough.
- **Detectors do not backfill.** The first simulation ran before the detector existed and only produced stock low findings; I had to generate fresh events after creating the detector. The incident timeline keeps the first run visible rather than hiding it.
- **Rule-only custom integrations work for events decoded by the standard space.** The custom integration `mini-soc-lab` has no decoder of its own; the rule evaluates sshd events that the standard `system-auth` integration already normalized, and `logsource.product: mini-soc-lab` routes it to the integration title as expected. `logtest/detection` in the `test` space let me verify positive and negative events before running against live traffic.
- **One finding ID detail surprised me:** the Ruleset Management rule ID (`41ccf754-…`) used by Content Manager and the detector differs from the Security Analytics internal custom-rule ID (`2b085f47-…`) shown as `wazuh.rule.id` in findings. Both are recorded here so the report is reproducible.
- **Stock rules are noisy for brute force.** The stock low rule fired 44 times for 12 password guesses because both `auditd` and `system-auth` emit failure events. Matching the `maximum authentication attempts exceeded` line gives one signal per exhausted session, which is far easier to triage.
- **Secrets hygiene:** the simulation password was random and never printed; the indexer admin password stayed in the git-ignored credentials file and was piped to curl via stdin in `scripts/wazuh-api.sh`.
- **End-to-end re-check:** after the idempotent detector sync script updated the detector, one more 6-attempt connection produced a fresh medium finding, confirming that adding rules later and re-running the sync script is sufficient to keep detection live.
