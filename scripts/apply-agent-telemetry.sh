#!/usr/bin/env bash
# apply-agent-telemetry.sh — push the endpoint telemetry config to the Wazuh manager's
# "default" agent group (Wazuh 5.0 centralized configuration).
#
# What it does:
#   writes /etc/wazuh-manager/shared/default/agent.conf inside the manager container:
#     - <localfile> auditd: /var/log/audit/audit.log with log_format=audit
#     - <syscheck> real-time FIM + content diffs on sensitive files and /opt/soc-lab
#   The manager pushes it to every agent in the group; agents reload within ~1 minute.
#
# Persistence: the file lives in the `wazuh_etc` Docker volume, so it survives
# `docker compose stop/start` and `docker compose down/up`. It is lost on `down -v`
# (volume removal) — just re-run this script.
#
# Usage (from anywhere):
#   scripts/apply-agent-telemetry.sh
#   WAZUH_DIR=/path/to/single-node scripts/apply-agent-telemetry.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WAZUH_DIR="${WAZUH_DIR:-$REPO_ROOT/lab/wazuh-docker/single-node}"
cd "$WAZUH_DIR"

if ! docker compose ps --status running --services 2>/dev/null | grep -qx 'wazuh.manager'; then
  echo "wazuh.manager is not running in $WAZUH_DIR (start it with: docker compose up -d)" >&2
  exit 1
fi

cat <<'EOF' | docker compose exec -T wazuh.manager sh -c 'cat > /etc/wazuh-manager/shared/default/agent.conf && chown wazuh-manager:wazuh-manager /etc/wazuh-manager/shared/default/agent.conf && chmod 660 /etc/wazuh-manager/shared/default/agent.conf && echo "agent.conf updated ($(wc -c < /etc/wazuh-manager/shared/default/agent.conf) bytes)"'
<!--
  Mini-SOC Lab - default agent group central configuration.
  Pushed by the manager on top of each agent's local /var/ossec/etc/ossec.conf.
  Applied with scripts/apply-agent-telemetry.sh
-->
<agent_config os="Linux">
  <!-- auditd: kernel audit records (execve + file watches from /etc/audit/rules.d/99-soc-lab.rules) -->
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>

  <!-- File Integrity Monitoring: real-time + content diffs on sensitive files -->
  <syscheck>
    <directories realtime="yes" report_changes="yes">/etc/passwd,/etc/group,/etc/shadow,/etc/sudoers,/etc/sudoers.d,/etc/ssh/sshd_config</directories>
    <directories realtime="yes" report_changes="yes">/etc/crontab,/etc/cron.d,/var/spool/cron/crontabs</directories>
    <directories realtime="yes" report_changes="yes">/opt/soc-lab</directories>
  </syscheck>
</agent_config>
EOF

echo "Agents in the 'default' group reload within ~1 minute (look for 'reloading due to shared configuration changes' in /var/ossec/logs/ossec.log)."
