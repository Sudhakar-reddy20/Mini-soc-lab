#!/usr/bin/env bash
# vm-audit-rules.sh — install auditd and load the Mini-SOC Lab audit rules.
#
# Run INSIDE the Ubuntu endpoint VM as root, either piped:
#   multipass exec soc-ubuntu -- sudo bash -s < scripts/vm-audit-rules.sh
# or copied and executed:
#   multipass exec soc-ubuntu -- sudo bash /path/to/vm-audit-rules.sh
#
# The Wazuh agent reads /var/log/audit/audit.log (pushed via central config).
# Keys produced:
#   identity    writes to /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow, /etc/sudoers, /etc/sudoers.d
#   sshd        writes to /etc/ssh/sshd_config
#   persistence writes to /etc/crontab, /etc/cron.d, /var/spool/cron
#   exec_cmd    execve() by real users (auid >= 1000, includes sudo)
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
if ! dpkg -s auditd >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq auditd
fi

cat > /etc/audit/rules.d/99-soc-lab.rules <<'EOF'
## Mini-SOC Lab audit rules
-D
-b 8192
--backlog_wait_time 60000
-f 1

## Identity / authentication / persistence file watches
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k identity
-w /etc/sudoers.d/ -p wa -k identity
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/crontab -p wa -k persistence
-w /etc/cron.d/ -p wa -k persistence
-w /var/spool/cron/ -p wa -k persistence

## Command execution by real users (includes sudo: auid stays 1000)
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=-1 -k exec_cmd
EOF

augenrules --load
systemctl enable --now auditd >/dev/null 2>&1 || true

echo "auditd $(dpkg-query -W -f='${Version}' auditd) — $(auditctl -l | wc -l | tr -d ' ') rules loaded:"
auditctl -l
