#!/usr/bin/env bash
# vm-ssh-bruteforce-target.sh — prepare the Ubuntu lab VM for Scenario 01 (SSH brute force).
#
# Runs INSIDE the VM as root:
#   multipass exec soc-ubuntu -- sudo bash -s < scripts/vm-ssh-bruteforce-target.sh
#
# What it does:
#   1. Creates (or resets the password of) a throwaway local account "soclab".
#      The password is random and never printed or stored.
#   2. Adds /etc/ssh/sshd_config.d/99-soc-lab-bruteforce.conf, which enables
#      password authentication ONLY for "soclab". The cloud-image default
#      (PasswordAuthentication no) stays in force for every other account.
#   3. Validates the sshd config and reloads ssh.
#
# Cleanup:
#   multipass exec soc-ubuntu -- sudo bash -s -- --cleanup < scripts/vm-ssh-bruteforce-target.sh
#   Removes the drop-in and the soclab account.
#
# Safety: this script only touches the disposable lab VM. It does not grant
# sudo, does not add SSH keys, and does not change password auth globally.
set -euo pipefail

DROPIN=/etc/ssh/sshd_config.d/99-soc-lab-bruteforce.conf
LAB_USER=soclab

if [[ "${1:-}" == "--cleanup" ]]; then
  if [[ $EUID -ne 0 ]]; then
    echo "Run cleanup as root (sudo bash -s -- --cleanup < $0)" >&2
    exit 1
  fi
  rm -f "$DROPIN"
  if id "$LAB_USER" >/dev/null 2>&1; then
    pkill -u "$LAB_USER" 2>/dev/null || true
    userdel -r "$LAB_USER" 2>/dev/null || true
  fi
  sshd -t
  systemctl reload ssh
  echo "cleaned up: removed $DROPIN and account $LAB_USER"
  exit 0
fi

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: multipass exec soc-ubuntu -- sudo bash -s < $0" >&2
  exit 1
fi

if ! id "$LAB_USER" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "$LAB_USER"
fi

# Random throwaway password. It is never printed, logged or saved.
PASSWORD="$(openssl rand -base64 32)"
printf '%s:%s\n' "$LAB_USER" "$PASSWORD" | chpasswd
unset PASSWORD

cat > "$DROPIN" <<'EOF'
# Mini-SOC Lab — Scenario 01 (SSH brute force).
# Password authentication is enabled ONLY for the throwaway account "soclab".
# The cloud-image default (PasswordAuthentication no) remains for all others.
Match User soclab
    PasswordAuthentication yes
Match all
EOF
chmod 644 "$DROPIN"

sshd -t
systemctl reload ssh

echo "sshd effective settings (sshd -T -C user=...):"
for u in "$LAB_USER" ubuntu; do
  printf '  %-8s PasswordAuthentication=' "$u"
  sshd -T -C user="$u",host=localhost,addr=127.0.0.1 |
    awk '/^passwordauthentication /{print $2}'
done
echo "throwaway account: $(id "$LAB_USER")"
echo "drop-in: $DROPIN"
