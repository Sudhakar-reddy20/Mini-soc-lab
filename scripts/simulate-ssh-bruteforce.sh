#!/usr/bin/env bash
# simulate-ssh-bruteforce.sh — Scenario 01: benign SSH brute-force simulation.
#
# Generates repeated FAILED SSH password attempts against the throwaway
# "soclab" account on the local Ubuntu lab VM. No real credential is used,
# no command is executed on the target, and nothing leaves the local
# Multipass network.
#
# Prerequisite (once, inside the VM):
#   multipass exec soc-ubuntu -- sudo bash -s < scripts/vm-ssh-bruteforce-target.sh
#
# Usage:
#   scripts/simulate-ssh-bruteforce.sh --help
#   scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2 --dry-run
#   scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2
#   scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2 --attempts 18
#
# Safety rules (see scripts/README.md):
#   - --lab-target is mandatory and must equal the IPv4 of the Multipass VM
#     named by LAB_VM_NAME (default: soc-ubuntu), verified live.
#   - The target must be an RFC1918 private address and must not be this Mac.
#   - Only failed password attempts are sent. The throwaway account's real
#     password is never known to this script.
#   - Default is help; --dry-run prints the plan without connecting.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_VM_NAME="${LAB_VM_NAME:-soc-ubuntu}"
LAB_USER="soclab"
LAB_PORT=22
LAB_DIR="$REPO_ROOT/lab/simulations"
KNOWN_HOSTS="$LAB_DIR/known_hosts"
DEFAULT_ATTEMPTS=12
DEFAULT_MAX_PER_CONN=6
DEFAULT_DELAY=2

LAB_TARGET=""
ATTEMPTS="$DEFAULT_ATTEMPTS"
MAX_PER_CONN="$DEFAULT_MAX_PER_CONN"
DELAY="$DEFAULT_DELAY"
DRY_RUN=0

usage() {
  cat <<EOF
simulate-ssh-bruteforce.sh — Scenario 01 (SSH brute force), own-lab simulation

Usage:
  scripts/simulate-ssh-bruteforce.sh --lab-target <ip> [options]

Required for a live run:
  --lab-target <ip>     IPv4 of the '$LAB_VM_NAME' Multipass VM
                        (verified against 'multipass list'; no hostnames)

Options:
  --attempts <n>        total failed password attempts (default $DEFAULT_ATTEMPTS, max 36)
  --max-per-conn <n>    attempts per SSH connection (default $DEFAULT_MAX_PER_CONN, max 6,
                        the VM's sshd MaxAuthTries)
  --delay <seconds>     pause between connections (default $DEFAULT_DELAY, max 10)
  --dry-run             validate and print the plan, but do not connect
  -h, --help            show this help

Examples:
  scripts/simulate-ssh-bruteforce.sh --help
  scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2 --dry-run
  scripts/simulate-ssh-bruteforce.sh --lab-target 192.168.252.2 --attempts 18

What it sends: random wrong passwords only. It does not execute commands,
does not create files on the target, and does not try the real account
password. Evidence is written to lab/simulations/ (git-ignored).
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }

is_private_ipv4() {
  local ip="$1"
  [[ "$ip" =~ ^10\.([0-9]{1,3}\.){2}[0-9]{1,3}$ ]] ||
    [[ "$ip" =~ ^192\.168\.([0-9]{1,3}\.)[0-9]{1,3}$ ]] ||
    [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[01])\.([0-9]{1,3}\.)[0-9]{1,3}$ ]]
}

is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --lab-target)   LAB_TARGET="${2:-}"; shift 2 ;;
    --attempts)     ATTEMPTS="${2:-}"; shift 2 ;;
    --max-per-conn) MAX_PER_CONN="${2:-}"; shift 2 ;;
    --delay)        DELAY="${2:-}"; shift 2 ;;
    --dry-run)      DRY_RUN=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              usage; die "unknown argument: $1" ;;
  esac
done

if [[ -z "$LAB_TARGET" ]]; then
  usage
  exit 0
fi

# ---- Safety validation -----------------------------------------------------
command -v multipass >/dev/null 2>&1 || die "multipass CLI not found; cannot verify the lab VM."
command -v expect >/dev/null 2>&1 || die "expect not found (macOS ships /usr/bin/expect)."
command -v nc >/dev/null 2>&1 || die "nc not found; cannot verify SSH reachability."

is_private_ipv4 "$LAB_TARGET" || die "--lab-target must be an RFC1918 private IPv4 address."

VM_IP="$(multipass list --format csv 2>/dev/null |
  awk -F, -v name="$LAB_VM_NAME" '$1==name && $2=="Running" {print $3; exit}')"
[[ -n "$VM_IP" ]] || die "Multipass VM '$LAB_VM_NAME' is not running (or not found)."
[[ "$LAB_TARGET" == "$VM_IP" ]] || die "--lab-target $LAB_TARGET does not match the running '$LAB_VM_NAME' VM ($VM_IP)."

HOST_IP="$(ipconfig getifaddr en0 2>/dev/null || true)"
[[ -z "$HOST_IP" || "$LAB_TARGET" != "$HOST_IP" ]] || die "--lab-target is this Mac, not the lab VM."

is_uint "$ATTEMPTS" && (( ATTEMPTS >= 1 && ATTEMPTS <= 36 )) ||
  die "--attempts must be an integer from 1 to 36."
is_uint "$MAX_PER_CONN" && (( MAX_PER_CONN >= 1 && MAX_PER_CONN <= 6 )) ||
  die "--max-per-conn must be an integer from 1 to 6 (VM sshd MaxAuthTries is 6)."
is_uint "$DELAY" && (( DELAY <= 10 )) ||
  die "--delay must be an integer from 0 to 10."
(( MAX_PER_CONN <= ATTEMPTS )) || die "--max-per-conn cannot exceed --attempts."

nc -z -G 3 "$LAB_TARGET" "$LAB_PORT" 2>/dev/null ||
  die "SSH port $LAB_PORT is not reachable on $LAB_TARGET."

CONNECTIONS=$(( (ATTEMPTS + MAX_PER_CONN - 1) / MAX_PER_CONN ))

echo "=== Scenario 01: SSH brute-force simulation (own lab) ==="
echo "  target       : $LAB_TARGET:$LAB_PORT ($LAB_VM_NAME, verified via multipass)"
echo "  account      : $LAB_USER (throwaway; password auth scoped to this account)"
echo "  attempts     : $ATTEMPTS failed passwords, max $MAX_PER_CONN per connection"
echo "  connections  : $CONNECTIONS"
echo "  source       : this Mac ($HOST_IP)"
echo "  evidence log : ${LAB_DIR#$REPO_ROOT/}/<timestamp>-ssh-bruteforce.json"
echo "  data label   : Simulated in my own lab"
echo

if (( DRY_RUN )); then
  echo "Dry run: no connection made. Re-run without --dry-run to execute."
  exit 0
fi

mkdir -p "$LAB_DIR"
touch "$KNOWN_HOSTS"
chmod 600 "$KNOWN_HOSTS"

STARTED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_FILE="$LAB_DIR/${RUN_ID}-ssh-bruteforce.json"
EXIT_CODES=()
SENT_TOTAL=0

remaining="$ATTEMPTS"
conn=1
while (( remaining > 0 )); do
  this_conn=$(( remaining < MAX_PER_CONN ? remaining : MAX_PER_CONN ))
  wrong="Wrong-$(openssl rand -hex 8)!"
  echo "connection $conn/$CONNECTIONS: sending up to $this_conn wrong password(s)..."

  set +e
  out="$(expect <<EOF
set timeout 10
log_user 0
spawn ssh -p $LAB_PORT -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile="$KNOWN_HOSTS" \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  -o KbdInteractiveAuthentication=no -o NumberOfPasswordPrompts=$this_conn \
  $LAB_USER@$LAB_TARGET
set sent 0
expect {
  -re "(?i)password:" {
    if {\$sent < $this_conn} {
      send "$wrong\r"
      incr sent
      exp_continue
    } else {
      puts "SENT:\$sent"
      exit 0
    }
  }
  "Permission denied" { exp_continue }
  timeout { puts "SENT:\$sent"; exit 2 }
  eof { puts "SENT:\$sent"; exit 0 }
}
EOF
)"
  rc=$?
  set -e

  sent="$(printf '%s\n' "$out" | sed -n 's/^SENT://p' | tail -1)"
  [[ -n "$sent" ]] || sent=0
  EXIT_CODES+=("$rc")
  SENT_TOTAL=$(( SENT_TOTAL + sent ))
  echo "  -> ssh exit=$rc, password prompts answered=$sent"
  remaining=$(( remaining - this_conn ))
  conn=$(( conn + 1 ))
  if (( remaining > 0 )); then sleep "$DELAY"; fi
done

FINISHED_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

ATTEMPTS="$ATTEMPTS" MAX_PER_CONN="$MAX_PER_CONN" CONNECTIONS="$CONNECTIONS" \
SENT_TOTAL="$SENT_TOTAL" LAB_TARGET="$LAB_TARGET" LAB_USER="$LAB_USER" \
HOST_IP="${HOST_IP:-unknown}" STARTED_UTC="$STARTED_UTC" FINISHED_UTC="$FINISHED_UTC" \
LOG_FILE="$LOG_FILE" RUN_ID="$RUN_ID" EXIT_CODES="${EXIT_CODES[*]:-}" \
python3 - <<'PY'
import json, os

exit_codes = [int(x) for x in os.environ["EXIT_CODES"].split()] if os.environ["EXIT_CODES"] else []
doc = {
    "scenario": "01-ssh-bruteforce",
    "data_source": "Simulated in my own lab",
    "target": os.environ["LAB_TARGET"],
    "port": 22,
    "account": os.environ["LAB_USER"],
    "source_host_ip": os.environ["HOST_IP"],
    "started_utc": os.environ["STARTED_UTC"],
    "finished_utc": os.environ["FINISHED_UTC"],
    "attempts_requested": int(os.environ["ATTEMPTS"]),
    "attempts_per_connection": int(os.environ["MAX_PER_CONN"]),
    "connections": int(os.environ["CONNECTIONS"]),
    "password_prompts_answered": int(os.environ["SENT_TOTAL"]),
    "ssh_exit_codes": exit_codes,
    "notes": "Random wrong passwords only; no successful login, no command execution.",
}
with open(os.environ["LOG_FILE"], "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
print(f"evidence: {os.environ['LOG_FILE']}")
print(f"password prompts answered: {os.environ['SENT_TOTAL']}")
PY

echo
echo "Done. Wazuh findings can take ~1–2 minutes (detector interval)."
echo "Next: scripts/verify-telemetry.sh 10"
