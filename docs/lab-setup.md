# Lab setup (rebuild notes)

Sanitized, step-by-step record of how this lab was built. No credentials, keys, or secrets are stored here.

> Status: **Week 1 complete** (2026-12-20) — Wazuh 5.0 single-node stack, Ubuntu 24.04 arm64 endpoint, Wazuh agent enrollment, auditd + FIM telemetry verified.

## 0. Host requirements

- Apple Silicon Mac (arm64), macOS, 16 GB RAM recommended
- Docker Desktop (native arm64) running; allocate **~8 GB RAM / 4 CPUs**
- Homebrew, git, Python 3
- Multipass (installed via Homebrew) for the Ubuntu endpoint VM

## 1. Verify Docker (arm64)

```bash
uname -m                                   # arm64
docker version --format '{{.Server.Arch}}' # arm64
docker info --format '{{.NCPU}} cpus / {{.MemTotal}} bytes'
```

If `docker` is "command not found" but `/Applications/Docker.app` exists: launch Docker Desktop from `/Applications` once. It rewrites stale CLI symlinks in `~/.docker/bin` and `~/.docker/cli-plugins`.

## 2. Wazuh 5.0 single-node stack

Official guide followed (v5.0.0): https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html

Working location: `lab/wazuh-docker/` (git-ignored — contains certificates and generated credentials).

```bash
# fetch upstream deployment + certificate tool
mkdir -p lab && git clone --depth 1 -b v5.0.0 https://github.com/wazuh/wazuh-docker.git lab/wazuh-docker
cd lab/wazuh-docker/single-node
curl -fsS -o wazuh-certs-tool.sh https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh
```

Create `config.yml` with the three nodes (official template):

```yaml
nodes:
  indexer:
    - name: wazuh.indexer
      dns: "wazuh.indexer"
  manager:
    - name: wazuh.manager
      dns: "wazuh.manager"
  dashboard:
    - name: wazuh.dashboard
      dns: "wazuh.dashboard"
```

### macOS gotcha: run the upstream helper scripts inside Linux

`wazuh-certs-tool.sh` and `certificates-conf.sh --priv` require **root on Linux** and GNU userland (`readlink -f`, `stat -c`, `grep -P`, `sed -i`, `mapfile`, `hostname -I`). Run natively on macOS they fail. Working solution: execute the **unmodified official scripts** in a throwaway Ubuntu container with the deployment directory bind-mounted.

```bash
# certificates + copy + ownership (agent SAN = host LAN IP the endpoint VM will dial)
docker run --rm -v "$PWD/..:/wazuh-docker" -w /wazuh-docker/single-node ubuntu:24.04 bash -c \
  'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl iproute2 >/dev/null && \
   bash ../tools/utils/deployment/certificates-conf.sh --cert --copy --priv --agent-san <HOST_LAN_IP>'

# credentials (written to config/credentials/*.env)
docker run --rm -v "$PWD/..:/wazuh-docker" -w /wazuh-docker/single-node ubuntu:24.04 bash -c \
  'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl >/dev/null && \
   bash ../tools/utils/deployment/credentials-conf.sh'
```

Notes:
- `<HOST_LAN_IP>` was `10.235.146.167` when built (Wi-Fi DHCP — it can change). The root CA lives in `wazuh-ca/`; if the network changes, regenerate certs keeping that same CA so enrolled agents stay trusted.
- Credentials are printed only by the script summary, never committed. Dashboard login: `admin` + `WAZUH_INDEXER_ADMIN_PASSWORD` from `config/credentials/indexer.env`.

### Start the stack

```bash
docker compose up -d        # pulls arm64 images (several GB, first run is slow)
docker compose ps           # wait until all three containers are (healthy)
```

### Verification checklist (passed 2026-12-20)

- [x] `docker image inspect` reports `arm64` for all three Wazuh images
- [x] All three containers `(healthy)` in `docker compose ps`
- [x] `https://localhost/app/login` returns HTTP 200; admin credentials authenticate
- [x] Memory usage recorded (see below)

Measured on the build machine:

| Item | Result |
|---|---|
| Host | Apple Silicon (arm64), 10 cores, 16 GB RAM, macOS 27.4 |
| Docker | Docker 29.9.3, Compose v5.7.1, Linux server on **arm64**, 7.75 GiB RAM in Docker VM |
| Images (compressed, arm64) | manager 181 MB · dashboard 388 MB · indexer 808 MB (~15 min first pull at ~11 Mbps) |
| Memory right after start | indexer ~2.8 GiB · manager ~0.8 GiB · dashboard ~0.3 GiB → **~3.9 GiB of 7.75 GiB** |
| Memory with agent + CTI/CVE feed loaded | indexer ~3.2 GiB · manager ~1.0 GiB · dashboard ~0.2 GiB → **~4.4 GiB of 7.75 GiB** |
| Health | indexer, manager, dashboard all healthy; dashboard `/app/login` → HTTP 200; `admin` auth verified against indexer security API |

> Note: Docker Desktop may auto-start other containers with restart policies (unrelated to this lab). Check `docker ps` if RAM is tight.

## 3. Ubuntu endpoint VM (Multipass)

### 3.1 Install Multipass and launch the VM

```bash
brew install --cask multipass          # macOS .pkg installer — enter your login password when prompted
multipass version                      # client + daemon 1.17.2
multipass find | grep 24.04            # Ubuntu 24.04 LTS image available

multipass launch 24.04 --name soc-ubuntu --cpus 2 --memory 2G --disk 20G
multipass list                         # NAME soc-ubuntu · Running · IPv4 192.168.252.2
```

The first `multipass exec` right after launch can fail with `ssh connection failed: No route to host` while cloud-init/SSH is still starting — wait a few seconds and retry.

VM facts verified from inside:

| Check | Result |
|---|---|
| Architecture / kernel | `aarch64`, `6.8.0-155-generic` |
| OS | Ubuntu 24.04.5 LTS (Noble Numbat) |
| Resources | 2 vCPU · 1.9 GiB RAM (~276 MB used) · 19 GB disk (2.0 GB used) |
| Network | `192.168.252.2` (Multipass managed network; IP can change) |
| Host reachability | VM → `10.235.146.167:1517` and `:443` both reachable |

> The Mac's LAN IP (`10.235.146.167`) is the address the agent dials. It is baked into the manager's `remoted` certificate SAN (`--agent-san`). If Wi-Fi assigns a new IP, regenerate certs with the same root CA before enrolling/re-enrolling agents.

### 3.2 Install the Wazuh 5.0 agent (arm64 apt package)

```bash
multipass exec soc-ubuntu -- sudo bash -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq gnupg apt-transport-https curl ca-certificates
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
    gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq && apt-get install -y -qq wazuh-agent
'
```

Installed: `wazuh-agent 5.0.0-1 arm64` (the 5.x repo candidate is `5.0.0-1`). The service stays `disabled`/`inactive` until enrollment. Agent binaries live in `/var/ossec/bin`, config in `/var/ossec/etc/ossec.conf`.

### 3.3 Enroll with a one-time token (5.x flow)

4.x used a shared registration password on port 1515. **5.0 uses one-time enrollment tokens** on port 1517: mint a single-use, 1-hour token on the manager, hand it to the agent from a root-only temp file (so it never lands in shell history or `ps`), then delete the file.

```bash
cd lab/wazuh-docker/single-node

TOKEN=$(docker compose exec -T wazuh.manager /var/wazuh-manager/bin/wazuh-manager-authd \
  --create-enrollment-token --address 10.235.146.167 --max-uses 1 --ttl 1h \
  --description "soc-ubuntu endpoint enrollment" 2>/dev/null | head -1 | tr -d '\r\n')

printf '%s' "$TOKEN" | multipass exec soc-ubuntu -- sudo bash -c 'umask 077; cat > /root/wazuh-token'
unset TOKEN

multipass exec soc-ubuntu -- sudo bash -c '
  /var/ossec/bin/wazuh-agent-auth --token-file /root/wazuh-token
  rm -f /root/wazuh-token
'
multipass exec soc-ubuntu -- sudo systemctl enable --now wazuh-agent
```

Observed output:

```text
enrolled id=001 name=soc-ubuntu manager=10.235.146.167:1517
Trust anchor installed at etc/certs/root-ca.pem.
etc/ossec.conf now points <manager><endpoint> at '10.235.146.167'.
```

Verification from both sides:

- Agent state `/var/ossec/var/run/wazuh-agentd.state` → `status='connected'`; log line `Token bootstrap: enrollment succeeded; the manager's CA is now the agent's trust anchor.`
- Token list (`wazuh-manager-authd --list-enrollment-tokens`) → `USES 1/1` (consumed, cannot be replayed).
- Manager API `GET /agents` → `id: 001`, `name: soc-ubuntu`, `status: active`, `version: v5.0.0`, OS `Ubuntu 24.04.5 LTS (aarch64)`, IP `192.168.252.2`.

### 3.4 Install auditd + load rules (in the VM)

The default agent config already collects journald (sshd, sudo, etc.), dpkg/apt logs and has FIM. Add explicit kernel audit rules with the repo script:

```bash
multipass exec soc-ubuntu -- sudo bash -s < scripts/vm-audit-rules.sh
```

`scripts/vm-audit-rules.sh` installs `auditd` (3.1.2), writes `/etc/audit/rules.d/99-soc-lab.rules`, and reloads via `augenrules --load` → **11 rules loaded**:

| Key | Rules |
|---|---|
| `identity` | writes to `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/` |
| `sshd` | writes to `/etc/ssh/sshd_config` |
| `persistence` | writes to `/etc/crontab`, `/etc/cron.d/`, `/var/spool/cron/` |
| `exec_cmd` | `execve` by real users (`auid>=1000`, includes sudo) on `arch=b64` |

`/var/log/audit/audit.log` is `root:adm 640`; `wazuh-logcollector` runs as `root`, so no permission change was needed.

### 3.5 Push telemetry config with central configuration

Instead of editing every agent by hand, the manager pushes agent settings in Wazuh 5.0's central configuration file `/etc/wazuh-manager/shared/default/agent.conf` (inside the manager container, persisted in the `wazuh_etc` Docker volume):

```bash
scripts/apply-agent-telemetry.sh
```

It writes two things for Linux agents in the `default` group:

```xml
<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>
<syscheck>
  <directories realtime="yes" report_changes="yes">/etc/passwd,/etc/group,/etc/shadow,/etc/sudoers,/etc/sudoers.d,/etc/ssh/sshd_config</directories>
  <directories realtime="yes" report_changes="yes">/etc/crontab,/etc/cron.d,/var/spool/cron/crontabs</directories>
  <directories realtime="yes" report_changes="yes">/opt/soc-lab</directories>
</syscheck>
```

The agent pulls it within ~1 minute: `ossec.log` shows `Agent is reloading due to shared configuration changes` and `wazuh-syscheckd` logs `Directory set for real time monitoring: '<dir>'` for all 10 directories.

### 3.6 Verify telemetry end-to-end

```bash
scripts/verify-telemetry.sh 60     # counts per integration/category + latest FIM events
```

Benign test activity generated on 2026-12-20:

```bash
# VM (as ubuntu): real-time FIM add -> modify -> delete in /opt/soc-lab
multipass exec soc-ubuntu -- bash -c 'echo hello > /opt/soc-lab/note.txt; sleep 1; echo more >> /opt/soc-lab/note.txt; sleep 1; rm /opt/soc-lab/note.txt'

# VM (sudo): identity-watch + FIM test file in sudoers.d, then removed
multipass exec soc-ubuntu -- sudo bash -c 'touch /etc/sudoers.d/99-soc-lab-test; sleep 1; rm -f /etc/sudoers.d/99-soc-lab-test'
```

Results (Wazuh 5.0 data streams; verified via indexer API and the dashboard reads the same streams):

| Check | Evidence |
|---|---|
| Events indexed | 846 events in 60 min → `wazuh-events-v5-system-activity` (812), `wazuh-events-v5-security` (34) |
| Integrations seen | `auditd` 611 · `system-auth` 102 (journald sshd/sudo) · `wazuh-fim` 5 · `wazuh-sca` 30 · `wazuh-it-hygiene` 76 · `linux` 15 · `wazuh-rootcheck` 4 · `wazuh-manager` 3 |
| FIM realtime | `/opt/soc-lab/note.txt` → `created`, `modified` (changed fields: size, mtime, sha256/md5/sha1), `deleted`; `event.reason: realtime` |
| FIM sensitive path | `/etc/sudoers.d/99-soc-lab-test` → `created`, `deleted` |
| auditd file watch | `touch`/`rm` on `/etc/sudoers.d/99-soc-lab-test` → `event.category: file`, `event.type: access` / `deletion`, `file.path`, `process.title`, `user.name: ubuntu`, `user.effective.name: root` |
| auditd command exec | `exec_cmd` execve events → `event.type: start`, process fields (`process.args`, `process.executable`, …) |
| Findings stream | `wazuh-findings-v5-*` populated (74 findings, incl. FIM findings) |
| Agent status | `active`, keep-alive current |

### 3.7 Wazuh 5.0 notes (important — differs from 4.x)

- **Manager layout changed:** config is `/etc/wazuh-manager/wazuh-manager.conf` (`<wazuh_config>` schema), binaries in `/var/wazuh-manager/bin`, no `/var/ossec`, no `alerts.json`.
- **Normalization + detection split:** the manager's normalization engine decodes events into the **Wazuh Common Schema**; the **indexer** runs detection (Sigma-based rules) on a schedule and writes **findings**.
- **Data streams:** events → `wazuh-events-v5-<category>`, findings → `wazuh-findings-v5-<category>` (categories: `access-management`, `applications`, `cloud-services`, `network-activity`, `other`, `security`, `system-activity`, `unclassified`). There are no `wazuh-alerts-*` indices.
- **No 4.x XML rules:** custom content in 5.0 is authored as Sigma-format YAML in **Ruleset Management** spaces (`standard` / `draft` / `test` / `custom`) or via the indexer's Content Manager module. `/var/wazuh-manager/data/ruleset/cmsync_*` is only a cache. This changes the Week 2 rule plan — see `detections/wazuh/README.md`.

## 4. Cleanup / stop

```bash
# Wazuh stack — keeps data volumes, frees ~4.4 GiB in Docker
cd lab/wazuh-docker/single-node
docker compose stop
docker compose start                    # or: docker compose up -d

# Ubuntu endpoint VM
multipass stop soc-ubuntu
multipass start soc-ubuntu              # multipass shell soc-ubuntu for a shell
```

Notes:
- The central `agent.conf` lives in the `wazuh_etc` Docker volume → survives `stop/start` and `down/up`. It is lost with `docker compose down -v` (volume removal); re-run `scripts/apply-agent-telemetry.sh` to restore it.
- Full teardown (destructive): `docker compose down -v` in `lab/wazuh-docker/single-node`; `multipass delete --purge soc-ubuntu`.
- Audit rules live in the VM at `/etc/audit/rules.d/99-soc-lab.rules` (persistent across VM reboots); re-run `scripts/vm-audit-rules.sh` after rebuilding the VM.
