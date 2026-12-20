# Lab setup (rebuild notes)

Sanitized, step-by-step record of how this lab was built. No credentials, keys, or secrets are stored here.

> Status: **Week 1 in progress** — sections marked `TODO` are not finished yet.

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
| Memory after settling | indexer ~2.8 GiB · manager ~0.8 GiB · dashboard ~0.3 GiB → **~3.9 GiB of 7.75 GiB** |
| Health | indexer, manager, dashboard all healthy; dashboard `/app/login` → HTTP 200; `admin` auth verified against indexer security API |

> Note: Docker Desktop may auto-start other containers with restart policies (unrelated to this lab). Check `docker ps` if RAM is tight.

## 3. Ubuntu endpoint VM (Multipass)

> TODO — Week 1, Day 4–5.

Planned: `Ubuntu 24.04 LTS arm64`, 2 vCPU, 2 GB RAM, 20 GB disk, headless. Install Wazuh agent using an enrollment token generated on the manager; enable auditd and File Integrity Monitoring; confirm events arrive in the dashboard.

## 4. Cleanup / stop

> TODO — commands to stop the stack and VM when not in use.
