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

> TODO — filled in as we complete the Day-1 compatibility spike. We follow the official Wazuh Docker guide for v5.0.0:
> https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html

Working location: `lab/wazuh-docker/` (git-ignored — contains certificates and generated credentials).

High-level steps from the official guide:
1. Clone `wazuh-docker` at tag `v5.0.0` and `cd single-node/`
2. Create `config.yml` with indexer / manager / dashboard node names
3. Generate certificates with `tools/utils/deployment/certificates-conf.sh` (include the host address in `--agent-san`)
4. Generate credentials with `tools/utils/deployment/credentials-conf.sh`
5. `docker compose up -d` and wait until all containers are healthy
6. Log in at `https://localhost` as `admin` with the password from `config/credentials/indexer.env`

Verification checklist:
- [ ] `docker image inspect` reports `arm64` for the Wazuh images
- [ ] All containers healthy in `docker compose ps`
- [ ] Dashboard reachable at `https://localhost`
- [ ] Memory usage recorded from `docker stats --no-stream`

## 3. Ubuntu endpoint VM (Multipass)

> TODO — Week 1, Day 4–5.

Planned: `Ubuntu 24.04 LTS arm64`, 2 vCPU, 2 GB RAM, 20 GB disk, headless. Install Wazuh agent using an enrollment token generated on the manager; enable auditd and File Integrity Monitoring; confirm events arrive in the dashboard.

## 4. Cleanup / stop

> TODO — commands to stop the stack and VM when not in use.
