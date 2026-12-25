# Docker Compose Path

This folder contains the **Docker Compose** deployment of the SOC-Lab SIEM stack (Elasticsearch 9.5.3 + Kibana 9.5.3 + Fleet Server / Elastic Agent 9.5.3).

This is **Path B** in the lab quickstart. The lab was originally built on a host with no Docker (native Windows ZIP install — see `docs/installation.md`), but both paths produce an identical data model. Differences between them are documented in `docs/architecture/deviations.md`.

## Folder contents

| File | Purpose |
|------|---------|
| `compose.yml` | Elasticsearch, Kibana, Fleet Server services + `soc-lab-net` bridge network + `es-data`/`fleet-data` volumes |
| `kibana.yml` | Rendered Kibana config mounted into the Kibana container (holds `KIBANA_SERVICE_TOKEN` and `KIBANA_ENCRYPTION_KEY` placeholders) |
| `.env.example` | Environment template — copy to `.env` and fill in secrets |
| `README.md` | This file |

## Prerequisites

- **Docker Desktop** (Windows) with WSL2 backend, or Docker Engine on Linux
- **≥ 8 GB free RAM** recommended for ES + Kibana + Fleet Server (the lab target host has 15.3 GB)
- **≥ 12 GB free disk** for Elasticsearch data
- **PowerShell 5.1+** for the validation script
- **Loopback-only posture**: everything binds to `127.0.0.1` on the host. Do not change bind addresses to `0.0.0.0` on a shared or university network.

## Quickstart

### 1. Copy the environment template

From the repo root:

```powershell
cd docker
cp .env.example .env
```

### 2. Generate lab secrets

The `.env` needs `ELASTIC_PASSWORD`, `KIBANA_SERVICE_TOKEN`, and `KIBANA_ENCRYPTION_KEY`. Generate them from the repo root:

```powershell
pwsh -File ../scripts/setup/New-LabSecrets.ps1
```

This writes a local (gitignored) `.env`. Fill in any remaining `CHANGE_ME_*` values in `docker/.env` by hand.

### 3. Render `kibana.yml` credentials

`docker/kibana.yml` contains two placeholders that must be replaced with real values from `.env` before Kibana will start:

- `__KIBANA_SERVICE_TOKEN_REPLACE__` → `KIBANA_SERVICE_TOKEN` from `.env` (a service-account token minted via the Elasticsearch Service Accounts API — see `scripts/setup/Setup-Fleet.ps1` for how it's created)
- `__KIBANA_ENCRYPTION_KEY_REPLACE__` → `KIBANA_ENCRYPTION_KEY` from `.env` (must be ≥ 32 characters; required by Kibana 9.x for encrypted saved objects / Fleet setup)

After `New-LabSecrets.ps1` and `Setup-Fleet.ps1` have run, open `docker/kibana.yml` and replace both placeholders with the rendered values, then save.

### 4. Start the stack

From `docker/`:

```powershell
docker compose up -d
docker compose ps
```

Expected output: three healthy containers (`soc-lab-elasticsearch`, `soc-lab-kibana`, `soc-lab-fleet-server`).

### 5. Verify

```powershell
docker compose logs -f kibana | select-string -Pattern 'available|error'
```

Then run the stack health gate from the repo root:

```powershell
pwsh -File ../scripts/validation/Test-ElasticStackHealth.ps1
```

### 6. Enroll endpoints

Fleet Server listens on `127.0.0.1:8220`. Enroll the Windows endpoint (`WIN-SOC01`) and any Linux/WSL2 agent using the Fleet enrollment token from Kibana (Stack Management → Fleet → Agent policies → Add agent). See `scripts/setup/Setup-Fleet.ps1` and `scripts/setup/Add-WindowsIntegrations.ps1` for the policy + integration setup used on the native path; the Docker path uses the same Kibana Fleet UI.

## Ports

| Service | Container port | Host bind | Notes |
|---------|---------------|-----------|-------|
| Elasticsearch | 9200 | `127.0.0.1:9200` | HTTPS disabled (loopback-only lab deviation) |
| Elasticsearch transport | 9300 | `127.0.0.1:9300` | Intra-cluster only |
| Kibana | 5601 | `127.0.0.1:5601` | SOC dashboard, Fleet UI |
| Fleet Server | 8220 | `127.0.0.1:8220` | Agent enrollment endpoint |

Bind addresses are controlled via `.env` (`ES_BIND_ADDRESS`, `KIBANA_BIND_ADDRESS`, `FLEET_SERVER_HOST`).

## Security posture

- All published ports bind to `127.0.0.1` on the host — nothing outside the workstation can reach them.
- `xpack.security.enabled=true` with a password from `.env` (never hardcoded).
- HTTP/TLS is **disabled** inside the containers because every listener is loopback-bound on a single-user workstation. This is a documented lab deviation, **not** a production pattern — see `docs/configuration.md#tls-deviation`.
- `.env` is gitignored and must never be committed.

## Stopping / cleanup

```powershell
docker compose down          # stop and remove containers, keep volumes
docker compose down -v       # also delete Elasticsearch + Fleet data volumes
```

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Kibana fails to start | `kibana.yml` placeholders not replaced | Replace `__KIBANA_SERVICE_TOKEN_REPLACE__` and `__KIBANA_ENCRYPTION_KEY_REPLACE__` with real `.env` values |
| Fleet setup fails | Missing encryption key | `KIBANA_ENCRYPTION_KEY` must be ≥ 32 chars |
| Elasticsearch unhealthy | RAM too low | Raise container memory limit or lower `ES_JVM_HEAP` |
| Agents can't enroll | Fleet Server not reachable | Confirm `docker compose ps` shows `soc-lab-fleet-server` healthy on port 8220 |

See `docs/troubleshooting.md` for lab-wide troubleshooting (password reset, log ingestion, detection tests).

## Relationship to the native path

The native path installs Elasticsearch + Kibana from vendor ZIPs on Windows (`scripts/setup/Install-ElasticStack.ps1`) and renders config from `elastic/config-templates/*.tmpl`. The Docker path uses `docker/compose.yml` + `docker/kibana.yml` instead. Validation scripts (`scripts/validation/`) work against either path since both expose the same endpoints on localhost.
