# SysPulse — Linux Observability, RHEL Hardening Audit & Alerting

[![CI](https://github.com/Locmat/syspulse/actions/workflows/ci.yml/badge.svg)](https://github.com/Locmat/syspulse/actions/workflows/ci.yml)

Plataforma ligera de monitoreo de infraestructura Linux y auditoría de *hardening* alineada con buenas prácticas de **Red Hat Enterprise Linux 9 (RH124)**. Combina un agente en Python (con soporte nativo de `systemd` y logs `/var/log/secure`), una API REST en **FastAPI + SQLAlchemy 2.0 + PostgreSQL 16**, alertas deduplicadas con notificación por webhook, dashboard web integrado, CI con **Trivy** y plantilla IaC en **Azure Bicep**.

## Arquitectura

```text
+-----------------------------------+       HTTPS / X-API-Key        +-----------------------------------+
| Linux / RHEL 9 Node               | -----------------------------> | SysPulse API (FastAPI + Python)   |
|  - CPU, RAM, Disco, Load, Uptime  |                                |  - Auth X-API-Key (constant-time) |
|  - /var/log/secure (SSH failures) |                                |  - Evaluacion y deduplicacion     |
|  - 6 checks CIS/RHEL hardening    |                                |  - Dashboard NOC (/)              |
+-----------------------------------+                                +-----------------+-----------------+
                                                                                       |
                                                                                       v
                                                                     +-----------------------------------+
                                                                     | PostgreSQL 16                     |
                                                                     | hosts, snapshots, reports, alerts |
                                                                     +-----------------------------------+
```

## Auditoría de Hardening Linux (6 checks)

Cada latido del agente evalúa el nodo y entrega comandos de remediación accionables para RHEL:

| Check | Qué inspecciona | Criterio de aprobación |
|---|---|---|
| `ssh_root_login_disabled` | `/etc/ssh/sshd_config` (precedencia *first-match-wins*) | `PermitRootLogin` en `no` o `prohibit-password` |
| `ssh_password_auth_disabled` | `/etc/ssh/sshd_config` | `PasswordAuthentication no` |
| `shadow_permissions_strict` | Permisos POSIX de `/etc/shadow` | Sin acceso *world/group-write* (`0000`, `0400`, `0600` o `0640`) |
| `single_uid_zero_account` | `/etc/passwd` | Solo `root` tiene `UID == 0` |
| `ip_forwarding_disabled` | `/proc/sys/net/ipv4/ip_forward` | Valor igual a `0` |
| `unexpected_listening_ports` | Sockets TCP en estado `LISTEN` | Todos los puertos dentro de la *allowlist* declarada |

## Levantamiento local rápido con Docker Compose

Incluye PostgreSQL 16, la API + Dashboard y **dos nodos RHEL 9 simulados en tiempo real** (`rhel9-prod-01` endurecido al 100% y `rhel9-edge-02` con fallas de hardening y ataque SSH en `/var/log/secure`):

```bash
docker compose up --build
```

Luego abrir en el navegador:

- **Dashboard NOC:** `http://localhost:8000`
- **Documentación interactiva (OpenAPI):** `http://localhost:8000/docs`
- **Healthcheck:** `http://localhost:8000/health`

## Endpoints principales

| Método | Ruta | Auth | Descripción |
|---|---|---:|---|
| `GET` | `/health` | No | Estado de la API y conexión a PostgreSQL (`SELECT 1`) |
| `POST` | `/api/v1/ingest` | `X-API-Key` | Ingesta métricas + auditoría, evalúa reglas y deduplica alertas |
| `GET` | `/api/v1/overview` | No | KPIs globales de la flota |
| `GET` | `/api/v1/hosts` | No | Lista de nodos ordenada por severidad |
| `GET` | `/api/v1/hosts/{hostname}/history` | No | Serie temporal de CPU/RAM + último reporte de hardening |
| `GET` | `/api/v1/alerts?status=open\|all` | No | Alertas activas o históricas |
| `POST` | `/api/v1/alerts/{id}/resolve` | `X-API-Key` | Resuelve una alerta y recalcula el estado del nodo |

## Despliegue del agente en RHEL 9 (`systemd`)

Para instalar el agente en un servidor Red Hat Enterprise Linux 9 / Rocky / AlmaLinux usando usuario dedicado `syspulse` (`/sbin/nologin`) y *sandboxing* de `systemd` (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`):

```bash
sudo bash deploy/systemd/install-rhel.sh
```

## Infraestructura como Código (Microsoft Azure)

La plantilla [infra/azure/main.bicep](infra/azure/main.bicep) aprovisiona:
- **Azure Container Apps** (con sonda `/health` y secretos inyectados)
- **Azure Database for PostgreSQL Flexible Server 16**
- **Azure Key Vault** (RBAC habilitado)
- **Log Analytics Workspace**

## Tests y seguridad en CI

El flujo de GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) ejecuta:
1. Linter (`ruff check .`)
2. Tests unitarios y de integración (`pytest -v`) contra **PostgreSQL 16 real**
3. Build de imagen Docker + escaneo de vulnerabilidades **Trivy** (`CRITICAL`/`HIGH`)

Para correr los tests localmente dentro de Docker contra PostgreSQL 16:

```bash
docker compose up -d --build
docker compose exec -T db psql -U syspulse -d syspulse -c "CREATE DATABASE syspulse_test;"
docker compose exec -T -e TEST_DATABASE_URL="postgresql+psycopg://syspulse:syspulse@db:5432/syspulse_test" api pytest -v
docker compose exec -T api ruff check .
```

## Autor

**Matías Ziade** — [GitHub](https://github.com/Locmat) · [LinkedIn](https://www.linkedin.com/in/matias-ziade-parada-469332401)
