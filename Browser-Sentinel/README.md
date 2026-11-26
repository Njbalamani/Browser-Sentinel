# BrowserSentinel

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![Django](https://img.shields.io/badge/Django-6.1-green?logo=django)
![DRF](https://img.shields.io/badge/DRF-3.18-red?logo=django)
![Celery](https://img.shields.io/badge/Celery-5.7-yellow?logo=celery)
![CI](https://img.shields.io/badge/CI-active-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

# Static Browser Extension Security Analysis Platform

BrowserSentinel is a multi-tenant Django 6.1 and Django REST Framework application for reviewing browser extension packages. It accepts ZIP archives, validates them as untrusted data, performs static analysis, stores findings and risk assessments, supports analyst reviews and suppressions, compares versions, and generates PDF reports.

This folder is the deployable project. Run all commands below from this directory.

---

## Table of contents

- [Why BrowserSentinel](#why-browsersentinel)
- [Safety statement](#safety-statement)
- [Feature matrix](#feature-matrix)
- [Architecture and diagrams](#architecture-and-diagrams)
- [Professional project structure](#professional-project-structure)
- [Technology stack](#technology-stack)
- [Installation](#installation)
- [Configuration](#configuration)
- [API overview](#api-overview)
- [Dashboard workflow](#dashboard-workflow)
- [Testing, lint, and coverage](#testing-lint-and-coverage)
- [Deployment](#deployment)
- [Security operations](#security-operations)
- [Documentation index](#documentation-index)
- [Roadmap](#roadmap)
- [License](#license)

---

## Why BrowserSentinel

Browser extensions often request powerful permissions. Manual review is slow, inconsistent, and difficult to audit. BrowserSentinel standardizes review work through:

| Problem | BrowserSentinel response |
| --- | --- |
| Untrusted extension archives | Path traversal checks, size limits, compression-ratio limits, and isolated temporary extraction |
| Inconsistent permission interpretation | Structured permission catalog with severity, evidence, explanation, and recommendation |
| Hard-to-compare versions | Version comparison with new and resolved findings, score deltas, and rule pack transitions |
| Repeated false positives | Organization-scoped finding suppressions with reason, expiry, audit trail, and rescoring |
| Weak review history | Finding reviews, scan history, audit logs, and generated reports |
| Multi-tenant access requirements | Organization scoping, RBAC roles, token auth, and API v1 permissions |
| Operational readiness | Celery workers, Redis broker, PostgreSQL, health checks, Docker Compose, CI/CD, and production settings |

## Safety statement

BrowserSentinel is a **static-only** analysis platform.

- Uploaded code is never installed, loaded, imported, evaluated, or executed.
- Endpoints found inside samples are never contacted.
- Archives are treated as hostile input and unpacked into controlled temporary directories.
- JavaScript and Python are inspected as data using pattern rules and `ast` parsing.
- Sample archives use harmless placeholders such as `https://example.invalid/collect`.
- Optional Semgrep integration is disabled by default and fails closed when misconfigured.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model.

## Feature matrix

| Area | Capability |
| --- | --- |
| Ingestion | Multipart ZIP upload, SHA-256 capture, original filename retention, status tracking |
| Validation | Path traversal and absolute-path rejection, file count, uncompressed size, and compression-ratio limits |
| Manifest | MV2/MV3 parsing, deprecation checks, risky permission combinations |
| Permissions | Category, severity, evidence, explanation, and recommendation per permission |
| Static scanning | JavaScript pattern rules and Python `ast` inspection; no code execution |
| Privacy | Potential privacy indicators with evidence, never a verdict of maliciousness |
| Risk scoring | Deterministic score, level, factors, recommendations, and local ML model version |
| Rules | Versioned rule packs and reusable analysis profiles with analyzer toggles |
| Lifecycle | Queued, analyzing, completed, and failed scans with stage, progress, task id, and errors |
| Suppression | Organization-scoped fingerprints with reason, expiry, audit trail, and automatic rescoring |
| Comparison | Version-to-version new and resolved findings, score deltas, and rule pack transitions |
| Reporting | PDF report generation with metadata, findings, permissions, and risk summary |
| Collaboration | Finding reviews, scan history, audit logs, and dashboard views |
| Access control | Organization scoping, RBAC roles, token auth for API v1 |
| Operations | Celery/Redis workers, health checks, structured production logging, Docker Compose, GitHub Actions |

## Architecture and diagrams

### High-level architecture

```mermaid
flowchart TB
    subgraph Clients
        UI[Dashboard UI]
        APIClient[API Client / CI]
    end

    subgraph Application
        Web[Django Web]
        DRF[DRF API v1]
        Auth[Token Auth + RBAC]
        Engine[Static Analysis Engine]
        Rules[Rule Packs + Profiles]
        Suppress[Suppression Service]
        Compare[Comparison Service]
        Reports[PDF Report Service]
    end

    subgraph Workers
        Celery[Celery Worker]
        Redis[(Redis)]
    end

    subgraph Data
        DB[(PostgreSQL / SQLite)]
        Media[(Media Storage)]
        Static[(Static Files)]
    end

    UI --> Web
    APIClient --> DRF
    Web --> Auth
    DRF --> Auth
    Auth --> Engine
    Rules --> Engine
    Suppress --> Engine
    Compare --> Engine
    Engine --> Reports
    Engine --> DB
    Reports --> Media
    Web --> Static
    DRF --> Celery
    Celery --> Redis
    Redis --> Celery
    Celery --> Engine
```

### Analysis lifecycle

```mermaid
sequenceDiagram
    participant Client as Analyst / API
    participant API as Django DRF API
    participant DB as Database
    participant Task as Celery Worker
    participant Engine as Static Engine

    Client->>API: Upload ZIP
    API->>DB: Create package and version
    Client->>API: Analyze package
    API->>DB: Lock package and inspect active scans
    alt Duplicate active scan
        API-->>Client: Existing scan, deduplicated=true
    else New scan
        API->>DB: Create ScanHistory queued
        API->>Task: Enqueue analyze_package_task
        API-->>Client: history_id, queued
        Task->>DB: Mark analyzing, stage, progress
        Task->>Engine: Parse manifest, permissions, JS, AST, privacy
        Engine-->>Task: Findings and risk factors
        Task->>DB: Store findings, score, completed
    end
    Client->>API: Poll status
    API-->>Client: Stage, progress, risk level
```

### Deployment topology

```mermaid
flowchart LR
    User[Browser] --> Nginx[Optional Nginx :80]
    Nginx --> Web[Gunicorn Django :8000]
    User --> Web
    Web --> DB[(PostgreSQL 16)]
    Web --> Redis[(Redis 7)]
    Worker[Celery Worker] --> Redis
    Worker --> DB
    Web --> Media[(Media Volume)]
    Web --> Static[(Static Volume)]
```

### Data model overview

```mermaid
erDiagram
    Organization ||--o{ User : has
    Organization ||--o{ ExtensionPackage : owns
    ExtensionPackage ||--o{ ExtensionVersion : has
    ExtensionPackage ||--o{ ScanHistory : tracks
    ExtensionVersion ||--o{ StaticScanResult : produces
    StaticScanResult ||--o{ Finding : records
    Finding ||--o{ FindingReview : reviewed_by
    Organization ||--o{ FindingSuppression : suppresses
    Organization ||--o{ RulePack : configures
    RulePack ||--o{ AnalysisProfile : selected_by
    ExtensionVersion ||--o{ GeneratedReport : generates
    Organization ||--o{ AuditLog : logs
```

See [docs/erd.md](docs/erd.md) for detailed model notes.

## Professional project structure

```text
Browser-Sentinel/
├── apps/
│   ├── analysis/
│   │   ├── migrations/              # Schema migrations and built-in rule pack seed
│   │   ├── services/                # Static analyzers, archive safety, risk, reports, suppression, comparison
│   │   ├── rules/                   # Built-in JavaScript rule definitions
│   │   ├── tests/                   # API, archive, manifest, risk, privacy, Phase 3 and Phase 4 tests
│   │   ├── models.py                # Multi-tenant domain models
│   │   ├── serializers.py           # DRF serializers and API contracts
│   │   ├── permissions.py           # RBAC and organization-scope enforcement
│   │   ├── tasks.py                 # Celery task lifecycle
│   │   ├── views.py                 # Legacy web/API views and scan orchestration
│   │   ├── views_v1.py              # Versioned API endpoints
│   │   ├── urls.py                  # Legacy routes
│   │   └── urls_v1.py               # API v1 routes
│   └── dashboard/
│       ├── templates/dashboard/     # Server-rendered UI pages
│       └── static/dashboard/        # CSS and JavaScript assets
├── config/
│   ├── settings.py                  # Development and shared settings
│   ├── settings_prod.py             # Production security settings
│   ├── celery.py                    # Celery application
│   ├── urls.py                      # Root URL configuration
│   ├── asgi.py                      # ASGI entrypoint
│   └── wsgi.py                      # WSGI entrypoint
├── docs/
│   ├── api.md                       # API contract and curl examples
│   ├── architecture.md              # Architecture and safety boundaries
│   ├── CONTRIBUTING.md              # Contribution workflow
│   ├── DEPLOYMENT.md                # Deployment guide
│   ├── erd.md                       # Entity relationship notes
│   └── SECURITY.md                  # Threat model and security policy
├── sample_extensions/               # Harmless ZIP archives for demos and tests
├── scripts/                         # Utility scripts
├── .github/workflows/               # CI and release workflows
├── nginx/default.conf               # Optional reverse proxy configuration
├── docker-compose.yml               # Web, worker, PostgreSQL, Redis, optional nginx
├── Dockerfile                       # Production-style container image
├── Makefile                         # Developer task shortcuts
├── manage.py                        # Django management entrypoint
├── pyproject.toml                   # Ruff and coverage configuration
├── requirements.txt                 # Python dependencies
├── CHANGELOG.md                     # Release history
├── LICENSE                          # MIT license and attribution
└── README.md                        # This document
```

## Technology stack

| Layer | Technology | Purpose |
| --- | --- | --- |
| Backend | Python 3.12, Django 6.1, DRF 3.18 | Web application and API |
| Database | PostgreSQL 16; SQLite for tests/local | Tenant and analysis persistence |
| Async | Celery 5.7, Redis 7 | Background scan execution |
| Static analysis | Custom pattern rules, Python `ast`, optional Semgrep | Safe code inspection |
| Risk | Deterministic scoring plus local ML model metadata | Explainable risk levels |
| Reporting | ReportLab | PDF report generation |
| Frontend | Django templates, vanilla CSS/JS | Analyst dashboard |
| Proxy | nginx | Optional production reverse proxy |
| Quality | Ruff, coverage, pre-commit, GitHub Actions | Lint, tests, coverage, automation |
| Packaging | Docker, Docker Compose | Reproducible deployment |

## Installation

### Prerequisites

| Tool | Minimum version | Notes |
| --- | --- | --- |
| Python | 3.12 | Required for Django 6.1 project tooling |
| pip | Latest | Dependency installation |
| Docker | 24+ | Required for Compose deployment |
| Docker Compose | v2 | `docker compose` command |
| Redis | 7+ | Only needed for asynchronous local/Celery runs |
| PostgreSQL | 16+ | Production-style database; SQLite is supported for local tests |
| Semgrep | Optional | Disabled unless `BS_ENABLE_SEMGREP=True` |

### Fast Docker install

```bash
cp .env.example .env
docker compose up --build -d
docker compose ps
docker compose logs -f web celery
```

Create an administrator:

```bash
docker compose exec web python manage.py createsuperuser
```

Stop the stack:

```bash
docker compose down
```

### Local SQLite install

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
$env:DJANGO_SETTINGS_MODULE='config.settings'
$env:BS_DB_ENGINE='django.db.backends.sqlite3'
$env:BS_DB_NAME='db.sqlite3'
$env:BS_ANALYZE_SYNC='True'
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

macOS and Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
export DJANGO_SETTINGS_MODULE=config.settings
export BS_DB_ENGINE=django.db.backends.sqlite3
export BS_DB_NAME=db.sqlite3
export BS_ANALYZE_SYNC=True
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

### Local asynchronous workers

```bash
export BS_ANALYZE_SYNC=False
export CELERY_BROKER_URL=redis://localhost:6379/0
export CELERY_RESULT_BACKEND=redis://localhost:6379/1
celery -A config worker -l info -c 4
```

On Windows PowerShell:

```powershell
$env:BS_ANALYZE_SYNC='False'
$env:CELERY_BROKER_URL='redis://localhost:6379/0'
$env:CELERY_RESULT_BACKEND='redis://localhost:6379/1'
celery -A config worker -l info -c 4
```

### Makefile shortcuts

```bash
make install
make migrate
make run
make test
make coverage
make lint
make format
make collectstatic
make docker-up
make docker-down
make sample-data
make superuser
```

## Configuration

| Variable | Purpose | Example / default |
| --- | --- | --- |
| `DJANGO_SECRET_KEY` | Django signing key; required in production | `change-me-before-deploying` |
| `DJANGO_SETTINGS_MODULE` | Settings module to load | `config.settings` |
| `DJANGO_DEBUG` | Debug mode | `True` locally, `False` in Compose |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated hosts | `localhost,127.0.0.1,testserver` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Comma-separated CSRF origins | `http://localhost:8000` |
| `DJANGO_SECURE_SSL_REDIRECT` | Redirect HTTP to HTTPS in production | `False` |
| `DJANGO_LOG_LEVEL` | Structured logging level | `INFO` |
| `DJANGO_SECURE_HSTS_SECONDS` | HSTS max age when TLS is enabled | `31536000` |
| `BS_DB_ENGINE` | Database backend | `django.db.backends.postgresql` |
| `BS_DB_NAME` | Database name or SQLite path | `browsersentinel` |
| `BS_DB_USER` | Database user | `browsersentinel` |
| `BS_DB_PASSWORD` | Database password | `browsersentinel` |
| `BS_DB_HOST` | Database host | `db` in Compose |
| `BS_DB_PORT` | Database port | `5432` |
| `CELERY_BROKER_URL` | Celery broker | `redis://redis:6379/0` |
| `CELERY_RESULT_BACKEND` | Celery results | `redis://redis:6379/1` |
| `CELERY_TASK_ALWAYS_EAGER` | Run tasks in-process | `False` |
| `BS_MAX_UPLOAD_MB` | Maximum archive size | `25` |
| `BS_MAX_FILES` | Maximum archive entries | `500` |
| `BS_MAX_UNCOMPRESSED_MB` | Maximum extracted bytes | `100` |
| `BS_MAX_COMPRESSION_RATIO` | Maximum compression ratio | `200` |
| `BS_ENABLE_SEMGREP` | Enable optional Semgrep integration | `False` |
| `BS_SEMGREP_TIMEOUT` | Semgrep timeout in seconds | `60` |
| `BS_ANALYZE_SYNC` | Analyze inside the API request | `False` |
| `BS_SCAN_TIMEOUT_SECONDS` | Per-scan timeout | `120` |
| `BS_HARD_FINDING_LIMIT` | Maximum stored findings per scan | `1000` |
| `BS_HEALTH_REQUIRE_BROKER` | Fail health check when Redis is unavailable | `False` |

`.env` is ignored by Git. Copy `.env.example` and change secrets before deployment.

## API overview

Base URL: `/api/v1/`

```bash
curl -X POST \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"analyst\",\"password\":\"change-me\"}" \
  http://localhost:8000/api/v1/auth/token/
```

| Endpoint group | Purpose |
| --- | --- |
| `/api/v1/packages/` | List and retrieve organization-scoped packages |
| `/api/v1/packages/upload/` | Upload a ZIP archive |
| `/api/v1/packages/<id>/analyze/` | Queue or synchronously run static analysis |
| `/api/v1/packages/<id>/status/` | Poll scan status, stage, and progress |
| `/api/v1/packages/<id>/compare/` | Compare analyses across versions |
| `/api/v1/analytics/` | Aggregated counts and risk analytics |
| `/api/v1/packages/<id>/findings.csv/` | Export findings as CSV |
| `/api/v1/profiles/` | Analysis profile configuration |
| `/api/v1/rule-packs/` | Versioned rule pack catalog |
| `/api/v1/findings/<kind>/<id>/review/` | Finding review workflow |
| `/api/v1/suppressions/` | Organization-scoped finding suppressions |
| `/api/v1/audit-logs/` | Organization audit trail |
| `/api/v1/schema/` | OpenAPI schema |
| `/api/v1/docs/` | Browsable API documentation |
| `/api/v1/health/` | Application health status |

Legacy `/api/` routes remain available for compatibility. See [docs/api.md](docs/api.md).

### RBAC matrix

| Role | Read | Upload | Analyze | Review findings | Download reports |
| --- | --- | --- | --- | --- | --- |
| owner | yes | yes | yes | yes | yes |
| admin | yes | yes | yes | yes | yes |
| analyst | yes | yes | yes | yes | yes |
| viewer | yes | no | no | no | yes |

All objects are scoped to the caller's organization. Anonymous requests are rejected.

## Dashboard workflow

```mermaid
flowchart LR
    A[Login] --> B[Upload ZIP]
    B --> C[Analyze]
    C --> D[Status Polling]
    D --> E[Findings + Evidence]
    E --> F[Review / Suppress]
    E --> G[Compare Versions]
    E --> H[Download PDF Report]
    F --> I[Audit Log]
    G --> I
    H --> I
```

| Page | Purpose |
| --- | --- |
| Dashboard home | Tenant-level summary and risk distribution |
| Upload | Upload a ZIP package with validation feedback |
| Packages | Browse packages and versions |
| Package detail | Scan lifecycle, findings, comparison, suppression controls |
| Findings | Review evidence and update review state |
| Profiles | Manage analysis profiles and analyzer toggles |
| Reports | Browse and download generated PDF reports |
| Audit | Inspect tenant audit history |

## Testing, lint, and coverage

Windows PowerShell:

```powershell
$env:BS_DB_ENGINE='django.db.backends.sqlite3'
python -m ruff check .
python manage.py check
python manage.py makemigrations --check --dry-run
coverage run manage.py test apps.analysis.tests -v 1
coverage report -m
```

macOS and Linux:

```bash
export BS_DB_ENGINE=django.db.backends.sqlite3
ruff check .
python manage.py check
python manage.py makemigrations --check --dry-run
coverage run manage.py test apps.analysis.tests -v 1
coverage report -m
```

Production settings check:

```powershell
$env:DJANGO_SECRET_KEY='local-check-only'
$env:DJANGO_ALLOWED_HOSTS='localhost,127.0.0.1'
$env:BS_DB_ENGINE='django.db.backends.sqlite3'
python manage.py check --deploy --settings=config.settings_prod
```

Expected quality baseline:

| Check | Expected result |
| --- | --- |
| Ruff | `All checks passed!` |
| Django checks | `System check identified no issues` |
| Migrations | `No changes detected` |
| Analysis tests | 49 tests passing |
| Coverage | 82% |

## Deployment

### Docker Compose deployment

```bash
cp .env.example .env
docker compose up --build -d
docker compose exec web python manage.py migrate
docker compose exec web python manage.py collectstatic --noinput
docker compose exec web python manage.py createsuperuser
```

Optional nginx profile:

```bash
docker compose --profile nginx up -d
```

### Production checklist

| Item | Requirement |
| --- | --- |
| Secret key | Set a unique `DJANGO_SECRET_KEY` |
| Hosts | Set `DJANGO_ALLOWED_HOSTS` correctly |
| Debug | Set `DJANGO_DEBUG=False` |
| TLS | Terminate TLS at nginx or a trusted load balancer |
| Cookies | Keep secure cookie and HSTS settings enabled in `config.settings_prod` |
| Database | Use PostgreSQL with backups and restricted credentials |
| Broker | Use Redis with authentication or private networking |
| Static files | Serve collected static assets through nginx or CDN |
| Media files | Use persistent, access-controlled storage for archives and reports |
| Health | Decide whether `BS_HEALTH_REQUIRE_BROKER` should be `True` |
| Limits | Tune upload, file, size, timeout, and finding-limit settings |
| Monitoring | Ship structured logs to your log platform |
| Updates | Rebuild images and apply migrations on each release |

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for the full production guide.

## Security operations

| Control | Implementation |
| --- | --- |
| Static-only execution | No install, import, eval, or execution of uploaded code |
| Archive validation | Path traversal, absolute path, file count, size, and ratio limits |
| Tenant isolation | Organization scope on analysis objects and API queries |
| RBAC | Owner, admin, analyst, and viewer roles |
| Suppression security | Global suppressions are read-only except for superusers |
| Scan idempotency | Package-level locking coalesces duplicate queued or analyzing requests |
| CSP | Django CSP middleware with narrowly configured script and style origins |
| Failure surfacing | Semgrep misconfiguration, timeout, and invalid output become scan failures |
| Auditability | Scan history, reviews, suppressions, and audit logs |
| Reporting safety | Findings are evidence-based and use cautious language |

## Documentation index

| Document | Link |
| --- | --- |
| API reference | [docs/api.md](docs/api.md) |
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Security policy | [docs/SECURITY.md](docs/SECURITY.md) |
| Deployment guide | [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) |
| Entity relationship notes | [docs/erd.md](docs/erd.md) |
| Contribution guide | [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) |
| Changelog | [CHANGELOG.md](CHANGELOG.md) |
| Code of conduct | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) |

## Sample packages

Generate harmless demo archives:

```bash
python scripts/create_samples.py
```

| Archive | Purpose |
| --- | --- |
| `sample_extensions/safe_extension.zip` | MV3, minimal popup, harmless script |
| `sample_extensions/high_risk_sample.zip` | Broad permissions and placeholder endpoints |
| `sample_extensions/path_traversal_sample.zip` | Invalid path traversal entry for validation testing |

## Roadmap

| Priority | Improvement |
| --- | --- |
| High | Replace inline script/style usage with strict CSP-compatible assets and Subresource Integrity for CDN assets |
| High | Add bounded validation for admin-supplied JavaScript rule regexes |
| Medium | Add stricter production defaults for Redis health and broker requirements |
| Medium | Publish container images through tagged release automation |
| Low | Expand analyzer rule catalog and add additional extension format checks |

## License

MIT License. Copyright (c) 2026 **N J Bala Manikantan**. See [LICENSE](LICENSE).
