# Browser Sentinel

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![Django](https://img.shields.io/badge/Django-6.1-green?logo=django)
![DRF](https://img.shields.io/badge/DRF-3.18-red?logo=django)
![CI](https://img.shields.io/badge/CI-active-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)

**Browser Sentinel** is a professional static analysis platform for browser extension security reviews. It accepts untrusted ZIP packages, validates and unpacks them safely, inspects manifests, permissions, JavaScript, Python helpers, privacy signals, and produces findings, risk scores, comparisons, suppressions, reviews, and PDF reports.

The production-ready application lives in [`Browser-Sentinel/`](Browser-Sentinel/README.md).

## Repository map

```text
Browser-Sentinel/                         # GitHub repository root
├── Browser-Sentinel/                     # Main deployable Django project
│   ├── apps/
│   │   ├── analysis/                     # Models, services, API, tests, migrations
│   │   └── dashboard/                    # Templates, views, static UI assets
│   ├── config/                           # Django settings, URLs, Celery, ASGI/WSGI
│   ├── docs/                             # API, architecture, deployment, security, ERD
│   ├── sample_extensions/                # Harmless test archives
│   ├── scripts/                          # Utility scripts
│   ├── .github/workflows/                # CI and release automation
│   ├── docker-compose.yml                # Local production-style stack
│   ├── Dockerfile                        # Application image
│   ├── Makefile                          # Developer task shortcuts
│   ├── manage.py                         # Django entrypoint
│   ├── pyproject.toml                    # Ruff and coverage configuration
│   ├── requirements.txt                  # Python dependencies
│   └── README.md                         # Full project documentation
├── LICENSE                               # MIT license and attribution
└── README.md                             # Repository landing page
```

## System overview

```mermaid
flowchart LR
    A[Analyst / API Client] --> B[Django Web + DRF API]
    B --> C[Upload Validation]
    C --> D[Safe Static Analysis Engine]
    D --> E[Findings + Risk Scoring]
    E --> F[PostgreSQL / SQLite]
    D --> G[Celery Worker]
    G --> H[Redis Broker]
    E --> I[Dashboard + PDF Reports]
    F --> I
```

## Start here

```bash
git clone https://github.com/Njbalamani/Browser-Sentinel.git
cd Browser-Sentinel/Browser-Sentinel
cp .env.example .env
docker compose up --build -d
```

Open:

- Dashboard: `http://localhost:8000/`
- API schema: `http://localhost:8000/api/v1/schema/`
- API docs: `http://localhost:8000/api/v1/docs/`
- Health: `http://localhost:8000/api/v1/health/`

## Documentation

| Document | Purpose |
| --- | --- |
| [Project README](Browser-Sentinel/README.md) | Full installation, architecture, API, testing, and deployment guide |
| [API reference](Browser-Sentinel/docs/api.md) | Endpoints, request bodies, and response contracts |
| [Architecture](Browser-Sentinel/docs/architecture.md) | System design and safety boundaries |
| [Security](Browser-Sentinel/docs/SECURITY.md) | Static-only threat model and operational security notes |
| [Deployment](Browser-Sentinel/docs/DEPLOYMENT.md) | Production deployment guidance |
| [ERD](Browser-Sentinel/docs/erd.md) | Data model relationships |
| [Contributing](Browser-Sentinel/docs/CONTRIBUTING.md) | Development workflow and quality gates |

## Quality gates

| Check | Command |
| --- | --- |
| Lint | `ruff check .` |
| Django checks | `python manage.py check` |
| Production checks | `python manage.py check --deploy --settings=config.settings_prod` |
| Migrations | `python manage.py makemigrations --check --dry-run` |
| Tests and coverage | `coverage run manage.py test apps.analysis.tests -v 2 && coverage report -m` |

All commands above are run from `Browser-Sentinel/Browser-Sentinel`.

## Safety statement

Browser Sentinel is **static-only**. It never installs, loads, imports, evaluates, or executes uploaded extension code, and it makes no live network requests to endpoints discovered in a sample.

## License

MIT License. Copyright (c) 2026 **N J Bala Manikantan**. See [LICENSE](LICENSE).
