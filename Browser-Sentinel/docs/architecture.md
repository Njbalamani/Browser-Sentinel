# Architecture

BrowserSentinel separates ingestion, validation, static analysis, persistence, presentation, review, and operations. Uploaded archives are treated as untrusted data at every stage.

```mermaid
flowchart TD
    subgraph Clients
        Browser[Browser UI]
        APIClient[API v1 client]
        CLI[CI or scripted client]
    end

    subgraph Web["Web tier: Django and Gunicorn"]
        UI["UI pages: /, /upload/, /packages/, /findings/, /reports/, /audit/, /profiles/, /login/"]
        V1["DRF API v1: auth, health, analytics, CSV, profiles, rule packs, reviews, audit"]
        Legacy["Legacy DRF /api/ compatibility"]
        Auth["Session, Basic, Token auth and organization role checks"]
        Validator["ZIP validation service"]
        Reports["PDF report service"]
    end

    subgraph Async["Async tier"]
        Broker[(Redis broker)]
        Results[(Redis results)]
        Worker["Celery worker: celery -A config worker -l info -c 4"]
        Engine["Static analysis engine"]
    end

    subgraph Rules["Analysis configuration"]
        RulePack[(RulePack)]
        Profile[(AnalysisProfile)]
        Resolver["Profile and rule pack resolver"]
    end

    subgraph Analyzers["Static-only analyzers"]
        Manifest[Manifest analyzer]
        Permissions[Permission analyzer]
        JS[JavaScript scanner]
        PythonAST[Python AST scanner]
        Privacy[Privacy analyzer]
        Risk[RiskExplainer]
    end

    subgraph Data["Persistence"]
        DB[(PostgreSQL)]
        Media[(MEDIA_ROOT uploads and PDFs)]
        Audit[(AuditLog and ScanHistory)]
    end

    subgraph Delivery["Delivery"]
        Nginx["Optional nginx reverse proxy and static/media aliases"]
        CSV["CSV exports"]
        Dashboard["Dashboard summary API"]
    end

    subgraph Ops["Operations"]
        CI["GitHub Actions: Ruff, migrations, tests, coverage"]
        Release["Tagged release: Docker build and draft GitHub release"]
        Health["Health checks: /api/v1/health/"]
        Logs["Structured JSON logs"]
    end

    Browser --> UI
    APIClient --> V1
    CLI --> Legacy
    Browser --> Nginx
    APIClient --> Nginx
    Nginx --> UI
    Nginx --> V1

    UI --> Auth
    V1 --> Auth
    Legacy --> Auth
    Auth -->|viewer| Denied[403 Forbidden]
    Auth -->|owner, admin, analyst| Validator

    Validator -->|traversal, absolute path, size, ratio| Reject[400 Bad Request]
    Validator -->|accepted| Extract[ExtractedArchive in temporary directory]
    Extract --> Hash[SHA-256 and size on ExtensionPackage]
    Hash --> Store[(Uploaded ZIP)]
    Store --> Media

    Hash --> Sync{BS_ANALYZE_SYNC}
    Sync -->|true| Engine
    Sync -->|false| Broker
    Broker --> Worker
    Worker --> Engine
    Engine --> Results

    Profile --> Resolver
    RulePack --> Resolver
    Resolver --> Engine

    Engine --> Manifest
    Engine --> Permissions
    Engine --> JS
    Engine --> PythonAST
    Engine --> Privacy
    Manifest --> Risk
    Permissions --> Risk
    JS --> Risk
    PythonAST --> Risk
    Privacy --> Risk

    Manifest --> DB
    Permissions --> DB
    JS --> DB
    PythonAST --> DB
    Privacy --> DB
    Risk --> DB
    Hash --> DB
    Engine --> Audit
    Audit --> DB
    Engine --> Reports
    Reports --> Media

    DB --> Dashboard
    DB --> CSV
    DB --> V1
    Dashboard --> V1
    CSV --> V1
    Reports --> UI

    Health --> V1
    CI --> Web
    Release --> Web
    Web --> Logs
    Worker --> Logs
```

## Execution model

- **Web process**: Django + Gunicorn (`--workers 3 --timeout 120`) serves the UI, API v1, legacy API, and admin.
- **Worker process**: `celery -A config worker -l info -c 4` consumes analysis tasks from Redis; results are stored in a separate Redis database.
- **Database**: PostgreSQL stores organizations, users, packages, versions, findings, rule packs, profiles, reviews, assessments, history, reports, and audit logs. Tests use SQLite through `BS_DB_ENGINE`.
- **Object storage**: uploaded ZIPs live under `MEDIA_ROOT/uploads/`; generated PDFs live under `MEDIA_ROOT/reports/`.
- **Temporary storage**: extracted archives live in per-scan temporary directories and are removed after analysis.
- **Proxy layer**: optional nginx handles static aliases, request size limits, and security headers.
- **Settings**: `config.settings` for local work and `config.settings_prod` for deployment with required `DJANGO_SECRET_KEY` and `DJANGO_ALLOWED_HOSTS`.

## Multi-tenancy and access control

Organizations own users, packages, profiles, and audit logs. Every queryset is filtered by the caller's organization; role checks gate upload, analysis, and review operations. Owners and admins manage tenant configuration; analysts run scans and triage findings; viewers read results and reports.

## Rule packs and profiles

`RulePack` is a versioned JSON rule catalog with a unique `(name, version)` pair. `AnalysisProfile` is tenant-aware, selects an optional rule pack, enables or disables analyzers, caps findings, and may be marked default. The engine resolves the package profile, then the organization/default profile, and records the effective `rule_pack_version` on `ExtensionVersion`.

## Review and audit trail

`FindingReview` attaches a generic finding target to a reviewer with a status and note. Reviews are triage metadata and never rewrite raw evidence. Upload, analysis, report generation, and review actions are written to `AuditLog`; scan lifecycle events are written to `ScanHistory`.

## CI/CD and deployment

GitHub Actions run on push and pull request: dependency install, Ruff lint, SQLite migrations, coverage-instrumented tests, and coverage report. Tags matching `v*` run tests, build a Docker image, and create a draft GitHub release. Compose provides the production-style deployment topology; see [deployment](docs/DEPLOYMENT.md).

## Safety boundaries

1. Archive members are checked for `..` segments and absolute paths before extraction.
2. File count, uncompressed size, and compression ratio are bounded by `BS_*` settings.
3. JavaScript is parsed and pattern-matched as text; Python is parsed with `ast` only.
4. No import, network request, or browser runtime is used for uploaded content.
5. Optional Semgrep integration is disabled by default; when enabled it runs as a bounded static subprocess and scan failures are surfaced rather than treated as clean results.
6. Media access is mediated by authenticated Django views rather than public directory listing.

See [erd.md](erd.md) for the data model and [api.md](api.md) for the HTTP interface.
