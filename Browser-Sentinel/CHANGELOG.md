# Changelog

All notable changes to BrowserSentinel are documented here.

## [4.0.0] - 2026-11-26

### Added

- Idempotent analysis requests coalesce duplicate queued/analyzing scans and return `deduplicated` state.
- Suppression rescoring now covers every matching analysis in scope, with global suppressions restricted to superusers for writes.
- Comparison and stored risk assessments honor suppressions, with `include_suppressed` available for CSV and comparison APIs.
- Hard finding cap via `BS_HARD_FINDING_LIMIT`, Semgrep failure surfacing, and CSP allowance for the dashboard chart CDN.
- Dashboard summary API now exposes `risk_distribution`, and analysis responses include `risk_level`.

### Changed

- Static finding serialization now has a contract test confirming `file_path` remains archive-relative rather than an absolute server path.
- Legacy upload and analyze routes now use the configured DRF throttles.
- API and security documentation now match implemented routes, headers, CSV fields, and optional Semgrep behavior.

## [3.0.0] - 2026-11-26

### Added

- First-class scan lifecycle with `task_id`, `stage`, `progress`, `error`, bounded timeout enforcement, explicit broker-failure handling, and `/api/v1/packages/<id>/status/`.
- Organization-scoped `FindingSuppression` records with fingerprints, reasons, expiry, audit entries, automatic rescoring, and consistent filtering in dashboards, analytics, CSV, PDF, and risk scoring.
- Package version comparison with new/resolved findings, score deltas, risk transitions, and rule pack versions.
- Dashboard scan polling, suppression badges/controls, comparison panel, CSP middleware, broker health reporting, and v1 report URL namespace handling.

### Changed

- Health checks now report broker status without degrading local deployments unless `BS_HEALTH_REQUIRE_BROKER=True`.
- Dashboard organization scoping fails closed for models without a known scope path.
- API documentation now matches the implemented v1 endpoint catalogue.

## [2.0.0] - 2026-11-26

### Added

- API v1 at `/api/v1/` with token auth at `/api/v1/auth/token/` and health at `/api/v1/health/`.
- Analytics endpoints, CSV exports for findings, and schema/docs routes under API v1.
- `RulePack`, `AnalysisProfile`, and `FindingReview` data models with seeded default rule pack and profile.
- Profile-aware analysis engine with `rule_pack_version` recorded on each analyzed version.
- Finding review workflow with `open`, `needs_review`, `accepted`, and `false_positive` statuses.
- Organization-scoped audit log and finding review endpoints.
- Production settings module `config.settings_prod` with secure cookies, optional SSL redirect, HSTS, and structured JSON logging.
- Multi-stage Docker image running as `bsuser`, Compose stack with PostgreSQL 16, Redis 7, web, Celery worker, and optional nginx.
- GitHub Actions for CI and tagged draft releases, pre-commit configuration, Ruff and coverage configuration, and Makefile targets.
- Security, contributing, and deployment documentation.

### Changed

- Legacy `/api/` routes retained for compatibility while new integrations target API v1.
- Documentation expanded with v1 examples, architecture, ERD, RBAC, and operational guidance.

## [1.0.0] - 2025-11-01

### Added

- Initial Django 6.1 and DRF application for static analysis of browser extension ZIP archives.
- Strict archive validation with traversal, absolute-path, file-count, size, and compression-ratio protections.
- MV2/MV3 manifest analysis, permission explanations, JavaScript and Python static scanning, and privacy indicators.
- Deterministic risk scoring, recommendations, and PDF report generation.
- Organization-scoped dashboard UI, authentication, RBAC roles, scan history, and audit logs.
- Celery/Redis background analysis with optional synchronous mode for local development and tests.
- Sample extension archives and test suite using temporary media directories.
