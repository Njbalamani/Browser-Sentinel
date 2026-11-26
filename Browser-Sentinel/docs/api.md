# API reference

API v1 is the preferred interface. Base URL: `/api/v1/`. The schema summary is at `/api/v1/schema/` and browsable docs at `/api/v1/docs/`; this reference is authoritative for request and response details.

## Authentication

| Method | Path | Purpose | Auth |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/token/` | Obtain a DRF token with `username` and `password` | public |
| `GET` | `/api/v1/health/` | Liveness/health probe for containers and load balancers | public or token, depending on deployment |
| `GET` | `/api/v1/schema/` | Schema summary | public |
| `GET` | `/api/v1/docs/` | Browsable API documentation | public |

Send the token on every authenticated request:

```bash
curl -H "Authorization: Token <token>" http://localhost:8000/api/v1/health/
```

Session and Basic authentication remain available for the browsable API and dashboard. Anonymous requests are rejected. All objects are scoped to the authenticated user's `Organization`.

## Roles

| Role | List/read | Upload | Analyze | Review findings | Download reports |
| --- | --- | --- | --- | --- | --- |
| owner | yes | yes | yes | yes | yes |
| admin | yes | yes | yes | yes | yes |
| analyst | yes | yes | yes | yes | yes |
| viewer | yes | no | no | no | yes |

`User.can_analyze` is `True` for owner, admin, and analyst.

## Endpoint catalogue

| Method | Path | Purpose | Typical response |
| --- | --- | --- | --- |
| `GET` | `/api/v1/packages/` | List packages visible to the caller | `200` paginated list |
| `GET` | `/api/v1/packages/<id>/` | Retrieve package detail | `200` / `404` |
| `POST` | `/api/v1/packages/upload/` | Multipart upload with field `file` | `201` / `400` / `403` |
| `POST` | `/api/v1/packages/<id>/analyze/` | Run or queue static analysis; duplicate requests are coalesced | `202` / `403` / `404` |
| `GET` | `/api/v1/packages/<id>/status/` | Poll status, stage, progress, and error | `200` / `404` |
| `GET` | `/api/v1/packages/<id>/compare/` | Compare two analyses of a package | `200` / `404` |
| `GET` | `/api/v1/packages/<id>/compare/?include_suppressed=true` | Include suppressed findings in the comparison | `200` / `404` |
| `GET` | `/api/v1/analytics/` | Counts and aggregate risk analytics | `200` |
| `GET` | `/api/v1/packages/<id>/findings.csv/` | CSV export of findings for one package | `200 text/csv` |
| `GET` | `/api/v1/packages/<id>/findings.csv/?include_suppressed=true` | Include suppressed rows with a `suppressed` flag | `200 text/csv` |
| `GET` | `/api/v1/profiles/` | List analysis profiles | `200` |
| `GET` | `/api/v1/profiles/<id>/` | Retrieve one analysis profile | `200` / `404` |
| `GET` | `/api/v1/rule-packs/` | List versioned rule packs | `200` |
| `GET` | `/api/v1/rule-packs/<id>/` | Retrieve a rule pack definition | `200` / `404` |
| `GET` | `/api/v1/findings/<kind>/<id>/review/` | Retrieve a finding review | `200` / `404` |
| `POST` | `/api/v1/findings/<kind>/<id>/review/` | Create/update a finding review | `200` / `201` / `400` / `403` |
| `GET` | `/api/v1/suppressions/` | List suppressions visible to the caller | `200` / `403` |
| `POST` | `/api/v1/suppressions/` | Suppress a finding and rescore its analysis | `200` / `201` / `400` / `403` |
| `PATCH` | `/api/v1/suppressions/<id>/` | Update reason/expiry and rescore | `200` / `403` / `404` |
| `DELETE` | `/api/v1/suppressions/<id>/` | Remove a suppression and rescore | `204` / `403` / `404` |
| `GET` | `/api/v1/audit-logs/` | Organization audit trail | `200` |

Validation errors return `400` with field-level detail. Uploads larger than `BS_MAX_UPLOAD_MB`, archives with more than `BS_MAX_FILES` entries, or archives exceeding `BS_MAX_UNCOMPRESSED_MB` / `BS_MAX_COMPRESSION_RATIO` are rejected. Traversal and absolute-path entries are always rejected.

## Token

```bash
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"analyst","password":"change-me"}' \
  http://localhost:8000/api/v1/auth/token/
```

Use the returned `token` value as `Authorization: Token <token>` in later requests.

## Upload

```bash
curl -X POST -H "Authorization: Token <token>" \
  -F "file=@sample_extensions/safe_extension.zip;type=application/zip" \
  http://localhost:8000/api/v1/packages/upload/
```

A successful response includes the package `id`, `sha256`, `size_bytes`, and `status`. The archive is stored under `MEDIA_ROOT/uploads/` with a generated filename; `original_name` preserves the client filename.

## Analyze

```bash
curl -X POST -H "Authorization: Token <token>" \
  http://localhost:8000/api/v1/packages/<package-id>/analyze/
```

Every accepted response is `202` and includes `history_id`, `status`, `deduplicated`, and `package`. With `BS_ANALYZE_SYNC=True`, it also includes `version_id` and `risk_level`. With Celery enabled, the response indicates `queued` and returns a `history_id`; poll `GET /api/v1/packages/<id>/status/` for `status=completed`, `latest_scan.progress`, `latest_scan.stage`, and any `error`. Requests arriving while a scan is queued or analyzing reuse the existing scan and return `deduplicated=true` without enqueueing another job. A broker failure marks the package and scan history as `failed` instead of leaving them permanently queued. Analysis is static only: no uploaded code is installed or executed.

## Analytics and CSV export

```bash
curl -H "Authorization: Token <token>" http://localhost:8000/api/v1/analytics/
```

```bash
curl -H "Authorization: Token <token>" -o findings.csv \
  http://localhost:8000/api/v1/packages/<package-id>/findings.csv/
```

CSV headers are `type,severity,rule_or_indicator,title,path,line,evidence,recommendation,review_status,suppressed`. Exports are scoped to the caller's organization and exclude suppressed findings unless `include_suppressed=true` is supplied.

## Profiles and rule packs

```bash
curl -H "Authorization: Token <token>" http://localhost:8000/api/v1/profiles/
```

```bash
curl -H "Authorization: Token <token>" http://localhost:8000/api/v1/rule-packs/
```

Profiles select a rule pack and toggle JavaScript, Python AST, Semgrep, privacy analysis, and `max_findings`. The resolved rule pack version is stored as `rule_pack_version` on each analyzed `ExtensionVersion`.

## Finding review and suppression

```bash
curl -X POST -H "Authorization: Token <token>" \
  -H "Content-Type: application/json" \
  -d '{"status":"false_positive","note":"Benign test fixture"}' \
  http://localhost:8000/api/v1/findings/static/<finding-id>/review/
```

Review statuses are `open`, `needs_review`, `accepted`, and `false_positive`; `kind` must be `permission`, `static`, or `privacy`. Suppressions are organization-scoped and keyed by a normalized finding fingerprint, so a false positive is excluded from dashboard counts, analytics, CSV exports, PDF reports, comparisons, and stored risk assessments until the suppression expires or is deleted. Creating, updating, or deleting a suppression rescores every matching analysis in scope. Owners and admins can create and manage organization suppressions; global suppressions are superuser-only and cannot be modified by tenant users:

```bash
curl -X POST -H "Authorization: Token <token>" \
  -H "Content-Type: application/json" \
  -d '{"kind":"static","object_id":"<finding-id>","reason":"Benign fixture","expires_at":"2027-01-01T00:00:00Z"}' \
  http://localhost:8000/api/v1/suppressions/
```

Add `?include_suppressed=true` to the CSV export to retain suppressed rows with a `suppressed` column.

## Version comparison

```bash
curl -H "Authorization: Token <token>" \
  http://localhost:8000/api/v1/packages/<package-id>/compare/
```

The response reports `new`, `resolved`, and `unchanged` finding fingerprints, `score_delta`, `level_delta`, and the rule pack versions for the previous and current analyses. Optional `previous` and `current` query parameters select specific version UUIDs; `include_suppressed=true` retains suppressed findings.

## Audit log

```bash
curl -H "Authorization: Token <token>" http://localhost:8000/api/v1/audit-logs/
```

Audit records include actor, action, target type/id, metadata, IP address, and timestamp, scoped to the organization.

## Download a report

```bash
curl -H "Authorization: Token <token>" -o report.pdf \
  http://localhost:8000/api/v1/reports/<report-id>/download/
```

The downloaded bytes begin with `%PDF`. Reports are generated after successful analysis and stored under `MEDIA_ROOT/reports/`.

## Legacy compatibility

The original `/api/` routes remain available for existing clients, including `/api/packages/`, `/api/packages/upload/`, `/api/packages/<id>/analyze/`, `/api/dashboard/summary/`, `/api/schema/`, and `/api/docs/`. They use the same organization scoping and role checks. New integrations should target `/api/v1/`; legacy routes are maintained for compatibility only.
