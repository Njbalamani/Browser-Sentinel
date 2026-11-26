# Security policy

## Threat model

BrowserSentinel accepts untrusted ZIP archives from authenticated users. Assets include uploaded samples, extracted source, findings and reports, user accounts and tokens, tenant data, and infrastructure credentials.

Primary threats and mitigations:

| Threat | Mitigation |
| --- | --- |
| Malicious archive paths and decompression bombs | Strict ZIP validation before extraction; path traversal and absolute paths rejected; file count, uncompressed size, and ratio limits |
| Code execution via uploaded content | Static-only policy: no install, import, eval, or browser runtime; Python is parsed with `ast`; JavaScript is scanned as text; optional Semgrep subprocess is disabled by default and tightly time-limited |
| Cross-tenant data leakage | Organization-scoped querysets and role checks on UI, API v1, reports, CSV, and audit logs |
| Account takeover | Strong password validators, DRF token/session/basic auth, secure cookies in production, optional TLS redirect and HSTS |
| Secret exposure | Secrets supplied via environment, `.env` ignored by Git, no credentials in samples or docs |
| Denial of service | Upload size caps, scan timeout, Celery concurrency, request throttles, bounded temporary directories |
| Tampering with findings | Audit logs and immutable finding evidence; reviews are separate metadata records |
| Report leakage | Authenticated download views instead of public media listing; nginx media alias marked internal |

## Static-only policy

Uploaded archives are data, never programs. The engine reads files as bytes/text, parses manifests as JSON, scans JavaScript with pattern rules, parses Python with `ast`, and records findings. No endpoint discovered in a sample is contacted. Semgrep is the only optional subprocess; it is disabled by default, runs against the extracted tree with a bounded timeout, raises a scan failure instead of silently returning a clean result, and should be run in a sandboxed worker in production.

Sample archives must contain only harmless placeholders such as `https://example.invalid/collect` and never real credentials, tokens, or working payloads.

## ZIP protections

Validation rejects absolute paths, `..` traversal segments, unexpected entry types, and entries exceeding configured limits:

- `BS_MAX_UPLOAD_MB`: maximum uploaded archive size.
- `BS_MAX_FILES`: maximum number of archive entries.
- `BS_MAX_UNCOMPRESSED_MB`: maximum total extracted bytes.
- `BS_MAX_COMPRESSION_RATIO`: maximum per-entry compression ratio.
- `BS_SCAN_TIMEOUT_SECONDS`: maximum time spent on a scan.

Extraction occurs in a per-scan temporary directory and is removed after analysis. Uploaded ZIPs are stored with generated filenames under `MEDIA_ROOT/uploads/`.

## RBAC and tenancy

Roles are `owner`, `admin`, `analyst`, and `viewer`. Owners and admins can manage tenant configuration; analysts can upload, analyze, and review; viewers have read access to scoped results and reports. Every API and UI queryset is filtered by the caller's organization. Deny by default when a resource has no organization scope.

## Secret handling

- Generate a unique `DJANGO_SECRET_KEY` per environment; production settings fail without it.
- Set `DJANGO_ALLOWED_HOSTS` explicitly in production.
- Store secrets in `.env` locally and in the deployment platform's secret manager in production.
- Never commit `.env`, database dumps, tokens, or sample archives containing credentials.
- Rotate tokens and signing keys if exposure is suspected.
- Enable `DJANGO_SECURE_SSL_REDIRECT` only when TLS and `X-Forwarded-Proto` are correctly configured at the proxy.

## Vulnerability reporting

1. Do not open a public issue for a suspected vulnerability.
2. Use the repository's **Security** tab and choose **Report a vulnerability** to open a private advisory.
3. Include affected version/commit, reproduction steps, impact, and any suggested mitigation.
4. Maintainers will acknowledge, triage, and coordinate a fix and disclosure timeline.
5. Do not test against production systems or include real customer data in a report.

See [deployment](DEPLOYMENT.md) and [architecture](architecture.md).
