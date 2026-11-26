# Deployment

## Docker Compose production stack

```bash
cp .env.example .env
docker compose up --build -d
docker compose ps
docker compose logs -f web celery
```

The Compose stack starts PostgreSQL 16, Redis 7, the Django web image, and a Celery worker. Web and worker use `config.settings_prod`. Both wait for database and Redis health checks; the worker waits for a healthy web service. Named volumes persist `pgdata`, `redisdata`, `media`, and `staticfiles`.

Enable the optional reverse proxy:

```bash
docker compose --profile nginx up -d
```

nginx listens on port 80, forwards to `web:8000`, serves `/static/` from the shared volume, marks `/media/` internal, caps request bodies at 30M, and adds security headers.

Stop without deleting volumes:

```bash
docker compose down
```

Remove volumes only when intentionally destroying data:

```bash
docker compose down -v
```

## Required environment variables

| Variable | Requirement |
| --- | --- |
| `DJANGO_SECRET_KEY` | Required; unique per environment, at least 50 random characters |
| `DJANGO_ALLOWED_HOSTS` | Required; comma-separated public hostnames |
| `DJANGO_SETTINGS_MODULE` | `config.settings_prod` for deployed stacks |
| `DJANGO_DEBUG` | `False` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Full origins such as `https://extensions.example.com` |
| `DJANGO_SECURE_SSL_REDIRECT` | `True` only when the proxy sets `X-Forwarded-Proto: https` |
| `DJANGO_LOG_LEVEL` | `INFO` or `WARNING` |
| `BS_DB_*` | PostgreSQL host, port, name, user, and password |
| `CELERY_BROKER_URL` | Redis broker URL |
| `CELERY_RESULT_BACKEND` | Redis results URL |
| `BS_MAX_*`, `BS_SCAN_TIMEOUT_SECONDS` | Upload and scan resource limits |

Never commit `.env`. Use the platform secret manager or a restricted file with mode `600` on the host.

## TLS

Terminate TLS at a cloud load balancer, an ingress controller, or by extending the bundled nginx configuration with a TLS server block; the shipped `nginx/default.conf` listens on port 80 only. Forward `Host` and `X-Forwarded-Proto` headers, keep `SECURE_PROXY_SSL_HEADER` consistent (`config.settings_prod` uses `HTTP_X_FORWARDED_PROTO`), and set `DJANGO_SECURE_SSL_REDIRECT=True` only after the header is verified. HSTS is configured with subdomains and preload by production settings; confirm the policy before preloading a public domain.

## PostgreSQL backups

Create a nightly logical backup with retention and off-host storage:

```bash
docker compose exec -T db pg_dump -U browsersentinel browsersentinel > backup.sql
```

Restore into a fresh database:

```bash
docker compose exec -T db psql -U browsersentinel -d browsersentinel < backup.sql
```

Test restores on a schedule. Keep backups encrypted and access-limited, and never store them under `media/`.

## Redis and Celery scaling

Redis stores broker queues and task results in separate logical databases. Monitor memory, eviction policy, and connection counts. Scale workers by adding services or replicas that share the same image, environment, and media volume:

```bash
docker compose up -d --scale celery=3
```

Tune `celery -A config worker -l info -c 4` concurrency to CPU and memory. Use dedicated queues if large scans must not block interactive analysis. `BS_ANALYZE_SYNC` must remain `False` in deployed stacks.

## Health checks and logs

- Web health check: `GET /api/v1/health/` via Python `urllib` inside the container.
- Database health check: `pg_isready`.
- Redis health check: `redis-cli ping`.
- Compose restarts containers with `unless-stopped`.
- Production settings emit structured JSON logs to stdout; collect them with Docker logging drivers, Loki, ELK, or the platform log agent.
- Alert on repeated health failures, worker crashes, queue depth growth, disk usage, and 5xx rates.

## Upgrades

```bash
docker compose pull
docker compose up --build -d
docker compose exec web python manage.py migrate --noinput
docker compose exec web python manage.py collectstatic --noinput
```

Before upgrading, take a database and media backup, review the [changelog](../CHANGELOG.md), and run tests in CI. Rolling upgrades should keep workers compatible with the web image. After upgrade, verify health, login, upload, analysis, CSV export, and report download.

See [security](SECURITY.md) and [architecture](architecture.md).
