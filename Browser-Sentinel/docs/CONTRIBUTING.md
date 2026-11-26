# Contributing

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install pre-commit
pre-commit install
cp .env.example .env
set BS_DB_ENGINE=django.db.backends.sqlite3
python manage.py migrate
python manage.py createsuperuser
python scripts/create_samples.py
```

On macOS and Linux, use `export` instead of `set`. For Windows cmd, use `set BS_DB_ENGINE=django.db.backends.sqlite3 && python manage.py migrate`.

## Branch naming

- `feature/short-description` for new functionality.
- `fix/short-description` for bug fixes.
- `docs/short-description` for documentation.
- `chore/short-description` for tooling and dependencies.
- `release/vX.Y.Z` for release preparation.

Keep branches short-lived and rebase or merge from the main branch before opening a pull request.

## Tests

```bash
BS_DB_ENGINE=django.db.backends.sqlite3 python manage.py test apps.analysis.tests -v 2
coverage run manage.py test apps.analysis.tests -v 2
coverage report -m
```

Add tests for new rules, validators, API behavior, and role checks. Tests must not execute uploaded code, write to the repository `media/` directory, or depend on external services.

## Lint and format

```bash
ruff check .
ruff check --fix .
ruff format .
pre-commit run --all-files
```

Ruff configuration lives in `pyproject.toml`: line length 100, Python 3.12 target, rules `E`, `F`, `I`, `B`, `C4`, and `DJ`, with migrations excluded.

## Commits

- Use imperative, present-tense subjects: `Add CSV export for findings`.
- Keep commits focused and under 72 characters in the subject line.
- Reference issue numbers in the body when relevant.
- Do not commit `.env`, secrets, generated reports, or sample archives with real payloads.

## Pull request checklist

- [ ] Tests pass with SQLite and no external services.
- [ ] `ruff check .` and `pre-commit run --all-files` pass.
- [ ] Migrations included and reversible where practical.
- [ ] API changes reflected in `docs/api.md` and the README.
- [ ] Data model changes reflected in `docs/erd.md` and `docs/architecture.md`.
- [ ] Security boundaries unchanged or explicitly reviewed.
- [ ] Sample archives remain harmless and inert.
- [ ] Changelog updated for user-visible changes.

See [code of conduct](../CODE_OF_CONDUCT.md) and [security policy](SECURITY.md).
