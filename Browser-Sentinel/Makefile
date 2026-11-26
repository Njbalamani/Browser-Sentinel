PYTHON ?= python
DOCKER_COMPOSE ?= docker compose
TEST_APP := apps.analysis.tests

.PHONY: help install migrate run test coverage lint format collectstatic docker-up docker-down sample-data superuser

help:
	@echo "Available targets:"
	@echo "  install       Install Python dependencies"
	@echo "  migrate       Apply database migrations"
	@echo "  run           Start the development server"
	@echo "  test          Run analysis tests with SQLite"
	@echo "  coverage      Run tests under coverage and print a report"
	@echo "  lint          Check code with Ruff"
	@echo "  format        Format code and apply safe Ruff fixes"
	@echo "  collectstatic Collect static files into STATIC_ROOT"
	@echo "  docker-up     Build and start the Compose stack"
	@echo "  docker-down   Stop the Compose stack"
	@echo "  sample-data   Generate harmless sample extension archives"
	@echo "  superuser     Create a Django superuser"

install:
	$(PYTHON) -m pip install -r requirements.txt

migrate:
	$(PYTHON) manage.py migrate

run:
	$(PYTHON) manage.py runserver

test:
	BS_DB_ENGINE=django.db.backends.sqlite3 $(PYTHON) manage.py test $(TEST_APP) -v 2

coverage:
	BS_DB_ENGINE=django.db.backends.sqlite3 coverage run manage.py test $(TEST_APP) -v 2
	coverage report -m

lint:
	ruff check .

format:
	ruff check --fix .
	ruff format .

collectstatic:
	$(PYTHON) manage.py collectstatic --noinput

docker-up:
	$(DOCKER_COMPOSE) up --build -d

docker-down:
	$(DOCKER_COMPOSE) down

sample-data:
	$(PYTHON) scripts/create_samples.py

superuser:
	$(PYTHON) manage.py createsuperuser
