PYTHON ?= python3
VENV ?= .venv
PIP := $(VENV)/bin/pip
PY := $(VENV)/bin/python
CORRELIS_WORKER_SCENE_VERSION ?= 1
PYTHONPATH := packages/correlis-schema/src:packages/correlis-ontology/src:packages/correlis-store/src:services/api/src
ENV_FILE := .env

ifneq ($(wildcard $(ENV_FILE)),)
include $(ENV_FILE)
export $(shell sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' $(ENV_FILE))
endif

CORRELIS_HOST ?= 0.0.0.0
CORRELIS_PORT ?= 8080
CORRELIS_BASE_URL ?= http://localhost:$(CORRELIS_PORT)

.PHONY: install try local-setup local-db doctor test test-unit test-postgres test-all run smoke lint clean bundle db-up db-down migrate worker demo image app-up app-down web-install web-test web-build web-dev

install:
	$(PYTHON) -m venv $(VENV)
	$(PIP) install --quiet -e packages/correlis-schema -e packages/correlis-ontology -e packages/correlis-store -e 'services/api[dev]'

local-setup: install
	PYTHONPATH=$(PYTHONPATH) $(PY) scripts/bootstrap_local.py

# Docker targets ask scripts/check_tools.sh for the Compose command ("docker compose", or the
# older standalone "docker-compose"); it explains how to fix a missing or stopped Docker.
local-db:
	@compose="$$(sh scripts/check_tools.sh docker)" && \
	  CORRELIS_SUDO_WARNED=1 sh scripts/check_tools.sh dbport "$$compose" && \
	  $$compose up -d postgres && \
	  $$compose exec -T postgres sh -c 'until pg_isready -U correlis -d correlis >/dev/null 2>&1; do sleep 1; done' && \
	  ($$compose exec -T postgres createdb -U correlis correlis_test >/dev/null 2>&1 || true)
	$(MAKE) migrate


doctor:
	@$(PYTHON) -c 'import sys; print(sys.version); assert sys.version_info >= (3, 11), "Correlis requires Python 3.11+"'
	@sh scripts/check_tools.sh all >/dev/null
	@docker --version
	@test -f .env || (echo '.env is missing; run make local-setup' && exit 1)
	@test -x $(PY) || (echo '.venv is missing; run make local-setup' && exit 1)
	@echo 'Local development prerequisites look available.'


test: test-unit


test-unit:
	PYTHONPATH=$(PYTHONPATH) $(PY) -m pytest -q -m "not postgres"


test-postgres:
	@if [ -z "$$CORRELIS_TEST_DATABASE_URL" ]; then echo "CORRELIS_TEST_DATABASE_URL is required for PostgreSQL integration tests"; exit 1; fi
	CORRELIS_DATABASE_URL=$$CORRELIS_TEST_DATABASE_URL PYTHONPATH=$(PYTHONPATH) $(PY) -m pytest -q -m postgres


test-all: test test-postgres


run:
	PYTHONPATH=$(PYTHONPATH) $(PY) -m uvicorn correlis_api.app:app --host $(CORRELIS_HOST) --port $(CORRELIS_PORT) --reload


# One command to try Correlis in a browser on this computer (see docs/GUIDE.md).
# Tools are checked first, so a missing Docker or Node.js is explained before anything installs.
try:
	@sh scripts/check_tools.sh docker >/dev/null
	@test -f web/dist/index.html || CORRELIS_SUDO_WARNED=1 sh scripts/check_tools.sh node >/dev/null
	@CORRELIS_SUDO_WARNED=1 $(MAKE) --no-print-directory local-setup local-db
	@test -f web/dist/index.html || ($(MAKE) web-install && $(MAKE) web-build)
	PYTHONPATH=$(PYTHONPATH) $(PY) scripts/try_local.py

demo:
	CORRELIS_BASE_URL=$(CORRELIS_BASE_URL) PYTHONPATH=$(PYTHONPATH) $(PY) scripts/demo.py

smoke:
	CORRELIS_BASE_URL=$(CORRELIS_BASE_URL) PYTHONPATH=$(PYTHONPATH) $(PY) scripts/local_smoke.py


lint:
	PYTHONPATH=$(PYTHONPATH) $(PY) -m ruff check packages services tests scripts


clean:
	rm -rf $(VENV) .pytest_cache .ruff_cache .coverage htmlcov


bundle:
	git bundle create correlis.bundle --all



web-install:
	cd web && npm ci --no-audit --no-fund

web-test:
	cd web && npm run typecheck && npm test

web-build:
	cd web && npm run build

web-dev:
	cd web && npm run dev

image:
	docker build -t correlis:local .

app-up: image
	@compose="$$(sh scripts/check_tools.sh docker)" && $$compose --profile app up -d --no-build

app-down:
	@compose="$$(sh scripts/check_tools.sh docker)" && $$compose --profile app down

db-up:
	@compose="$$(sh scripts/check_tools.sh docker)" && $$compose up -d postgres


db-down:
	@compose="$$(sh scripts/check_tools.sh docker)" && $$compose down


worker:
	@if [ -z "$$CORRELIS_DATABASE_URL" ]; then echo "CORRELIS_DATABASE_URL is required"; exit 1; fi
	PYTHONPATH=$(PYTHONPATH) $(PY) -m correlis_api.admin worker run --attack-scene-version $(CORRELIS_WORKER_SCENE_VERSION)

migrate:
	@if [ -z "$$CORRELIS_DATABASE_URL" ]; then echo "CORRELIS_DATABASE_URL is required"; exit 1; fi
	PYTHONPATH=$(PYTHONPATH) $(PY) -m alembic upgrade head
