# oauth — build/test/run entry points. `make help` lists targets.

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

CARGO_BUILD_JOBS ?= 4
export CARGO_BUILD_JOBS

# Integration tests create a database per test on this server (admin connection);
# empty → a throwaway testcontainers Postgres 17 instead (CI).
TEST_DATABASE_URL ?= postgres://postgres@localhost:5432/postgres
export TEST_DATABASE_URL

# MySQL integration runs: the image and the sql_mode the application needs
# (8.4's default plus TIME_TRUNCATE_FRACTIONAL, see db::mysql).
MYSQL_TAG := 8.4
MYSQL_SQL_MODE := ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION,TIME_TRUNCATE_FRACTIONAL

IMAGE ?= ghcr.io/xmiksay/oauth:dev
NPM := npm --prefix web

# Ensure the Node major from .nvmrc: use the current `node` if it already
# matches (CI via setup-node), else switch with nvm; fail loudly otherwise.
NVM = want=$$(cat .nvmrc); have=$$(node --version 2>/dev/null | sed 's/^v\([0-9]*\).*/\1/'); \
	if [ "$$have" != "$$want" ]; then \
		export NVM_DIR="$${NVM_DIR:-$$HOME/.nvm}"; \
		[ -s "$$NVM_DIR/nvm.sh" ] || { echo "Node $$want required (found $${have:-none}) and nvm not found" >&2; exit 1; }; \
		. "$$NVM_DIR/nvm.sh" && nvm use >/dev/null || { echo "Node $$want not installed in nvm (run: nvm install)" >&2; exit 1; }; \
	fi;
# Load .env (if present) into the recipe's environment with shell semantics.
DOTENV = set -a; [ -f .env ] && . ./.env; set +a;

.PHONY: help build run dev-db web-dev lint lint-rust lint-web fmt test test-unit \
	test-integration test-integration-sqlite test-integration-mysql test-db-clean web-test web-build docker bootstrap apply telegram-webhook clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2}'

build: web-build ## Build the SPA and the release binary
	cargo build --release --locked

run: ## Run `oauth serve` locally (loads .env; needs `make dev-db`)
	$(DOTENV) cargo run -- serve

dev-db: ## Start the dev Postgres 17 and Mailpit (docker compose)
	docker compose up -d --wait postgres mailpit

web-dev: ## Run the Vite dev server (proxies API to the backend)
	$(NVM) $(NPM) run dev

lint: lint-rust lint-web ## rustfmt check, clippy -D warnings, eslint, vue-tsc

lint-rust: ## rustfmt check, clippy -D warnings
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

lint-web: ## eslint, vue-tsc
	$(NVM) $(NPM) run lint
	$(NVM) $(NPM) run typecheck

fmt: ## Format Rust sources
	cargo fmt --all

test: test-unit test-integration test-integration-sqlite test-integration-mysql web-test ## Run every test suite (integration on Postgres, SQLite and MySQL)

test-unit: ## Rust unit tests (lib + bin)
	cargo test --workspace --lib --bins

test-integration: ## Rust integration tests on Postgres (local server at TEST_DATABASE_URL; empty → testcontainers)
	TEST_BACKEND=postgres cargo test --workspace --test '*'

test-integration-sqlite: ## Rust integration tests on SQLite (one file per test under target/it-sqlite/)
	TEST_BACKEND=sqlite cargo test --workspace --test '*'

# A throwaway MySQL server (RAM-backed, removed afterwards) unless
# TEST_MYSQL_URL names one; either way a database per test. The flags are
# what the application requires (docs/deploy.md, "MySQL").
test-integration-mysql: ## Rust integration tests on MySQL 8.4 (server at TEST_MYSQL_URL; unset → a throwaway Docker container)
	@if [ -n "$(TEST_MYSQL_URL)" ]; then \
	  TEST_BACKEND=mysql TEST_MYSQL_URL="$(TEST_MYSQL_URL)" cargo test --workspace --test '*'; \
	else \
	  name=oauth-it-mysql-$$$$; \
	  docker run -d --rm --name $$name -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -p 127.0.0.1::3306 \
	    --tmpfs /var/lib/mysql mysql:$(MYSQL_TAG) --sql-mode=$(MYSQL_SQL_MODE) \
	    --max-connections=1000 --skip-log-bin >/dev/null || exit 1; \
	  trap 'docker stop $$name >/dev/null' EXIT; \
	  for i in $$(seq 120); do \
	    docker logs $$name 2>&1 | grep -q 'ready for connections.*port: 3306' && break; sleep 1; \
	  done; \
	  port=$$(docker port $$name 3306/tcp | head -n1 | sed 's/.*://'); \
	  TEST_BACKEND=mysql TEST_MYSQL_URL="mysql://root@127.0.0.1:$$port/mysql" \
	    cargo test --workspace --test '*'; \
	fi

web-test: ## Frontend unit tests (vitest)
	$(NVM) $(NPM) run test

web-build: ## Build the SPA into web/dist, then check the built index.html against the CSP
	$(NVM) $(NPM) run build
	$(NVM) $(NPM) run test -- csp.test.ts

docker: ## Build the container image ($(IMAGE)), stamped with the checkout's commit
	docker build --build-arg GIT_SHA="$$(git rev-parse HEAD 2>/dev/null)" -t $(IMAGE) .

# OUTPUT=json: no command echo, so stdout carries only the JSON object.
bootstrap: ## Tenant + Global Admin / provisioning app (idempotent): make bootstrap ADMIN_EMAIL=… [DISPLAY_NAME=name] [RESET=1] [TENANT=slug [TENANT_NAME=name] [TENANT_PLACEMENT=subdomain|apex_realm|custom|custom_realm [TENANT_HOST=host]]] [PROVISIONING_APP=id [PROVISIONING_ROLE=read] [ROTATE=1] [ADOPT=1]] [OUTPUT=json]
	@[ -n "$(ADMIN_EMAIL)$(PROVISIONING_APP)" ] || { echo "usage: make bootstrap ADMIN_EMAIL=you@example.com [DISPLAY_NAME=name] [RESET=1] [TENANT=slug [TENANT_NAME=name] [TENANT_PLACEMENT=subdomain|apex_realm|custom|custom_realm [TENANT_HOST=host]]] [PROVISIONING_APP=client-id [PROVISIONING_ROLE=read|read-write] [ROTATE=1] [ADOPT=1]] [OUTPUT=text|json]" >&2; exit 1; }
	$(if $(filter json,$(OUTPUT)),@)$(DOTENV) cargo run -- bootstrap $(if $(ADMIN_EMAIL),--admin-email "$(ADMIN_EMAIL)") $(if $(DISPLAY_NAME),--display-name "$(DISPLAY_NAME)") \
	  $(if $(RESET),--reset-password) $(if $(TENANT),--tenant "$(TENANT)") $(if $(TENANT_NAME),--tenant-name "$(TENANT_NAME)") $(if $(TENANT_PLACEMENT),--tenant-placement "$(TENANT_PLACEMENT)") $(if $(TENANT_HOST),--tenant-host "$(TENANT_HOST)") \
	  $(if $(PROVISIONING_APP),--provisioning-app "$(PROVISIONING_APP)") \
	  $(if $(PROVISIONING_ROLE),--provisioning-role "$(PROVISIONING_ROLE)") $(if $(ROTATE),--rotate-secret) $(if $(ADOPT),--adopt-app) \
	  $(if $(OUTPUT),--output "$(OUTPUT)")

apply: ## Apply a declarative tenant file (loads .env): make apply FILE=tenant.yaml [DRY_RUN=1]
	@[ -n "$(FILE)" ] || { echo "usage: make apply FILE=tenant.yaml [DRY_RUN=1]" >&2; exit 1; }
	$(DOTENV) cargo run -- apply -f "$(FILE)" $(if $(DRY_RUN),--dry-run)

telegram-webhook: ## Register {PUBLIC_URL}/telegram/webhook with the Telegram bot (loads .env; needs TELEGRAM_*)
	$(DOTENV) cargo run -- telegram set-webhook

test-db-clean: ## Drop oauth_it_* databases and roles left on TEST_DATABASE_URL by killed runs (not while tests run)
	@[ -n "$$TEST_DATABASE_URL" ] || { echo "TEST_DATABASE_URL is empty" >&2; exit 1; }
	set -o pipefail; psql "$$TEST_DATABASE_URL" -v ON_ERROR_STOP=1 -qAt \
	  -c "SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE);', datname) FROM pg_database WHERE datname LIKE 'oauth\\_it\\_%'" \
	  -c "SELECT format('DROP ROLE IF EXISTS %I;', rolname) FROM pg_roles WHERE rolname LIKE 'oauth\\_it\\_%'" \
	  | psql "$$TEST_DATABASE_URL" -v ON_ERROR_STOP=1 -q

clean: ## Remove build artifacts
	cargo clean
	rm -rf web/dist
