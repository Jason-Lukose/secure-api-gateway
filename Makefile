.DEFAULT_GOAL := help
TOOL := go tool -modfile=tools/go.mod

.PHONY: stack attack access bench-limits up db-check check-threats acceptance fuzz bench run down smoke help setup build fmt lint test vuln secrets

help: ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/' | expand -t 14

setup: ## Download pinned dependencies and tools
	go mod download
	go mod download -modfile=tools/go.mod

build: ## Build all programs into bin/
	go build -o bin/ ./cmd/...

run: ## Start the gateway with public routes only (Ctrl-C stops both)
	./scripts/local.sh run

up: ## Start local Postgres and Redis (needs Docker)
	docker compose up -d --wait

down: ## Stop local programs and containers; stored data is kept
	-pkill -f '^bin/(gateway|samplebackend|sampleissuer)'
	docker compose down

db-check: ## Show the database versions and roles
	docker compose exec -T postgres psql -U postgres -d gateway -Atc "select version()"
	docker compose exec -T postgres psql -U postgres -Atc "select rolname, 'superuser=' || rolsuper, 'bypassrls=' || rolbypassrls from pg_roles where rolname like 'gateway%'"
	docker compose exec -T redis redis-cli info server | grep redis_version

access: ## Start the gateway with sign-in and limits (needs make up)
	./scripts/local.sh access

attack: ## Attack the running local stack from outside (needs make up)
	ATTACK_FLAGS=-v ./scripts/local.sh attack

smoke: ## Start everything, check main behaviours, stop (needs make up)
	./scripts/local.sh smoke

fmt: ## Format the code
	$(TOOL) golangci-lint fmt

lint: ## Check formatting and run static analysis
	$(TOOL) golangci-lint fmt --diff
	$(TOOL) golangci-lint run
	./scripts/check-threats.sh

check-threats: ## Check that the threat model's test links are true
	./scripts/check-threats.sh

test: ## Run all tests with the race detector
	go test -race $(TESTFLAGS) ./...

vuln: ## Check dependencies for known vulnerabilities
	$(TOOL) govulncheck ./...

secrets: ## Scan files and history for secrets
	gitleaks dir . --redact
	gitleaks git . --redact

bench-limits: ## Measure limit accuracy across three instances (needs make up)
	./bench/limits.sh

bench: ## Measure added latency (needs k6 and make up; RATE, DURATION, RUNS can be set)
	./bench/run.sh

fuzz: ## Fuzz the router for 30 seconds
	go test -run '^$$' -fuzz=FuzzMatch -fuzztime=30s ./internal/router

stack: ## Run the smoke checks, then the attack tests
	./scripts/local.sh smoke
	./scripts/local.sh attack

acceptance: up ## Run every check except the benchmarks
	$(MAKE) -j lint test vuln secrets stack TESTFLAGS=-count=1
	$(MAKE) fuzz
