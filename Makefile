.DEFAULT_GOAL := help
TOOL := go tool -modfile=tools/go.mod

.PHONY: lab lab-practice lab-reveal cloud-up cloud-down cloud-smoke console console-build console-test console-e2e cloud-check partner-demo sdk-typescript sdk-python quickstart stack attack access bench-limits up db-check check-threats acceptance fuzz bench run down smoke help setup build fmt lint test vuln secrets

help: ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/' | expand -t 14

setup: ## Download pinned dependencies and tools
	go mod download
	go mod download -modfile=tools/go.mod

build: ## Build all programs into bin/
	go build -o bin/ ./cmd/...

run: ## Start the gateway with public routes only (Ctrl-C stops both)
	./scripts/local.sh run

up: ## Start local Postgres, Redis, and Dex (needs Docker)
	docker compose up -d --wait
	docker compose exec -T postgres psql -qU postgres -v ON_ERROR_STOP=1 <deploy/local/initdb.sql

down: ## Stop local programs and containers; stored data is kept
	./scripts/local.sh down
	docker compose down

db-check: ## Show the database versions and roles
	docker compose exec -T postgres psql -U postgres -d gateway -Atc "select version()"
	docker compose exec -T postgres psql -U postgres -Atc "select rolname, 'superuser=' || rolsuper, 'bypassrls=' || rolbypassrls from pg_roles where rolname like 'gateway%'"
	docker compose exec -T redis redis-cli info server | grep redis_version

access: ## Start the gateway with sign-in and limits (needs make up)
	./scripts/local.sh access

console-build: ## Build the console pages (needs Node 22 or newer)
	cd console && npm ci --no-audit --no-fund && npm run --silent build

console-test: ## Test the console pages against a mock server
	cd console && npm ci --no-audit --no-fund && npx playwright install chromium && npm test

console: ## Start everything with the admin console (needs make up and make console-build)
	./scripts/local.sh console

console-e2e: ## Use the real console in a browser (needs make up and make console-build)
	./scripts/local.sh console-e2e

TERRAFORM ?= $(if $(wildcard bin/tools/terraform),$(CURDIR)/bin/tools/terraform,terraform)
cloud-check: ## Check the Terraform files offline; needs no account
	"$(TERRAFORM)" fmt -check -recursive deploy/cloud
	for d in bootstrap environment; do (cd deploy/cloud/$$d && "$(TERRAFORM)" init -backend=false -input=false >/dev/null && "$(TERRAFORM)" validate && "$(TERRAFORM)" test) || exit 1; done
	echo '{"resource_changes":[{"type":"google_compute_instance","change":{"actions":["create"]}}]}' | ./deploy/cloud/check-plan.sh
	! echo '{"resource_changes":[{"type":"google_compute_instance","change":{"actions":["delete","create"]}}]}' | ./deploy/cloud/check-plan.sh 2>/dev/null
	./deploy/cloud/scripts_test.sh

cloud-up: ## Create the cloud demo (PROJECT=your-project-id; read docs/CLOUD.md first)
	PROJECT_ID="$(PROJECT)" ./deploy/cloud/up.sh

cloud-smoke: ## Check the running cloud demo (PROJECT=your-project-id)
	PROJECT_ID="$(PROJECT)" ./deploy/cloud/smoke.sh

cloud-down: ## Destroy the cloud demo and list what is left (PROJECT=your-project-id)
	PROJECT_ID="$(PROJECT)" ./deploy/cloud/down.sh

lab: ## Networking lab: captures and five faults (needs Docker)
	./lab/lab.sh run

lab-practice: ## Break one of five things at random, for you to find
	./lab/lab.sh practice

lab-reveal: ## Say what lab-practice broke, and remove the lab
	./lab/lab.sh reveal

attack: ## Attack the running local stack from outside (needs make up)
	ATTACK_FLAGS=-v ./scripts/local.sh attack

smoke: ## Start everything, check main behaviours, stop (needs make up)
	./scripts/local.sh smoke

fmt: ## Format the code
	$(TOOL) golangci-lint fmt

lint: ## Check formatting and run static analysis
	$(TOOL) golangci-lint fmt --diff
	$(TOOL) golangci-lint run
	$(TOOL) sqlc diff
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

quickstart: ## Run the code in docs/QUICKSTART.md (needs make up)
	./scripts/local.sh quickstart

partner-demo: ## Run the sample partner app (needs make up and make sdk-typescript)
	./scripts/local.sh partner-demo

sdk-typescript: ## Build and test the TypeScript SDK (needs Node 22 or newer)
	cd sdk/typescript && npm ci --no-audit --no-fund && npm test

sdk-python: ## Test and check the Python SDK (needs uv)
	$(MAKE) -C sdk/python check

stack: sdk-typescript ## Run the smoke checks, both guides, then the attack tests
	./scripts/local.sh smoke
	./scripts/local.sh quickstart
	./scripts/local.sh partner-demo
	./scripts/local.sh attack

acceptance: up ## Run every check except the benchmarks
	$(MAKE) -j lint test vuln secrets stack sdk-typescript sdk-python TESTFLAGS=-count=1
	$(MAKE) cloud-check console-test # the browser tests need the machine to themselves
	$(MAKE) console-e2e
	$(MAKE) lab
	$(MAKE) fuzz
