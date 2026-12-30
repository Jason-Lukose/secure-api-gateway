.DEFAULT_GOAL := help
TOOL := go tool -modfile=tools/go.mod

.PHONY: check-threats acceptance fuzz bench run down smoke help setup build fmt lint test vuln secrets

help: ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/' | expand -t 14

setup: ## Download pinned dependencies and tools
	go mod download
	go mod download -modfile=tools/go.mod

build: ## Build both programs into bin/
	go build -o bin/ ./cmd/...

run: ## Start the gateway and sample backend (Ctrl-C stops both)
	./scripts/local.sh run

down: ## Stop leftover local processes started from bin/
	-pkill -f '^bin/(gateway|samplebackend)'

smoke: ## Start everything, check main behaviours, stop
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

bench: ## Measure added latency (needs k6; RATE, DURATION, RUNS can be set)
	./bench/run.sh

fuzz: ## Fuzz the router for 30 seconds
	go test -run '^$$' -fuzz=FuzzMatch -fuzztime=30s ./internal/router

acceptance: ## Run every Milestone 1 check except the benchmark
	$(MAKE) -j lint test vuln secrets smoke TESTFLAGS=-count=1
	$(MAKE) fuzz
