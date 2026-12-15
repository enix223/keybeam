# Keybeam Makefile — convenience targets around Cargo.
# Run `make` or `make help` to list targets.

CARGO ?= cargo
RUSTUP ?= rustup
CLIENT ?= keybeam-client
SERVER ?= keybeam-server
PROTOCOL ?= keybeam-protocol
LINUX_TARGET ?= x86_64-unknown-linux-gnu
ARGS ?=

.DEFAULT_GOAL := help

.PHONY: help all check build build-client build-server release release-client release-server \
        test test-protocol test-client test-server fmt fmt-check clippy lint check-linux \
        install-linux-target clean run-client run-server doc ci

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-22s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

all: check build ## Type-check and build debug binaries for the host

check: ## Type-check the whole workspace (debug, all targets)
	$(CARGO) check --workspace --all-targets

build: ## Build debug binaries for the host
	$(CARGO) build --workspace

build-client: ## Build the debug client binary (macOS capture backend)
	$(CARGO) build -p $(CLIENT)

build-server: ## Build the debug server binary (Linux uinput + tray backends)
	$(CARGO) build -p $(SERVER)

release: release-client release-server ## Build release client and server binaries

release-client: ## Build target/release/keybeam-client
	$(CARGO) build --release -p $(CLIENT)

release-server: ## Build target/release/keybeam-server (run this on Ubuntu/Linux)
	$(CARGO) build --release -p $(SERVER)

test: ## Run all workspace tests
	$(CARGO) test --workspace

test-protocol: ## Run protocol tests only
	$(CARGO) test -p $(PROTOCOL)

test-client: ## Run client tests only
	$(CARGO) test -p $(CLIENT)

test-server: ## Run server tests only
	$(CARGO) test -p $(SERVER)

fmt: ## Format all Rust sources
	$(CARGO) fmt --all

fmt-check: ## Check formatting without changing files
	$(CARGO) fmt --all -- --check

clippy: ## Lint the workspace with Clippy (all targets)
	$(CARGO) clippy --workspace --all-targets

lint: fmt-check clippy ## Run formatting check and Clippy

install-linux-target: ## Install the Rust target used by check-linux
	$(RUSTUP) target add $(LINUX_TARGET)

check-linux: ## Type-check the Linux server backends (uinput + ksni) from any host
	@$(RUSTUP) target list --installed | grep -qx '$(LINUX_TARGET)' || { \
		echo "Missing Rust target '$(LINUX_TARGET)'. Run: make install-linux-target"; exit 1; }
	$(CARGO) check -p $(SERVER) --target $(LINUX_TARGET) --tests

ci: fmt-check clippy test check-linux ## Run the local CI checks

run-client: ## Run the client GUI in debug mode; pass ARGS="--server <addr>"
	$(CARGO) run -p $(CLIENT) -- $(ARGS)

run-server: ## Run the server in debug mode (Linux); pass ARGS="--headless" for terminal mode
	$(CARGO) run -p $(SERVER) -- $(ARGS)

doc: ## Build and open Rust API documentation
	$(CARGO) doc --workspace --no-deps --open

clean: ## Remove build artifacts (cargo clean)
	$(CARGO) clean
