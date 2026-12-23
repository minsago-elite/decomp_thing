.DEFAULT_GOAL := help

# Use the installation documented in frontend/README.md, falling back to PATH.
NODE_VERSION := $(shell cat .node-version)
NPM_VERSION := $(shell sed -n 's/.*"packageManager": "npm@\([^"]*\)".*/\1/p' frontend/package.json)
NODE_HOME ?= $(CURDIR)/build/frontend-node-$(NODE_VERSION)-npm-$(NPM_VERSION)
export PATH := $(NODE_HOME)/bin:$(PATH)
export NPM_CONFIG_CACHE ?= $(CURDIR)/build/npm-download-cache

ifneq ($(wildcard .toolchain/angr-venv/bin/python),)
export ANGR_PYTHON ?= $(CURDIR)/.toolchain/angr-venv/bin/python
endif

APP := build/install/llm_bin_patch/bin/llm_bin_patch
PORT ?= 8000
# Bundled Ghidra rejects job paths with dot-prefixed components.
DATA_DIR ?= output/jobs
ARGS ?= --help

.PHONY: help setup build web spa run doctor test ci dev frontend-test clean

help:
	@printf '%s\n' \
	  'Use make <target> with JDK 21. Run make setup before the first build.' \
	  '' \
	  '  setup          Install pinned Node/npm locally and check their versions' \
	  '  build          Build the runnable distribution with the embedded UI' \
	  '  web            Start the workbench at http://127.0.0.1:8000' \
	  '  spa            Start the embedded SPA preview on the same port' \
	  '  run            Run the CLI (defaults to --help)' \
	  '  doctor         Check local tools without contacting an agent' \
	  '  dev            Start the frontend dev server with fixture data' \
	  '  test           Run JVM tests' \
	  '  frontend-test  Run frontend tests' \
	  '  ci             Run the repository CI script' \
	  '  clean          Remove Gradle build outputs, including the local Node install' \
	  '' \
	  '  Launch commands build once, then reuse the installed app.' \
	  '  Run make build after source changes. Jobs default to output/jobs.' \
	  '  make web PORT=8080 DATA_DIR=output/jobs' \
	  '  make run ARGS="runs list ./output/program-source"'

setup:
	@mkdir -p build
	@if [ ! -x "$(NODE_HOME)/bin/node" ]; then \
		bash scripts/install-frontend-node.sh "$(NODE_HOME)"; \
	fi
	npm --prefix frontend run toolchain

build $(APP):
	./gradlew installDist

web: UI := legacy
spa: UI := spa
web spa: $(APP)
	$(APP) web --ui $(UI) --port "$(PORT)" --data-dir "$(DATA_DIR)"

run: $(APP)
	@$(APP) $(ARGS)

doctor: $(APP)
	$(APP) doctor --tools-only --output ./output

frontend/node_modules/.package-lock.json: frontend/package.json frontend/package-lock.json frontend/.npmrc
	npm --prefix frontend ci --ignore-scripts

dev: frontend/node_modules/.package-lock.json
	npm --prefix frontend run dev:fixtures

frontend-test: frontend/node_modules/.package-lock.json
	npm --prefix frontend test

test clean:
	./gradlew $@

ci:
	./scripts/ci.sh
