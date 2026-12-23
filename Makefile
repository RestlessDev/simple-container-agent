# SPDX-License-Identifier: Apache-2.0

GO ?= go
VERSION ?= dev
COMMIT ?= none
DATE ?= unknown
LDFLAGS := -s -w -X github.com/RestlessDev/simple-container-agent/internal/version.Version=$(VERSION) -X github.com/RestlessDev/simple-container-agent/internal/version.Commit=$(COMMIT) -X github.com/RestlessDev/simple-container-agent/internal/version.Date=$(DATE)

.PHONY: fmt fmt-check vet lint test test-race cover cover-update cover-profile build check sh-check install-test lint-sh vm-up vm-test vm-integration vm-e2e vm-down

fmt:
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)

vet:
	$(GO) vet ./...

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run; else echo "golangci-lint not installed, skipping"; fi

test:
	CGO_ENABLED=0 $(GO) test -count=1 ./...

test-race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

# The suite under the race detector, and the coverage floor of each package.
cover: cover-profile
	$(GO) run ./hack/coverage coverage.out hack/coverage/floors.txt

# Raise the floors to the current coverage.
cover-update: cover-profile
	$(GO) run ./hack/coverage -update coverage.out hack/coverage/floors.txt

cover-profile:
	CGO_ENABLED=1 $(GO) test -race -count=1 -coverprofile=coverage.out ./...

build:
	mkdir -p dist
	@for cmd in $$(ls cmd); do \
		echo "building cmd/$$cmd"; \
		CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$cmd ./cmd/$$cmd || exit 1; \
	done

check: fmt-check vet lint cover sh-check install-test

# Shell syntax check (POSIX sh; dash is the strictest /bin/sh).
sh-check:
	@for f in install/*.sh install/test/*.sh; do \
		[ -f "$$f" ] || continue; \
		echo "sh -n $$f"; \
		sh -n "$$f" || exit 1; \
		if command -v dash >/dev/null 2>&1; then dash -n "$$f" || exit 1; fi; \
	done

# Installer tests: a sandbox with stubbed system commands, no root needed.
install-test:
	sh install/test/install_test.sh

# Shellcheck if installed (prints a skip message otherwise). The scripts
# share variables with lib.sh, which SC2034 and SC2154 do not see.
lint-sh:
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -S warning -e SC2034,SC2154 install/*.sh install/test/*.sh; \
	else \
		echo "shellcheck not installed, skipped"; \
	fi

vm-up:
	./dev/vm-test.sh up

vm-test:
	./dev/vm-test.sh test

vm-integration:
	./dev/vm-test.sh integration

vm-e2e:
	./dev/vm-test.sh e2e

vm-down:
	./dev/vm-test.sh down
