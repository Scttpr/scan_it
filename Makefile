# Run inside the dev shell: `nix develop`, or prefix with `nix develop -c`.
.PHONY: gen build test lint lint-config vuln ui clean up demo down

lint-config:
	actionlint
	yamllint -c .github/yamllint.yaml .github deploy
	hadolint deploy/container/Containerfile.server deploy/container/Containerfile.collector
	shellcheck scripts/*.sh

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X scanit.local/scanit/internal/version.Version=$(VERSION)

gen:
	buf lint
	buf generate

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/...

test:
	go test ./...

lint:
	go vet ./...
	golangci-lint run

vuln:
	govulncheck ./...

ui:
	cd ui && pnpm install --frozen-lockfile && pnpm build

clean:
	rm -rf bin ui/dist

# Containers. These need only Podman or Docker, not the dev shell.
up:
	scripts/quickstart.sh up

demo:
	scripts/quickstart.sh up --demo

down:
	scripts/quickstart.sh down
