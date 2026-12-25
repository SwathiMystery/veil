MODULE    := github.com/SwathiMystery/veil
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "")
LDFLAGS   := -s -w -X $(MODULE)/internal/version.Version=$(VERSION) -X $(MODULE)/internal/version.Commit=$(COMMIT)
BIN       := dist/veil
MAX_BYTES := 20971520

.PHONY: all build test vet size tidy-check punct-check ui-check govulncheck smoke clean

all: vet test build size

build:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/veil

test:
	go test -race ./...

vet:
	go vet ./...

# The stripped static binary must stay under 20 MB (spec section 1).
size: build
	@size=$$(wc -c < $(BIN) | tr -d ' '); \
	echo "$(BIN): $$size bytes (limit $(MAX_BYTES))"; \
	if [ "$$size" -gt "$(MAX_BYTES)" ]; then echo "size gate failed: binary exceeds 20 MB"; exit 1; fi

# go.mod and go.sum must already be tidy.
tidy-check:
	go mod tidy
	git diff --exit-code -- go.mod go.sum

# No em dash, ellipsis character, arrows or emoji in UI, extension, docs or
# Go source (SCOPE_R1.md style rules).
punct-check:
	@found=0; \
	for f in $$(find ui extension docs cmd internal -type f \( -name '*.go' -o -name '*.js' -o -name '*.html' -o -name '*.css' -o -name '*.md' -o -name '*.json' \) 2>/dev/null); do \
		if perl -CSD -ne 'exit 1 if /[\x{2013}\x{2014}\x{2026}\x{2190}-\x{21FF}\x{2600}-\x{27BF}\x{1F000}-\x{1FAFF}]/' "$$f"; then :; else echo "punctuation gate: $$f"; found=1; fi; \
	done; \
	exit $$found

# Static checks of the web UI (size budget, syntax, forbidden characters,
# smoke load of every view). go test ./internal/web/ runs the same checks;
# this target runs them directly under node.
ui-check:
	node ui/check.mjs

govulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# End to end smoke test of the real binary (build, init, serve, API, SMTP
# listener, CLI, web UI); enforces the 20 MB size and 50 MB idle RSS gates.
smoke:
	./scripts/smoke.sh

clean:
	rm -rf dist
