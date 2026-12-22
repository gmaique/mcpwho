VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/gmaique/mcpwho/internal/cli.Version=$(VERSION)

.PHONY: build test lint demo

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/mcpwho ./cmd/mcpwho

test:
	go test -race ./...

lint:
	@unformatted=$$(gofmt -l .); if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	go vet ./...

# Build output goes to bin/ and demo runs to .demo/; both are git-ignored.
demo:
	@./examples/demo.sh
