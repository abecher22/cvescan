.PHONY: build test run clean release snapshot

# Version stamped into the binary. Release builds get it from the git tag
# via GoReleaser; dev builds fall back to the git description.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X cvescan/internal/version.AppVersion=$(VERSION)

build:
	go build -ldflags "$(LDFLAGS)" -o bin/cvescan ./cmd/cvescan

test:
	go test ./...

run: build
	./bin/cvescan

# Build the distributable artifacts (tarballs, .deb, Homebrew formula)
# into dist/ and publish them. Requires goreleaser (https://goreleaser.com)
# and a git tag on HEAD, e.g. v0.1.0.
release:
	goreleaser release --clean

# Build everything locally without publishing anything.
snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -rf bin/ dist/