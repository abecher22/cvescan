.PHONY: build test run coverage fuzz clean release snapshot

# Version stamped into the binary. Release builds get it from the git tag
# via GoReleaser; dev builds fall back to the git description.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/abecher22/cvescan/internal/version.AppVersion=$(VERSION)

build:
	go build -ldflags "$(LDFLAGS)" -o bin/cvescan ./cmd/cvescan

test:
	go test ./...

# Run the tests with coverage and print the total.
coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

# Fuzz the version matcher, the CVE evaluator, the CPE parser, and the CVSS
# vector parser. The seed inputs run under make test; this drives each
# target for FUZZTIME.
FUZZTIME ?= 30s

fuzz:
	go test ./internal/version -run '^$$' -fuzz FuzzCompare -fuzztime $(FUZZTIME)
	go test ./internal/version -run '^$$' -fuzz FuzzNormalize -fuzztime $(FUZZTIME)
	go test ./internal/match -run '^$$' -fuzz FuzzCPEMatchApplies -fuzztime $(FUZZTIME)
	go test ./internal/match -run '^$$' -fuzz FuzzConfigurationsAffect -fuzztime $(FUZZTIME)
	go test ./internal/nvd -run '^$$' -fuzz FuzzParseCPE -fuzztime $(FUZZTIME)
	go test ./internal/osv -run '^$$' -fuzz FuzzCVSS3BaseScore -fuzztime $(FUZZTIME)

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
	rm -rf bin/ dist/ coverage.out