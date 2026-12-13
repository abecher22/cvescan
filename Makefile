.PHONY: build test run clean

build:
	go build -o bin/cvescan ./cmd/cvescan

test:
	go test ./...

run: build
	./bin/cvescan

clean:
	rm -rf bin/
