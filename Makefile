BINARY  := pqc_scanner
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build testbed test test-short vet fmt clean run

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/$(BINARY)

testbed:
	go build -o bin/pqc_testbed ./cmd/pqc_testbed

test:
	go test -race ./...

test-short:
	go test -short ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

run: build
	./bin/$(BINARY) $(ARGS)

clean:
	rm -rf bin
