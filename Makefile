BINARY  := pqc_scanner
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet fmt clean run

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/$(BINARY)

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

run: build
	./bin/$(BINARY) $(ARGS)

clean:
	rm -rf bin
