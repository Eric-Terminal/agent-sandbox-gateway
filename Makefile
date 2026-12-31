BINARY := agent-sandbox-gateway
PKG := ./cmd/agent-sandbox-gateway

.PHONY: all build build-linux test clean

all: build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/$(BINARY) $(PKG)

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/$(BINARY)-linux-amd64 $(PKG)

test:
	go test -v -race ./...

clean:
	rm -rf bin/
