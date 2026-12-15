.PHONY: run test build build-linux

run:
	go run ./cmd/server -config config.yaml

test:
	go test -v ./...

build:
	go build -ldflags="-s -w" -o bin/vpn-panel ./cmd/server

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/vpn-panel-linux-amd64 ./cmd/server
