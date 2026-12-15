.PHONY: run test build build-linux

run:
	go run ./cmd/server -config config.yaml

test:
	go test -v ./...

build:
	go build -ldflags="-s -w" -o bin/vpn-panel ./cmd/server

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/vpn-panel-linux-amd64 ./cmd/server

.PHONY: setup-hooks check-public test-public

setup-hooks:
	python3 -I -B scripts/check_public.py setup

check-public:
	python3 -I -B scripts/check_public.py check

test-public:
	python3 -I -B scripts/test_check_public.py
