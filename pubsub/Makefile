SRC := $(shell find . -name '*.go')

.PHONY: all lint vet test cov

all: lint vet test

lint:
	golangci-lint run --config ../.golangci.yml
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

vet:
	go vet ./...

test:
	go test -race -cover -v ./...

cov: coverage.out
	go tool cover -func=coverage.out

coverage.out: $(SRC)
	go test -coverprofile=coverage.out .
