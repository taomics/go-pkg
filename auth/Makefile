SRC := $(shell find . -name '*.go')

all: lint test

lint:
	golangci-lint run --config ../.golangci.yml

test:
	go test -race -cover -v ./...

cov: coverage.out
	go tool cover -func=coverage.out

coverage.out: $(SRC)
	go test -coverprofile=coverage.out .
