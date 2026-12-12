all: lint test

lint:
	golangci-lint run --config ../.golangci.yml --fix
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

test:
	go test -race -v -run=$(TEST) ./... 
