.PHONY: build test vet clean

BIN_DIR ?= bin

build: ## Compile comments-server, comments-sign, and comments-keygen
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o $(BIN_DIR)/comments-server ./cmd/comments-server
	CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o $(BIN_DIR)/comments-sign ./cmd/comments-sign
	CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o $(BIN_DIR)/comments-keygen ./cmd/comments-keygen

test: ## Run unit and integration tests with race detector
	GOTOOLCHAIN=local go test -race -count=1 ./...

vet: ## Run go vet
	GOTOOLCHAIN=local go vet ./...

clean: ## Remove built binaries
	rm -rf $(BIN_DIR)
