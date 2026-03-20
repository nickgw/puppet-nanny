# Variables
BINARY_NAME=puppet-nanny
BUILD_DIR=bin
VERSION=0.1.0

# Build flags
LDFLAGS=-ldflags "-X main.version=${VERSION} -s -w"

.PHONY: all build build-linux build-windows clean fmt lint

all: fmt lint build

## build: Compiles the binary for the current architecture
build:
	@echo "Building for host architecture..."
	go build ${LDFLAGS} -o ${BUILD_DIR}/${BINARY_NAME} ./cmd/nanny

## build-linux: Cross-compiles for Linux (AMD64)
build-linux:
	@echo "Building for Linux..."
	GOOS=linux GOARCH=amd64 go build ${LDFLAGS} -o ${BUILD_DIR}/${BINARY_NAME}-linux-amd64 ./cmd/nanny

## build-windows: Cross-compiles for Windows (AMD64)
build-windows:
	@echo "Building for Windows..."
	GOOS=windows GOARCH=amd64 go build ${LDFLAGS} -o ${BUILD_DIR}/${BINARY_NAME}-windows-amd64.exe ./cmd/nanny

## clean: Removes build artifacts
clean:
	@echo "Cleaning build directory..."
	rm -rf ${BUILD_DIR}

## fmt: Formats the Go code
fmt:
	@echo "Formatting code..."
	go fmt ./...

## lint: Runs basic go vet
lint:
	@echo "Running linting checks..."
	go vet ./...

## help: Shows this help menu
help:
	@makehelp