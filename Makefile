BUILDDIR=./build
GOCMD=go
GOBUILD=GO111MODULE=on CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GOCMD) build
GOTEST=$(GOCMD) test
GOTESTFLAGS=-cover -race
BINARY_PREFIX=approvals-api-

# Discover programs in ./cmd.
PROGRAM_DIRS := ${shell find cmd -mindepth 1 -maxdepth 1 -type d -print}
# Generate target in ./build for each program in ./cmd.
TARGETS := $(addprefix $(BUILDDIR)/, $(addprefix $(BINARY_PREFIX), $(notdir $(PROGRAM_DIRS))))

# Go programs are always out of date.
.PHONY: all $(TARGETS) clean test dep gen-proto gen-mocks gen-all lint cuke local-db-up product-api-local

# The normal $GOFLAGS are pulled in automatically by the Go tool.
# However they don't support arguments with spaces or quoted strings yet.
# Therefore we add $GOFLAGS2 to pass the arguments directly to the command.
# https://github.com/golang/go/issues/26849
GOFLAGS2=-gcflags 'all=-N -l'

# By default, just build the Go binaries.
all: build

# Build all Go binaries.
build: $(TARGETS)

# Remove Go binaries.
.PHONY:
clean:
	rm -rvf $(BUILDDIR)

# Individual build invocations.
$(TARGETS): %: dep
	@ mkdir -p ./cmd/$(subst $(BINARY_PREFIX),,$(notdir $@))/build
	$(GOBUILD) $(GOFLAGS2) -o ./cmd/$(subst $(BINARY_PREFIX),,$(notdir $@))/build/$(subst $(BINARY_PREFIX),,$(notdir $@)) ./cmd/$(subst $(BINARY_PREFIX),,$(notdir $@))

.PHONY: lint
lint:
	golangci-lint run --out-format colored-line-number --new-from-rev origin/main

# Run unit tests.
.PHONY: test
test: dep
	$(GOTEST) $(GOTESTFLAGS) ./...

.PHONY: dep
	go mod download

## Generate code from proto/. Plugin versions are pinned in buf.gen.yaml.
.PHONY: gen-proto
gen-proto:
	go run github.com/bufbuild/buf/cmd/buf@v1.76.0 generate --path proto/approvals.proto --path proto/models
	go run github.com/bufbuild/buf/cmd/buf@v1.76.0 generate --template buf.gen.v1.yaml --path proto/approvals

.PHONY: gen-mocks
gen-mocks:
	go run github.com/vektra/mockery/v3@v3.9.2

.PHONY: gen-all
gen-all: gen-proto gen-mocks
