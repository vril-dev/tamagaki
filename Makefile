# Build and test tamagakid.
#
#   make            build bin/tamagakid for this machine (static)
#   make arm64      build bin/tamagakid-arm64 (static)
#   make generate   rebuild the BPF objects from bpf/*.c (needs clang and llvm-strip)
#   make test       unit tests; the BPF tests skip without root
#   make test-bpf   all tests as root (loads the program into the kernel)

GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BUILD := CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all build arm64 generate test test-bpf vet clean

all: build

build:
	$(BUILD) -o bin/tamagakid ./cmd/tamagakid

arm64:
	GOOS=linux GOARCH=arm64 $(BUILD) -o bin/tamagakid-arm64 ./cmd/tamagakid

generate:
	$(GO) generate ./...

vet:
	$(GO) vet ./...

test: vet
	$(GO) test ./...

# Root gets its own build cache so that root-owned files do not end up in the
# user's cache.
test-bpf:
	sudo -E env "PATH=$$PATH" GOCACHE=/tmp/tamagaki-root-gocache $(GO) test -count=1 ./...

clean:
	rm -rf bin
