# Build and test tamagakid.
#
#   make            build bin/tamagakid for this machine (static)
#   make arm64      build bin/tamagakid-arm64 (static)
#   make generate   rebuild the BPF objects from bpf/*.c (needs clang and llvm-strip)
#   make test       unit tests; the BPF tests skip without root
#   make test-bpf   all tests as root (loads the program into the kernel)
#   make dist       release tarballs and checksums in dist/ (amd64 and arm64)

GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BUILD := CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)"

DIST_FILES := README.md README.ja.md LICENSE THIRD-PARTY-LICENSES docs configs

.PHONY: all build arm64 generate test test-bpf vet dist clean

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

# The documents in the tarballs come from the current commit, and all times are
# the time of that commit.
dist:
	@test ! -e dist || { echo "dist/ exists; run make clean first"; exit 1; }
	for arch in amd64 arm64; do \
		name=tamagaki_$(VERSION)_linux_$$arch; \
		mkdir -p dist/$$name && \
		git archive HEAD $(DIST_FILES) | tar -x -C dist/$$name && \
		GOOS=linux GOARCH=$$arch $(BUILD) -o dist/$$name/tamagakid ./cmd/tamagakid && \
		tar -C dist --sort=name --owner=0 --group=0 --numeric-owner \
			--mtime=@$$(git log -1 --format=%ct) -cf - $$name | gzip -n > dist/$$name.tar.gz && \
		(cd dist && sha256sum $$name.tar.gz > $$name.tar.gz.sha256) || exit 1; \
	done
	cd dist && sha256sum *.tar.gz > tamagaki_$(VERSION)_SHA256SUMS

clean:
	rm -rf bin dist
