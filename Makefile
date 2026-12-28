# Debian Trixie build dependencies: golang-go clang llvm libbpf-dev linux-libc-dev
# Runtime: x86-64, aarch64, or riscv64, cgroup v2, CAP_BPF, CAP_PERFMON.
# Go and Debian call the aarch64 machine arm64. GOARCH selects the target
# architecture (defaults to the host GOHOSTARCH). CI cross-compiles amd64,
# arm64, and riscv64 on the default ubuntu-24.04 runner.
#
# make generate builds the shared little-endian eBPF object (monitor_bpfel.o).
# make build builds the host cmd/build tool, compiles the binaries for GOARCH,
# renders the man pages, and writes the Debian package.
# VERSION, when set, replaces internal/version.Version for that build.
# RELEASE, when set, replaces cmd/build's Release (Debian revision) for that build.
# Otherwise the revision is read from .release. make bump builds, then increments it.
# CI branch packages set RELEASE from GITHUB_RUN_NUMBER and use <version>-<branch>.g<git hash>.
# Tag builds set RELEASE from GITHUB_RUN_ATTEMPT.

GOOS := linux
HOST_GOARCH := $(shell go env GOHOSTARCH)
GOARCH ?= $(HOST_GOARCH)
export GOOS
export CGO_ENABLED := 0

PREFIX ?= /usr
BINDIR ?= $(PREFIX)/sbin
UNITDIR ?= $(PREFIX)/lib/systemd/system
MAN1DIR ?= $(PREFIX)/share/man/man1
MANDIR ?= $(PREFIX)/share/man/man8
MAN5DIR ?= $(PREFIX)/share/man/man5
MAN7DIR ?= $(PREFIX)/share/man/man7
SYSCONFDIR ?= /etc
TMPFILESDIR ?= $(PREFIX)/lib/tmpfiles.d

.PHONY: all generate build-tool build bump test install deb clean

all: build

generate:
	GOARCH=$(HOST_GOARCH) go generate ./internal/bpf/

RELEASE_OVERRIDE := $(RELEASE)
ifndef RELEASE
RELEASE := $(shell ./packaging/debian-release.sh)
ifneq ($(.SHELLSTATUS),0)
$(error invalid Debian release in .release)
endif
endif

BUILD_LDFLAGS := -X main.Release=$(RELEASE)
ifdef VERSION
BUILD_LDFLAGS := -X github.com/majestrate/procmon/internal/version.Version=$(VERSION) $(BUILD_LDFLAGS)
endif

build-tool:
	GOARCH=$(HOST_GOARCH) go build -ldflags "$(BUILD_LDFLAGS)" -o bin/build ./cmd/build

build: generate build-tool
	GOARCH=$(GOARCH) ./bin/build

bump: build
ifeq ($(RELEASE_OVERRIDE),)
	./packaging/debian-release.sh bump
endif

deb: bump

test: generate
	go test ./...

clean:
	rm -fv internal/bpf/monitor_bpfel.o bin/build
	go clean ./...

install: build
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(UNITDIR) $(DESTDIR)$(MAN1DIR) $(DESTDIR)$(MANDIR) $(DESTDIR)$(MAN5DIR) $(DESTDIR)$(MAN7DIR)
	install -m 0755 bin/procmon $(DESTDIR)$(BINDIR)/procmon
	install -m 0755 bin/procmon-api $(DESTDIR)$(BINDIR)/procmon-api
	install -m 0644 contrib/systemd/procmon.service $(DESTDIR)$(UNITDIR)/procmon.service
	install -m 0644 contrib/systemd/procmon-api.service $(DESTDIR)$(UNITDIR)/procmon-api.service
	install -m 0644 contrib/systemd/procmon.target $(DESTDIR)$(UNITDIR)/procmon.target
	install -m 0644 dist/procmon-api.1 $(DESTDIR)$(MAN1DIR)/procmon-api.1
	install -m 0644 dist/procmon.8 $(DESTDIR)$(MANDIR)/procmon.8
	install -m 0644 dist/procmon-api.8 $(DESTDIR)$(MANDIR)/procmon-api.8
	install -m 0644 dist/procmon.5 $(DESTDIR)$(MAN5DIR)/procmon.5
	install -m 0644 dist/procmon-agents.7 $(DESTDIR)$(MAN7DIR)/procmon-agents.7
	install -D -m 0644 contrib/procmon.toml $(DESTDIR)$(SYSCONFDIR)/procmon/procmon.toml
	install -D -m 0644 contrib/procmon-api.toml $(DESTDIR)$(SYSCONFDIR)/procmon/api.toml
	install -D -m 0644 contrib/tmpfiles.d/procmon.conf $(DESTDIR)$(TMPFILESDIR)/procmon.conf
