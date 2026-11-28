# Debian Trixie build dependencies: golang-go clang llvm libbpf-dev linux-libc-dev
# Runtime: x86-64, cgroup v2, CAP_BPF, CAP_PERFMON.
#
# make generate builds the eBPF object.
# go run ./cmd/build builds the binaries, renders the man page, and
# writes the Debian package.
# VERSION, when set, replaces internal/version.Version for that build.
# CI dev packages use <version>-dev.g<git hash>.

GOOS := linux
GOARCH := amd64
export GOOS GOARCH
export CGO_ENABLED := 0

PREFIX ?= /usr
BINDIR ?= $(PREFIX)/sbin
UNITDIR ?= $(PREFIX)/lib/systemd/system
MANDIR ?= $(PREFIX)/share/man/man8
SYSCONFDIR ?= /etc
TMPFILESDIR ?= $(PREFIX)/lib/tmpfiles.d

.PHONY: all generate build test install deb clean

all: build

generate:
	go generate ./internal/bpf/

build: generate
ifdef VERSION
	go run -ldflags "-X github.com/majestrate/procmon/internal/version.Version=$(VERSION)" ./cmd/build
else
	go run ./cmd/build
endif

deb: build

test: generate
	go test ./...

clean:
	rm -fv internal/bpf/monitor_x86_bpfel.o
	go clean ./...

install: build
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(UNITDIR) $(DESTDIR)$(MANDIR)
	install -m 0755 bin/procmon $(DESTDIR)$(BINDIR)/procmon
	install -m 0755 bin/procmon-api $(DESTDIR)$(BINDIR)/procmon-api
	install -m 0644 contrib/systemd/procmon.service $(DESTDIR)$(UNITDIR)/procmon.service
	install -m 0644 contrib/systemd/procmon-api.service $(DESTDIR)$(UNITDIR)/procmon-api.service
	install -m 0644 contrib/systemd/procmon.target $(DESTDIR)$(UNITDIR)/procmon.target
	install -m 0644 dist/procmon.8 $(DESTDIR)$(MANDIR)/procmon.8
	install -D -m 0644 contrib/procmon.toml $(DESTDIR)$(SYSCONFDIR)/procmon/procmon.toml
	install -D -m 0644 contrib/procmon-api.toml $(DESTDIR)$(SYSCONFDIR)/procmon/api.toml
	install -D -m 0644 contrib/tmpfiles.d/procmon.conf $(DESTDIR)$(TMPFILESDIR)/procmon.conf
