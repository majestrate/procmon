# Debian Trixie build dependencies: golang-go clang libbpf-dev linux-libc-dev
# Runtime: x86-64, cgroup v2, CAP_BPF, CAP_PERFMON.

GOOS := linux
GOARCH := amd64
export GOOS GOARCH
export CGO_ENABLED := 0

PREFIX ?= /usr
BINDIR ?= $(PREFIX)/sbin
UNITDIR ?= $(PREFIX)/lib/systemd/system
MANDIR ?= $(PREFIX)/share/man/man8
NFPM ?= nfpm
LDFLAGS ?=

.PHONY: all generate build test install deb

all: build

generate:
	go generate ./internal/bpf/

build: generate
	go build -trimpath -ldflags '$(LDFLAGS)' -o bin/procmon ./cmd/procmon

test:
	go test ./...

clean:
	rm -fv internal/bpf/monitor_x86_bpfel.o
	go clean ./...

install: build
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(UNITDIR) $(DESTDIR)$(MANDIR)
	install -m 0755 bin/procmon $(DESTDIR)$(BINDIR)/procmon
	install -m 0644 contrib/systemd/procmon.service $(DESTDIR)$(UNITDIR)/procmon.service
	install -m 0644 contrib/man/procmon.8 $(DESTDIR)$(MANDIR)/procmon.8

# dist/procmon_0.1.0-1_amd64.deb. Version lives in nfpm.yaml.
deb:
	$(MAKE) build LDFLAGS='-s -w'
	mkdir -p dist
	gzip -n -9 -c contrib/man/procmon.8 > dist/procmon.8.gz
	$(NFPM) pkg --packager deb --config nfpm.yaml --target dist/
