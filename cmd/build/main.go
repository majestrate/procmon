// Command build is the build entry point: go run ./cmd/build.
// It builds the binaries, renders the man pages, and writes the Debian
// package. The eBPF object comes from `make generate`. It is not installed.
package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"

	"github.com/goreleaser/nfpm/v2"
	"github.com/goreleaser/nfpm/v2/deb"
	"github.com/goreleaser/nfpm/v2/files"
	"github.com/majestrate/procmon/internal/version"
)

// Release is the Debian revision. A hyphen in nfpm's version is a semver
// prerelease, so the revision stays in this field. Replace it for one
// build with -ldflags "-X main.Release=<revision>".
var Release = "1"

var packageMTime = time.Now()

const description = `monitor system calls made by processes inside LXC containers for audit purposes

procmon attaches an eBPF program to the raw syscall tracepoint and monitors
calls from processes whose cgroup v2 ancestor is an LXC payload directory
named lxc.payload.<name>. The innermost match wins, so nested LXC is
attributed to the inner container. Docker and lxc.monitor.* are omitted.
This package is built for %s and cgroup v2.

Counts stay in a per-CPU kernel map until each flush writes them to
SQLite. The default database is /var/lib/procmon/metrics.db.

procmon-api serves that database over HTTP on the unix socket
/run/procmon/api.sock. A TLS terminator proxies to the socket.
procmon.target starts the collector and the API.
`

const changelogTemplate = "packaging/changelog.yaml.tmpl"

// buildTarget is the machine this process is compiling for.
// debArch is the Debian package architecture. machine is the name used
// in prose: x86-64, aarch64, or riscv64. Go and Debian call the aarch64 machine arm64.
type buildTarget struct {
	goarch  string
	debArch string
	machine string
	bpf     string
}

func currentTarget() (buildTarget, error) {
	goarch := os.Getenv("GOARCH")
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return targetFor(goarch)
}

func targetFor(goarch string) (buildTarget, error) {
	switch goarch {
	case "amd64":
		return buildTarget{
			goarch:  "amd64",
			debArch: "amd64",
			machine: "x86-64",
			bpf:     "internal/bpf/monitor_bpfel.o",
		}, nil
	case "arm64":
		return buildTarget{
			goarch:  "arm64",
			debArch: "arm64",
			machine: "aarch64",
			bpf:     "internal/bpf/monitor_bpfel.o",
		}, nil
	case "riscv64":
		return buildTarget{
			goarch:  "riscv64",
			debArch: "riscv64",
			machine: "riscv64",
			bpf:     "internal/bpf/monitor_bpfel.o",
		}, nil
	default:
		return buildTarget{}, fmt.Errorf("unsupported architecture %s", goarch)
	}
}

// manPage is one rendered manual page installed with the package.
type manPage struct {
	template string
	file     string
	gzip     string
	dest     string
}

var manPages = []manPage{
	{
		template: "contrib/man/procmon.8.tmpl",
		file:     "dist/procmon.8",
		gzip:     "dist/procmon.8.gz",
		dest:     "/usr/share/man/man8/procmon.8.gz",
	},
	{
		template: "contrib/man/procmon-api.1.tmpl",
		file:     "dist/procmon-api.1",
		gzip:     "dist/procmon-api.1.gz",
		dest:     "/usr/share/man/man1/procmon-api.1.gz",
	},
	{
		template: "contrib/man/procmon-api.8.tmpl",
		file:     "dist/procmon-api.8",
		gzip:     "dist/procmon-api.8.gz",
		dest:     "/usr/share/man/man8/procmon-api.8.gz",
	},
	{
		template: "contrib/man/procmon.5.tmpl",
		file:     "dist/procmon.5",
		gzip:     "dist/procmon.5.gz",
		dest:     "/usr/share/man/man5/procmon.5.gz",
	},
	{
		template: "contrib/man/procmon-agents.7.tmpl",
		file:     "dist/procmon-agents.7",
		gzip:     "dist/procmon-agents.7.gz",
		dest:     "/usr/share/man/man7/procmon-agents.7.gz",
	},
}

// docVersion is the data for the man page and changelog templates.
// Version is the project semver. DebianVersion appends the Debian revision.
type docVersion struct {
	Version       string
	DebianVersion string
}

func versions() docVersion {
	return docVersion{Version: version.Version, DebianVersion: debianVersion()}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := moduleRoot()
	if err != nil {
		return err
	}
	if err := os.Chdir(root); err != nil {
		return err
	}
	if err := ensureBPFObject(); err != nil {
		return err
	}
	env, err := toolchainEnv()
	if err != nil {
		return err
	}
	if err := goBuild(env, "bin/procmon", "./cmd/procmon"); err != nil {
		return err
	}
	if err := goBuild(env, "bin/procmon-api", "./cmd/procmon-api"); err != nil {
		return err
	}
	if err := os.MkdirAll("dist", 0o755); err != nil {
		return err
	}
	if err := writeChangelog(); err != nil {
		return err
	}
	if err := writeManPage(); err != nil {
		return err
	}
	info, err := packageInfo()
	if err != nil {
		return err
	}
	outPath := filepath.Join("dist", deb.Default.ConventionalFileName(info))
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	if err := deb.Default.Package(info, f); err != nil {
		_ = f.Close()
		_ = os.Remove(outPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(outPath)
		return err
	}
	fmt.Println(outPath)
	return nil
}

func ensureBPFObject() error {
	target, err := currentTarget()
	if err != nil {
		return err
	}
	if _, err := os.Stat(target.bpf); err != nil {
		return fmt.Errorf("missing %s (run make generate): %w", target.bpf, err)
	}
	return nil
}

func debianVersion() string {
	return version.Version + "-" + Release
}

func packageInfo() (*nfpm.Info, error) {
	target, err := currentTarget()
	if err != nil {
		return nil, err
	}
	return nfpm.WithDefaults(&nfpm.Info{
		Name:        "procmon",
		Arch:        target.debArch,
		Platform:    "linux",
		Version:     version.Version,
		Release:     Release,
		Section:     "admin",
		Priority:    "optional",
		Maintainer:  "Jeff Becker <jeff@llarp.net>",
		Description: fmt.Sprintf(description, target.machine),
		License:     "AGPL-3.0-only",
		Changelog:   "dist/changelog.yaml",
		MTime:       packageMTime,
		Overridables: nfpm.Overridables{
			Depends:    []string{"systemd"},
			Recommends: []string{"lxc"},
			Suggests:   []string{"sqlite3"},
			Contents:   packageContents(),
			Scripts: nfpm.Scripts{
				PostInstall: "packaging/scripts/postinst",
				PreRemove:   "packaging/scripts/prerm",
				PostRemove:  "packaging/scripts/postrm",
			},
			Deb: nfpm.Deb{Compression: "xz"},
		},
	}), nil
}

func packageContents() files.Contents {
	contents := files.Contents{
		regular("bin/procmon", "/usr/sbin/procmon", 0o755),
		regular("bin/procmon-api", "/usr/sbin/procmon-api", 0o755),
		regular("contrib/systemd/procmon.service", "/usr/lib/systemd/system/procmon.service", 0o644),
		regular("contrib/systemd/procmon-api.service", "/usr/lib/systemd/system/procmon-api.service", 0o644),
		regular("contrib/systemd/procmon.target", "/usr/lib/systemd/system/procmon.target", 0o644),
		regular("contrib/tmpfiles.d/procmon.conf", "/usr/lib/tmpfiles.d/procmon.conf", 0o644),
		configFile("contrib/procmon.toml", "/etc/procmon/procmon.toml"),
		configFile("contrib/procmon-api.toml", "/etc/procmon/api.toml"),
		regular("packaging/copyright", "/usr/share/doc/procmon/copyright", 0o644),
	}
	for _, page := range manPages {
		contents = append(contents, regular(page.gzip, page.dest, 0o644))
	}
	return contents
}

func regular(src, dst string, mode os.FileMode) *files.Content {
	return &files.Content{
		Source:      src,
		Destination: dst,
		FileInfo:    &files.ContentFileInfo{Mode: mode},
	}
}

func configFile(src, dst string) *files.Content {
	c := regular(src, dst, 0o644)
	c.Type = files.TypeConfig
	return c
}

func writeChangelog() error {
	src, err := os.ReadFile(changelogTemplate)
	if err != nil {
		return err
	}
	out, err := renderChangelog(string(src), versions())
	if err != nil {
		return err
	}
	return os.WriteFile("dist/changelog.yaml", []byte(out), 0o644)
}

func renderChangelog(src string, data docVersion) (string, error) {
	out, err := executeTemplate(changelogTemplate, src, data)
	if err != nil {
		return "", err
	}
	if !strings.Contains(out, `semver: "`+data.DebianVersion+`"`) {
		return "", fmt.Errorf("%s did not set the first semver", changelogTemplate)
	}
	return out, nil
}

func writeManPage() error {
	data := versions()
	for _, page := range manPages {
		src, err := os.ReadFile(page.template)
		if err != nil {
			return err
		}
		rendered, err := renderMan(page.template, string(src), data)
		if err != nil {
			return err
		}
		if err := os.WriteFile(page.file, []byte(rendered), 0o644); err != nil {
			return err
		}
		if err := writeGzip(page.gzip, []byte(rendered)); err != nil {
			return err
		}
	}
	return nil
}

func renderMan(name, src string, data docVersion) (string, error) {
	return executeTemplate(name, src, data)
}

func executeTemplate(name, src string, data any) (string, error) {
	tmpl, err := template.New(filepath.Base(name)).Option("missingkey=error").Parse(src)
	if err != nil {
		return "", fmt.Errorf("parse %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render %s: %w", name, err)
	}
	return buf.String(), nil
}

// writeGzip matches gzip -n -9: best compression, no original name, mtime 0.
func writeGzip(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	z, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := z.Write(data); err != nil {
		_ = z.Close()
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	// Close gzip before syncing so the CRC32/ISIZE trailer is flushed to disk.
	if err := z.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func goBuild(env []string, output, pkg string) error {
	return runCmd(env, "go", "build", "-trimpath", "-ldflags", ldflags(), "-o", output, pkg)
}

// ldflags strips symbols and stamps the binaries with the same version
// this process was built with.
func ldflags() string {
	return "-s -w -X github.com/majestrate/procmon/internal/version.Version=" + version.Version
}

func runCmd(env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func toolchainEnv() ([]string, error) {
	target, err := currentTarget()
	if err != nil {
		return nil, err
	}
	override := map[string]string{
		"CGO_ENABLED": "0",
		"GOOS":        "linux",
		"GOARCH":      target.goarch,
	}
	var env []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if _, skip := override[key]; skip {
			continue
		}
		env = append(env, kv)
	}
	for key, value := range override {
		env = append(env, key+"="+value)
	}
	return env, nil
}

func moduleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("cannot locate cmd/build source")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", file)
		}
		dir = parent
	}
}
