package main

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/goreleaser/nfpm/v2/deb"
	"github.com/majestrate/procmon/internal/version"
)

func TestLdflagsInjectsVersion(t *testing.T) {
	got := ldflags()
	want := "-s -w -X github.com/majestrate/procmon/internal/version.Version=" + version.Version
	if got != want {
		t.Fatalf("ldflags = %q, want %q", got, want)
	}
}

func TestDevVersionSortsBeforeRelease(t *testing.T) {
	prev := version.Version
	version.Version = prev + "-dev.g0123456789ab"
	t.Cleanup(func() { version.Version = prev })

	info, err := packageInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != prev || info.Prerelease != "dev.g0123456789ab" || info.Release != Release {
		t.Fatalf("packaged version = %s prerelease %s release %s", info.Version, info.Prerelease, info.Release)
	}
	target, err := currentTarget()
	if err != nil {
		t.Fatal(err)
	}
	if info.Arch != target.debArch || !strings.Contains(info.Description, target.machine) {
		t.Fatalf("arch %s description %q, want %s and %s", info.Arch, info.Description, target.debArch, target.machine)
	}
	switch runtime.GOARCH {
	case "amd64", "arm64", "riscv64":
	default:
		t.Fatalf("unsupported architecture %s", runtime.GOARCH)
	}
	name := deb.Default.ConventionalFileName(info)
	want := "procmon_" + prev + "~dev.g0123456789ab-" + Release + "_" + info.Arch + ".deb"
	if name != want {
		t.Fatalf("deb name %s, want %s", name, want)
	}
}

func TestDebianVersionKeepsRevisionSeparate(t *testing.T) {
	if version.Version == "" || strings.Contains(version.Version, "-") {
		t.Fatalf("version %q includes a Debian revision", version.Version)
	}
	got := debianVersion()
	want := version.Version + "-" + Release
	if got != want {
		t.Fatalf("debian version %q, want %q", got, want)
	}
}

func TestReleaseOverride(t *testing.T) {
	prev := Release
	Release = "2"
	t.Cleanup(func() { Release = prev })

	if got, want := debianVersion(), version.Version+"-2"; got != want {
		t.Fatalf("debian version %q, want %q", got, want)
	}
	info, err := packageInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.Release != "2" {
		t.Fatalf("package release %q, want %q", info.Release, "2")
	}
	want := "procmon_" + version.Version + "-2_" + info.Arch + ".deb"
	if name := deb.Default.ConventionalFileName(info); name != want {
		t.Fatalf("deb name %s, want %s", name, want)
	}
}

func TestRenderManInjectsVersion(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range manPages {
		src, err := os.ReadFile(filepath.Join(root, page.template))
		if err != nil {
			t.Fatal(err)
		}
		rendered, err := renderMan(page.template, string(src), versions())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(rendered, "{{") || strings.Contains(rendered, "@VERSION@") {
			t.Fatalf("%s still has a version placeholder:\n%s", page.template, firstLine(rendered))
		}
		want := `procmon ` + version.Version
		if !strings.Contains(firstLine(rendered), want) {
			t.Fatalf("%s line %q does not contain %q", page.template, firstLine(rendered), want)
		}
		switch page.file {
		case "dist/procmon.8":
			if strings.Contains(rendered, ".SH DATABASE") {
				t.Fatal("database section still in procmon(8)")
			}
		case "dist/procmon-api.1":
			if !strings.Contains(rendered, "client add") || !strings.Contains(rendered, "oauth/token") || !strings.Contains(rendered, "/v1/arch") {
				t.Fatal("procmon-api(1) lost the command examples")
			}
		case "dist/procmon-api.8":
			if !strings.Contains(rendered, "base_url") || !strings.Contains(rendered, "client add") || !strings.Contains(rendered, "/v1/arch") {
				t.Fatal("procmon-api(8) lost the API configuration")
			}
		case "dist/procmon.5":
			if !strings.Contains(rendered, "pid_comm") {
				t.Fatal("procmon(5) lost the schema")
			}
		case "dist/procmon-agents.7":
			if !strings.Contains(rendered, "internal/store/sql/write") {
				t.Fatal("procmon-agents(7) lost the embedded SQL layout")
			}
		}
	}
}

func TestPackageInstallsManPages(t *testing.T) {
	info, err := packageInfo()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, content := range info.Contents {
		got[content.Destination] = true
	}
	for _, page := range manPages {
		if !got[page.dest] {
			t.Fatalf("package missing %s", page.dest)
		}
	}
}

func TestRenderChangelogKeepsHistory(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(root, changelogTemplate))
	if err != nil {
		t.Fatal(err)
	}
	out, err := renderChangelog(string(src), versions())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "{{") {
		t.Fatal("changelog still has a template action")
	}
	if !strings.Contains(out, `semver: "`+debianVersion()+`"`) {
		t.Fatalf("changelog missing %s", debianVersion())
	}
	if !strings.Contains(out, `semver: "0.1.0-1"`) {
		t.Fatal("changelog lost the 0.1.0-1 entry")
	}
}

func TestRenderChangelogRequiresToken(t *testing.T) {
	if _, err := renderChangelog("semver: \"1.0.0\"\n", versions()); err == nil {
		t.Fatal("expected an error when the semver action is absent")
	}
}

func TestWriteGzipValidStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "page.8.gz")
	want := "hello procmon manual page\n"
	if err := writeGzip(path, []byte(want)); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if err := zr.Close(); err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("decompressed = %q, want %q", got, want)
	}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func TestTargetForAndToolchainEnv(t *testing.T) {
	amd, err := targetFor("amd64")
	if err != nil || amd.debArch != "amd64" || amd.machine != "x86-64" {
		t.Fatalf("targetFor(amd64) = %+v, %v", amd, err)
	}
	arm, err := targetFor("arm64")
	if err != nil || arm.debArch != "arm64" || arm.machine != "aarch64" {
		t.Fatalf("targetFor(arm64) = %+v, %v", arm, err)
	}
	rv, err := targetFor("riscv64")
	if err != nil || rv.debArch != "riscv64" || rv.machine != "riscv64" || rv.bpf != "internal/bpf/monitor_bpfel.o" {
		t.Fatalf("targetFor(riscv64) = %+v, %v", rv, err)
	}
	if _, err := targetFor("ppc64le"); err == nil {
		t.Fatal("targetFor(ppc64le) succeeded")
	}

	t.Setenv("GOARCH", "riscv64")
	ct, err := currentTarget()
	if err != nil || ct.goarch != "riscv64" || ct.debArch != "riscv64" {
		t.Fatalf("currentTarget() with GOARCH=riscv64 = %+v, %v", ct, err)
	}
	t.Setenv("GOARCH", "")

	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("GOOS", "darwin")
	env, err := toolchainEnv()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	vals := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		seen[k]++
		vals[k] = v
	}
	target, err := currentTarget()
	if err != nil {
		t.Fatal(err)
	}
	if seen["CGO_ENABLED"] != 1 || vals["CGO_ENABLED"] != "0" || seen["GOOS"] != 1 || vals["GOOS"] != "linux" || seen["GOARCH"] != 1 || vals["GOARCH"] != target.goarch {
		t.Fatalf("toolchainEnv overrides: seen=%v vals=%v", seen, vals)
	}
}

func TestTemplateErrorsAndWriteHelpers(t *testing.T) {
	if _, err := executeTemplate("bad.tmpl", "{{", versions()); err == nil {
		t.Fatal("executeTemplate accepted syntax error")
	}
	if _, err := executeTemplate("missing.tmpl", "{{.NoSuchField}}", versions()); err == nil {
		t.Fatal("executeTemplate accepted missing key")
	}
	if err := writeGzip(filepath.Join(t.TempDir(), "no-dir", "out.gz"), []byte("x")); err == nil {
		t.Fatal("writeGzip succeeded in missing directory")
	}

	if err := runCmd(os.Environ(), "true"); err != nil {
		t.Fatalf("runCmd(true) = %v", err)
	}
	if err := runCmd(os.Environ(), "false"); err == nil {
		t.Fatal("runCmd(false) succeeded")
	}
}

func TestWriteChangelogManPagesAndEnsureBPFInTempDir(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}

	// Missing BPF object fails ensureBPFObject.
	if err := ensureBPFObject(); err == nil {
		t.Fatal("ensureBPFObject succeeded when file missing")
	}
	target, err := currentTarget()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(target.bpf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target.bpf, []byte("elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureBPFObject(); err != nil {
		t.Fatalf("ensureBPFObject failed when file present: %v", err)
	}

	// Missing templates fail writeChangelog and writeManPage.
	if err := writeChangelog(); err == nil {
		t.Fatal("writeChangelog succeeded without template")
	}
	if err := writeManPage(); err == nil {
		t.Fatal("writeManPage succeeded without templates")
	}

	// Copy real templates into tmp and verify writeChangelog and writeManPage succeed.
	if err := os.MkdirAll("dist", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(changelogTemplate), 0o755); err != nil {
		t.Fatal(err)
	}
	clSrc, err := os.ReadFile(filepath.Join(root, changelogTemplate))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(changelogTemplate, clSrc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeChangelog(); err != nil {
		t.Fatalf("writeChangelog failed: %v", err)
	}
	if _, err := os.Stat("dist/changelog.yaml"); err != nil {
		t.Fatalf("dist/changelog.yaml missing: %v", err)
	}

	for _, page := range manPages {
		if err := os.MkdirAll(filepath.Dir(page.template), 0o755); err != nil {
			t.Fatal(err)
		}
		src, err := os.ReadFile(filepath.Join(root, page.template))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(page.template, src, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeManPage(); err != nil {
		t.Fatalf("writeManPage failed: %v", err)
	}
	for _, page := range manPages {
		if _, err := os.Stat(page.file); err != nil {
			t.Fatalf("%s missing: %v", page.file, err)
		}
		if _, err := os.Stat(page.gzip); err != nil {
			t.Fatalf("%s missing: %v", page.gzip, err)
		}
	}
}
