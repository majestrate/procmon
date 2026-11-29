package main

import (
	"os"
	"path/filepath"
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

	info := packageInfo()
	if info.Version != prev || info.Prerelease != "dev.g0123456789ab" || info.Release != release {
		t.Fatalf("packaged version = %s prerelease %s release %s", info.Version, info.Prerelease, info.Release)
	}
	name := deb.Default.ConventionalFileName(info)
	want := "procmon_" + prev + "~dev.g0123456789ab-" + release + "_amd64.deb"
	if name != want {
		t.Fatalf("deb name %s, want %s", name, want)
	}
}

func TestDebianVersionKeepsRevisionSeparate(t *testing.T) {
	if version.Version == "" || strings.Contains(version.Version, "-") {
		t.Fatalf("version %q includes a Debian revision", version.Version)
	}
	got := debianVersion()
	want := version.Version + "-" + release
	if got != want {
		t.Fatalf("debian version %q, want %q", got, want)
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
			if !strings.Contains(rendered, "client add") || !strings.Contains(rendered, "oauth/token") {
				t.Fatal("procmon-api(1) lost the command examples")
			}
		case "dist/procmon-api.8":
			if !strings.Contains(rendered, "base_url") || !strings.Contains(rendered, "client add") {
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
	got := map[string]bool{}
	for _, content := range packageInfo().Contents {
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

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}
