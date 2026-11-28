package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/majestrate/procmon/internal/version"
)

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
	src, err := os.ReadFile(filepath.Join(root, manTemplate))
	if err != nil {
		t.Fatal(err)
	}
	page, err := renderMan(string(src), versions())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page, "{{") || strings.Contains(page, "@VERSION@") {
		t.Fatalf("man page still has a version placeholder:\n%s", firstLine(page))
	}
	want := `procmon ` + version.Version
	if !strings.Contains(firstLine(page), want) {
		t.Fatalf("man page line %q does not contain %q", firstLine(page), want)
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
