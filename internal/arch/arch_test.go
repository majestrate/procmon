//go:build linux && (amd64 || arm64)

package arch

import (
	"runtime"
	"testing"
)

func TestCurrent(t *testing.T) {
	got, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	if got.GoArch != runtime.GOARCH {
		t.Fatalf("goarch = %s, runtime %s", got.GoArch, runtime.GOARCH)
	}
	switch got.GoArch {
	case "amd64":
		if got.Machine != "x86_64" {
			t.Fatalf("machine = %s", got.Machine)
		}
	case "arm64":
		if got.Machine != "aarch64" {
			t.Fatalf("machine = %s", got.Machine)
		}
	default:
		t.Fatalf("goarch = %s", got.GoArch)
	}
}

func TestForArch(t *testing.T) {
	amd, err := forArch("amd64")
	if err != nil || amd.Machine != "x86_64" || amd.GoArch != "amd64" {
		t.Fatalf("forArch(amd64) = %+v, %v", amd, err)
	}
	arm, err := forArch("arm64")
	if err != nil || arm.Machine != "aarch64" || arm.GoArch != "arm64" {
		t.Fatalf("forArch(arm64) = %+v, %v", arm, err)
	}
	if _, err := forArch("riscv64"); err == nil {
		t.Fatal("forArch(riscv64) unexpectedly succeeded")
	}
}
