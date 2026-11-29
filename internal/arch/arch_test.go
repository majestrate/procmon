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
