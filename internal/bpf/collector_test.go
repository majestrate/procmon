//go:build linux && (amd64 || arm64 || riscv64)

package bpf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type fakeLink struct {
	link.Link
	closed int
}

func (f *fakeLink) Close() error {
	f.closed++
	return nil
}

func TestCommString(t *testing.T) {
	var b [16]int8
	for i, c := range "nginx" {
		b[i] = int8(c)
	}
	if got := commString(b); got != "nginx" {
		t.Fatalf("commString = %q", got)
	}

	for i := range b {
		b[i] = int8('a' + i)
	}
	if got := commString(b); len(got) != 16 {
		t.Fatalf("full comm length = %d (%q)", len(got), got)
	}
}

func TestSumMetric(t *testing.T) {
	var key monitorMetricKey
	key.CgroupId = 7
	key.LeafCgroupId = 19
	key.Pid = 42
	key.Tid = 99
	key.Ppid = 1
	key.Uid = 1000
	key.SyscallNr = 1
	key.Comm[0] = 'w'
	vals := []monitorMetricVal{
		{Calls: 2, Errors: 1, TotalNs: 10},
		{Calls: 3, Errors: 0, TotalNs: 5},
	}
	got := sumMetric(key, vals)
	if got.CgroupID != 7 || got.LeafCgroupID != 19 || got.Pid != 42 || got.Tid != 99 || got.Ppid != 1 || got.Uid != 1000 || got.Syscall != 1 || got.Comm != "w" || got.Calls != 5 || got.Errors != 1 || got.TotalNs != 15 {
		t.Fatalf("sum = %+v", got)
	}
}

func TestObjectParses(t *testing.T) {
	spec, err := loadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"trace_enter", "trace_exit", "trace_task_exit"} {
		if spec.Programs[name] == nil {
			t.Fatalf("program %s missing", name)
		}
	}
	for _, name := range []string{"metrics", "lxc_cgroups", "epoch", "task_cache", "inflight", "counters"} {
		if spec.Maps[name] == nil {
			t.Fatalf("map %s missing", name)
		}
	}
}

func TestValidateRejectsUnloadedCollector(t *testing.T) {
	var nilColl *Collector
	if err := nilColl.Validate(); err == nil {
		t.Fatal("nil Collector.Validate() succeeded")
	}
	if err := (&Collector{}).Validate(); err == nil {
		t.Fatal("unloaded Collector.Validate() succeeded")
	}
	l := &fakeLink{}
	loaded := &Collector{objs: &monitorObjects{}, links: []link.Link{l}}
	if err := loaded.Validate(); err != nil {
		t.Fatalf("already-attached Validate() err = %v", err)
	}
	if err := loaded.Attach(); err != nil {
		t.Fatalf("already-attached Attach() err = %v", err)
	}
	loaded.Detach()
	if l.closed != 1 || loaded.links != nil {
		t.Fatalf("Detach closed=%d links=%v", l.closed, loaded.links)
	}
	loaded.Detach()
	if l.closed != 1 {
		t.Fatalf("second Detach closed=%d, want 1", l.closed)
	}
}

func TestCollectorGuardsAndClose(t *testing.T) {
	c := &Collector{}
	if err := c.Watch(0); err == nil {
		t.Fatal("Watch(0) succeeded")
	}
	if err := c.SetEpoch(0); err == nil {
		t.Fatal("SetEpoch(0) succeeded")
	}
	var nilColl *Collector
	if err := nilColl.Close(); err != nil {
		t.Fatalf("nil Close() = %v", err)
	}
	l := &fakeLink{}
	c.links = []link.Link{l}
	if err := c.Close(); err != nil {
		t.Fatalf("Close() with nil objs = %v", err)
	}
	if l.closed != 1 {
		t.Fatalf("Close did not detach link: closed=%d", l.closed)
	}
}

func TestLoadErrorFormatsVerifier(t *testing.T) {
	plain := loadError(errors.New("eperm"))
	if !strings.Contains(plain.Error(), "load bpf program: eperm") {
		t.Fatalf("plain loadError = %q", plain)
	}
	ve := &ebpf.VerifierError{Cause: errors.New("verify failed"), Log: []string{"invalid mem access"}}
	wrapped := loadError(ve)
	if !strings.Contains(wrapped.Error(), "invalid mem access") {
		t.Fatalf("verifier loadError = %q", wrapped)
	}
}
