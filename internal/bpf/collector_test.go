//go:build linux && (amd64 || arm64)

package bpf

import "testing"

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
}
