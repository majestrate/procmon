//go:build linux && (amd64 || arm64 || riscv64)

package bpf

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if os.Getenv("PROCMON_BPF_CHILD") == "1" {
		runBPFChild()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runBPFChild() {
	runtime.LockOSThread()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	fmt.Println("ready")
	<-sig
	done := make(chan int, 1)
	go func() {
		runtime.LockOSThread()
		var n int
		for i := 0; i < 2000; i++ {
			n += unix.Getpid()
		}
		done <- n
	}()
	var sink int
	for i := 0; i < 2000; i++ {
		sink += unix.Getpid()
	}
	sink += <-done
	if sink == 0 {
		os.Exit(2)
	}
}

func TestLXCPayloadSyscallCounted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required to create a cgroup and attach tracepoints")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("cgroup v2 is not mounted at /sys/fs/cgroup")
	}

	dir := filepath.Join("/sys/fs/cgroup", "lxc.payload.procmon-selftest-"+strconv.Itoa(os.Getpid()))
	_ = os.Remove(dir)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}

	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "PROCMON_BPF_CHILD=1")
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = os.Remove(dir)
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(dir)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove %s: %v", dir, err)
		}
	})

	ready := make(chan error, 1)
	go func() {
		_, err := bufio.NewReader(stdout).ReadString('\n')
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("child ready: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for child")
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		t.Fatal("cgroup inode missing")
	}

	coll, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = coll.Close() })

	if err := coll.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if d, err := coll.CounterDelta(); err != nil {
		t.Fatalf("CounterDelta after Validate: %v", err)
	} else if d.Tracked != 0 || d.Walks != 0 || d.Dropped != 0 {
		t.Fatalf("counters after Validate = %+v, want all zero", d)
	}

	if err := coll.Watch(stat.Ino); err != nil {
		t.Fatal(err)
	}
	if err := coll.SetEpoch(1); err != nil {
		t.Fatal(err)
	}
	if err := coll.Attach(); err != nil {
		t.Fatal(err)
	}

	procs := filepath.Join(dir, "cgroup.procs")
	if err := os.WriteFile(procs, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644); err != nil {
		t.Fatalf("move child into payload cgroup: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatalf("child: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for child to finish")
	}

	metrics, err := coll.Drain()
	if err != nil {
		t.Fatal(err)
	}
	var calls uint64
	sawMain, sawOther := false, false
	for _, m := range metrics {
		if m.CgroupID != stat.Ino || m.Syscall != uint32(unix.SYS_GETPID) {
			continue
		}
		calls += m.Calls
		if m.Pid != uint32(cmd.Process.Pid) {
			t.Fatalf("getpid pid = %d, want process %d", m.Pid, cmd.Process.Pid)
		}
		if m.Ppid != uint32(os.Getpid()) {
			t.Fatalf("getpid ppid = %d, want parent %d", m.Ppid, os.Getpid())
		}
		if m.Uid != uint32(os.Getuid()) {
			t.Fatalf("getpid uid = %d, want uid %d", m.Uid, os.Getuid())
		}
		if m.LeafCgroupID != stat.Ino {
			t.Fatalf("getpid leaf_cgroup_id = %d, want %d", m.LeafCgroupID, stat.Ino)
		}
		if m.Tid == uint32(cmd.Process.Pid) {
			sawMain = true
		} else {
			sawOther = true
		}
	}
	if calls < 2000 {
		t.Fatalf("getpid calls in payload cgroup = %d, want at least 2000 (metrics=%d)", calls, len(metrics))
	}
	if !sawMain || !sawOther {
		t.Fatalf("getpid threads: main=%v other=%v", sawMain, sawOther)
	}
}
