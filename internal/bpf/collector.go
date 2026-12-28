//go:build linux && (amd64 || arm64 || riscv64)

package bpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const (
	counterTracked = 0
	counterDropped = 1
	counterWalks   = 2
)

// Metric is one drained aggregate: a container cgroup, the task's leaf cgroup,
// a process id, a thread id, a parent process id, a user id, the name captured
// for that thread, and a syscall number. Pid and Ppid are thread group ids.
// Uid is the host user id. Calls is the number of entries. Errors counts
// returns in [-4095, -1]. TotalNs is the sum of time spent inside those calls.
type Metric struct {
	CgroupID     uint64
	LeafCgroupID uint64
	Pid          uint32
	Tid          uint32
	Ppid         uint32
	Uid          uint32
	Comm         string
	Syscall      uint32
	Calls        uint64
	Errors       uint64
	TotalNs      uint64
}

// Counters are diagnostic totals maintained beside the metric map.
type Counters struct {
	Tracked uint64
	Dropped uint64
	Walks   uint64
}

// Collector owns the loaded programs and maps.
type Collector struct {
	objs  *monitorObjects
	links []link.Link
	ncpu  int
	prev  Counters
}

// Load verifies the program and creates its maps. Tracepoints stay detached
// until Attach, so the caller can install the LXC cgroup set first.
func Load() (*Collector, error) {
	raiseMemlock()

	if _, err := btf.LoadKernelSpec(); err != nil {
		return nil, fmt.Errorf("kernel BTF unavailable: %w", err)
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("possible cpus: %w", err)
	}
	objs := &monitorObjects{}
	if err := loadMonitorObjects(objs, nil); err != nil {
		return nil, loadError(err)
	}
	return &Collector{objs: objs, ncpu: ncpu}, nil
}

func loadError(err error) error {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return fmt.Errorf("load bpf program:\n%+v", ve)
	}
	return fmt.Errorf("load bpf program: %w", err)
}

// Watch marks a cgroup id as an LXC payload. id is the inode of the
// lxc.payload.<name> directory.
func (c *Collector) Watch(id uint64) error {
	if id == 0 {
		return errors.New("refusing cgroup id 0")
	}
	if err := c.objs.LxcCgroups.Put(id, uint32(1)); err != nil {
		return fmt.Errorf("watch cgroup %d: %w", id, err)
	}
	return nil
}

// Unwatch removes a payload cgroup. A missing id is not an error.
func (c *Collector) Unwatch(id uint64) error {
	err := c.objs.LxcCgroups.Delete(id)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("unwatch cgroup %d: %w", id, err)
	}
	return nil
}

// SetEpoch invalidates per-task cache entries. Call it after the watch set
// changes so tasks already classified as host tasks are walked again.
func (c *Collector) SetEpoch(epoch uint32) error {
	if epoch == 0 {
		return errors.New("epoch 0 is reserved")
	}
	vals := make([]uint32, c.ncpu)
	for i := range vals {
		vals[i] = epoch
	}
	if err := c.objs.Epoch.Put(uint32(0), vals); err != nil {
		return fmt.Errorf("set epoch: %w", err)
	}
	return nil
}

// Validate verifies that all required tracepoints can be attached on this
// kernel, then detaches them so the caller can install watched cgroups
// before starting collection.
func (c *Collector) Validate() error {
	if c == nil || c.objs == nil {
		return errors.New("collector is not loaded")
	}
	if len(c.links) != 0 {
		return nil
	}
	if err := c.Attach(); err != nil {
		return err
	}
	c.Detach()
	return nil
}

// Attach connects the programs to the syscall and task-exit tracepoints.
func (c *Collector) Attach() error {
	if len(c.links) != 0 {
		return nil
	}
	points := []struct {
		group string
		name  string
		prog  *ebpf.Program
	}{
		{"raw_syscalls", "sys_enter", c.objs.TraceEnter},
		{"raw_syscalls", "sys_exit", c.objs.TraceExit},
		{"sched", "sched_process_exit", c.objs.TraceTaskExit},
	}
	for _, p := range points {
		l, err := link.Tracepoint(p.group, p.name, p.prog, nil)
		if err != nil {
			c.Detach()
			return fmt.Errorf("attach %s/%s: %w", p.group, p.name, err)
		}
		c.links = append(c.links, l)
	}
	return nil
}

// Detach removes the tracepoints. Safe to call more than once.
func (c *Collector) Detach() {
	for _, l := range c.links {
		_ = l.Close()
	}
	c.links = nil
}

// Close detaches tracepoints and releases maps.
func (c *Collector) Close() error {
	if c == nil {
		return nil
	}
	c.Detach()
	if c.objs != nil {
		return c.objs.Close()
	}
	return nil
}

// Drain removes every aggregate currently in the map and sums per-CPU slots.
// Syscalls that arrive during the drain stay in the map for the next call.
func (c *Collector) Drain() ([]Metric, error) {
	var keys []monitorMetricKey
	var key monitorMetricKey
	var vals []monitorMetricVal
	it := c.objs.Metrics.Iterate()
	for it.Next(&key, &vals) {
		keys = append(keys, key)
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate metrics: %w", err)
	}

	out := make([]Metric, 0, len(keys))
	for _, k := range keys {
		if err := c.objs.Metrics.LookupAndDelete(k, &vals); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return nil, fmt.Errorf("drain metric: %w", err)
		}
		m := sumMetric(k, vals)
		if m.Calls == 0 && m.Errors == 0 && m.TotalNs == 0 {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// CounterDelta reports how much the diagnostic counters grew since the
// previous call.
func (c *Collector) CounterDelta() (Counters, error) {
	cur, err := c.readCounters()
	if err != nil {
		return Counters{}, err
	}
	d := Counters{
		Tracked: cur.Tracked - c.prev.Tracked,
		Dropped: cur.Dropped - c.prev.Dropped,
		Walks:   cur.Walks - c.prev.Walks,
	}
	c.prev = cur
	return d, nil
}

func (c *Collector) readCounters() (Counters, error) {
	var out Counters
	dest := []*uint64{&out.Tracked, &out.Dropped, &out.Walks}
	idxs := []uint32{counterTracked, counterDropped, counterWalks}
	for i, idx := range idxs {
		var vals []uint64
		if err := c.objs.Counters.Lookup(idx, &vals); err != nil {
			return Counters{}, fmt.Errorf("read counter %d: %w", idx, err)
		}
		var sum uint64
		for _, v := range vals {
			sum += v
		}
		*dest[i] = sum
	}
	return out, nil
}

func sumMetric(key monitorMetricKey, vals []monitorMetricVal) Metric {
	m := Metric{
		CgroupID:     key.CgroupId,
		LeafCgroupID: key.LeafCgroupId,
		Pid:          key.Pid,
		Tid:          key.Tid,
		Ppid:         key.Ppid,
		Uid:          key.Uid,
		Comm:         commString(key.Comm),
		Syscall:      key.SyscallNr,
	}
	for _, v := range vals {
		m.Calls += v.Calls
		m.Errors += v.Errors
		m.TotalNs += v.TotalNs
	}
	return m
}

func commString(b [16]int8) string {
	raw := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		raw = append(raw, byte(c))
	}
	return string(raw)
}

func raiseMemlock() {
	limit := unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}
	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit)
}
