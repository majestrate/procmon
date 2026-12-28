//go:build ignore

// SPDX-License-Identifier: GPL-2.0
//
// Syscall aggregator for LXC payload cgroups. The same program is loaded
// on x86-64, aarch64, and riscv64.
//
// raw_syscalls fires only for entries from userland. The Go loader inserts
// the cgroup ids of directories named lxc.payload.<name>; ancestor walk
// picks the innermost watched id so nested LXC is attributed to the inner
// container. Docker and lxc.monitor.* are never inserted, so they contribute
// nothing. Counts live in a per-CPU hash until userspace drains them.
// The hash key is the payload cgroup, the task's leaf cgroup, the thread
// group id (userspace pid), the thread id, the parent thread group id
// (userspace ppid), the user id, the comm captured at entry, and the syscall
// number. leaf_cgroup_id, ppid, uid, and comm stay in the key so a cgroup
// move, reparent, setuid, or rename does not merge two identities into one
// total.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/* Minimal CO-RE kernel definition for reading the parent thread group id.
 * Relocated against the target kernel's BTF at load time so the same object
 * runs across Debian stable kernels on x86-64, aarch64, and riscv64. */
struct task_struct {
	struct task_struct *real_parent;
	__s32 tgid;
} __attribute__((preserve_access_index));

#define TASK_COMM_LEN 16
/* Level 0 is the cgroup v2 root. 32 covers systemd + nested LXC. */
#define CGROUP_MAX_DEPTH 32
/* Linux reports syscall failures as -1 .. -4095. Pointers returned by
 * mmap sit far above that range and must not be counted as errors. */
#define MAX_ERRNO 4095

#define CNT_TRACKED 0
#define CNT_DROPPED 1
#define CNT_WALKS 2
#define CNT_NR 3

struct metric_key {
	__u64 cgroup_id;
	__u64 leaf_cgroup_id;
	__u32 pid;
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 syscall_nr;
	__u32 pad;
	char comm[TASK_COMM_LEN];
};

struct metric_val {
	__u64 calls;
	__u64 errors;
	__u64 total_ns;
};

struct inflight_val {
	__u64 start_ns;
	__u64 cgroup_id;
	__u64 leaf_cgroup_id;
	__u32 pid;
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 syscall_nr;
	__u32 pad;
	char comm[TASK_COMM_LEN];
};

struct task_cache_val {
	__u64 leaf_cgid;
	__u64 container_cgid;
	__u32 epoch;
	__u32 pad;
};

/* common trace_entry is 8 bytes on x86-64, aarch64, and riscv64. id/ret are a
 * native long, which is 8 bytes on all three. */
struct sys_enter_ctx {
	__u64 unused;
	__s64 id;
	__u64 args[6];
};

struct sys_exit_ctx {
	__u64 unused;
	__s64 id;
	__s64 ret;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} lxc_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} epoch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, __u64);
	__type(value, struct task_cache_val);
} task_cache SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 262144);
	__type(key, __u64);
	__type(value, struct inflight_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} inflight SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct metric_key);
	__type(value, struct metric_val);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} metrics SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, CNT_NR);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline void incr_counter(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &idx);
	if (v)
		*v += 1;
}

static __always_inline __u32 current_epoch(void)
{
	__u32 key = 0;
	__u32 *ep = bpf_map_lookup_elem(&epoch, &key);
	if (!ep)
		return 0;
	return *ep;
}

/* Returns the watched LXC payload cgroup id, or 0 when this task is outside
 * every watched container. A later (deeper) match wins so nested LXC is
 * charged to the inner payload. Writes the task's leaf cgroup id into
 * leaf_out on match. */
static __always_inline __u64 resolve_container(__u64 *leaf_out)
{
	__u32 ep = current_epoch();
	if (ep == 0)
		return 0;
	__u64 leaf = bpf_get_current_cgroup_id();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct task_cache_val *cached;
	struct task_cache_val fresh = {};
	__u64 found = 0;
	int level;

	cached = bpf_map_lookup_elem(&task_cache, &pid_tgid);
	if (cached && cached->epoch == ep && cached->leaf_cgid == leaf) {
		/* Copy the id out before the next helper. A map lookup invalidates
		 * the pointer, and the verifier rejects a key that points into a
		 * map value. */
		__u64 container = cached->container_cgid;
		if (container == 0)
			return 0;
		if (bpf_map_lookup_elem(&lxc_cgroups, &container)) {
			*leaf_out = leaf;
			return container;
		}
	}

	incr_counter(CNT_WALKS);
#pragma unroll
	for (level = 0; level < CGROUP_MAX_DEPTH; level++) {
		__u64 id = bpf_get_current_ancestor_cgroup_id(level);
		if (id == 0)
			break;
		if (bpf_map_lookup_elem(&lxc_cgroups, &id))
			found = id;
	}

	fresh.leaf_cgid = leaf;
	fresh.container_cgid = found;
	fresh.epoch = ep;
	bpf_map_update_elem(&task_cache, &pid_tgid, &fresh, BPF_ANY);
	if (found != 0)
		*leaf_out = leaf;
	return found;
}

static __always_inline int bump_metric(struct metric_key *key, __u64 calls,
					__u64 errors, __u64 total_ns)
{
	struct metric_val *v;

	v = bpf_map_lookup_elem(&metrics, key);
	if (!v) {
		struct metric_val zero = {};
		bpf_map_update_elem(&metrics, key, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&metrics, key);
		if (!v) {
			incr_counter(CNT_DROPPED);
			return -1;
		}
	}
	v->calls += calls;
	v->errors += errors;
	v->total_ns += total_ns;
	return 0;
}

static __always_inline __u32 current_ppid(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__s32 tgid = BPF_CORE_READ(task, real_parent, tgid);
	return tgid > 0 ? (__u32)tgid : 0;
}

static __always_inline int metric_from(const struct inflight_val *inf,
				       __u64 calls, __u64 errors, __u64 total_ns)
{
	struct metric_key key = {};

	key.cgroup_id = inf->cgroup_id;
	key.leaf_cgroup_id = inf->leaf_cgroup_id;
	key.pid = inf->pid;
	key.tid = inf->tid;
	key.ppid = inf->ppid;
	key.uid = inf->uid;
	key.syscall_nr = inf->syscall_nr;
	__builtin_memcpy(key.comm, inf->comm, TASK_COMM_LEN);
	return bump_metric(&key, calls, errors, total_ns);
}

SEC("tracepoint/raw_syscalls/sys_enter")
int trace_enter(struct sys_enter_ctx *ctx)
{
	__u64 cg;
	__u64 leaf = 0;
	__u64 pid_tgid;
	struct inflight_val inf = {};

	if (ctx->id < 0)
		return 0;

	cg = resolve_container(&leaf);
	if (cg == 0)
		return 0;

	pid_tgid = bpf_get_current_pid_tgid();
	inf.start_ns = bpf_ktime_get_ns();
	inf.cgroup_id = cg;
	inf.leaf_cgroup_id = leaf;
	/* High half is the thread group id, which userspace calls the pid.
	 * Low half is the thread id. */
	inf.pid = pid_tgid >> 32;
	inf.tid = (__u32)pid_tgid;
	inf.ppid = current_ppid();
	/* Low half of bpf_get_current_uid_gid is the host (init_user_ns) uid. */
	inf.uid = (__u32)bpf_get_current_uid_gid();
	inf.syscall_nr = (__u32)ctx->id;
	bpf_get_current_comm(inf.comm, sizeof(inf.comm));
	if (metric_from(&inf, 1, 0, 0) != 0)
		return 0;
	incr_counter(CNT_TRACKED);
	if (bpf_map_update_elem(&inflight, &pid_tgid, &inf, BPF_ANY) != 0)
		incr_counter(CNT_DROPPED);
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int trace_exit(struct sys_exit_ctx *ctx)
{
	__u64 pid_tgid;
	struct inflight_val *inf;
	struct inflight_val copy;
	__u64 now;
	__u64 dur = 0;
	__u64 errors = 0;

	pid_tgid = bpf_get_current_pid_tgid();
	inf = bpf_map_lookup_elem(&inflight, &pid_tgid);
	if (!inf)
		return 0;

	copy.start_ns = inf->start_ns;
	copy.cgroup_id = inf->cgroup_id;
	copy.leaf_cgroup_id = inf->leaf_cgroup_id;
	copy.pid = inf->pid;
	copy.tid = inf->tid;
	copy.ppid = inf->ppid;
	copy.uid = inf->uid;
	copy.syscall_nr = inf->syscall_nr;
	__builtin_memcpy(copy.comm, inf->comm, TASK_COMM_LEN);
	bpf_map_delete_elem(&inflight, &pid_tgid);

	if (ctx->id < 0 || copy.syscall_nr != (__u32)ctx->id)
		return 0;

	now = bpf_ktime_get_ns();
	if (now > copy.start_ns)
		dur = now - copy.start_ns;
	if (ctx->ret < 0 && ctx->ret >= -MAX_ERRNO)
		errors = 1;

	metric_from(&copy, 0, errors, dur);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int trace_task_exit(void *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	(void)ctx;
	bpf_map_delete_elem(&task_cache, &pid_tgid);
	bpf_map_delete_elem(&inflight, &pid_tgid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
