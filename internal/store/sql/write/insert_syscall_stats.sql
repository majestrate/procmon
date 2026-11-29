INSERT INTO syscall_stats (
    window_start, window_end, container, cgroup_id, pid_comm_id,
    syscall_nr, syscall_name, calls, errors, total_ns
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
