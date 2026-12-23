SELECT s.container, s.cgroup_id, p.pid, p.tid, p.ppid, p.uid, p.comm, s.syscall_nr, s.syscall_name,
       SUM(s.calls), SUM(s.errors), SUM(s.total_ns)
FROM syscall_stats AS s
JOIN pid_comm AS p ON p.id = s.pid_comm_id
WHERE (? = 0 OR s.container = ?)
  AND (? = 0 OR p.pid = ?)
  AND (? = 0 OR p.tid = ?)
  AND (? = 0 OR p.ppid = ?)
  AND (? = 0 OR p.uid = ?)
  AND (? = 0 OR p.comm = ?)
  AND (? = 0 OR s.syscall_name = ?)
  AND s.window_end >= ?
  AND s.window_end <= ?
GROUP BY s.container, s.cgroup_id, p.id, s.syscall_nr, s.syscall_name
ORDER BY SUM(s.calls) DESC, s.container, p.pid, p.tid, p.ppid, p.uid, p.comm, s.syscall_nr
LIMIT ?
