SELECT s.container, s.cgroup_id, p.pid, p.ppid, p.uid, p.comm,
       COUNT(DISTINCT p.tid), COUNT(DISTINCT s.syscall_nr),
       SUM(s.calls), SUM(s.errors), SUM(s.total_ns),
       MIN(s.window_start), MAX(s.window_end)
FROM syscall_stats AS s
JOIN pid_comm AS p ON p.id = s.pid_comm_id
WHERE s.container = ?
  AND (? = 0 OR p.pid = ?)
  AND (? = 0 OR p.tid = ?)
  AND (? = 0 OR p.ppid = ?)
  AND (? = 0 OR p.uid = ?)
  AND (? = 0 OR p.comm = ?)
  AND s.window_end >= ?
  AND s.window_end <= ?
GROUP BY s.container, s.cgroup_id, p.pid, p.ppid, p.uid, p.comm
ORDER BY SUM(s.calls) DESC, s.container, p.pid, p.ppid, p.uid, p.comm
LIMIT ?
