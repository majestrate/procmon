SELECT s.container, s.cgroup_id, p.uid,
       COUNT(DISTINCT p.pid), SUM(s.calls), SUM(s.errors),
       MIN(s.window_start), MAX(s.window_end)
FROM syscall_stats AS s
JOIN pid_comm AS p ON p.id = s.pid_comm_id
WHERE s.container = ?
  AND p.uid IS NOT NULL
  AND s.window_end >= ?
  AND s.window_end <= ?
GROUP BY s.container, s.cgroup_id, p.uid
ORDER BY s.container, p.uid
LIMIT ?
