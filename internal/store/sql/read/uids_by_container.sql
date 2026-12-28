SELECT r.container, r.cgroup_id, r.uid, u.container_uid, u.username,
       r.processes, r.calls, r.errors, r.first_seen, r.last_seen
FROM (
    SELECT s.container, s.cgroup_id, p.uid,
           COUNT(DISTINCT p.pid) AS processes, SUM(s.calls) AS calls, SUM(s.errors) AS errors,
           MIN(s.window_start) AS first_seen, MAX(s.window_end) AS last_seen
    FROM syscall_stats AS s
    JOIN pid_comm AS p ON p.id = s.pid_comm_id
    WHERE s.container = ?
      AND p.uid IS NOT NULL
      AND s.window_end >= ?
      AND s.window_end <= ?
    GROUP BY s.container, s.cgroup_id, p.uid
    ORDER BY s.container, s.cgroup_id, p.uid
    LIMIT ? OFFSET ?
) AS r
LEFT JOIN container_users AS u ON u.container = r.container AND u.uid = r.uid
ORDER BY r.container, r.cgroup_id, r.uid
