SELECT r.container, r.cgroup_id, r.pid, r.ppid, r.uid,
       u.container_uid, u.username, r.comm, r.cgroup_path,
       r.threads, r.syscalls, r.calls, r.errors, r.total_ns,
       r.first_seen, r.last_seen
FROM (
    SELECT s.container, s.cgroup_id, p.pid, p.ppid, p.uid, p.comm,
           NULLIF(p.cgroup_path, '') AS cgroup_path,
           COUNT(DISTINCT p.tid) AS threads, COUNT(DISTINCT s.syscall_nr) AS syscalls,
           SUM(s.calls) AS calls, SUM(s.errors) AS errors, SUM(s.total_ns) AS total_ns,
           MIN(s.window_start) AS first_seen, MAX(s.window_end) AS last_seen
    FROM syscall_stats AS s
    JOIN pid_comm AS p ON p.id = s.pid_comm_id
    WHERE s.container = ?
      AND (? = 0 OR p.pid = ?)
      AND (? = 0 OR p.tid = ?)
      AND (? = 0 OR p.ppid = ?)
      AND (? = 0 OR p.uid = ?)
      AND (? = 0 OR p.comm = ?)
      AND (? = 0 OR p.cgroup_path = ?)
      AND s.window_end >= ?
      AND s.window_end <= ?
    GROUP BY s.container, s.cgroup_id, p.pid, p.ppid, p.uid, p.comm, COALESCE(p.cgroup_path, '')
    ORDER BY calls DESC, s.container, s.cgroup_id, p.pid, p.ppid, p.uid, p.comm, COALESCE(p.cgroup_path, '')
    LIMIT ? OFFSET ?
) AS r
LEFT JOIN container_users AS u ON u.container = r.container AND u.uid = r.uid
ORDER BY r.calls DESC, r.container, r.cgroup_id, r.pid, r.ppid, r.uid, r.comm, r.cgroup_path
