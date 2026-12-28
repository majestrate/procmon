SELECT r.container, r.cgroup_id, r.pid, r.tid, r.ppid, r.uid,
       u.container_uid, u.username, r.comm, r.cgroup_path,
       r.syscall_nr, r.syscall_name, r.calls, r.errors, r.total_ns
FROM (
    SELECT p.id AS pid_comm_id, s.container, s.cgroup_id, p.pid, p.tid, p.ppid, p.uid, p.comm,
           NULLIF(p.cgroup_path, '') AS cgroup_path,
           s.syscall_nr, s.syscall_name,
           SUM(s.calls) AS calls, SUM(s.errors) AS errors, SUM(s.total_ns) AS total_ns
    FROM syscall_stats AS s
    JOIN pid_comm AS p ON p.id = s.pid_comm_id
    WHERE s.container = ?
      AND s.syscall_name = ?
      AND (? = 0 OR p.pid = ?)
      AND (? = 0 OR p.tid = ?)
      AND (? = 0 OR p.ppid = ?)
      AND (? = 0 OR p.uid = ?)
      AND (? = 0 OR p.comm = ?)
      AND (? = 0 OR p.cgroup_path = ?)
      AND s.window_end >= ?
      AND s.window_end <= ?
    GROUP BY s.container, s.cgroup_id, p.id, s.syscall_nr, s.syscall_name
    ORDER BY calls DESC, s.container, s.cgroup_id, p.pid, p.tid, p.ppid, p.uid, p.comm, COALESCE(p.cgroup_path, ''), s.syscall_nr, s.syscall_name, p.id
    LIMIT ? OFFSET ?
) AS r
LEFT JOIN container_users AS u ON u.container = r.container AND u.uid = r.uid
ORDER BY r.calls DESC, r.container, r.cgroup_id, r.pid, r.tid, r.ppid, r.uid, r.comm, r.cgroup_path, r.syscall_nr, r.syscall_name, r.pid_comm_id
