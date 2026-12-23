SELECT
    r.container,
    r.cgroup_id,
    r.parent_pid,
    p.uid AS parent_uid,
    p.comm AS parent_comm,
    r.child_pid,
    r.child_uid,
    r.child_comm,
    r.first_seen,
    r.last_seen
FROM (
    SELECT
        s.container,
        s.cgroup_id,
        c.ppid AS parent_pid,
        c.pid AS child_pid,
        c.uid AS child_uid,
        c.comm AS child_comm,
        MIN(s.window_start) AS first_seen,
        MAX(s.window_end) AS last_seen
    FROM syscall_stats AS s
    JOIN pid_comm AS c ON c.id = s.pid_comm_id
    WHERE c.pid IS NOT NULL
      AND c.ppid IS NOT NULL
      AND s.container = ?
      AND (? = 0 OR c.ppid = ?)
      AND (? = 0 OR c.pid = ?)
      AND (? = 0 OR c.uid = ?)
      AND (? = 0 OR c.comm = ?)
      AND s.window_end >= ?
      AND s.window_end <= ?
    GROUP BY s.container, s.cgroup_id, c.ppid, c.pid, c.uid, c.comm
    ORDER BY last_seen DESC, s.container, c.ppid, c.pid, c.uid, c.comm
    LIMIT ?
) AS r
LEFT JOIN pid_comm AS p ON p.id = (
    SELECT pm.id
    FROM pid_comm AS pm
    WHERE pm.pid = r.parent_pid AND pm.pid IS NOT NULL
    ORDER BY (pm.tid = pm.pid) DESC, pm.id ASC
    LIMIT 1
)
ORDER BY r.last_seen DESC, r.container, r.parent_pid, r.child_pid, r.child_uid, r.child_comm
