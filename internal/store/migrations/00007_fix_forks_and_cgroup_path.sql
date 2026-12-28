-- +goose Up
-- Scope process_forks parent lookup to the same (container, cgroup_id) and
-- windows starting at or before the child's last_seen so PID reuse across
-- containers (or after the child exited) cannot misattribute parent metadata.
-- Also coalesce NULL (migrated v4/v5) and '' (unresolved) cgroup_path in
-- GROUP BY so a single process or fork does not split into two null rows.
DROP VIEW IF EXISTS process_forks;
CREATE VIEW process_forks AS
SELECT
    g.container,
    g.cgroup_id,
    g.parent_pid,
    p.uid AS parent_uid,
    pu.container_uid AS parent_container_uid,
    pu.username AS parent_username,
    p.comm AS parent_comm,
    g.child_pid,
    g.child_uid,
    cu.container_uid AS child_container_uid,
    cu.username AS child_username,
    g.child_comm,
    g.child_cgroup_path,
    g.first_seen,
    g.last_seen
FROM (
    SELECT
        s.container,
        s.cgroup_id,
        c.ppid AS parent_pid,
        c.pid AS child_pid,
        c.uid AS child_uid,
        c.comm AS child_comm,
        NULLIF(c.cgroup_path, '') AS child_cgroup_path,
        MIN(s.window_start) AS first_seen,
        MAX(s.window_end) AS last_seen
    FROM syscall_stats AS s
    JOIN pid_comm AS c ON c.id = s.pid_comm_id
    WHERE c.pid IS NOT NULL
      AND c.ppid IS NOT NULL
    GROUP BY s.container, s.cgroup_id, c.ppid, c.pid, c.uid, c.comm, COALESCE(c.cgroup_path, '')
) AS g
LEFT JOIN pid_comm AS p ON p.id = (
    SELECT pm.id
    FROM pid_comm AS pm
    WHERE pm.pid = g.parent_pid
      AND pm.pid IS NOT NULL
      AND EXISTS (
          SELECT 1
          FROM syscall_stats AS ps
          WHERE ps.pid_comm_id = pm.id
            AND ps.container = g.container
            AND ps.cgroup_id = g.cgroup_id
            AND ps.window_start <= g.last_seen
      )
    ORDER BY (pm.tid = pm.pid) DESC, pm.id ASC
    LIMIT 1
)
LEFT JOIN container_users AS pu ON pu.container = g.container AND pu.uid = p.uid
LEFT JOIN container_users AS cu ON cu.container = g.container AND cu.uid = g.child_uid;

-- +goose Down
DROP VIEW IF EXISTS process_forks;
CREATE VIEW process_forks AS
SELECT
    g.container,
    g.cgroup_id,
    g.parent_pid,
    p.uid AS parent_uid,
    pu.container_uid AS parent_container_uid,
    pu.username AS parent_username,
    p.comm AS parent_comm,
    g.child_pid,
    g.child_uid,
    cu.container_uid AS child_container_uid,
    cu.username AS child_username,
    g.child_comm,
    g.child_cgroup_path,
    g.first_seen,
    g.last_seen
FROM (
    SELECT
        s.container,
        s.cgroup_id,
        c.ppid AS parent_pid,
        c.pid AS child_pid,
        c.uid AS child_uid,
        c.comm AS child_comm,
        NULLIF(c.cgroup_path, '') AS child_cgroup_path,
        MIN(s.window_start) AS first_seen,
        MAX(s.window_end) AS last_seen,
        (SELECT pm.id
         FROM pid_comm AS pm
         WHERE pm.pid = c.ppid AND pm.pid IS NOT NULL
         ORDER BY (pm.tid = pm.pid) DESC, pm.id ASC
         LIMIT 1) AS parent_id
    FROM syscall_stats AS s
    JOIN pid_comm AS c ON c.id = s.pid_comm_id
    WHERE c.pid IS NOT NULL
      AND c.ppid IS NOT NULL
    GROUP BY s.container, s.cgroup_id, c.ppid, c.pid, c.uid, c.comm, c.cgroup_path
) AS g
LEFT JOIN pid_comm AS p ON p.id = g.parent_id
LEFT JOIN container_users AS pu ON pu.container = g.container AND pu.uid = p.uid
LEFT JOIN container_users AS cu ON cu.container = g.container AND cu.uid = g.child_uid;
