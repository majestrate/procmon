-- +goose Up
-- Add container+window index for container-scoped queries, extend pid_comm_id
-- index with window_end, make parent lookups covering and sort-free via an
-- expression index on (pid, (tid = pid) DESC), and rewrite process_forks to
-- look up each parent once via a single LEFT JOIN instead of two correlated
-- subqueries.
CREATE INDEX IF NOT EXISTS idx_syscall_stats_container_window
    ON syscall_stats(container, window_end);

DROP INDEX IF EXISTS idx_syscall_stats_pid_comm;
CREATE INDEX idx_syscall_stats_pid_comm
    ON syscall_stats(pid_comm_id, window_end);

DROP INDEX IF EXISTS idx_pid_comm_pid;
CREATE INDEX idx_pid_comm_pid
    ON pid_comm(pid, (tid = pid) DESC) WHERE pid IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pid_comm_uid
    ON pid_comm(uid) WHERE uid IS NOT NULL;

DROP VIEW IF EXISTS process_forks;
CREATE VIEW process_forks AS
SELECT
    g.container,
    g.cgroup_id,
    g.parent_pid,
    p.uid AS parent_uid,
    p.comm AS parent_comm,
    g.child_pid,
    g.child_uid,
    g.child_comm,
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
    GROUP BY s.container, s.cgroup_id, c.ppid, c.pid, c.uid, c.comm
) AS g
LEFT JOIN pid_comm AS p ON p.id = g.parent_id;

-- +goose Down
DROP VIEW IF EXISTS process_forks;
CREATE VIEW process_forks AS
SELECT
    s.container,
    s.cgroup_id,
    c.ppid AS parent_pid,
    (SELECT p.uid
     FROM pid_comm AS p
     WHERE p.pid = c.ppid AND p.pid IS NOT NULL
     ORDER BY (p.tid = p.pid) DESC, p.id ASC
     LIMIT 1) AS parent_uid,
    (SELECT p.comm
     FROM pid_comm AS p
     WHERE p.pid = c.ppid AND p.pid IS NOT NULL
     ORDER BY (p.tid = p.pid) DESC, p.id ASC
     LIMIT 1) AS parent_comm,
    c.pid AS child_pid,
    c.uid AS child_uid,
    c.comm AS child_comm,
    MIN(s.window_start) AS first_seen,
    MAX(s.window_end) AS last_seen
FROM syscall_stats AS s
JOIN pid_comm AS c ON c.id = s.pid_comm_id
WHERE c.pid IS NOT NULL
  AND c.ppid IS NOT NULL
GROUP BY s.container, s.cgroup_id, c.ppid, c.pid, c.uid, c.comm;

DROP INDEX IF EXISTS idx_pid_comm_uid;
DROP INDEX IF EXISTS idx_pid_comm_pid;
CREATE INDEX idx_pid_comm_pid
    ON pid_comm(pid) WHERE pid IS NOT NULL;
DROP INDEX IF EXISTS idx_syscall_stats_pid_comm;
CREATE INDEX idx_syscall_stats_pid_comm
    ON syscall_stats(pid_comm_id);
DROP INDEX IF EXISTS idx_syscall_stats_container_window;
