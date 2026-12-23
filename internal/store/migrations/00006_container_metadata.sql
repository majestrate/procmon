-- +goose Up
-- pid_comm gains the container-relative cgroup path (e.g. "/",
-- "/system.slice/nginx.service", "/user.slice/user-1000.slice/session-1.scope").
-- container_users stores best-effort host UID -> (container_uid, username)
-- mappings resolved from /proc/<pid>/uid_map and /proc/<pid>/root/etc/passwd.
ALTER TABLE pid_comm ADD COLUMN cgroup_path TEXT;

DROP INDEX idx_pid_comm_full;
CREATE UNIQUE INDEX idx_pid_comm_full
    ON pid_comm(pid, tid, ppid, uid, comm, cgroup_path)
    WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NOT NULL AND uid IS NOT NULL AND cgroup_path IS NOT NULL;
CREATE UNIQUE INDEX idx_pid_comm_no_cgroup
    ON pid_comm(pid, tid, ppid, uid, comm)
    WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NOT NULL AND uid IS NOT NULL AND cgroup_path IS NULL;

CREATE TABLE container_users (
    container     TEXT NOT NULL,
    uid           INTEGER NOT NULL,
    container_uid INTEGER,
    username      TEXT,
    updated_at    INTEGER NOT NULL,
    PRIMARY KEY (container, uid)
) WITHOUT ROWID;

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

-- +goose Down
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

DROP TABLE IF EXISTS container_users;
DROP INDEX IF EXISTS idx_pid_comm_no_cgroup;
DROP INDEX IF EXISTS idx_pid_comm_full;
CREATE UNIQUE INDEX idx_pid_comm_full
    ON pid_comm(pid, tid, ppid, uid, comm)
    WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NOT NULL AND uid IS NOT NULL;
ALTER TABLE pid_comm DROP COLUMN cgroup_path;
