-- +goose Up
-- pid_comm gains the parent process id and user id. Rows already stored have
-- null ppid and uid. The old unique index on (pid, tid, comm) is replaced by
-- (pid, tid, ppid, uid, comm) for rows that carry all four ids.
ALTER TABLE pid_comm ADD COLUMN ppid INTEGER;
ALTER TABLE pid_comm ADD COLUMN uid INTEGER;

DROP INDEX idx_pid_comm_thread;
CREATE UNIQUE INDEX idx_pid_comm_full
    ON pid_comm(pid, tid, ppid, uid, comm)
    WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NOT NULL AND uid IS NOT NULL;
CREATE UNIQUE INDEX idx_pid_comm_tid_only
    ON pid_comm(pid, tid, comm)
    WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NULL AND uid IS NULL;
CREATE INDEX idx_pid_comm_pid
    ON pid_comm(pid) WHERE pid IS NOT NULL;
CREATE INDEX idx_pid_comm_ppid
    ON pid_comm(ppid) WHERE ppid IS NOT NULL;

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

-- +goose Down
DROP VIEW IF EXISTS process_forks;
DROP INDEX IF EXISTS idx_pid_comm_ppid;
DROP INDEX IF EXISTS idx_pid_comm_pid;
DROP INDEX IF EXISTS idx_pid_comm_tid_only;
DROP INDEX IF EXISTS idx_pid_comm_full;
CREATE UNIQUE INDEX idx_pid_comm_thread
    ON pid_comm(pid, tid, comm) WHERE pid IS NOT NULL AND tid IS NOT NULL;
ALTER TABLE pid_comm DROP COLUMN uid;
ALTER TABLE pid_comm DROP COLUMN ppid;
