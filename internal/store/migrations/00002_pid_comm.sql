-- +goose Up
-- pid_comm is the intersection of a process id and the process name
-- observed for it. One pid can appear under more than one comm, and one
-- comm is shared by many pids. syscall_stats references that row.
-- Rows written before pids were collected have a null pid, one row per comm.
CREATE TABLE pid_comm (
    id INTEGER PRIMARY KEY,
    pid INTEGER,
    comm TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_pid_comm_known
    ON pid_comm(pid, comm) WHERE pid IS NOT NULL;
CREATE UNIQUE INDEX idx_pid_comm_legacy
    ON pid_comm(comm) WHERE pid IS NULL;

INSERT INTO pid_comm (comm)
SELECT DISTINCT comm FROM syscall_stats;

CREATE TABLE syscall_stats_new (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container TEXT NOT NULL,
    cgroup_id INTEGER NOT NULL,
    pid_comm_id INTEGER NOT NULL REFERENCES pid_comm(id),
    syscall_nr INTEGER NOT NULL,
    syscall_name TEXT NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);

INSERT INTO syscall_stats_new (
    id, window_start, window_end, container, cgroup_id, pid_comm_id,
    syscall_nr, syscall_name, calls, errors, total_ns
)
SELECT
    s.id, s.window_start, s.window_end, s.container, s.cgroup_id, p.id,
    s.syscall_nr, s.syscall_name, s.calls, s.errors, s.total_ns
FROM syscall_stats AS s
JOIN pid_comm AS p ON p.pid IS NULL AND p.comm = s.comm;

DROP TABLE syscall_stats;
ALTER TABLE syscall_stats_new RENAME TO syscall_stats;

CREATE INDEX idx_syscall_stats_window_end
    ON syscall_stats(window_end);
CREATE INDEX idx_syscall_stats_container
    ON syscall_stats(container, syscall_name, window_end);
CREATE INDEX idx_syscall_stats_pid_comm
    ON syscall_stats(pid_comm_id);

-- +goose Down
CREATE TABLE syscall_stats_old (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container TEXT NOT NULL,
    cgroup_id INTEGER NOT NULL,
    comm TEXT NOT NULL,
    syscall_nr INTEGER NOT NULL,
    syscall_name TEXT NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);
INSERT INTO syscall_stats_old (
    id, window_start, window_end, container, cgroup_id, comm,
    syscall_nr, syscall_name, calls, errors, total_ns
)
SELECT
    s.id, s.window_start, s.window_end, s.container, s.cgroup_id, p.comm,
    s.syscall_nr, s.syscall_name, s.calls, s.errors, s.total_ns
FROM syscall_stats AS s
JOIN pid_comm AS p ON p.id = s.pid_comm_id;
DROP TABLE syscall_stats;
ALTER TABLE syscall_stats_old RENAME TO syscall_stats;
CREATE INDEX idx_syscall_stats_window_end
    ON syscall_stats(window_end);
CREATE INDEX idx_syscall_stats_container
    ON syscall_stats(container, syscall_name, window_end);
DROP TABLE pid_comm;
