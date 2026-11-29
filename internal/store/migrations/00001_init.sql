-- +goose Up
-- Schema as it existed before process ids were recorded.
-- CREATE IF NOT EXISTS lets an already-populated database adopt goose
-- without rewriting its rows. 00002_pid_comm.sql moves those rows.
CREATE TABLE IF NOT EXISTS syscall_stats (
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
CREATE INDEX IF NOT EXISTS idx_syscall_stats_window_end
    ON syscall_stats(window_end);
CREATE INDEX IF NOT EXISTS idx_syscall_stats_container
    ON syscall_stats(container, syscall_name, window_end);

CREATE TABLE IF NOT EXISTS collector_flushes (
    id INTEGER PRIMARY KEY,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL,
    container_count INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    calls INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    dropped INTEGER NOT NULL,
    walks INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collector_flushes_window_end
    ON collector_flushes(window_end);

-- +goose Down
DROP TABLE IF EXISTS syscall_stats;
DROP TABLE IF EXISTS collector_flushes;
