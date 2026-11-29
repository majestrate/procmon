-- +goose Up
-- pid_comm gains the thread id. Rows already stored have a null tid.
-- The old unique index on (pid, comm) would collapse two threads that share
-- a name, so it is replaced by (pid, tid, comm) for rows that have both ids.
ALTER TABLE pid_comm ADD COLUMN tid INTEGER;

DROP INDEX idx_pid_comm_known;
CREATE UNIQUE INDEX idx_pid_comm_thread
    ON pid_comm(pid, tid, comm) WHERE pid IS NOT NULL AND tid IS NOT NULL;
CREATE UNIQUE INDEX idx_pid_comm_pid_only
    ON pid_comm(pid, comm) WHERE pid IS NOT NULL AND tid IS NULL;

-- +goose Down
DROP INDEX idx_pid_comm_thread;
DROP INDEX idx_pid_comm_pid_only;
CREATE UNIQUE INDEX idx_pid_comm_known
    ON pid_comm(pid, comm) WHERE pid IS NOT NULL;
ALTER TABLE pid_comm DROP COLUMN tid;
