INSERT INTO pid_comm (pid, tid, comm) VALUES (?, ?, ?)
ON CONFLICT (pid, tid, comm) WHERE pid IS NOT NULL AND tid IS NOT NULL DO NOTHING
RETURNING id
