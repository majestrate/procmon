INSERT INTO pid_comm (pid, tid, ppid, uid, comm) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (pid, tid, ppid, uid, comm) WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NOT NULL AND uid IS NOT NULL DO NOTHING
RETURNING id
