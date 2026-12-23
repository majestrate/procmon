INSERT INTO pid_comm (pid, tid, ppid, uid, comm, cgroup_path) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (pid, tid, ppid, uid, comm, cgroup_path) WHERE pid IS NOT NULL AND tid IS NOT NULL AND ppid IS NOT NULL AND uid IS NOT NULL AND cgroup_path IS NOT NULL DO NOTHING
RETURNING id
