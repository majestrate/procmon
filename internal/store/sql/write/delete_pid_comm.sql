DELETE FROM pid_comm
WHERE NOT EXISTS (
    SELECT 1 FROM syscall_stats WHERE syscall_stats.pid_comm_id = pid_comm.id
)
