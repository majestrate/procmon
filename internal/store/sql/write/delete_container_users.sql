DELETE FROM container_users
WHERE updated_at < ?
  AND NOT EXISTS (
      SELECT 1
      FROM syscall_stats AS s
      JOIN pid_comm AS p ON p.id = s.pid_comm_id
      WHERE s.container = container_users.container
        AND p.uid = container_users.uid
  )
RETURNING container, uid
