SELECT container, cgroup_id, parent_pid, parent_uid, parent_comm,
       child_pid, child_uid, child_comm, first_seen, last_seen
FROM process_forks
WHERE (? = 0 OR container = ?)
  AND (? = 0 OR parent_pid = ?)
  AND (? = 0 OR child_pid = ?)
  AND (? = 0 OR child_uid = ?)
  AND (? = 0 OR child_comm = ?)
  AND last_seen >= ?
  AND last_seen <= ?
ORDER BY last_seen DESC, container, parent_pid, child_pid, child_uid, child_comm
LIMIT ?
