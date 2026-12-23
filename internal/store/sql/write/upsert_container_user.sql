INSERT INTO container_users (container, uid, container_uid, username, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (container, uid) DO UPDATE SET
    container_uid = COALESCE(excluded.container_uid, container_users.container_uid),
    username = COALESCE(excluded.username, container_users.username),
    updated_at = excluded.updated_at
