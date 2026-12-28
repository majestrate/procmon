SELECT window_start, window_end, container_count, row_count, calls, errors, dropped, walks
FROM collector_flushes
WHERE window_end >= ?
  AND window_end <= ?
ORDER BY window_end DESC, id DESC
LIMIT ? OFFSET ?
