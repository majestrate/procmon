SELECT window_start, window_end, container_count, row_count, calls, errors, dropped, walks
FROM collector_flushes
WHERE (? = 0 OR window_end >= ?)
  AND (? = 0 OR window_end < ?)
ORDER BY window_end DESC
LIMIT ?
