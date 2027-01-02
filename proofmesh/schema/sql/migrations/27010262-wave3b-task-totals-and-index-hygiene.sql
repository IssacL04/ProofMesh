-- Wave 3B: allow TASK_TOTALS merged count to use a tiny partial Index-Only Scan
-- instead of sequentially scanning the full tasks heap on every live refresh.

CREATE INDEX IF NOT EXISTS tasks_merged_present
    ON tasks (task_id)
    WHERE merged_source IS NOT NULL OR merged_manifest_json IS NOT NULL;
