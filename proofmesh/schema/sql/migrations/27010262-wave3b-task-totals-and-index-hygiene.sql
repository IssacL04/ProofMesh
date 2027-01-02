-- Wave 3B: allow TASK_TOTALS merged count to use a tiny partial Index-Only Scan
-- and drop two confirmed zero-scan redundant indexes observed on production.

CREATE INDEX IF NOT EXISTS tasks_merged_present
    ON tasks (task_id)
    WHERE merged_source IS NOT NULL OR merged_manifest_json IS NOT NULL;

DROP INDEX IF EXISTS verifications_node_epoch_tier_run;
DROP INDEX IF EXISTS nodes_paused_task_page;
