ALTER TABLE task_merge_retries
    ADD COLUMN resource_streak INTEGER NOT NULL DEFAULT 0 CHECK (resource_streak >= 0);
