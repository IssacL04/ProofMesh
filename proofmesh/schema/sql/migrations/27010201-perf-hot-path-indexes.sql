-- Wave 1 performance hardening:
-- 1. Replace PL/pgSQL EXCEPTION-block JSON helpers with PG16 native
--    pg_input_is_valid(..., 'jsonb') in inlineable LANGUAGE SQL IMMUTABLE
--    functions, eliminating per-row subtransaction savepoint overhead across
--    task catalogue, auth, merge, and profile queries.
-- 2. Add missing hot-path partial and lookup indexes for active sessions,
--    pending replan proposals, auth/session cleanup, web notices, reflector
--    rejection views, and internal score rollups.

CREATE OR REPLACE FUNCTION pm_json_valid(doc TEXT) RETURNS BOOLEAN
LANGUAGE SQL IMMUTABLE AS $$
    SELECT doc IS NOT NULL AND pg_input_is_valid(doc, 'jsonb');
$$;

CREATE OR REPLACE FUNCTION pm_json_extract_jsonb(doc TEXT, path TEXT) RETURNS JSONB
LANGUAGE SQL IMMUTABLE AS $$
    SELECT CASE
        WHEN doc IS NULL OR path IS NULL OR NOT pg_input_is_valid(doc, 'jsonb') THEN NULL
        WHEN path = '$' THEN doc::jsonb
        WHEN left(path, 2) = '$.' THEN jsonb_extract_path(doc::jsonb, VARIADIC string_to_array(substring(path FROM 3), '.'))
        ELSE jsonb_extract_path(doc::jsonb, VARIADIC string_to_array(path, '.'))
    END;
$$;

CREATE OR REPLACE FUNCTION pm_json_array_length(doc TEXT) RETURNS INTEGER
LANGUAGE SQL IMMUTABLE AS $$
    SELECT CASE
        WHEN doc IS NOT NULL AND pg_input_is_valid(doc, 'jsonb') AND jsonb_typeof(doc::jsonb) = 'array'
        THEN jsonb_array_length(doc::jsonb)
        ELSE 0
    END;
$$;

-- Index only active sessions by session_id (BIGINT) rather than raw agent_id,
-- because historical agent_id suffixes can exceed PostgreSQL's 8191-byte B-tree
-- entry limit (verified by pg_migration_integration::postgres_schema_migrations_contract).
CREATE INDEX IF NOT EXISTS contrib_active_session
    ON contribution_sessions (session_id)
    WHERE outcome = 'ACTIVE';

CREATE INDEX IF NOT EXISTS contrib_active_member_session
    ON contribution_sessions (left(member_key, 128), session_id)
    WHERE outcome = 'ACTIVE';

CREATE INDEX IF NOT EXISTS replan_proposals_pending_target
    ON replan_proposals (target_node_id, proposal_id)
    INCLUDE (task_id)
    WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS github_sessions_expires_at
    ON github_sessions (expires_at);

CREATE INDEX IF NOT EXISTS github_sessions_github_id
    ON github_sessions (github_id);

CREATE INDEX IF NOT EXISTS github_flows_expires_at
    ON github_flows (expires_at);

CREATE INDEX IF NOT EXISTS prover_instances_issuer_hash
    ON prover_instances (issuer_hash)
    WHERE issuer_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS global_notices_active_audience_id
    ON global_notices (audience, id DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS ext_verif_jobs_member_lower_op
    ON external_verification_jobs (lower(authenticated_member), operation, updated_at DESC)
    WHERE authenticated_member IS NOT NULL;

CREATE INDEX IF NOT EXISTS pm_deliveries_author_lower
    ON pm_deliveries (lower(author_id));

CREATE INDEX IF NOT EXISTS internal_score_events_member_lower
    ON internal_score_events (lower(member_id), created_at);
