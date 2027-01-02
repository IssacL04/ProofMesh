//! Retain only dashboard projections for one snapshot per repository. Metadata,
//! periodic checks and misses all use the caller's REPEATABLE READ transaction.
//! Only async guards span database work. A late reader can evict a newer snapshot,
//! but a hit always needs the version observed by the current transaction.
use super::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};

mod nodes;
pub(super) mod sessions;

const VERIFICATIONS_TOTALS_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
struct VerificationsTotalsCache {
    source: String,
    refreshed_at: Instant,
    runs: i64,
    passed: i64,
    ms_total: f64,
}

#[derive(Debug)]
pub(super) struct LiveCache {
    capacity: Semaphore,
    lines: Mutex<Snapshot>,
    sessions: sessions::SessionsCache,
    verifications: StdMutex<Option<VerificationsTotalsCache>>,
}

#[derive(Debug, Default)]
struct Snapshot {
    scope: Scope,
    entries: HashMap<String, Arc<Entry>>,
    last_check: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Entry {
    version: String,
    checked: Instant,
    fingerprint: [u8; 64],
    lines: usize,
}

// A tuple's xmin is only 32 bits and may even belong to a frozen row.
// Bound reuse by the full transaction IDs of both read snapshots, including
// writers that were still in progress when the previous read began.
#[derive(Debug, Default)]
struct Scope {
    source: String,
    xmin: i64,
    xmax: i64,
}

impl Scope {
    async fn read(db: &mut PgConnection) -> Result<Self, DataError> {
        // Read once after METADATA has acquired the relation lock. No XID is
        // allocated, and none of the large proof columns is accessed here.
        let (source, xmin, xmax) = sqlx::query_as(
            "WITH snap AS MATERIALIZED (SELECT pg_current_snapshot() AS s)
             SELECT concat_ws('/', current_database(), pg_postmaster_start_time(),
                              pg_is_in_recovery(), pg_relation_filenode('nodes')),
                    pg_snapshot_xmin(s)::text::bigint, pg_snapshot_xmax(s)::text::bigint
             FROM snap",
        )
        .fetch_one(db)
        .await?;
        Ok(Self { source, xmin, xmax })
    }

    fn allows(&self, next: &Self, writer: i64) -> bool {
        // Before the first wrap a 32-bit writer cannot have been reused.
        // Afterwards a different writer with the same ID would have to fall
        // in [old.xmin, new.xmax). Reject ambiguous IDs and older snapshots.
        const XID_SPACE: i64 = 1_i64 << 32;
        self.source == next.source
            && self.xmin <= next.xmin
            && self.xmax <= next.xmax
            && (next.xmax <= XID_SPACE
                || (writer - self.xmin).rem_euclid(XID_SPACE) >= next.xmax - self.xmin)
    }
}

impl LiveCache {
    pub(super) fn new(read_connections: u32) -> Self {
        Self {
            // Different dashboard scopes and the leaderboard can all miss at
            // once. Leave room for authentication and interactive reads even
            // when there is no separate read pool. A one-slot pool must work.
            capacity: Semaphore::new((read_connections / 2).clamp(1, 2) as usize),
            lines: Mutex::default(),
            sessions: Default::default(),
            verifications: StdMutex::new(None),
        }
    }

    /// Bounded-TTL full-aggregate cache for `verifications` cluster totals.
    /// Avoids scanning 100k+ historical verification rows on every 5s live
    /// refresh while recomputing the exact full-table aggregate at least once
    /// per TTL window (and immediately on database/relation/filenode change),
    /// eliminating any permanent drift from out-of-order concurrent commits.
    pub(super) async fn verifications_totals(
        &self,
        db: &mut PgConnection,
    ) -> Result<(i64, i64, f64), DataError> {
        self.verifications_totals_with_ttl(db, VERIFICATIONS_TOTALS_TTL)
            .await
    }

    async fn verifications_totals_with_ttl(
        &self,
        db: &mut PgConnection,
        ttl: Duration,
    ) -> Result<(i64, i64, f64), DataError> {
        let source: String = sqlx::query_scalar(
            "SELECT concat_ws('/', current_database(), pg_postmaster_start_time(),
                              pg_is_in_recovery(), 'verifications'::regclass::oid,
                              pg_relation_filenode('verifications'))",
        )
        .fetch_one(&mut *db)
        .await?;

        if !ttl.is_zero() {
            let cached = self
                .verifications
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(prev) =
                cached.filter(|prev| prev.source == source && prev.refreshed_at.elapsed() < ttl)
            {
                return Ok((prev.runs, prev.passed, prev.ms_total));
            }
        }

        let (runs, passed, ms_total): (i64, i64, f64) = sqlx::query_as(
            "SELECT count(*),
                    coalesce(sum(ok), 0)::bigint,
                    coalesce(sum(duration_ms::float8), 0)
             FROM verifications",
        )
        .fetch_one(&mut *db)
        .await?;
        let fresh = VerificationsTotalsCache {
            source,
            refreshed_at: Instant::now(),
            runs,
            passed,
            ms_total,
        };
        *self.verifications.lock().unwrap_or_else(|e| e.into_inner()) = Some(fresh);
        Ok((runs, passed, ms_total))
    }

    /// Queue before checkout, never while holding a database connection.
    /// Online-only, health and other small queries bypass this budget.
    pub(super) async fn projection_permit(&self) -> SemaphorePermit<'_> {
        self.capacity
            .acquire()
            .await
            .expect("live projection semaphore stays open")
    }
}

#[cfg(test)]
mod verifications_tests {
    use super::*;
    use crate::PgPoolConfig;
    use sqlx::Connection;

    async fn live_full_aggregate(db: &mut PgConnection) -> (i64, i64, f64) {
        sqlx::query_as(
            "SELECT count(*),
                    coalesce(sum(ok), 0)::bigint,
                    coalesce(sum(duration_ms::float8), 0)
             FROM verifications",
        )
        .fetch_one(db)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn pg_verifications_totals_recovers_after_out_of_order_commits() {
        let Ok(dsn) = std::env::var("PROOFMESH_DATABASE_URL") else {
            assert_ne!(
                std::env::var("PROOFMESH_REQUIRE_PG_TEST").as_deref(),
                Ok("1")
            );
            return;
        };
        let admin = PgPoolHandle::connect(&PgPoolConfig::new(&dsn))
            .await
            .unwrap();
        let suffix: String = sqlx::query_scalar("SELECT replace(gen_random_uuid()::text, '-', '')")
            .fetch_one(admin.pool())
            .await
            .unwrap();
        let schema = format!("pm_verif_cache_{suffix}");
        crate::ensure_migration_schema(&admin, &schema)
            .await
            .unwrap();
        admin.close().await;

        let pool = PgPoolHandle::connect_isolated(&PgPoolConfig {
            max_connections: 6,
            ..PgPoolConfig::new(&dsn).with_schema(&schema)
        })
        .await
        .unwrap();
        crate::apply_schema_migrations(
            &pool,
            &crate::load_schema_bundle().unwrap(),
            1_700_000_000.,
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tasks(task_id,module_name,frozen_statement,imports,backend)
             VALUES ('t','Demo','True','[]','lean')",
        )
        .execute(pool.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO nodes(task_id,node_id,status,statement,imports,contributor,version)
             VALUES ('t','n1','OPEN','True','[]','author:1',1)",
        )
        .execute(pool.pool())
        .await
        .unwrap();

        let cache = LiveCache::new(4);

        // Start tx_low first so it allocates the smaller run_id, then hold it open.
        let mut tx_low = pool.begin_read_write().await.unwrap();
        let low_id: i64 = sqlx::query_scalar(
            "INSERT INTO verifications(
                 node_id, lease_epoch, tier, backend, ok, guard_ok,
                 duration_ms, lean_error_digest, verifiable_fact, compiler_checked
             ) VALUES ('n1', 1, 'FULL', 'lean', 1, 1, 120, '', 'ok', 1)
             RETURNING run_id",
        )
        .fetch_one(&mut *tx_low)
        .await
        .unwrap();

        // Start tx_high second so it allocates a larger run_id, and commit it first.
        let mut tx_high = pool.begin_read_write().await.unwrap();
        let high_id: i64 = sqlx::query_scalar(
            "INSERT INTO verifications(
                 node_id, lease_epoch, tier, backend, ok, guard_ok,
                 duration_ms, lean_error_digest, verifiable_fact, compiler_checked
             ) VALUES ('n1', 1, 'FULL', 'lean', 0, 1, 350, 'err', 'fail', 1)
             RETURNING run_id",
        )
        .fetch_one(&mut *tx_high)
        .await
        .unwrap();
        assert!(high_id > low_id, "expected higher sequence id for tx_high");
        tx_high.commit().await.unwrap();

        // Populate cache while only tx_high is committed.
        let mut ro1 = pool.begin_read_only().await.unwrap();
        let before = cache
            .verifications_totals_with_ttl(&mut ro1, Duration::from_secs(30))
            .await
            .unwrap();
        let exact_before = live_full_aggregate(&mut ro1).await;
        ro1.commit().await.unwrap();
        assert_eq!(before, exact_before);
        assert_eq!(before, (1, 0, 350.0));

        // Now commit tx_low out of order (smaller run_id committed after larger run_id).
        tx_low.commit().await.unwrap();

        // Within the TTL window, the cache serves the bounded cached snapshot.
        let mut ro2 = pool.begin_read_only().await.unwrap();
        let hit = cache
            .verifications_totals_with_ttl(&mut ro2, Duration::from_secs(30))
            .await
            .unwrap();
        ro2.commit().await.unwrap();
        assert_eq!(hit, (1, 0, 350.0));

        // Once the TTL expires, recomputation re-reads the full aggregate and
        // includes tx_low with zero permanent loss.
        let mut ro3 = pool.begin_read_only().await.unwrap();
        let refreshed = cache
            .verifications_totals_with_ttl(&mut ro3, Duration::ZERO)
            .await
            .unwrap();
        let exact_after = live_full_aggregate(&mut ro3).await;
        ro3.commit().await.unwrap();
        assert_eq!(refreshed, exact_after);
        assert_eq!(refreshed, (2, 1, 470.0));

        pool.close().await;
        let mut conn = PgConnection::connect(&dsn).await.unwrap();
        sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
    }
}
