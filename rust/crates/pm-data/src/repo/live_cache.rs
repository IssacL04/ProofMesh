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

#[derive(Debug, Clone)]
struct VerificationsWatermark {
    source: String,
    max_run_id: i64,
    runs: i64,
    passed: i64,
    ms_total: f64,
}

#[derive(Debug)]
pub(super) struct LiveCache {
    capacity: Semaphore,
    lines: Mutex<Snapshot>,
    sessions: sessions::SessionsCache,
    verifications: StdMutex<Option<VerificationsWatermark>>,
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

    /// Append-only watermark aggregate for `verifications` totals. Avoids full
    /// table scans of 100k+ historical verification rows on every 5s live
    /// refresh by scanning only `run_id > cached_max_run_id` via the PK index.
    pub(super) async fn verifications_totals(
        &self,
        db: &mut PgConnection,
    ) -> Result<(i64, i64, f64), DataError> {
        let (source, max_run_id): (String, i64) = sqlx::query_as(
            "SELECT concat_ws('/', current_database(), pg_postmaster_start_time(),
                              pg_is_in_recovery(), pg_relation_filenode('verifications')),
                    coalesce((SELECT max(run_id) FROM verifications), 0)",
        )
        .fetch_one(&mut *db)
        .await?;

        let cached = self
            .verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        if let Some(prev) = cached.filter(|prev| prev.source == source) {
            if max_run_id == prev.max_run_id {
                return Ok((prev.runs, prev.passed, prev.ms_total));
            }
            if max_run_id > prev.max_run_id {
                let (delta_runs, delta_passed, delta_ms): (i64, i64, f64) = sqlx::query_as(
                    "SELECT count(*),
                            coalesce(sum(ok), 0)::bigint,
                            coalesce(sum(duration_ms::float8), 0)
                     FROM verifications
                     WHERE run_id > $1 AND run_id <= $2",
                )
                .bind(prev.max_run_id)
                .bind(max_run_id)
                .fetch_one(&mut *db)
                .await?;
                let next = VerificationsWatermark {
                    source,
                    max_run_id,
                    runs: prev.runs + delta_runs,
                    passed: prev.passed + delta_passed,
                    ms_total: prev.ms_total + delta_ms,
                };
                let mut slot = self.verifications.lock().unwrap_or_else(|e| e.into_inner());
                if slot
                    .as_ref()
                    .is_none_or(|cur| cur.source != next.source || next.max_run_id > cur.max_run_id)
                {
                    *slot = Some(next.clone());
                }
                return Ok((next.runs, next.passed, next.ms_total));
            }
        }

        let (runs, passed, ms_total): (i64, i64, f64) = sqlx::query_as(
            "SELECT count(*),
                    coalesce(sum(ok), 0)::bigint,
                    coalesce(sum(duration_ms::float8), 0)
             FROM verifications
             WHERE run_id <= $1",
        )
        .bind(max_run_id)
        .fetch_one(&mut *db)
        .await?;
        let fresh = VerificationsWatermark {
            source,
            max_run_id,
            runs,
            passed,
            ms_total,
        };
        let mut slot = self.verifications.lock().unwrap_or_else(|e| e.into_inner());
        if slot
            .as_ref()
            .is_none_or(|cur| cur.source != fresh.source || fresh.max_run_id >= cur.max_run_id)
        {
            *slot = Some(fresh);
        }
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
