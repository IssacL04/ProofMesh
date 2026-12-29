//! External verifier pool telemetry fetch, normalization, and cross-source merge.
//! Projections live in the parent `verifiers` module and per-lane math in `capacity`.
mod merge;

use super::super::import_evidence::{
    extract_worker_import_states, LivePoolImportEvidence, WorkerImportState,
};
use super::capacity;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OnceCell};

/// Loopback configuration for reading live external verifier pool counts from
/// `pm-legacy-verifier-bridge` (or directly from `pm-draft-server` when no
/// bridge is configured).
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalVerifierPoolConfig {
    pub url: String,
    pub token: Option<String>,
}

impl fmt::Debug for ExternalVerifierPoolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalVerifierPoolConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct ExternalVerifierPoolSnapshot {
    #[serde(default)]
    pub online_workers: usize,
    #[serde(default)]
    pub total_workers: usize,
    #[serde(default)]
    pub busy_slots: i64,
    #[serde(default)]
    pub total_slots: i64,
    #[serde(default)]
    pub queued_draft_jobs: i64,
    #[serde(default)]
    pub leased_jobs: i64,
    #[serde(default)]
    pub job_counts: BTreeMap<String, i64>,
    #[serde(default)]
    pub workers: Vec<Value>,
    #[serde(default)]
    pub attempt_classes: BTreeMap<String, i64>,
    #[serde(default)]
    pub queue_metrics_by_worker: BTreeMap<String, BTreeMap<String, i64>>,
    #[serde(default)]
    pub queue_metrics_by_member: BTreeMap<String, BTreeMap<String, i64>>,
    #[serde(default)]
    pub queued_max_wait_ms: Option<i64>,
    #[serde(default)]
    pub queue_wait_ms: Option<Value>,
    #[serde(default)]
    pub worker_attempt_ms: Option<Value>,
    #[serde(default)]
    pub peak_rss_mb: Option<Value>,
    #[serde(default)]
    pub sources_total: usize,
    #[serde(default)]
    pub sources_reported: usize,
    #[serde(default)]
    pub sources_unavailable: usize,
    #[serde(default)]
    pub details_truncated: bool,
    #[serde(default)]
    pub jobs_reported: bool,
    /// Proposed upstream full-pool per-lane summaries keyed by capacity lane
    /// (one entry per distinct non-replica source reporting that lane).
    /// Never read from persisted/external JSON directly.
    #[serde(skip)]
    pub lane_summaries: BTreeMap<String, Vec<capacity::LaneSummary>>,
    /// Pool-level partiality from conservative overlap merging, self-contradictory
    /// totals, or ignored malformed extension flags. Internal only.
    #[serde(default)]
    pub telemetry_partial: bool,
    /// Distinct (non-replica) sources merged into pool totals. Internal only.
    #[serde(default)]
    pub distinct_sources_reported: usize,
    /// All normalized observations per non-empty `worker_id` from distinct
    /// sources, used ONLY by `capacity::project` to build lane capability views.
    /// `workers` itself is never capability-merged, so import evidence, MCP
    /// `get_cluster_verifiers`, and `/api/verifiers` rows keep configured-priority
    /// first-row semantics.
    #[serde(skip)]
    pub capacity_capability_rows: BTreeMap<String, Vec<Value>>,
}

const POOL_CACHE_TTL: Duration = Duration::from_secs(2);
const POOL_FETCH_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const MAX_POOL_RESPONSE_BYTES: usize = 1_048_576;

pub(super) struct PoolSample {
    completed: Instant,
    snapshot: Option<ExternalVerifierPoolSnapshot>,
}

pub struct ExternalVerifierPoolClient {
    http: reqwest::Client,
    summary: Option<(String, Option<String>)>,
    trusted: Vec<(String, String)>,
    sources_total: usize,
    pub(super) cache: Mutex<Arc<OnceCell<PoolSample>>>,
    pub(super) latest_import_snapshot: Arc<RwLock<Option<Vec<WorkerImportState>>>>,
}

/// Shared identity rule for cross-source deduplication: only a non-empty string
/// `worker_id` identifies a worker across sources. Missing and empty-string
/// `worker_id` values are handled identically (never deduplicated against other
/// rows on that basis).
pub(super) fn non_empty_worker_id(row: &Value) -> Option<&str> {
    row.get("worker_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

pub(super) fn normalize_worker_row(raw: &Value, default_trusted: bool) -> Value {
    let mut obj = raw.as_object().cloned().unwrap_or_default();
    let trusted = obj
        .get("trusted")
        .and_then(Value::as_bool)
        .unwrap_or(default_trusted);
    let busy = obj
        .get("busy")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| obj.get("active_jobs").and_then(Value::as_i64).unwrap_or(0) > 0);
    let ready = obj.get("ready").and_then(Value::as_bool).unwrap_or(true);
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if ready {
                "ONLINE".into()
            } else {
                "PROBING".into()
            }
        });
    obj.entry("status".to_string())
        .or_insert_with(|| Value::String(status.clone()));
    obj.insert("trusted".into(), Value::Bool(trusted));
    obj.entry("ready".to_string()).or_insert(Value::Bool(ready));
    // The draft server reports readiness and busy state. The legacy bridge
    // reports shared-draft eligibility explicitly. Trust alone says neither.
    let shared = raw
        .get("participant_shared_drafts")
        .or_else(|| raw.pointer("/capabilities/participant_shared_drafts"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| !trusted && raw["ready"].is_boolean() && raw["busy"].is_boolean());
    obj.insert("participant_shared_drafts".into(), Value::Bool(shared));
    obj.entry("active_jobs".to_string())
        .or_insert(json!(i64::from(busy)));
    // Wire compatibility keeps max_concurrency numeric (default 1), while the
    // additive flag records whether upstream actually reported it so capacity
    // math never clamps explicit available_* down to the synthetic default.
    let max_concurrency_reported = obj.get("max_concurrency").and_then(Value::as_i64).is_some();
    obj.entry("max_concurrency".to_string()).or_insert(json!(1));
    obj.insert(
        "max_concurrency_reported".into(),
        Value::Bool(max_concurrency_reported),
    );
    // Compatibility counters stay numeric for existing clients; `jobs_reported`
    // distinguishes measured history (including a real 0) from filled zeros.
    let jobs_reported = raw
        .get("jobs_reported")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            raw.get("jobs_completed").and_then(Value::as_i64).is_some()
                && raw.get("jobs_failed").and_then(Value::as_i64).is_some()
        });
    obj.entry("jobs_completed".to_string()).or_insert(json!(0));
    obj.entry("jobs_failed".to_string()).or_insert(json!(0));
    obj.insert("jobs_reported".into(), Value::Bool(jobs_reported));
    obj.entry("health_status".to_string()).or_insert_with(|| {
        Value::String(
            match status.as_str() {
                "ONLINE" => "HEALTHY",
                "PROBING" => "STARTING",
                "QUARANTINED" => "QUARANTINED",
                _ => "OFFLINE",
            }
            .into(),
        )
    });
    // Defense-in-depth: never surface a non-static worker with chronic
    // environment faults (e.g. 0 passes with >=10 env faults or >=50% fault rate)
    // as HEALTHY / ready=true even when talking to an unpatched upstream server.
    // Requires measured completion history so unknown 0-fills cannot trigger it.
    let is_static = obj.get("auth_kind").and_then(Value::as_str) == Some("static");
    let env_faults = obj
        .get("environment_faults")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let completed = obj
        .get("jobs_completed")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let failed = obj
        .get("jobs_failed")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    let total_attempts = completed.saturating_add(failed);
    let chronic_env_faults = jobs_reported
        && !is_static
        && env_faults >= 10
        && (completed == 0 || env_faults.saturating_mul(2) >= total_attempts);
    if chronic_env_faults && obj.get("health_status").and_then(Value::as_str) == Some("HEALTHY") {
        obj.insert("health_status".into(), Value::String("DEGRADED".into()));
        obj.insert("ready".into(), Value::Bool(false));
        obj.insert("trusted_dispatch".into(), Value::Bool(false));
        obj.insert("available_slots".into(), json!(0));
        obj.insert("available_trusted_slots".into(), json!(0));
        obj.insert("available_draft_slots".into(), json!(0));
        obj.insert(
            "degraded_reason".into(),
            Value::String("CHRONIC_ENV_FAULTS".into()),
        );
        obj.remove("effective_kinds");
    }
    obj.entry("probe_pending".to_string())
        .or_insert(Value::Bool(status == "PROBING"));
    if !obj.contains_key("last_heartbeat_at") {
        if let Some(seen) = obj.get("last_seen").and_then(Value::as_f64) {
            if seen > 0.0 {
                obj.insert("last_heartbeat_at".into(), json!(seen));
            }
        }
    }
    let mut caps = obj
        .get("capabilities")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    caps.entry("participant_shared_drafts".to_string())
        .or_insert(Value::Bool(shared));
    obj.insert("capabilities".to_string(), Value::Object(caps));
    Value::Object(obj)
}

impl ExternalVerifierPoolClient {
    pub(crate) fn new(
        summary: Option<ExternalVerifierPoolConfig>,
        trusted: impl IntoIterator<Item = (String, String)>,
    ) -> Option<Self> {
        let trusted: Vec<_> = trusted.into_iter().collect();
        if summary.is_none() && trusted.is_empty() {
            return None;
        }
        let sources_total = trusted.len() + usize::from(summary.is_some());
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(POOL_FETCH_TIMEOUT)
            .build()
            .ok()?;
        let summary = summary.map(|config| {
            let base = config.url.trim_end_matches('/').to_string();
            let url = if base.ends_with("/internal/pool/summary") {
                base
            } else {
                format!("{base}/internal/pool/summary")
            };
            (url, config.token)
        });
        let trusted = trusted
            .into_iter()
            .map(|(url, token)| {
                let base = url.trim_end_matches('/').to_string();
                let stats_url = if base.ends_with("/v1/stats") {
                    base
                } else {
                    format!("{base}/v1/stats")
                };
                (stats_url, token)
            })
            .collect();
        Some(Self {
            http,
            summary,
            trusted,
            sources_total,
            cache: Mutex::default(),
            latest_import_snapshot: Arc::new(RwLock::new(None)),
        })
    }

    pub(crate) fn sources_total(&self) -> usize {
        self.sources_total
    }

    pub fn import_evidence(&self) -> LivePoolImportEvidence {
        LivePoolImportEvidence::new(Arc::clone(&self.latest_import_snapshot))
    }

    /// Refresh the cached external verifier pool telemetry and synchronously
    /// update the `LivePoolImportEvidence` snapshot (safe to call from
    /// background tasks without blocking request handlers).
    pub async fn refresh_import_evidence(&self) {
        let _ = self.fetch().await;
    }

    async fn fetch_one(
        http: &reqwest::Client,
        url: &str,
        token: Option<&str>,
    ) -> Option<merge::FetchedPoolReply> {
        let mut req = http.get(url);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let mut resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.ok()? {
            if bytes.len().saturating_add(chunk.len()) > MAX_POOL_RESPONSE_BYTES {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        let raw: Value = serde_json::from_slice(&bytes).ok()?;
        merge::FetchedPoolReply::from_json_value(raw)
    }

    pub(crate) async fn fetch(&self) -> Option<ExternalVerifierPoolSnapshot> {
        // A cache generation has one initializer, shared across dashboard,
        // direct pool and background requests. A cancelled read leaves the
        // cell available to a waiter. Never hold the generation lock over I/O.
        let cell = {
            let mut guard = self.cache.lock().await;
            if guard.get().is_some_and(|sample| {
                sample.snapshot.is_none() || sample.completed.elapsed() >= POOL_CACHE_TTL
            }) {
                *guard = Arc::default();
            }
            Arc::clone(&guard)
        };
        cell.get_or_init(|| async {
            let snapshot = self.read_upstreams().await;
            // A complete telemetry outage is unknown, not positive evidence
            // that the previous worker inventory is still available.
            let states = snapshot
                .as_ref()
                .map(|sample| extract_worker_import_states(&sample.workers));
            *self
                .latest_import_snapshot
                .write()
                .unwrap_or_else(|e| e.into_inner()) = states;
            PoolSample {
                completed: Instant::now(),
                snapshot,
            }
        })
        .await
        .snapshot
        .clone()
    }

    async fn read_upstreams(&self) -> Option<ExternalVerifierPoolSnapshot> {
        // Keep one timeout window for the draft pool and all trusted queues.
        // Preserve configured priority (trusted index order, then summary) when
        // duplicate workers are reported: first row wins verbatim.
        let mut reads = tokio::task::JoinSet::new();
        for (index, (url, token)) in self.trusted.iter().cloned().enumerate() {
            let http = self.http.clone();
            reads.spawn(async move {
                (
                    index,
                    true,
                    Self::fetch_one(&http, &url, Some(&token)).await,
                )
            });
        }
        if let Some((url, token)) = self.summary.clone() {
            let http = self.http.clone();
            reads.spawn(async move {
                (
                    usize::MAX,
                    false,
                    Self::fetch_one(&http, &url, token.as_deref()).await,
                )
            });
        }
        let mut replies = BTreeMap::new();
        while let Some(reply) = reads.join_next().await {
            if let Ok((index, trusted, Some(result))) = reply {
                replies.insert(index, (result, trusted));
            }
        }
        if replies.is_empty() {
            return None;
        }
        Some(merge::merge_replies(replies, self.sources_total))
    }
}
