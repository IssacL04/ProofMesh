//! Projections for `GET /api/verifiers` and `GET /api/admin/overview` (#1003).
//!
//! Built-in verifier tables (`verifier_workers`, `verification_jobs`, ...) were
//! retired in migration 0026 (#1018) when verification moved to the independent
//! `ProofMesh-Verifier` repository. These projections preserve the stable JSON
//! wire contracts and enrich live pools from external verifier endpoints.
//! Upstream fetching/normalization lives in `upstream`; per-lane math in `capacity`.

mod capacity;
mod upstream;

use super::{redact, schedule, LiveService, LiveSnapshot};
use pm_data::SystemRepository;
use pm_domain::{BroadcastOverviewRaw, DomainError};
pub(crate) use upstream::ExternalVerifierPoolSnapshot;
pub use upstream::{ExternalVerifierPoolClient, ExternalVerifierPoolConfig};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[cfg(test)]
use upstream::normalize_worker_row;

const JOB_STATUSES: [&str; 8] = [
    "QUEUED",
    "CLAIMED",
    "DONE",
    "FAILED",
    "FAILED_ENV",
    "FAILED_RESOURCE",
    "FAILED_TRANSPORT",
    "EXPIRED",
];

/// Fields exposed per worker inside `GET /api/admin/overview` (`live.workers`).
/// Hardware fields (`hardware`, `hardware_at`) are intentionally excluded to
/// match `proofmesh-web`'s `AdminWorker` contract.
const ADMIN_WORKER_FIELDS: [&str; 30] = [
    "trusted_dispatch",
    "verification_checks",
    "environment_faults",
    "canary_passed",
    "canary_failed",
    "quarantined",
    "quarantine_reason",
    "worker_id",
    "display_name",
    "member_id",
    "status",
    "ready",
    "trusted",
    "participant_shared_drafts",
    "active_jobs",
    "max_concurrency",
    "available_slots",
    "available_trusted_slots",
    "available_draft_slots",
    "capacity_reason",
    "capacity_expires_at",
    "worker_version",
    "health_status",
    "last_selfcheck",
    "selfcheck_due_at",
    "cooldown_reason",
    "cooldown_until",
    "cooldown_note",
    "capability_health",
    "probe_pending",
];

fn zero_jobs() -> BTreeMap<&'static str, i64> {
    JOB_STATUSES.into_iter().map(|status| (status, 0)).collect()
}

fn project_jobs(pool: &ExternalVerifierPoolSnapshot) -> BTreeMap<&'static str, i64> {
    let mut jobs = zero_jobs();
    for &status in &JOB_STATUSES {
        if let Some(&count) = pool.job_counts.get(status) {
            jobs.insert(status, count.max(0));
        }
    }
    if jobs.get("FAILED_ENV").copied().unwrap_or(0) == 0 {
        let worker_env_faults: i64 = pool
            .workers
            .iter()
            .filter_map(|w| w.get("environment_faults").and_then(Value::as_i64))
            .filter(|&v| v > 0)
            .sum();
        if worker_env_faults > 0 {
            jobs.insert("FAILED_ENV", worker_env_faults);
        }
    }
    jobs.insert("QUEUED", pool.queued_draft_jobs.max(0));
    jobs.insert("CLAIMED", pool.leased_jobs.max(pool.busy_slots).max(0));
    jobs
}

/// Build the `online.verifiers` summary block for `GET /api/cluster/live`,
/// optionally enriched with live counts from the external verifier bridge.
pub(super) fn live_verifiers_summary(
    mode: &str,
    backend: &str,
    include_private_details: bool,
    pool: Option<&ExternalVerifierPoolSnapshot>,
    pool_configured: bool,
    pool_sources_total: usize,
    now: f64,
) -> Value {
    let mut jobs = zero_jobs();
    let (online_workers, total_workers, busy_slots, total_slots, queued_count) = match pool {
        Some(p) => {
            jobs = project_jobs(p);
            let queued = jobs["QUEUED"];
            (
                p.online_workers,
                p.total_workers.max(p.online_workers),
                p.busy_slots.max(0),
                p.total_slots.max(0),
                queued,
            )
        }
        None => (0, 0, 0, 0, 0),
    };
    let (
        attempt_classes,
        queue_metrics,
        max_wait_ms,
        queue_wait_ms,
        worker_attempt_ms,
        peak_rss_mb,
    ) = match pool {
        Some(p) => (
            json!(p.attempt_classes),
            if include_private_details {
                json!({
                    "by_class": p.attempt_classes,
                    "by_worker": p.queue_metrics_by_worker,
                    "by_member": p.queue_metrics_by_member,
                })
            } else {
                json!({
                    "by_class": p.attempt_classes,
                    "by_worker": {},
                    "by_member": {},
                })
            },
            json!(p.queued_max_wait_ms),
            p.queue_wait_ms
                .clone()
                .unwrap_or_else(|| json!({"p50": null, "p95": null, "max": null})),
            p.worker_attempt_ms
                .clone()
                .unwrap_or_else(|| json!({"samples": 0, "p50": null, "p95": null})),
            p.peak_rss_mb
                .clone()
                .unwrap_or_else(|| json!({"samples": 0, "p50": null, "p95": null, "max": null})),
        ),
        None => (
            json!({}),
            json!({"by_class": {}, "by_worker": {}, "by_member": {}}),
            Value::Null,
            json!({"p50": null, "p95": null, "max": null}),
            json!({"samples": 0, "p50": null, "p95": null}),
            json!({"samples": 0, "p50": null, "p95": null, "max": null}),
        ),
    };
    let (lane_capacity, capacity_status) = capacity::project(capacity::ProjectArgs {
        pool,
        pool_configured,
        sources_total: pool_sources_total,
        now,
    });
    let mut summary = json!({
        "online_workers": online_workers,
        "total_workers": total_workers,
        "busy_slots": busy_slots,
        "total_slots": total_slots,
        "verifier_mode": mode,
        "backend": backend,
        "jobs": jobs,
        "jobs_reported": pool.is_some_and(|p| p.jobs_reported),
        "capacity": lane_capacity,
        "capacity_status": capacity_status,
        "capacity_alerts": [],
        "attempt_classes": attempt_classes,
        "module_builds": {},
        "quorum_conflicts": 0,
        "queue_metrics": queue_metrics,
        "queued": {"count": queued_count, "max_wait_ms": max_wait_ms},
        "queue_wait_ms": queue_wait_ms,
        "worker_attempt_ms": worker_attempt_ms,
        "peak_rss_mb": peak_rss_mb,
    });
    if include_private_details {
        summary["build_details"] = json!([]);
    }
    summary
}

/// Build the `GET /api/verifiers` snapshot matching `proofmesh-web`'s
/// `VerifierPool` contract, optionally enriched by the external verifier bridge.
pub(super) fn project_verifier_pool<R, S: SystemRepository>(
    svc: &LiveService<R, S>,
    pool: Option<&ExternalVerifierPoolSnapshot>,
    pool_configured: bool,
    pool_sources_total: usize,
    now: f64,
) -> Result<LiveSnapshot, DomainError> {
    let runtime = svc.runtime()?;
    let mut jobs = zero_jobs();
    let (workers, online_workers, total_workers, busy_slots, total_slots, queued_count) = match pool
    {
        Some(p) => {
            jobs = project_jobs(p);
            let queued = jobs["QUEUED"];
            (
                p.workers.clone(),
                p.online_workers,
                p.total_workers.max(p.online_workers),
                p.busy_slots.max(0),
                p.total_slots.max(0),
                queued,
            )
        }
        None => (Vec::new(), 0, 0, 0, 0, 0),
    };
    let (
        attempt_classes,
        queue_metrics,
        max_wait_ms,
        queue_wait_ms,
        worker_attempt_ms,
        peak_rss_mb,
    ) = match pool {
        Some(p) => (
            json!(p.attempt_classes),
            json!({
                "by_class": p.attempt_classes,
                "by_worker": p.queue_metrics_by_worker,
                "by_member": p.queue_metrics_by_member,
            }),
            json!(p.queued_max_wait_ms),
            p.queue_wait_ms
                .clone()
                .unwrap_or_else(|| json!({"p50": null, "p95": null, "max": null})),
            p.worker_attempt_ms
                .clone()
                .unwrap_or_else(|| json!({"samples": 0, "p50": null, "p95": null})),
            p.peak_rss_mb
                .clone()
                .unwrap_or_else(|| json!({"samples": 0, "p50": null, "p95": null, "max": null})),
        ),
        None => (
            json!({}),
            json!({"by_class": {}, "by_worker": {}, "by_member": {}}),
            Value::Null,
            json!({"p50": null, "p95": null, "max": null}),
            json!({"samples": 0, "p50": null, "p95": null}),
            json!({"samples": 0, "p50": null, "p95": null, "max": null}),
        ),
    };
    let (lane_capacity, capacity_status) = capacity::project(capacity::ProjectArgs {
        pool,
        pool_configured,
        sources_total: pool_sources_total,
        now,
    });
    let mut payload = json!({
        "verifier_mode": runtime.verifier_mode,
        "backend": runtime.backend,
        "online_workers": online_workers,
        "total_workers": total_workers,
        "busy_slots": busy_slots,
        "total_slots": total_slots,
        "jobs": jobs,
        "jobs_reported": pool.is_some_and(|p| p.jobs_reported),
        "workers": workers,
        "capacity": lane_capacity,
        "capacity_status": capacity_status,
        "capacity_alerts": [],
        "attempt_classes": attempt_classes,
        "module_builds": {},
        "quorum_conflicts": 0,
        "queue_metrics": queue_metrics,
        "queued": {"count": queued_count, "max_wait_ms": max_wait_ms},
        "queue_wait_ms": queue_wait_ms,
        "worker_attempt_ms": worker_attempt_ms,
        "peak_rss_mb": peak_rss_mb,
    });
    redact(&mut payload, &svc.secrets);
    let etag = verifiers_etag(&payload);
    Ok(LiveSnapshot { payload, etag })
}

/// Stable weak ETag for `GET /api/verifiers`, stripping wall-clock-sensitive
/// heartbeat timestamps and queued wait age so idle polls hit `304 Not Modified`.
pub fn verifiers_etag(payload: &Value) -> String {
    let mut state = payload.clone();
    if let Some(workers) = state.get_mut("workers").and_then(Value::as_array_mut) {
        for worker in workers.iter_mut().filter_map(Value::as_object_mut) {
            for volatile in [
                "last_heartbeat_at",
                "last_seen",
                "capacity_expires_at",
                "hardware_at",
                "last_selfcheck",
                "selfcheck_due_at",
                "cooldown_until",
            ] {
                worker.remove(volatile);
            }
        }
    }
    if let Some(queued) = state.get_mut("queued") {
        *queued = json!({"count": queued["count"]});
    }
    let mut encoded = String::new();
    super::snapshot::python_json(&json!([false, state]), &mut encoded);
    format!("W/\"{}\"", hex::encode(Sha256::digest(encoded.as_bytes())))
}

/// Filter live external verifier workers belonging to one member for
/// `POST /auth/github/account`, excluding hardware fields.
pub(super) fn project_member_workers(
    pool: &ExternalVerifierPoolSnapshot,
    member_id: &str,
) -> Vec<Value> {
    pool.workers
        .iter()
        .filter(|w| {
            w.get("member_id")
                .and_then(Value::as_str)
                .is_some_and(|m| m.eq_ignore_ascii_case(member_id))
        })
        .map(|worker| {
            let mut out = Map::new();
            for field in ADMIN_WORKER_FIELDS {
                if let Some(val) = worker.get(field) {
                    out.insert(field.into(), val.clone());
                }
            }
            for extra in [
                "jobs_completed",
                "jobs_failed",
                "jobs_reported",
                "last_heartbeat_at",
            ] {
                if let Some(val) = worker.get(extra) {
                    out.insert(extra.into(), val.clone());
                }
            }
            Value::Object(out)
        })
        .collect()
}

/// Extract `AdminOverview.live` from a private cluster live snapshot,
/// preserving only non-hardware admin worker metadata.
#[cfg(test)]
pub(super) fn project_admin_live(live: &Value, verifier_mode: &str) -> Value {
    let workers = live["leaderboards"]["verifiers"]
        .as_array()
        .map(Vec::as_slice);
    project_admin_live_with_workers(live, verifier_mode, workers)
}

pub(super) fn project_admin_live_with_workers(
    live: &Value,
    verifier_mode: &str,
    pool_workers: Option<&[Value]>,
) -> Value {
    let online = &live["online"];
    let mut metrics = json!({
        "runtime": live["runtime"],
        "outcomes": live["outcomes"],
        "alerts": live["alerts"],
        "online": {
            "total_nodes": online["total_nodes"],
            "role_counts": online["role_counts"],
            "planners": online["planners"]["count"],
            "provers": online["provers"]["count"],
            "verifiers": online["verifiers"],
        },
    });
    if verifier_mode == "remote" {
        let workers: Vec<Value> = pool_workers
            .map(|items| {
                items
                    .iter()
                    .map(|worker| {
                        let mut out = Map::new();
                        for field in ADMIN_WORKER_FIELDS {
                            if let Some(val) = worker.get(field) {
                                out.insert(field.into(), val.clone());
                            }
                        }
                        Value::Object(out)
                    })
                    .collect()
            })
            .unwrap_or_default();
        metrics["workers"] = Value::Array(workers);
    }
    metrics
}

/// Project `BroadcastOverviewRaw` into `AdminOverview.broadcasts` and scrub any
/// configured credentials from notice bodies or lease holders.
pub(super) fn project_broadcasts_overview(raw: BroadcastOverviewRaw, secrets: &[String]) -> Value {
    let notices: Vec<Value> = raw
        .notices
        .into_iter()
        .map(|n| {
            json!({
                "id": n.id,
                "publisher": n.publisher,
                "request_key": n.request_key,
                "audience": n.audience,
                "body": n.body,
                "level": n.level,
                "public": n.public,
                "action": n.action,
                "task_id": n.task_id,
                "created_at": n.created_at,
                "starts_at": n.starts_at,
                "expires_at": n.expires_at,
                "deadline": n.deadline,
                "revoked_at": n.revoked_at,
                "revoked_by": n.revoked_by,
                "delivered": n.delivered,
                "acknowledged": n.acknowledged,
            })
        })
        .collect();
    let leases: Vec<Value> = raw
        .leases
        .into_iter()
        .map(|lease| {
            json!({
                "queue": lease.queue,
                "holder": lease.holder,
                "expires_at": lease.expires_at,
            })
        })
        .collect();
    let mut payload = json!({
        "schedule": schedule(&raw.schedule),
        "notices": notices,
        "leases": leases,
    });
    redact(&mut payload, secrets);
    payload
}

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod tests;
