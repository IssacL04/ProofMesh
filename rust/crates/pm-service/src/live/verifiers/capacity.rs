//! Per-lane telemetry from the deduplicated worker snapshot and, when present,
//! complete upstream per-lane summaries (#1383 / PMEV #30).
//! This projection grants no permissions, never mutates `pool.workers`, and
//! does not select workers or feed import evidence / job admission.
use super::upstream::non_empty_worker_id;
use super::ExternalVerifierPoolSnapshot;
use crate::verifier::lanes::{capacity_lane_for_capability, CAPACITY_LANES as LANES};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// Full-pool per-lane summary reported directly by an upstream (`capacity_by_lane`
/// proposed compatible field for PMEV #30, not yet published by upstream).
/// Unlike a worker detail sample, these figures are not bounded by upstream
/// detail row/byte cutoffs unless flagged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneSummary {
    pub reported: bool,
    pub workers: Option<i64>,
    pub free_slots: i64,
    pub partial: bool,
    pub queue_reported: bool,
    pub queued: i64,
}

pub(super) struct ProjectArgs<'a> {
    pub pool: Option<&'a ExternalVerifierPoolSnapshot>,
    pub pool_configured: bool,
    /// Configured source count, used when `pool` is `None` (total source outage).
    pub sources_total: usize,
    pub now: f64,
}

fn shared_draft_marker(worker: &Value) -> bool {
    worker
        .get("participant_shared_drafts")
        .and_then(Value::as_bool)
        .or_else(|| {
            worker
                .pointer("/capabilities/participant_shared_drafts")
                .and_then(Value::as_bool)
        })
        .unwrap_or(false)
}

/// Positive mathlib evidence consistent with `import_evidence` mathlib flag
/// semantics: explicit `mathlib` boolean wins (so `mathlib: false` never counts,
/// even if `verified_modules` lists Mathlib); when `mathlib` is missing or
/// non-boolean, `verified_modules` must explicitly contain `"Mathlib"`.
fn has_positive_mathlib_evidence(worker: &Value) -> bool {
    if let Some(flag) = worker.get("mathlib").and_then(Value::as_bool) {
        return flag;
    }
    worker
        .get("verified_modules")
        .and_then(Value::as_array)
        .is_some_and(|mods| {
            mods.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .any(|m| m == "Mathlib")
        })
}

fn supports(worker: &Value, lane: &str) -> bool {
    let draft_lane = matches!(lane, "L1" | "L1_MATHLIB");
    if !draft_lane && worker["trusted"] != true {
        return false;
    }
    // An explicit `effective_kinds` value (top-level or nested) takes precedence:
    // arrays (including empty) by membership; explicit null / non-array values
    // are respected and never fall through to `capability` or shared marker.
    if let Some(kinds) = worker
        .get("effective_kinds")
        .or_else(|| worker.pointer("/capabilities/effective_kinds"))
    {
        return kinds
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == lane));
    }
    if let Some(capability) = worker.get("capability") {
        let Some(capability) = capability.as_str() else {
            // Explicit `capability: null` or non-string is authoritative and
            // never falls back to the shared draft marker (only absence does).
            return false;
        };
        if let Some(mapped) = capacity_lane_for_capability(capability) {
            if mapped == lane {
                return true;
            }
        }
        // Shared draft marker is not short-circuited by an explicit capability,
        // but L1_MATHLIB extension is allowed ONLY for canonical `lean4:l1`
        // (never `lean4:l1-glue` or non-L1 owning capabilities) with positive
        // mathlib evidence. Missing mathlib evidence stays unknown (false).
        return lane == "L1_MATHLIB"
            && capability == "lean4:l1"
            && shared_draft_marker(worker)
            && has_positive_mathlib_evidence(worker);
    }
    draft_lane && shared_draft_marker(worker)
}

fn contributes(worker: &Value, now: f64) -> bool {
    if worker["status"] != "ONLINE" || worker["ready"] == false || worker["probe_pending"] == true {
        return false;
    }
    // An explicitly expired capacity lease never contributes free capacity,
    // even if a lagging upstream row still carries ready=true or non-zero slots.
    if let Some(expires_at) = worker["capacity_expires_at"].as_f64() {
        if expires_at <= now {
            return false;
        }
    }
    if let Some(cooldown_until) = worker["cooldown_until"].as_f64() {
        if cooldown_until > now {
            return false;
        }
    }
    true
}

/// Secondary observations may lend explicit `effective_kinds` to a lane view
/// ONLY while online, ready, non-probing, non-expired, non-cooldown and not
/// quarantined. Offline/quarantined/expired/stale source capabilities never mix
/// into a healthy row's slots.
fn capability_source_eligible(row: &Value, now: f64) -> bool {
    row["quarantined"] != true && row["status"] != "QUARANTINED" && contributes(row, now)
}

/// Build the per-row supported lane set for capacity projection ONLY.
/// Pure function over `p.workers` and the side observation map: `p.workers` is
/// never mutated, so `import_evidence` and MCP/admin worker rows are unaffected.
fn lane_kinds_for_row(
    row: &Value,
    pool: &ExternalVerifierPoolSnapshot,
    now: f64,
) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = LANES
        .iter()
        .filter(|lane| supports(row, lane))
        .map(|lane| (*lane).to_string())
        .collect();

    // Explicit empty / null / non-array `effective_kinds` on the primary row is
    // an authoritative statement and must never be overridden by other sources.
    let explicit_kinds_blocks_merge = row
        .get("effective_kinds")
        .or_else(|| row.pointer("/capabilities/effective_kinds"))
        .is_some_and(|v| v.as_array().is_none_or(|arr| arr.is_empty()));
    if explicit_kinds_blocks_merge {
        return set;
    }

    if let Some(wid) = non_empty_worker_id(row) {
        if let Some(observations) = pool.capacity_capability_rows.get(wid) {
            let mathlib_disabled = row.get("mathlib").and_then(Value::as_bool) == Some(false);
            for obs in observations {
                if !capability_source_eligible(obs, now) {
                    continue;
                }
                let kinds = obs
                    .get("effective_kinds")
                    .or_else(|| obs.pointer("/capabilities/effective_kinds"))
                    .and_then(Value::as_array);
                if let Some(kinds) = kinds {
                    for kind in kinds.iter().filter_map(Value::as_str) {
                        // Side-map borrowing must never bypass `supports`'s
                        // non-draft trust gate on the primary row (including
                        // the primary row's own observation in this map).
                        if !matches!(kind, "L1" | "L1_MATHLIB") && row["trusted"] != true {
                            continue;
                        }
                        // Never resurrect an explicit `mathlib: false` on the
                        // primary row from a secondary source's claim.
                        if kind == "L1_MATHLIB" && mathlib_disabled {
                            continue;
                        }
                        set.insert(kind.to_string());
                    }
                }
            }
        }
    }
    set
}

/// Returns `(free_slots, from_explicit_upstream_field)`.
/// `from_explicit_upstream_field` is true iff the figure came from an explicit
/// numeric `available_trusted_slots` / `available_draft_slots` (for L1_MATHLIB) or
/// `available_slots`, never from a `max_concurrency - active_jobs` estimate.
fn worker_free_slots(row: &Value, lane: &str) -> (i64, bool) {
    let slots = row["max_concurrency"].as_i64().unwrap_or(0).max(0);
    let active = row["active_jobs"].as_i64().unwrap_or(slots).max(0);
    let remaining = (slots - active).max(0);
    let max_reported = row
        .get("max_concurrency_reported")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| row.get("max_concurrency").and_then(Value::as_i64).is_some());
    // The server has already deducted live leases from all availability
    // fields. Older servers may only report the shared count or the ceiling.
    let field = if lane == "L1_MATHLIB" {
        "available_draft_slots"
    } else {
        "available_trusted_slots"
    };
    if max_reported {
        let shared = row["available_slots"]
            .as_i64()
            .unwrap_or(remaining)
            .clamp(0, remaining);
        if let Some(v) = row[field].as_i64() {
            return (v.clamp(0, shared), true);
        }
        if row["available_slots"].as_i64().is_some() {
            return (shared, true);
        }
        return (remaining, false);
    }
    // Upstream omitted `max_concurrency` (row carries wire default 1): explicit
    // availability is NOT clamped to the synthetic 1-slot physical ceiling.
    if let Some(v) = row[field].as_i64() {
        return (v.max(0), true);
    }
    if let Some(shared) = row["available_slots"].as_i64() {
        return (shared.max(0), true);
    }
    (remaining, false)
}

fn lane_entry(
    reported: bool,
    workers: i64,
    free_slots: i64,
    partial: bool,
    slots_explicit: bool,
) -> Value {
    let free_slots_reported = reported && !partial && slots_explicit;
    json!({
        "reported": reported, "workers": workers, "free_slots": free_slots,
        "queue_reported": false, "queued": 0,
        "partial": partial, "free_slots_reported": free_slots_reported,
    })
}

/// Build `(capacity, capacity_status)` shared by `/api/verifiers` and
/// `/api/cluster/live`'s `online.verifiers` (and admin overview's mirror).
/// `capacity` keeps its existing five compatibility fields per lane (`reported`,
/// `workers`, `free_slots`, `queue_reported`, `queued`, numbers never become
/// null) plus `partial` and `free_slots_reported`. Pool-level completeness and
/// source availability flags live in the sibling `capacity_status` object.
pub(super) fn project(args: ProjectArgs<'_>) -> (Value, Value) {
    let pool_unconfigured = args.pool.is_none() && !args.pool_configured;
    let pool_unavailable = if pool_unconfigured {
        false
    } else {
        match args.pool {
            None => args.pool_configured,
            Some(p) => p.sources_total > 0 && p.sources_reported == 0,
        }
    };

    // Defensive per-worker dedup using the SAME identity rule as upstream:
    // non-empty `worker_id` deduplicated (first row wins), missing/empty
    // `worker_id` rows never deduplicated against each other and retained in
    // `pool.workers` (lane capacity below still skips anonymous rows).
    let mut seen_ids = BTreeSet::new();
    let mut rows: Vec<&Value> = Vec::new();
    if let Some(p) = args.pool {
        for row in &p.workers {
            match non_empty_worker_id(row) {
                Some(wid) => {
                    if seen_ids.insert(wid.to_string()) {
                        rows.push(row);
                    }
                }
                None => rows.push(row),
            }
        }
    }

    let merged_kinds: Vec<BTreeSet<String>> = match args.pool {
        Some(p) => rows
            .iter()
            .map(|row| lane_kinds_for_row(row, p, args.now))
            .collect(),
        None => rows.iter().map(|_| BTreeSet::new()).collect(),
    };

    let mut capacity = Map::new();
    let mut any_lane_partial = false;
    for lane in LANES {
        let entry = if pool_unavailable || pool_unconfigured {
            lane_entry(false, 0, 0, false, false)
        } else if let Some(p) = args.pool {
            let mut reported = false;
            let mut row_workers = 0i64;
            let mut row_free_slots = 0i64;
            let mut all_counted_explicit = true;
            for (idx, row) in rows.iter().enumerate() {
                // Baseline lane rule: anonymous rows stay in `pool.workers` but
                // never set `reported` or contribute lane workers/slots.
                if non_empty_worker_id(row).is_none()
                    || row["quarantined"] == true
                    || row["status"] == "QUARANTINED"
                    || !merged_kinds[idx].contains(lane)
                {
                    continue;
                }
                reported = true;
                if !contributes(row, args.now) {
                    continue;
                }
                let (slots, explicit) = worker_free_slots(row, lane);
                row_workers += 1;
                row_free_slots = row_free_slots.saturating_add(slots);
                all_counted_explicit = all_counted_explicit && explicit;
            }

            if let Some(summaries) = p.lane_summaries.get(lane).filter(|s| !s.is_empty()) {
                // Deduplicate identical summaries by capacity figures (queue
                // wait/count fields merged leniently so volatile queue numbers
                // never manufacture a conflict between replicas of a lane).
                let mut candidates: Vec<LaneSummary> = Vec::with_capacity(summaries.len());
                for s in summaries {
                    if let Some(existing) = candidates.iter_mut().find(|c| {
                        c.reported == s.reported
                            && c.workers == s.workers
                            && c.free_slots == s.free_slots
                            && c.partial == s.partial
                    }) {
                        existing.queue_reported = existing.queue_reported && s.queue_reported;
                        existing.queued = existing.queued.max(s.queued);
                    } else {
                        candidates.push(s.clone());
                    }
                }
                // Number of distinct non-replica sources that supplied a summary
                // for this lane (`collect_lane_summaries` adds <=1 per source).
                let coverage_incomplete = p.distinct_sources_reported > 0
                    && summaries.len() < p.distinct_sources_reported;
                if candidates.len() == 1 {
                    let s = &candidates[0];
                    // Missing `workers` in summary never drags complete summary
                    // `free_slots` into partial; and truncated sample `workers`
                    // is never mixed into a `partial: false` complete row.
                    let partial = s.partial
                        || p.sources_unavailable > 0
                        || p.telemetry_partial
                        || coverage_incomplete;
                    let mut entry = if s.reported {
                        let w = match s.workers {
                            Some(w) => w.max(0),
                            None if !p.details_truncated && !p.telemetry_partial => {
                                row_workers.max(0)
                            }
                            None => 0,
                        };
                        // Summary free_slots comes from an explicit full-pool field.
                        lane_entry(true, w, s.free_slots.max(0), partial, true)
                    } else {
                        lane_entry(false, 0, 0, partial, false)
                    };
                    entry["queue_reported"] = json!(s.queue_reported);
                    entry["queued"] = json!(if s.queue_reported { s.queued } else { 0 });
                    entry
                } else {
                    // Distinct sources disagree on this lane's summary: never sum
                    // overlapping summaries, never mark complete; conservative
                    // max with partial=true and free_slots_reported=false.
                    let any_reported = candidates.iter().any(|s| s.reported);
                    let w = candidates
                        .iter()
                        .filter_map(|s| s.workers)
                        .max()
                        .unwrap_or(if p.details_truncated { 0 } else { row_workers })
                        .max(0);
                    let free = candidates
                        .iter()
                        .map(|s| s.free_slots)
                        .max()
                        .unwrap_or(0)
                        .max(0);
                    if any_reported {
                        lane_entry(true, w, free, true, false)
                    } else {
                        lane_entry(false, 0, 0, true, false)
                    }
                }
            } else {
                let partial =
                    p.details_truncated || p.sources_unavailable > 0 || p.telemetry_partial;
                // Only complete rows with explicit upstream slot evidence for
                // every counted worker are `free_slots_reported` (real 0 allowed).
                let slots_explicit = row_workers > 0 && all_counted_explicit;
                lane_entry(
                    reported,
                    row_workers,
                    row_free_slots,
                    partial,
                    slots_explicit,
                )
            }
        } else {
            lane_entry(false, 0, 0, false, false)
        };
        if entry["partial"] == true {
            any_lane_partial = true;
        }
        capacity.insert(lane.into(), entry);
    }

    let (sources_total, sources_reported) = match args.pool {
        Some(p)
            if p.sources_total == 0 && p.sources_reported == 0 && p.sources_unavailable == 0 =>
        {
            // Hand-built snapshot without per-source counters: keep 0/0/0 so
            // invariants hold without fabricating unavailable sources.
            (0usize, 0usize)
        }
        Some(p) => {
            let configured_extra = if args.pool_configured {
                args.sources_total
            } else {
                0
            };
            let total = p
                .sources_total
                .max(p.sources_reported)
                .max(configured_extra);
            let reported = p.sources_reported.min(total);
            (total, reported)
        }
        None => (args.sources_total, 0),
    };
    let sources_unavailable = sources_total.saturating_sub(sources_reported);
    let telemetry_partial =
        !pool_unavailable && !pool_unconfigured && args.pool.is_some_and(|p| p.telemetry_partial);
    let details_truncated =
        !pool_unavailable && !pool_unconfigured && args.pool.is_some_and(|p| p.details_truncated);
    let partial = !pool_unavailable
        && !pool_unconfigured
        && (any_lane_partial || sources_unavailable > 0 || telemetry_partial);
    let complete = !pool_unavailable && !pool_unconfigured && !partial;
    let status = json!({
        "complete": complete,
        "partial": partial,
        "unavailable": pool_unavailable,
        "sources_total": sources_total,
        "sources_reported": sources_reported,
        "sources_unavailable": sources_unavailable,
        "details_truncated": details_truncated,
    });
    (Value::Object(capacity), status)
}

#[cfg(test)]
pub(super) fn lanes_only(pool: Option<&ExternalVerifierPoolSnapshot>) -> Value {
    project(ProjectArgs {
        pool_configured: pool.is_some(),
        pool,
        sources_total: 0,
        now: 1_700_000_000.0,
    })
    .0
}

#[cfg(test)]
mod tests {
    use super::super::{live_verifiers_summary, normalize_worker_row};
    use super::*;

    fn lanes_for(pool: Option<&ExternalVerifierPoolSnapshot>) -> Value {
        lanes_only(pool)
    }

    #[test]
    fn unknown_capacity_does_not_copy_pool_totals_or_shared_queue() {
        let pool = ExternalVerifierPoolSnapshot {
            online_workers: 3,
            total_slots: 10,
            queued_draft_jobs: 7,
            ..Default::default()
        };
        let live = live_verifiers_summary(
            "remote",
            "lean",
            false,
            Some(&pool),
            true,
            1,
            1_700_000_000.0,
        );
        assert_eq!(live["total_slots"], 10);
        assert_eq!(live["queued"]["count"], 7);
        assert_eq!(live["jobs"]["QUEUED"], 7);
        assert_eq!(live["capacity"], lanes_for(None));
        for lane in LANES {
            assert_eq!(
                live["capacity"][lane],
                json!({
                    "reported": false, "workers": 0, "free_slots": 0, "queued": 0, "queue_reported": false,
                    "partial": false, "free_slots_reported": false,
                })
            );
        }
    }

    #[test]
    fn mixed_pool_counts_only_online_ready_workers_once_per_supported_lane() {
        let mut pool = ExternalVerifierPoolSnapshot::default();
        for raw in [
            json!({"worker_id":"draft","ready":true,"busy":false}),
            json!({"worker_id":"l1","capability":"lean4:l1","trusted":true,"max_concurrency":5,"active_jobs":2}),
            json!({"worker_id":"glue","capability":"lean4:l1-glue","trusted":true,"active_jobs":3}),
            json!({"worker_id":"l2","capability":"lean4:l2","trusted":true,"active_jobs":1}),
            json!({"worker_id":"idle","capability":"lean4:axioms","trusted":true,"status":"OFFLINE"}),
            json!({"worker_id":"probe","capability":"lean4:axioms","trusted":true,"probe_pending":true}),
            json!({"worker_id":"starting","status":"ONLINE","ready":false,"participant_shared_drafts":true}),
            json!({"worker_id":"build","trusted":true,"effective_kinds":["BUILD_L1","BUILD_L1","BUILD_L2"]}),
            json!({"worker_id":"certificate","capability":"lean4:certificate","trusted":true}),
            json!({"worker_id":"restricted","capabilities":{"effective_kinds":["L1","AXIOMS"]},"participant_shared_drafts":true}),
        ] {
            pool.workers.push(normalize_worker_row(&raw, false));
        }
        let lanes = lanes_for(Some(&pool));
        for (lane, workers, free) in [
            ("L1", 4, 5),
            ("L1_MATHLIB", 1, 1),
            ("L2", 1, 0),
            ("AXIOMS", 0, 0),
            ("BUILD_L1", 1, 1),
            ("BUILD_L2", 1, 1),
            ("CERTIFICATE", 1, 1),
        ] {
            assert_eq!(lanes[lane]["reported"], true, "{lane}");
            assert_eq!(lanes[lane]["workers"], workers, "{lane}");
            assert_eq!(lanes[lane]["free_slots"], free, "{lane}");
            assert_eq!(lanes[lane]["partial"], false, "{lane}");
            // Every counted slot here is estimated (or lane has 0 counted
            // workers), never reported by explicit available_* fields.
            assert_eq!(lanes[lane]["free_slots_reported"], false, "{lane}");
        }
    }

    #[test]
    fn trusted_and_draft_capacity_use_distinct_overlapping_slots() {
        let mut pool = ExternalVerifierPoolSnapshot::default();
        for raw in [
            json!({
                "worker_id": "shared", "trusted": true, "effective_kinds": ["L1","L1_MATHLIB"],
                "max_concurrency": 4, "active_jobs": 1, "available_slots": 2,
                "available_trusted_slots": 0, "available_draft_slots": 2,
            }),
            json!({
                "worker_id": "glue", "trusted": true, "capability": "lean4:l1-glue",
                "max_concurrency": 2, "active_jobs": 1, "available_slots": 0,
                "available_trusted_slots": 0, "available_draft_slots": 0,
            }),
            json!({
                "worker_id": "l2", "trusted": true, "capability": "lean4:l2",
                "max_concurrency": 4, "active_jobs": 0, "available_trusted_slots": 1,
            }),
        ] {
            pool.workers.push(normalize_worker_row(&raw, false));
        }
        let lanes = lanes_for(Some(&pool));
        assert_eq!(lanes["L1"]["reported"], true);
        assert_eq!(lanes["L1"]["workers"], 2);
        assert_eq!(lanes["L1"]["free_slots"], 0);
        assert_eq!(lanes["L1"]["free_slots_reported"], true);
        assert_eq!(lanes["L1_MATHLIB"]["free_slots"], 2);
        assert_eq!(lanes["L1_MATHLIB"]["free_slots_reported"], true);
        assert_eq!(lanes["L2"]["free_slots"], 1);
        assert_eq!(lanes["AXIOMS"]["reported"], false);

        // After the trusted job finishes, one of the same slots can take
        // either class. The physical ceiling is still four.
        let shared = &mut pool.workers[0];
        shared["active_jobs"] = json!(0);
        shared["available_trusted_slots"] = json!(1);
        let live = live_verifiers_summary(
            "remote",
            "lean",
            false,
            Some(&pool),
            true,
            1,
            1_700_000_000.0,
        );
        assert_eq!(live["capacity"]["L1"]["free_slots"], 1);
        assert_eq!(live["capacity"]["L1_MATHLIB"]["free_slots"], 2);
    }

    #[test]
    fn legacy_shared_counts_bound_free_slots_without_double_subtraction() {
        let mut row = json!({"max_concurrency": 4, "active_jobs": 1});
        assert_eq!(worker_free_slots(&row, "L1"), (3, false));
        row["available_slots"] = json!(2);
        assert_eq!(worker_free_slots(&row, "L1"), (2, true));
        row["available_slots"] = json!(0);
        assert_eq!(worker_free_slots(&row, "L1"), (0, true));
        row["available_slots"] = json!(9);
        assert_eq!(worker_free_slots(&row, "L1"), (3, true));
        row["available_trusted_slots"] = json!(-1);
        assert_eq!(worker_free_slots(&row, "L1"), (0, true));
    }

    #[test]
    fn missing_max_concurrency_does_not_clamp_explicit_available_slots() {
        // Raw upstream omitted max_concurrency and active_jobs but reported
        // available_slots=4. Normalized wire keeps max_concurrency=1, while
        // capacity math uses the explicit 4 instead of clamping to 1-0=1.
        let raw = json!({"worker_id": "no-max", "available_slots": 4, "effective_kinds": ["L1"]});
        let norm = normalize_worker_row(&raw, true);
        assert_eq!(norm["max_concurrency"], 1);
        assert_eq!(norm["max_concurrency_reported"], false);
        assert_eq!(worker_free_slots(&norm, "L1"), (4, true));

        let lane_raw = json!({
            "worker_id": "no-max-lane", "available_draft_slots": 3,
            "effective_kinds": ["L1_MATHLIB"],
        });
        let lane_norm = normalize_worker_row(&lane_raw, false);
        assert_eq!(worker_free_slots(&lane_norm, "L1_MATHLIB"), (3, true));

        // Explicit max_concurrency=1 IS a known physical ceiling of 1: clamp.
        let explicit_one = normalize_worker_row(
            &json!({"worker_id": "max-one", "max_concurrency": 1, "active_jobs": 0, "available_slots": 4}),
            true,
        );
        assert_eq!(explicit_one["max_concurrency_reported"], true);
        assert_eq!(worker_free_slots(&explicit_one, "L1"), (1, true));
    }

    #[test]
    fn estimated_zero_explicit_zero_and_unreported_are_distinguishable() {
        let est = normalize_worker_row(
            &json!({"worker_id": "est0", "trusted": true, "effective_kinds": ["L1"], "max_concurrency": 2, "active_jobs": 2}),
            true,
        );
        assert_eq!(worker_free_slots(&est, "L1"), (0, false));
        let expl = normalize_worker_row(
            &json!({"worker_id": "exp0", "trusted": true, "effective_kinds": ["L1"], "max_concurrency": 4, "active_jobs": 1, "available_slots": 1, "available_trusted_slots": 0}),
            true,
        );
        assert_eq!(worker_free_slots(&expl, "L1"), (0, true));

        let mut p_est = ExternalVerifierPoolSnapshot::default();
        p_est.workers.push(est);
        let mut p_exp = ExternalVerifierPoolSnapshot::default();
        p_exp.workers.push(expl);

        let e_est = &lanes_for(Some(&p_est))["L1"];
        let e_exp = &lanes_for(Some(&p_exp))["L1"];
        let e_unrep = &lanes_for(Some(&p_est))["AXIOMS"];
        assert_eq!(
            e_est,
            &json!({"reported": true, "workers": 1, "free_slots": 0, "queue_reported": false, "queued": 0, "partial": false, "free_slots_reported": false})
        );
        assert_eq!(
            e_exp,
            &json!({"reported": true, "workers": 1, "free_slots": 0, "queue_reported": false, "queued": 0, "partial": false, "free_slots_reported": true})
        );
        assert_eq!(
            e_unrep,
            &json!({"reported": false, "workers": 0, "free_slots": 0, "queue_reported": false, "queued": 0, "partial": false, "free_slots_reported": false})
        );
        assert_ne!(e_est, e_exp);
        assert_ne!(e_est, e_unrep);
        assert_ne!(e_exp, e_unrep);

        // Mixing an estimated-slot worker with an explicit-slot worker must not
        // label the sum as fully reported.
        let mut mixed = p_exp.clone();
        mixed.workers.push(normalize_worker_row(
            &json!({"worker_id": "est1", "trusted": true, "effective_kinds": ["L1"], "max_concurrency": 2, "active_jobs": 1}),
            true,
        ));
        let m_lanes = lanes_for(Some(&mixed));
        assert_eq!(m_lanes["L1"]["free_slots"], 1);
        assert_eq!(m_lanes["L1"]["free_slots_reported"], false);
    }

    #[test]
    fn unknown_and_untrusted_kinds_cannot_imply_capacity() {
        let mut pool = ExternalVerifierPoolSnapshot::default();
        for raw in [
            json!({"worker_id":"empty","effective_kinds":[],"participant_shared_drafts":true}),
            json!({"worker_id":"unknown","participant_shared_drafts":true,"capability":"unknown"}),
            json!({"worker_id":"unspecified"}),
            json!({"worker_id":"build","trusted":true,"capability":"lean4:module-build"}),
            json!({"worker_id":"draft","trusted":false,"capability":"lean4:l2"}),
            json!({"worker_id":"quarantined-l1","trusted":false,"status":"QUARANTINED","quarantined":true,"capability":"lean4:l1","effective_kinds":["L1","L1_MATHLIB"]}),
            json!({"effective_kinds":[]}),
        ] {
            pool.workers.push(normalize_worker_row(&raw, false));
        }
        assert_eq!(lanes_for(Some(&pool)), lanes_for(None));
    }

    #[test]
    fn explicit_empty_null_and_non_array_effective_kinds_are_respected() {
        for explicit in [json!([]), Value::Null, json!("L1"), json!(42), json!(true)] {
            let mut pool = ExternalVerifierPoolSnapshot::default();
            pool.workers.push(normalize_worker_row(
                &json!({
                    "worker_id": "explicit", "capability": "lean4:l1",
                    "participant_shared_drafts": true, "mathlib": true,
                    "effective_kinds": explicit, "max_concurrency": 4, "available_slots": 4,
                }),
                true,
            ));
            assert_eq!(
                lanes_for(Some(&pool)),
                lanes_for(None),
                "explicit {explicit}"
            );
        }
        // Explicit non-empty effective_kinds only grants listed lanes.
        let mut pool = ExternalVerifierPoolSnapshot::default();
        pool.workers.push(normalize_worker_row(
            &json!({
                "worker_id": "only-l2", "capability": "lean4:l1",
                "participant_shared_drafts": true, "mathlib": true,
                "effective_kinds": ["L2"], "trusted": true, "max_concurrency": 2, "available_trusted_slots": 2,
            }),
            true,
        ));
        let lanes = lanes_for(Some(&pool));
        assert_eq!(lanes["L2"]["reported"], true);
        assert_eq!(lanes["L1"]["reported"], false);
        assert_eq!(lanes["L1_MATHLIB"]["reported"], false);
    }

    #[test]
    fn explicit_null_or_non_string_capability_never_falls_back_to_shared_marker() {
        for explicit in [
            Value::Null,
            json!(42),
            json!(true),
            json!(["lean4:l1"]),
            json!({"name": "lean4:l1"}),
        ] {
            let mut pool = ExternalVerifierPoolSnapshot::default();
            pool.workers.push(normalize_worker_row(
                &json!({
                    "worker_id": "cap-explicit", "capability": explicit,
                    "participant_shared_drafts": true, "mathlib": true,
                    "trusted": true, "max_concurrency": 4, "available_slots": 4,
                }),
                true,
            ));
            assert_eq!(
                lanes_for(Some(&pool)),
                lanes_for(None),
                "explicit non-string capability {explicit} must not fall back to shared marker"
            );
        }

        // Only an absent `capability` key falls back to the legacy shared marker.
        let mut pool = ExternalVerifierPoolSnapshot::default();
        pool.workers.push(normalize_worker_row(
            &json!({
                "worker_id": "cap-absent",
                "participant_shared_drafts": true, "mathlib": true,
                "max_concurrency": 2, "available_draft_slots": 2,
            }),
            false,
        ));
        let lanes = lanes_for(Some(&pool));
        assert_eq!(lanes["L1"]["reported"], true);
        assert_eq!(lanes["L1_MATHLIB"]["reported"], true);
    }

    #[test]
    fn mathlib_missing_false_true_matrix_and_capability_gates() {
        // (capability, shared, mathlib, verified_modules, expected L1, expected L1_MATHLIB)
        // `None` means key absent on the wire; `Some(Value::Null)` is explicit JSON null.
        type MatrixCase = (
            Option<Value>,
            bool,
            Option<Value>,
            Option<Value>,
            bool,
            bool,
        );
        let cases: Vec<MatrixCase> = vec![
            // mathlib missing -> no L1_MATHLIB from shared marker on lean4:l1
            (Some(json!("lean4:l1")), true, None, None, true, false),
            // mathlib null -> non-boolean -> fallback to verified_modules (absent)
            (
                Some(json!("lean4:l1")),
                true,
                Some(json!(null)),
                None,
                true,
                false,
            ),
            // mathlib true + shared marker -> L1_MATHLIB yes
            (
                Some(json!("lean4:l1")),
                true,
                Some(json!(true)),
                None,
                true,
                true,
            ),
            // mathlib true but shared marker false -> L1 only (shared marker respected)
            (
                Some(json!("lean4:l1")),
                false,
                Some(json!(true)),
                None,
                true,
                false,
            ),
            // mathlib false never extended, even with shared marker and verified_modules
            (
                Some(json!("lean4:l1")),
                true,
                Some(json!(false)),
                Some(json!(["Mathlib"])),
                true,
                false,
            ),
            // verified_modules containing "Mathlib" with mathlib missing or null -> positive evidence
            (
                Some(json!("lean4:l1")),
                true,
                None,
                Some(json!(["Mathlib"])),
                true,
                true,
            ),
            (
                Some(json!("lean4:l1")),
                true,
                Some(json!(null)),
                Some(json!(["Mathlib"])),
                true,
                true,
            ),
            // only Mathlib submodule listed, not "Mathlib" itself -> insufficient for lane claim
            (
                Some(json!("lean4:l1")),
                true,
                None,
                Some(json!(["Mathlib.Tactic"])),
                true,
                false,
            ),
            // l1-glue maps to L1 only, never extrapolates L1_MATHLIB even with mathlib=true
            (
                Some(json!("lean4:l1-glue")),
                true,
                Some(json!(true)),
                Some(json!(["Mathlib"])),
                true,
                false,
            ),
            // non-L1 owning capabilities never infer L1 or L1_MATHLIB
            (
                Some(json!("lean4:l2")),
                true,
                Some(json!(true)),
                Some(json!(["Mathlib"])),
                false,
                false,
            ),
            (
                Some(json!("lean4:axioms")),
                true,
                Some(json!(true)),
                None,
                false,
                false,
            ),
            (
                Some(json!("lean4:module-build")),
                true,
                Some(json!(true)),
                None,
                false,
                false,
            ),
            (
                Some(json!("unknown")),
                true,
                Some(json!(true)),
                None,
                false,
                false,
            ),
            // No capability at all: legacy shared draft marker fallback supports L1 and L1_MATHLIB.
            (None, true, Some(json!(false)), None, true, true),
            (None, true, None, None, true, true),
            (None, false, Some(json!(true)), None, false, false),
        ];

        for (idx, (cap, shared, mathlib, modules, exp_l1, exp_math)) in
            cases.into_iter().enumerate()
        {
            let mut raw = json!({
                "worker_id": format!("w-{idx}"),
                "trusted": true, "status": "ONLINE", "ready": true,
                "participant_shared_drafts": shared,
                "max_concurrency": 2, "available_trusted_slots": 2, "available_draft_slots": 2,
            });
            if let Some(ref c) = cap {
                raw["capability"] = c.clone();
            }
            if let Some(m) = mathlib {
                raw["mathlib"] = m;
            }
            if let Some(vm) = modules {
                raw["verified_modules"] = vm;
            }
            let mut pool = ExternalVerifierPoolSnapshot::default();
            pool.workers.push(normalize_worker_row(&raw, true));
            let lanes = lanes_for(Some(&pool));
            assert_eq!(lanes["L1"]["reported"], exp_l1, "L1 case {idx}: {raw}");
            assert_eq!(
                lanes["L1_MATHLIB"]["reported"], exp_math,
                "L1_MATHLIB case {idx}: {raw}"
            );
            assert_eq!(
                lanes["L1_MATHLIB"]["free_slots_reported"], exp_math,
                "L1_MATHLIB free_slots_reported case {idx}"
            );
            // Single owning capability never implies unrelated lanes.
            assert_eq!(
                lanes["L2"]["reported"],
                cap == Some(json!("lean4:l2")),
                "L2 case {idx}"
            );
            assert_eq!(
                lanes["AXIOMS"]["reported"],
                cap == Some(json!("lean4:axioms")),
                "AXIOMS case {idx}"
            );
        }
    }

    #[test]
    fn expired_capacity_and_cooldown_do_not_contribute_even_if_ready_is_true() {
        let now = 1_700_000_000.0;
        let mut pool = ExternalVerifierPoolSnapshot::default();
        for raw in [
            json!({"worker_id":"fresh","effective_kinds":["L1"],"ready":true,"status":"ONLINE","max_concurrency":4,"available_slots":3,"available_trusted_slots":3,"capacity_expires_at":now + 60.0}),
            json!({"worker_id":"expired","effective_kinds":["L1"],"ready":true,"status":"ONLINE","max_concurrency":4,"available_slots":4,"available_trusted_slots":4,"capacity_expires_at":now}),
            json!({"worker_id":"cooling","effective_kinds":["L1"],"ready":true,"status":"ONLINE","max_concurrency":4,"available_slots":4,"available_trusted_slots":4,"cooldown_until":now + 30.0}),
            json!({"worker_id":"no-lease-field","effective_kinds":["L1"],"ready":true,"status":"ONLINE","max_concurrency":2,"available_trusted_slots":2}),
        ] {
            pool.workers.push(normalize_worker_row(&raw, false));
        }
        let lanes = lanes_only(Some(&pool));
        assert_eq!(lanes["L1"]["workers"], 2);
        assert_eq!(lanes["L1"]["free_slots"], 5);
        assert_eq!(lanes["L1"]["free_slots_reported"], true);
    }
}
