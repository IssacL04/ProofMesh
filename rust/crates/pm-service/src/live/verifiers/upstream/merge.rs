//! Pure cross-source merge of external verifier pool replies (#1383).
//! Replica collapse compares full raw JSON (including unknown identity fields);
//! overlap components combine counters without double counting shared queues,
//! jobs, or overlapping truncated full-window totals. No network I/O lives here.
use super::super::capacity;
use super::{non_empty_worker_id, normalize_worker_row, ExternalVerifierPoolSnapshot};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Deserialize)]
struct UpstreamPoolReply {
    #[serde(default)]
    online_workers: usize,
    #[serde(default)]
    total_workers: Option<usize>,
    #[serde(default)]
    ready_workers: Option<usize>,
    #[serde(default)]
    busy_workers: Option<i64>,
    #[serde(default)]
    busy_slots: Option<i64>,
    #[serde(default)]
    total_slots: Option<i64>,
    #[serde(default)]
    queued_trusted_jobs: Option<i64>,
    #[serde(default)]
    queued_draft_jobs: i64,
    #[serde(default)]
    queued_jobs: i64,
    #[serde(default)]
    leased_jobs: Option<i64>,
    #[serde(default)]
    done_jobs: Option<i64>,
    #[serde(default)]
    failed_jobs: Option<i64>,
    #[serde(default)]
    jobs: BTreeMap<String, i64>,
    #[serde(default)]
    workers: Vec<Value>,
    #[serde(default)]
    attempt_classes: BTreeMap<String, i64>,
    #[serde(default)]
    queue_metrics: Option<Value>,
    #[serde(default)]
    queued: Option<Value>,
    #[serde(default)]
    queue_wait_ms: Option<Value>,
    #[serde(default)]
    worker_attempt_ms: Option<Value>,
    #[serde(default)]
    peak_rss_mb: Option<Value>,
    /// Proposed PMEV #30 full-pool per-lane summary map (awaiting upstream
    /// field-name alignment); absent on current upstream `/v1/stats`.
    #[serde(default)]
    capacity_by_lane: Option<Value>,
    /// Proposed PMEV #30 explicit detail truncation flag. Kept lenient so a
    /// non-boolean value never rejects the whole source.
    #[serde(default)]
    workers_truncated: Option<Value>,
    /// Proposed explicit marker that historical job counters were (not) collected.
    /// Kept lenient for the same reason.
    #[serde(default)]
    jobs_reported: Option<Value>,
}

pub(super) struct FetchedPoolReply {
    reply: UpstreamPoolReply,
    raw: Value,
}

impl FetchedPoolReply {
    /// Parse full raw JSON (preserving unknown identity fields for replica
    /// comparison) and lenient typed fields. Non-object JSON is rejected.
    pub(super) fn from_json_value(raw: Value) -> Option<Self> {
        if !raw.is_object() {
            return None;
        }
        let reply: UpstreamPoolReply = serde_json::from_value(raw.clone()).ok()?;
        Some(Self { reply, raw })
    }
}

struct DistinctSource {
    reply: UpstreamPoolReply,
    norm_rows: Vec<Value>,
    pool_id: Option<String>,
    truncated: bool,
    inconsistent_totals: bool,
    jobs_reported: bool,
    metrics: SourceMetrics,
}

/// Pure per-source metrics (never read cross-source dedup state, so merging
/// cannot depend on which source arrived first).
struct SourceMetrics {
    reported_online: i64,
    reported_total: i64,
    busy_reported: i64,
    slots_reported: i64,
    queued: i64,
    claimed: i64,
    done: i64,
    failed: i64,
    failed_env: i64,
    extra_jobs: BTreeMap<String, i64>,
    attempt_classes: BTreeMap<String, i64>,
    queue_by_worker: BTreeMap<String, BTreeMap<String, i64>>,
    queue_by_member: BTreeMap<String, BTreeMap<String, i64>>,
}

#[derive(Default)]
struct RowTotals {
    online: i64,
    total: i64,
    busy: i64,
    slots: i64,
    done: i64,
    failed: i64,
    non_env_failed: i64,
    env_faults: i64,
}

#[derive(Default)]
struct ComponentTotals {
    online: i64,
    total: i64,
    busy: i64,
    slots: i64,
    queued: i64,
    leased: i64,
    done: i64,
    failed: i64,
    failed_env: i64,
    extra_jobs: BTreeMap<String, i64>,
    attempt_classes: BTreeMap<String, i64>,
    queue_by_worker: BTreeMap<String, BTreeMap<String, i64>>,
    queue_by_member: BTreeMap<String, BTreeMap<String, i64>>,
}

/// Accumulate per-row totals over an already-deduplicated set of normalized rows.
fn row_totals<'a>(rows: impl Iterator<Item = &'a Value>) -> RowTotals {
    let mut t = RowTotals::default();
    for row in rows {
        t.total += 1;
        t.done = t.done.saturating_add(
            row.get("jobs_completed")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0),
        );
        t.env_faults = t.env_faults.saturating_add(
            row.get("environment_faults")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0),
        );
        t.failed = t.failed.saturating_add(
            row.get("jobs_failed")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0),
        );
        if row.get("status").and_then(Value::as_str) == Some("ONLINE") {
            t.online += 1;
            t.slots = t.slots.saturating_add(
                row.get("max_concurrency")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(1),
            );
            t.busy = t.busy.saturating_add(
                row.get("active_jobs")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    .max(0),
            );
        }
    }
    t.non_env_failed = t.failed.saturating_sub(t.env_faults).max(0);
    t
}

fn source_metrics(r: &UpstreamPoolReply, rt: &RowTotals) -> SourceMetrics {
    let queued = match r.queued_trusted_jobs {
        Some(trusted_q) => trusted_q
            .max(0)
            .saturating_add(r.queued_draft_jobs.max(0))
            .max(r.queued_jobs.max(0)),
        None => r
            .queued_draft_jobs
            .max(0)
            .saturating_add(r.queued_jobs.max(0)),
    }
    .max(r.jobs.get("QUEUED").copied().unwrap_or(0).max(0));
    let busy_reported = r.busy_slots.or(r.busy_workers).unwrap_or(rt.busy).max(0);
    let claimed = r
        .leased_jobs
        .or_else(|| r.jobs.get("CLAIMED").copied())
        .unwrap_or(busy_reported)
        .max(busy_reported)
        .max(0);
    let done = r
        .done_jobs
        .or_else(|| r.jobs.get("DONE").copied())
        .unwrap_or(rt.done)
        .max(rt.done)
        .max(0);
    let upstream_failed_env = r.jobs.get("FAILED_ENV").copied().unwrap_or(0).max(0);
    let failed_env = upstream_failed_env.max(rt.env_faults);
    let failed = r
        .failed_jobs
        .or_else(|| r.jobs.get("FAILED").copied())
        .unwrap_or(rt.non_env_failed)
        .max(rt.non_env_failed)
        .max(0);
    let mut extra_jobs = BTreeMap::new();
    for (status, count) in &r.jobs {
        if !matches!(
            status.as_str(),
            "QUEUED" | "CLAIMED" | "DONE" | "FAILED" | "FAILED_ENV"
        ) {
            extra_jobs.insert(status.clone(), (*count).max(0));
        }
    }
    let mut queue_by_worker = BTreeMap::new();
    let mut queue_by_member = BTreeMap::new();
    if let Some(qm) = r.queue_metrics.as_ref().and_then(Value::as_object) {
        for (field, target) in [
            ("by_worker", &mut queue_by_worker),
            ("by_member", &mut queue_by_member),
        ] {
            if let Some(map) = qm.get(field).and_then(Value::as_object) {
                for (entity, classes) in map {
                    if let Some(cls_map) = classes.as_object() {
                        let dst: &mut BTreeMap<String, i64> =
                            target.entry(entity.clone()).or_default();
                        for (cls, v) in cls_map {
                            if let Some(n) = v.as_i64() {
                                dst.insert(cls.clone(), n.max(0));
                            }
                        }
                    }
                }
            }
        }
    }
    SourceMetrics {
        reported_online: r.online_workers as i64,
        reported_total: r
            .total_workers
            .unwrap_or(r.online_workers)
            .max(r.online_workers) as i64,
        busy_reported,
        slots_reported: r
            .total_slots
            .or_else(|| r.ready_workers.map(|n| n as i64))
            .unwrap_or(r.online_workers as i64)
            .max(0),
        queued,
        claimed,
        done,
        failed,
        failed_env,
        extra_jobs,
        attempt_classes: r
            .attempt_classes
            .iter()
            .map(|(k, v)| (k.clone(), (*v).max(0)))
            .collect(),
        queue_by_worker,
        queue_by_member,
    }
}

/// Per-source detail truncation, evaluated BEFORE cross-source `worker_id`
/// deduplication so overlapping sources never hide a truncated sample.
/// Non-boolean `workers_truncated` is ignored for the flag value (falling back
/// to the row-count heuristic) and surfaced as `telemetry_partial` by caller.
fn source_detail_truncated(r: &UpstreamPoolReply) -> bool {
    r.workers_truncated
        .as_ref()
        .and_then(Value::as_bool)
        .unwrap_or_else(|| r.total_workers.is_some_and(|t| t > r.workers.len()))
}

fn flag_malformed(v: &Option<Value>) -> bool {
    v.as_ref().is_some_and(|v| !v.is_null() && !v.is_boolean())
}

fn source_inconsistent_totals(r: &UpstreamPoolReply) -> bool {
    // Explicit total_workers smaller than the number of rows in the same reply
    // (including total_workers == 0 with rows) is self-contradictory. An absent
    // total_workers on legacy bridges is normal and not inconsistent.
    r.total_workers.is_some_and(|t| t < r.workers.len())
}

/// Pool-level historical job counters are only complete when DONE and FAILED
/// are reported as a pair (or an explicit boolean `jobs_reported` says so, or
/// complete untruncated rows all carry both counters).
fn source_jobs_reported(r: &UpstreamPoolReply, detail_truncated: bool, inconsistent: bool) -> bool {
    if flag_malformed(&r.jobs_reported) {
        return false;
    }
    if let Some(flag) = r.jobs_reported.as_ref().and_then(Value::as_bool) {
        return flag;
    }
    let has_done = r.done_jobs.is_some() || r.jobs.contains_key("DONE");
    let has_failed = r.failed_jobs.is_some() || r.jobs.contains_key("FAILED");
    if has_done && has_failed {
        return true;
    }
    if !detail_truncated && !inconsistent && !r.workers.is_empty() {
        return r.workers.iter().all(|w| {
            w.get("jobs_reported")
                .and_then(Value::as_bool)
                .unwrap_or(true)
                && w.get("jobs_completed").and_then(Value::as_i64).is_some()
                && w.get("jobs_failed").and_then(Value::as_i64).is_some()
        });
    }
    false
}

fn parse_lane_summary(value: &Value, lane: &str) -> Option<capacity::LaneSummary> {
    let obj = value.as_object()?;
    let reported = obj.get("reported").and_then(Value::as_bool).unwrap_or(true);
    let field = if lane == "L1_MATHLIB" {
        "available_draft_slots"
    } else {
        "available_trusted_slots"
    };
    // An explicitly unreported lane does not need free_slots. A reported lane
    // summary must carry an explicit full-pool slot figure (never an estimate).
    let free_slots = if reported {
        obj.get("free_slots")
            .and_then(Value::as_i64)
            .or_else(|| obj.get(field).and_then(Value::as_i64))
            .or_else(|| obj.get("available_slots").and_then(Value::as_i64))?
            .max(0)
    } else {
        obj.get("free_slots")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0)
    };
    let workers = obj
        .get("workers")
        .or_else(|| obj.get("online_workers"))
        .and_then(Value::as_i64)
        .map(|w| w.max(0));
    let partial = obj.get("partial").and_then(Value::as_bool).unwrap_or(false)
        || obj.get("complete").and_then(Value::as_bool) == Some(false);
    let queue_reported = obj.get("queue_reported").and_then(Value::as_bool) == Some(true)
        && obj.get("queued").and_then(Value::as_i64).is_some();
    let queued = obj
        .get("queued")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0);
    Some(capacity::LaneSummary {
        reported,
        workers,
        free_slots,
        partial,
        queue_reported,
        queued,
    })
}

fn collect_lane_summaries(
    r: &UpstreamPoolReply,
    out: &mut BTreeMap<String, Vec<capacity::LaneSummary>>,
) {
    let Some(map) = r.capacity_by_lane.as_ref().and_then(Value::as_object) else {
        return;
    };
    for lane in crate::verifier::lanes::CAPACITY_LANES {
        if let Some(s) = map.get(lane).and_then(|v| parse_lane_summary(v, lane)) {
            out.entry(lane.to_string()).or_default().push(s);
        }
    }
}

/// Replica identity compares the FULL raw JSON value (so unknown identity
/// fields such as `pool_id` or vendor extensions are compared too, never ignored
/// via a struct's `PartialEq`), stripping ONLY volatile per-poll timing fields:
/// top-level `queue_wait_ms`, `queued.max_wait_ms` (keeping `queued.count`), and
/// per-worker `last_seen` / `last_heartbeat_at` / `seen_at_ms`.
/// Never guesses shadow identity by URL.
fn replica_key(raw: &Value) -> Value {
    let mut root: Map<String, Value> = raw.as_object().cloned().unwrap_or_default();
    root.remove("queue_wait_ms");
    if let Some(queued) = root.get_mut("queued").and_then(Value::as_object_mut) {
        queued.remove("max_wait_ms");
    }
    if let Some(workers) = root.get_mut("workers").and_then(Value::as_array_mut) {
        for w in workers.iter_mut().filter_map(Value::as_object_mut) {
            w.remove("last_seen");
            w.remove("last_heartbeat_at");
            w.remove("seen_at_ms");
        }
    }
    Value::Object(root)
}

fn explicit_pool_id(raw: &Value) -> Option<String> {
    let v = raw.get("pool_id")?;
    if let Some(s) = v.as_str() {
        return (!s.is_empty()).then(|| s.to_string());
    }
    v.as_i64().map(|n| n.to_string())
}

fn merge_max_map(dst: &mut BTreeMap<String, i64>, src: &BTreeMap<String, i64>) {
    for (k, v) in src {
        let e = dst.entry(k.clone()).or_insert(0);
        *e = (*e).max(*v);
    }
}

fn merge_max_nested(
    dst: &mut BTreeMap<String, BTreeMap<String, i64>>,
    src: &BTreeMap<String, BTreeMap<String, i64>>,
) {
    for (entity, classes) in src {
        merge_max_map(dst.entry(entity.clone()).or_default(), classes);
    }
}

fn sum_map(dst: &mut BTreeMap<String, i64>, src: &BTreeMap<String, i64>) {
    for (k, v) in src {
        let e = dst.entry(k.clone()).or_insert(0);
        *e = e.saturating_add(*v);
    }
}

fn sum_nested(
    dst: &mut BTreeMap<String, BTreeMap<String, i64>>,
    src: &BTreeMap<String, BTreeMap<String, i64>>,
) {
    for (entity, classes) in src {
        let target = dst.entry(entity.clone()).or_default();
        for (cls, v) in classes {
            let e = target.entry(cls.clone()).or_insert(0);
            *e = e.saturating_add(*v);
        }
    }
}

/// Merge non-empty successful replies keyed by configured priority index
/// (trusted index order first, summary bridge at `usize::MAX`) into one pool
/// snapshot. Caller handles the empty-replies outage case by returning `None`.
pub(super) fn merge_replies(
    replies: BTreeMap<usize, (FetchedPoolReply, bool)>,
    configured_sources: usize,
) -> ExternalVerifierPoolSnapshot {
    let reported_sources = replies.len();

    // Collapse replica observations (byte-identical OR identical after
    // removing volatile timing fields, comparing all raw fields including
    // unknown identity fields) BEFORE pool aggregation. Replicas still
    // count as reachable sources in `sources_reported`.
    let mut distinct: Vec<DistinctSource> = Vec::new();
    let mut replica_keys: Vec<Value> = Vec::new();
    let mut queued_max_wait_ms: Option<i64> = None;
    for (fetched, default_trusted) in replies.into_values() {
        if let Some(wait) = fetched
            .reply
            .queued
            .as_ref()
            .and_then(|q| q.get("max_wait_ms"))
            .and_then(Value::as_i64)
        {
            queued_max_wait_ms = Some(queued_max_wait_ms.map_or(wait, |w: i64| w.max(wait)));
        }
        let key = replica_key(&fetched.raw);
        if replica_keys.contains(&key) {
            continue;
        }
        replica_keys.push(key);
        let pool_id = explicit_pool_id(&fetched.raw);
        let r = fetched.reply;
        let norm_rows: Vec<Value> = r
            .workers
            .iter()
            .map(|w| normalize_worker_row(w, default_trusted))
            .collect();
        let rt = row_totals(norm_rows.iter());
        let truncated = source_detail_truncated(&r);
        let inconsistent_totals = source_inconsistent_totals(&r);
        let jobs_reported = source_jobs_reported(&r, truncated, inconsistent_totals);
        let metrics = source_metrics(&r, &rt);
        distinct.push(DistinctSource {
            reply: r,
            norm_rows,
            pool_id,
            truncated,
            inconsistent_totals,
            jobs_reported,
            metrics,
        });
    }

    let mut snap = ExternalVerifierPoolSnapshot::default();
    let mut row_index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for d in &distinct {
        for normalized in &d.norm_rows {
            if let Some(wid) = non_empty_worker_id(normalized) {
                snap.capacity_capability_rows
                    .entry(wid.to_string())
                    .or_default()
                    .push(normalized.clone());
                if row_index_by_id.contains_key(wid) {
                    // Configured-priority first row is kept verbatim: never
                    // merge capabilities into shared `pool.workers` rows.
                    continue;
                }
                row_index_by_id.insert(wid.to_string(), snap.workers.len());
            }
            // Missing or empty `worker_id` rows are never deduplicated
            // against each other, consistent with capacity::project.
            snap.workers.push(normalized.clone());
        }
    }

    // Connected components of distinct sources sharing at least one
    // non-empty `worker_id` or an identical explicit `pool_id`.
    // Graph connectivity is order-independent, so components never depend
    // on source arrival order.
    let n = distinct.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    let id_sets: Vec<BTreeSet<&str>> = distinct
        .iter()
        .map(|d| d.norm_rows.iter().filter_map(non_empty_worker_id).collect())
        .collect();
    for i in 0..n {
        for j in (i + 1)..n {
            let shared_worker = id_sets[i].iter().any(|id| id_sets[j].contains(id));
            let shared_pool = matches!(
                (&distinct[i].pool_id, &distinct[j].pool_id),
                (Some(a), Some(b)) if a == b
            );
            if shared_worker || shared_pool {
                let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                if ri != rj {
                    parent[ri] = rj;
                }
            }
        }
    }
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let root = find(&mut parent, i);
        grouped.entry(root).or_default().push(i);
    }
    let components: Vec<Vec<usize>> = grouped.into_values().collect();

    let mut details_truncated = false;
    let mut telemetry_partial = false;
    let mut all_jobs_reported = !distinct.is_empty();
    for d in &distinct {
        details_truncated = details_truncated || d.truncated;
        telemetry_partial = telemetry_partial
            || d.inconsistent_totals
            || flag_malformed(&d.reply.workers_truncated);
        all_jobs_reported = all_jobs_reported && d.jobs_reported;
        collect_lane_summaries(&d.reply, &mut snap.lane_summaries);
        if snap.queue_wait_ms.is_none()
            && d.reply
                .queue_wait_ms
                .as_ref()
                .and_then(|v| v.get("max"))
                .is_some_and(|v| !v.is_null())
        {
            snap.queue_wait_ms = d.reply.queue_wait_ms.clone();
        }
        if snap.worker_attempt_ms.is_none()
            && d.reply
                .worker_attempt_ms
                .as_ref()
                .and_then(|v| v.get("samples"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        {
            snap.worker_attempt_ms = d.reply.worker_attempt_ms.clone();
        }
        if snap.peak_rss_mb.is_none()
            && d.reply
                .peak_rss_mb
                .as_ref()
                .and_then(|v| v.get("samples"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        {
            snap.peak_rss_mb = d.reply.peak_rss_mb.clone();
        }
    }
    snap.queued_max_wait_ms = queued_max_wait_ms;
    snap.details_truncated = details_truncated;
    snap.telemetry_partial = telemetry_partial;
    snap.distinct_sources_reported = distinct.len();

    let has_overlap_component = components.iter().any(|c| c.len() > 1);
    let mut total_done = 0i64;
    let mut total_failed = 0i64;
    let mut total_failed_env = 0i64;

    for c_indices in &components {
        let overlap = c_indices.len() > 1;
        let any_truncated = c_indices
            .iter()
            .any(|&i| distinct[i].truncated || distinct[i].inconsistent_totals);
        if overlap && any_truncated {
            // Overlapping sources with truncated/inconsistent details cannot
            // have full-window `total_*` summed without double counting:
            // use conservative max with deduplicated visible row floors.
            snap.telemetry_partial = true;
        }

        // Deduplicated row set inside this component (non-empty worker_id
        // deduplicated by first priority; anonymous rows counted once each).
        let mut comp_seen: BTreeSet<&str> = BTreeSet::new();
        let mut comp_rows: Vec<&Value> = Vec::new();
        for &i in c_indices {
            for row in &distinct[i].norm_rows {
                match non_empty_worker_id(row) {
                    Some(wid) => {
                        if comp_seen.insert(wid) {
                            comp_rows.push(row);
                        }
                    }
                    None => comp_rows.push(row),
                }
            }
        }
        let d_rt = row_totals(comp_rows.into_iter());
        let ms: Vec<&SourceMetrics> = c_indices.iter().map(|&i| &distinct[i].metrics).collect();

        let mut ct = ComponentTotals::default();
        if !overlap && !any_truncated {
            // Non-overlapping clean source: baseline reported pool counters.
            let m = ms[0];
            ct.online = m.reported_online.max(0);
            ct.total = m.reported_total.max(0).max(ct.online);
            ct.busy = m.busy_reported;
            ct.slots = m.slots_reported;
            ct.queued = m.queued;
            ct.leased = m.claimed;
            ct.done = m.done;
            ct.failed = m.failed;
            ct.failed_env = m.failed_env;
            ct.extra_jobs = m.extra_jobs.clone();
            ct.attempt_classes = m.attempt_classes.clone();
            ct.queue_by_worker = m.queue_by_worker.clone();
            ct.queue_by_member = m.queue_by_member.clone();
        } else if !any_truncated {
            // Complete, self-consistent overlapping details: the union of
            // deduplicated worker rows gives exact pool worker/slot/busy
            // counters, identical under any source permutation.
            ct.online = d_rt.online.max(0);
            ct.total = d_rt.total.max(ct.online).max(0);
            ct.busy = d_rt.busy.max(0);
            ct.slots = d_rt.slots.max(0);
            for m in &ms {
                ct.queued = ct.queued.max(m.queued);
                ct.leased = ct.leased.max(m.claimed);
                ct.done = ct.done.max(m.done);
                ct.failed = ct.failed.max(m.failed);
                ct.failed_env = ct.failed_env.max(m.failed_env);
                merge_max_map(&mut ct.extra_jobs, &m.extra_jobs);
                merge_max_map(&mut ct.attempt_classes, &m.attempt_classes);
                merge_max_nested(&mut ct.queue_by_worker, &m.queue_by_worker);
                merge_max_nested(&mut ct.queue_by_member, &m.queue_by_member);
            }
            ct.leased = ct.leased.max(ct.busy);
            ct.done = ct.done.max(d_rt.done);
            ct.failed = ct.failed.max(d_rt.non_env_failed);
            ct.failed_env = ct.failed_env.max(d_rt.env_faults);
        } else {
            // Truncated or self-inconsistent source(s) (single or overlap):
            // conservative max of reported totals and deduplicated visible
            // row sums, never summing overlapping full-window totals.
            for m in &ms {
                ct.online = ct.online.max(m.reported_online);
                ct.total = ct.total.max(m.reported_total);
                ct.busy = ct.busy.max(m.busy_reported);
                ct.slots = ct.slots.max(m.slots_reported);
                ct.queued = ct.queued.max(m.queued);
                ct.leased = ct.leased.max(m.claimed);
                ct.done = ct.done.max(m.done);
                ct.failed = ct.failed.max(m.failed);
                ct.failed_env = ct.failed_env.max(m.failed_env);
                merge_max_map(&mut ct.extra_jobs, &m.extra_jobs);
                merge_max_map(&mut ct.attempt_classes, &m.attempt_classes);
                merge_max_nested(&mut ct.queue_by_worker, &m.queue_by_worker);
                merge_max_nested(&mut ct.queue_by_member, &m.queue_by_member);
            }
            ct.online = ct.online.max(d_rt.online).max(0);
            ct.total = ct.total.max(d_rt.total).max(ct.online).max(0);
            ct.busy = ct.busy.max(d_rt.busy).max(0);
            ct.slots = ct.slots.max(d_rt.slots).max(0);
            ct.leased = ct.leased.max(ct.busy);
            ct.done = ct.done.max(d_rt.done).max(0);
            ct.failed = ct.failed.max(d_rt.non_env_failed).max(0);
            ct.failed_env = ct.failed_env.max(d_rt.env_faults).max(0);
        }

        // Combine disjoint components by sum (commutative and associative).
        snap.online_workers = snap
            .online_workers
            .saturating_add(ct.online.max(0) as usize);
        snap.total_workers = snap.total_workers.saturating_add(ct.total.max(0) as usize);
        snap.busy_slots = snap.busy_slots.saturating_add(ct.busy);
        snap.total_slots = snap.total_slots.saturating_add(ct.slots);
        snap.queued_draft_jobs = snap.queued_draft_jobs.saturating_add(ct.queued);
        snap.leased_jobs = snap.leased_jobs.saturating_add(ct.leased);
        total_done = total_done.saturating_add(ct.done);
        total_failed = total_failed.saturating_add(ct.failed);
        total_failed_env = total_failed_env.saturating_add(ct.failed_env);
        sum_map(&mut snap.job_counts, &ct.extra_jobs);
        sum_map(&mut snap.attempt_classes, &ct.attempt_classes);
        sum_nested(&mut snap.queue_metrics_by_worker, &ct.queue_by_worker);
        sum_nested(&mut snap.queue_metrics_by_member, &ct.queue_by_member);
    }

    snap.job_counts.insert("DONE".into(), total_done.max(0));
    snap.job_counts.insert("FAILED".into(), total_failed.max(0));
    snap.job_counts
        .insert("FAILED_ENV".into(), total_failed_env.max(0));

    snap.sources_total = configured_sources.max(reported_sources);
    snap.sources_reported = reported_sources.min(snap.sources_total);
    snap.sources_unavailable = snap.sources_total.saturating_sub(snap.sources_reported);
    // Conservative pool history completeness (S1): partial source outage,
    // malformed flags, or overlapping non-identical source merging all mean
    // historical DONE/FAILED counters are not a proven complete measurement.
    snap.jobs_reported = reported_sources > 0
        && snap.sources_unavailable == 0
        && !has_overlap_component
        && all_jobs_reported;
    snap
}
