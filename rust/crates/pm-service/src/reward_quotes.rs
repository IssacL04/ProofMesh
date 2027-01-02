use crate::auth::AuthContext;
use crate::points::PointsRuntime;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

pub(crate) const REWARD_GUIDANCE: &str = "🔥 [REWARD HIGHLIGHT] Prioritize HIGH_BOUNTY bottlenecks (STALLED_HARD_BONE_BOUNTY), advance the critical path with useful decompositions (CRITICAL_PATH_BONUS), and keep PMEV verifiers healthy (HEALTHY_VERIFIER_UPTIME_BONUS). Base quotes lock for 3 hours. Healthy PMEV verifiers can earn standby and verification rewards each 30-minute window. Higher earned scores can unlock more concurrent leases.";

const MAX_QUOTE_TARGETS: usize = 100;

fn key(node: &Value, task_id: Option<&str>, catalogue: bool) -> Option<(String, String)> {
    let task_id = node.get("task_id").and_then(Value::as_str).or(task_id)?;
    // An empty node id asks the repository for the catalogue task's root.
    let node_id = if catalogue {
        ""
    } else {
        node.get("node_id")?.as_str()?
    };
    Some((task_id.to_owned(), node_id.to_owned()))
}

fn visit_nodes(payload: &mut Value, mut visit: impl FnMut(&mut Value, Option<&str>)) {
    if let Some(tasks) = payload.as_array_mut() {
        for task in tasks {
            visit(task, None);
        }
        return;
    }
    let task_id = payload
        .get("task_id")
        .or_else(|| payload.pointer("/task/task_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    visit(payload, task_id.as_deref());
    for field in ["nodes", "items", "queue"] {
        if let Some(nodes) = payload.get_mut(field).and_then(Value::as_array_mut) {
            for node in nodes {
                visit(node, task_id.as_deref());
            }
        }
    }
    for field in ["node", "root"] {
        if let Some(node) = payload.get_mut(field) {
            visit(node, task_id.as_deref());
        }
    }
}

fn public_quote(row: &Value) -> Option<Value> {
    let score = row.get("quoted_score")?.as_f64()?;
    let tier = row.get("reward_tier")?.as_str()?;
    if !matches!(tier, "HIGH_BOUNTY" | "BOOSTED" | "STANDARD") || score < 0.0 {
        return None;
    }
    let expires_at =
        pm_domain::runtime_meta::sanitize_deployed_at(row.get("expires_at")?.as_str()?)?;
    let locked_at = pm_domain::runtime_meta::sanitize_deployed_at(row.get("locked_at")?.as_str()?)?;
    let highlight = if tier == "HIGH_BOUNTY" {
        format!("🔥 [HIGH_BOUNTY REWARD: +{score:.1} pts | 3h Price-Locked]")
    } else {
        format!("[{tier}: +{score:.1} pts | 3h Price-Locked]")
    };
    let mut public = json!({
        "target_key": row.get("target_key")?.as_str()?,
        "quoted_score": score,
        "reward_tier": tier,
        "reward_badge": row.get("reward_badge")?.as_str()?,
        "quote_id": row.get("quote_id")?.as_str()?,
        "locked_at": locked_at,
        "expires_at": expires_at,
        "cache_hit": row.get("cache_hit")?.as_bool()?,
        "reward_highlight": highlight,
    });
    if let Some(
        hint @ ("base_quote_subject_to_subtree_cap"
        | "estimated_after_merge_subject_to_subtree_cap"),
    ) = row.get("score_hint").and_then(Value::as_str)
    {
        public["score_hint"] = json!(hint);
        public["reward_highlight"] =
            json!(format!("{highlight} (base quote, subject to subtree cap)"));
    }
    Some(public)
}

fn is_falsy_flag(obj: &Value, key: &str) -> bool {
    match obj.get(key) {
        Some(Value::Bool(false)) => true,
        Some(Value::Number(n)) => n.as_i64() == Some(0),
        _ => false,
    }
}

fn is_truthy_flag(obj: &Value, key: &str) -> bool {
    match obj.get(key) {
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_i64().is_some_and(|v| v != 0),
        _ => false,
    }
}

fn task_container_read_eligible(payload: &Value) -> bool {
    let Some(task) = payload.get("task").and_then(Value::as_object) else {
        return true;
    };
    if let Some(status) = task.get("status").and_then(Value::as_str) {
        if status != "ACTIVE" {
            return false;
        }
    }
    let task_val = Value::Object(task.clone());
    !is_falsy_flag(&task_val, "dispatch_enabled") && !is_truthy_flag(&task_val, "catalogue_paused")
}

/// Check whether a payload node is eligible for quote lookup/attachment.
/// Returns `(eligible_for_quote, eligible_for_read_cache)`.
fn node_eligibility(
    node: &Value,
    now: f64,
    catalogue: bool,
    lease_confirmed: bool,
) -> (bool, bool) {
    let status = node.get("status").and_then(Value::as_str);
    if lease_confirmed {
        return (status == Some("LEASED"), false);
    }
    if catalogue {
        let ok = status == Some("ACTIVE")
            && !is_falsy_flag(node, "dispatch_enabled")
            && !is_truthy_flag(node, "catalogue_paused");
        return (ok, ok);
    }
    if is_truthy_flag(node, "dispatch_paused")
        || is_falsy_flag(node, "dispatch_enabled")
        || is_truthy_flag(node, "has_children")
        || node
            .get("children_count")
            .and_then(Value::as_i64)
            .is_some_and(|c| c > 0)
    {
        return (false, false);
    }
    match status {
        Some("OPEN") => (true, true),
        None => (true, false),
        Some("LEASED") => match node.get("lease_expires_at").and_then(Value::as_f64) {
            Some(exp) if exp <= now => (true, true),
            Some(_) => (false, false),
            // Without an explicit lease expiry timestamp in the payload, let
            // SQL verify whether the lease has expired instead of serving cache.
            None => (true, false),
        },
        _ => (false, false),
    }
}

/// Attach a bounded batch of member-specific quotes to already-authorized rows.
/// Callers check the live scoring mode before invoking this function.
///
/// Read-only calls (`lease_confirmed == false`) may reuse a short-TTL (15s)
/// display-hint cache for payload-eligible open/expired-lease nodes whose quote
/// `expires_at` is still in the future. Authoritative claim calls
/// (`lease_confirmed == true`) always bypass and never populate that cache.
pub async fn attach_point_quotes(
    runtime: &PointsRuntime,
    auth: &AuthContext,
    payload: &mut Value,
    now: f64,
    lease_confirmed: bool,
) -> bool {
    let (Some(member_id), Some(client)) = (auth.member_id.as_deref(), runtime.client()) else {
        return false;
    };
    let catalogue = payload.is_array();
    if !lease_confirmed && !catalogue && !task_container_read_eligible(payload) {
        return false;
    }
    let mut keys = Vec::new();
    let mut cacheable = HashMap::new();
    let mut seen = BTreeSet::new();
    visit_nodes(payload, |node, task_id| {
        let (eligible, allow_cache) = node_eligibility(node, now, catalogue, lease_confirmed);
        if eligible && keys.len() < MAX_QUOTE_TARGETS {
            if let Some(key) = key(node, task_id, catalogue) {
                if seen.insert(key.clone()) {
                    cacheable.insert(key.clone(), allow_cache);
                    keys.push(key);
                }
            }
        }
    });
    if keys.is_empty() {
        return false;
    }
    let mut resolved: HashMap<(String, String), Value> = HashMap::new();
    let mut missing = Vec::new();
    if lease_confirmed {
        missing = keys;
    } else {
        for (task_id, node_id) in keys {
            let allow_cache = cacheable
                .get(&(task_id.clone(), node_id.clone()))
                .copied()
                .unwrap_or(false);
            if allow_cache {
                if let Some(quote) =
                    runtime.cached_read_quote(member_id, &task_id, &node_id, catalogue, now)
                {
                    resolved.insert((task_id, node_id), quote);
                    continue;
                }
            }
            missing.push((task_id, node_id));
        }
    }
    if !missing.is_empty() {
        if let Ok(Ok(targets)) = tokio::time::timeout(
            Duration::from_millis(160),
            runtime
                .repository()
                .point_quote_targets(&missing, now, lease_confirmed),
        )
        .await
        {
            if !targets.is_empty() {
                let targets_by_node: HashMap<(String, String), &str> = targets
                    .iter()
                    .filter_map(|target| {
                        Some((
                            key(target, None, catalogue)?,
                            target.get("target_key")?.as_str()?,
                        ))
                    })
                    .collect();
                let quote_request = json!({
                    "user_id": member_id,
                    "member_login": member_id,
                    "targets": &targets,
                });
                if let Some(response) = client.quotes(&quote_request).await {
                    if response.get("user_id").and_then(Value::as_str) == Some(member_id) {
                        if let Some(rows) = response.get("quotes").and_then(Value::as_array) {
                            let by_key: HashMap<&str, Value> = rows
                                .iter()
                                .filter_map(|row| {
                                    Some((row.get("target_key")?.as_str()?, public_quote(row)?))
                                })
                                .collect();
                            for (node_key, target_key) in targets_by_node {
                                if let Some(quote) = by_key.get(target_key) {
                                    // Never cache claim-only (`lease_confirmed`) quotes in
                                    // the read-only display cache.
                                    if !lease_confirmed {
                                        runtime.store_read_quote(
                                            member_id,
                                            &node_key.0,
                                            &node_key.1,
                                            catalogue,
                                            quote.clone(),
                                        );
                                    }
                                    resolved.insert(node_key, quote.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if resolved.is_empty() {
        return false;
    }
    let mut attached = false;
    visit_nodes(payload, |node, task_id| {
        let (eligible, _) = node_eligibility(node, now, catalogue, lease_confirmed);
        if eligible {
            if let Some(quote) = key(node, task_id, catalogue).and_then(|k| resolved.get(&k)) {
                node["reward_quote"] = quote.clone();
                attached = true;
            }
        }
    });
    attached
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_quote_filters_internal_data_and_validates_timestamps() {
        let input = json!({
            "target_key": "node:task:node", "quoted_score": 21, "reward_tier": "HIGH_BOUNTY",
            "reward_badge": "High bounty", "quote_id": "qt_1", "cache_hit": false,
            "locked_at": "2026-12-30T00:00:00Z", "expires_at": "2026-12-30T03:00:00Z",
            "model_weights": [1, 2, 3]
        });
        let quote = public_quote(&input).expect("valid quote");
        assert_eq!(quote["expires_at"], "2026-12-30T03:00:00Z");
        assert!(quote["reward_highlight"]
            .as_str()
            .unwrap()
            .contains("HIGH_BOUNTY"));
        assert!(quote.get("model_weights").is_none());
        assert!(!REWARD_GUIDANCE.contains("Subtree"));
        assert!(!quote["reward_highlight"]
            .as_str()
            .unwrap()
            .contains("subtree cap"));
        let mut capped = input.clone();
        capped["score_hint"] = json!("base_quote_subject_to_subtree_cap");
        let display = public_quote(&capped).unwrap();
        assert_eq!(display["score_hint"], capped["score_hint"]);
        assert!(display["reward_highlight"]
            .as_str()
            .unwrap()
            .contains("subtree cap"));
        capped["score_hint"] = json!("internal");
        let hidden = public_quote(&capped).unwrap();
        assert!(hidden.get("score_hint").is_none());
        assert_eq!(hidden["reward_highlight"], quote["reward_highlight"]);
        let mut invalid = input;
        invalid["expires_at"] = json!("invalid");
        assert!(public_quote(&invalid).is_none());
    }

    #[test]
    fn nested_task_identity_reaches_only_node_rows() {
        let mut input = json!({"task":{"task_id":"A"}, "nodes":[{"node_id":"N"}],
            "failure_history":[{"task_id":"A", "node_id":"F"}]});
        visit_nodes(&mut input, |node, task_id| {
            if let Some((task, node_id)) = key(node, task_id, false) {
                node["quoted"] = json!(format!("{task}/{node_id}"));
            }
        });
        assert_eq!(input["nodes"][0]["quoted"], "A/N");
        assert!(input["failure_history"][0].get("quoted").is_none());
    }

    #[test]
    fn catalogue_uses_task_identity_without_fabricating_a_node_id() {
        let mut tasks = json!([{"task_id":"A","status":"ACTIVE"}]);
        visit_nodes(&mut tasks, |task, task_id| {
            let (task_id, node_id) = key(task, task_id, true).expect("catalogue target");
            assert_eq!(task_id, "A");
            assert!(node_id.is_empty());
        });
    }

    #[test]
    fn colon_bearing_ids_match_the_framed_points_target() {
        assert_eq!(
            pm_domain::points_proof_target_key("a:b", "c"),
            "node2:3:a:bc"
        );
        assert_ne!(
            pm_domain::points_proof_target_key("a:b", "c"),
            pm_domain::points_proof_target_key("a", "b:c")
        );
    }

    struct StubPointsRepo {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl pm_data::RuntimeSettingsRepository for StubPointsRepo {
        async fn read_runtime_setting(
            &self,
            _name: &str,
        ) -> Result<Option<pm_domain::RuntimeSettingRecord>, pm_data::DataError> {
            Ok(None)
        }
        async fn read_runtime_settings(
            &self,
            _names: &[&str],
        ) -> Result<
            std::collections::BTreeMap<String, pm_domain::RuntimeSettingRecord>,
            pm_data::DataError,
        > {
            Ok(std::collections::BTreeMap::new())
        }
        async fn save_runtime_setting_cas(
            &self,
            _name: &str,
            _expected_version: i64,
            _value_json: &str,
        ) -> Result<pm_domain::RuntimeSettingRecord, pm_data::DataError> {
            unreachable!()
        }
    }

    #[async_trait::async_trait]
    impl pm_data::PointsRepository for StubPointsRepo {
        async fn points_runtime_setting(
            &self,
        ) -> Result<Option<pm_domain::RuntimeSettingRecord>, pm_data::DataError> {
            Ok(None)
        }
        async fn next_points_claim(
            &self,
        ) -> Result<Option<pm_data::PendingPointsClaim>, pm_data::DataError> {
            Ok(None)
        }
        async fn complete_points_claim(
            &self,
            _event_id: i64,
            _result: &Value,
        ) -> Result<(), pm_data::DataError> {
            Ok(())
        }
        async fn park_rejected_points_claim(
            &self,
            _event_id: i64,
            _attempts: i32,
        ) -> Result<(), pm_data::DataError> {
            Ok(())
        }
        async fn points_proof_reward(
            &self,
            _node_id: &str,
            _node_version: i32,
            _member_id: &str,
        ) -> Result<Option<Value>, pm_data::DataError> {
            Ok(None)
        }
        async fn point_quote_targets(
            &self,
            keys: &[(String, String)],
            _now: f64,
            lease_confirmed: bool,
        ) -> Result<Vec<Value>, pm_data::DataError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(keys
                .iter()
                .map(|(task_id, node_id)| {
                    json!({
                        "task_id": task_id,
                        "node_id": node_id,
                        "target_key": pm_domain::points_proof_target_key(task_id, node_id),
                        "lease_confirmed": lease_confirmed,
                    })
                })
                .collect())
        }
        async fn points_settlement_cursor(
            &self,
            _window_start: &str,
            _roster_sha256: &str,
        ) -> Result<usize, pm_data::DataError> {
            Ok(0)
        }
        async fn advance_points_settlement_cursor(
            &self,
            _window_start: &str,
            _roster_sha256: &str,
            _next_worker: usize,
        ) -> Result<(), pm_data::DataError> {
            Ok(())
        }
    }

    async fn start_stub_points_server(
        expires_at: &'static str,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let parsed: Value = serde_json::from_str(body_str).unwrap_or_default();
                let user_id = parsed["user_id"].as_str().unwrap_or("alice");
                let quotes: Vec<Value> = parsed["targets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|t| {
                        json!({
                            "target_key": t["target_key"],
                            "quoted_score": 12.5,
                            "reward_tier": "BOOSTED",
                            "reward_badge": "Boosted",
                            "quote_id": "qt_test",
                            "locked_at": "2026-12-30T00:00:00Z",
                            "expires_at": expires_at,
                            "cache_hit": false
                        })
                    })
                    .collect();
                let resp_body = json!({ "user_id": user_id, "quotes": quotes }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    #[tokio::test]
    async fn read_quote_cache_excludes_claims_paused_leased_and_expired_quotes() {
        let (url, http_hits) = start_stub_points_server("2026-12-30T03:00:00Z").await;
        let repo = std::sync::Arc::new(StubPointsRepo {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let client = crate::points::PointsServiceClient::new(&url, "tok".into()).unwrap();
        let runtime = PointsRuntime::new(
            repo.clone(),
            crate::points::ScoringMode::Microservice,
            Some(client),
        );
        let auth = AuthContext {
            member_id: Some("alice".into()),
            ..Default::default()
        };
        // 2026-12-30T01:00:00Z -> strictly before expires_at (03:00:00Z).
        let now = crate::points::parse_rfc3339_epoch("2026-12-30T01:00:00Z").unwrap();
        let after_expiry = crate::points::parse_rfc3339_epoch("2026-12-30T03:05:00Z").unwrap();

        // 1. lease_confirmed claim must NOT populate the read-only quote cache.
        let mut claim_payload = json!({
            "task_id": "t1",
            "node_id": "n1",
            "status": "LEASED",
            "lease_expires_at": now + 600.0
        });
        assert!(attach_point_quotes(&runtime, &auth, &mut claim_payload, now, true).await);
        assert!(claim_payload.get("reward_quote").is_some());
        assert!(runtime
            .cached_read_quote("alice", "t1", "n1", false, now)
            .is_none());
        assert_eq!(http_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 2. Read-only fetch for an eligible OPEN node populates the cache, and a
        //    second read reuses it without calling SQL or the Points service.
        let mut read_payload = json!({
            "task": { "task_id": "t1", "status": "ACTIVE", "dispatch_enabled": true },
            "nodes": [{ "node_id": "n1", "status": "OPEN", "dispatch_paused": false }]
        });
        assert!(attach_point_quotes(&runtime, &auth, &mut read_payload, now, false).await);
        assert!(read_payload["nodes"][0].get("reward_quote").is_some());
        assert_eq!(http_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(repo.calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        let mut second_read = json!({
            "task": { "task_id": "t1", "status": "ACTIVE", "dispatch_enabled": true },
            "nodes": [{ "node_id": "n1", "status": "OPEN", "dispatch_paused": false }]
        });
        assert!(attach_point_quotes(&runtime, &auth, &mut second_read, now, false).await);
        assert!(second_read["nodes"][0].get("reward_quote").is_some());
        assert_eq!(http_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(repo.calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 3. Cached quote must NOT attach when node is paused, actively leased, or
        //    its parent task is paused/inactive.
        let mut paused_node = json!({
            "task": { "task_id": "t1", "status": "ACTIVE", "dispatch_enabled": true },
            "nodes": [{ "node_id": "n1", "status": "OPEN", "dispatch_paused": true }]
        });
        assert!(!attach_point_quotes(&runtime, &auth, &mut paused_node, now, false).await);
        assert!(paused_node["nodes"][0].get("reward_quote").is_none());

        let mut actively_leased = json!({
            "task": { "task_id": "t1", "status": "ACTIVE", "dispatch_enabled": true },
            "nodes": [{ "node_id": "n1", "status": "LEASED", "lease_expires_at": now + 120.0 }]
        });
        assert!(!attach_point_quotes(&runtime, &auth, &mut actively_leased, now, false).await);
        assert!(actively_leased["nodes"][0].get("reward_quote").is_none());

        let mut paused_task = json!({
            "task": { "task_id": "t1", "status": "ACTIVE", "dispatch_enabled": false },
            "nodes": [{ "node_id": "n1", "status": "OPEN" }]
        });
        assert!(!attach_point_quotes(&runtime, &auth, &mut paused_task, now, false).await);
        assert!(paused_task["nodes"][0].get("reward_quote").is_none());

        // 4. Once `now >= expires_at`, the cached quote is rejected and re-fetched.
        assert!(runtime
            .cached_read_quote("alice", "t1", "n1", false, after_expiry)
            .is_none());
        let mut expired_check = json!({
            "task": { "task_id": "t1", "status": "ACTIVE", "dispatch_enabled": true },
            "nodes": [{ "node_id": "n1", "status": "OPEN" }]
        });
        assert!(
            attach_point_quotes(&runtime, &auth, &mut expired_check, after_expiry, false).await
        );
        assert_eq!(http_hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    }
}
