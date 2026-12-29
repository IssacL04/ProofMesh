//! Cross-repo contract fixtures (`contracts/verifier-capacity-v1.json`, #1383)
//! and Host capacity edge-case tests. Fixtures are shared with proofmesh-web#292;
//! Web and production canary verification themselves are not claimed here.
use super::upstream::{normalize_worker_row, MAX_POOL_RESPONSE_BYTES};
use super::*;
use crate::auth::{AuthContext, StaticTokenConfig};
use crate::live::import_evidence::extract_worker_import_states;
use crate::live::tiers::TierConfig;
use crate::live::{LiveService, WorkerImportState};
use crate::workbench::ImportEvidence;
use pm_data::{ClusterRepository, DataError};
use pm_domain::{ClusterLiveRaw, SchedulePolicyRecord};
use std::collections::BTreeSet;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FIXTURE_JSON: &str = include_str!("../../../../../../contracts/verifier-capacity-v1.json");
const PMEV_ENCODE_STATS_MAX_BYTES: usize = 262_144;

fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../contracts/verifier-capacity-v1.json")
}

fn runtime_info() -> pm_domain::RuntimeInfo {
    pm_domain::RuntimeInfo {
        service: pm_domain::SERVICE_NAME.to_string(),
        version: pm_domain::HOST_VERSION.to_string(),
        api_mode: "headless".to_string(),
        database_backend: "postgresql".to_string(),
        backend: "lean".to_string(),
        verifier_mode: "remote".to_string(),
        public_dashboard: true,
        auth_required: true,
        github_login: false,
        endpoints: pm_domain::RuntimeEndpoints::default(),
    }
}

fn admin_auth() -> AuthContext {
    AuthContext {
        member_id: Some("Ops".into()),
        roles: BTreeSet::from(["admin".into()]),
        primary_role: Some("admin".into()),
        ..Default::default()
    }
}

struct MockUpstream {
    url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn write_response(sock: &mut TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut used = 0;
    while !buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
        if used == buf.len() {
            break;
        }
        let n = sock.read(&mut buf[used..]).await?;
        if n == 0 {
            break;
        }
        used += n;
    }
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body).await?;
    sock.flush().await
}

async fn spawn_mock_bytes(status: u16, body: Vec<u8>) -> MockUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let bytes = body.clone();
            tokio::spawn(async move {
                let _ = write_response(&mut sock, status, &bytes).await;
            });
        }
    });
    MockUpstream {
        url: format!("http://{addr}"),
        handle,
    }
}

fn source_response_bytes(source: &Value) -> Vec<u8> {
    if let Some(n) = source.get("oversize_bytes").and_then(Value::as_u64) {
        let n = usize::try_from(n).expect("oversize fits usize");
        let prefix = b"{\"pad\":\"";
        let suffix = b"\"}";
        assert!(n >= prefix.len() + suffix.len());
        let mut out = Vec::with_capacity(n);
        out.extend_from_slice(prefix);
        out.resize(n - suffix.len(), b'a');
        out.extend_from_slice(suffix);
        assert_eq!(out.len(), n);
        return out;
    }
    serde_json::to_vec(&source["body"]).expect("source body serializes")
}

async fn fetch_from_sources(
    sources: &[Value],
    configured_flag: bool,
) -> (Option<ExternalVerifierPoolSnapshot>, bool, usize) {
    if sources.is_empty() {
        return (None, configured_flag, 0);
    }
    let mut servers = Vec::new();
    let mut summary_cfg = None;
    let mut trusted_urls = Vec::new();
    for source in sources {
        let status = source.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
        let server = spawn_mock_bytes(status, source_response_bytes(source)).await;
        match source
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("trusted")
        {
            "summary" => {
                summary_cfg = Some(ExternalVerifierPoolConfig {
                    url: server.url.clone(),
                    token: None,
                });
            }
            _ => trusted_urls.push((
                server.url.clone(),
                "fixture-token-0123456789abcdef".to_string(),
            )),
        }
        servers.push(server);
    }
    let client = ExternalVerifierPoolClient::new(summary_cfg, trusted_urls).unwrap();
    let sources_total = client.sources_total();
    let pool = client.fetch().await;
    (pool, true, sources_total)
}

fn sorted_by_worker_id(mut rows: Vec<Value>) -> Vec<Value> {
    rows.sort_by(|a, b| {
        a["worker_id"]
            .as_str()
            .unwrap_or("")
            .cmp(b["worker_id"].as_str().unwrap_or(""))
    });
    rows
}

fn compute_expected(
    pool: Option<&ExternalVerifierPoolSnapshot>,
    pool_configured: bool,
    sources_total: usize,
    now: f64,
) -> Value {
    let (lane_capacity, capacity_status) = capacity::project(capacity::ProjectArgs {
        pool,
        pool_configured,
        sources_total,
        now,
    });
    let live = live_verifiers_summary(
        "remote",
        "lean",
        false,
        pool,
        pool_configured,
        sources_total,
        now,
    );
    assert_eq!(live["capacity"], lane_capacity);
    assert_eq!(live["capacity_status"], capacity_status);

    let svc = LiveService::new(
        (),
        pm_data::MockSystemRepository::new(runtime_info()),
        &StaticTokenConfig::default(),
        TierConfig::default(),
    );
    let full_verifiers = project_verifier_pool(&svc, pool, pool_configured, sources_total, now)
        .unwrap()
        .payload;
    let pick = |src: &Value, keys: &[&str]| -> Map<String, Value> {
        keys.iter()
            .map(|k| ((*k).to_string(), src[*k].clone()))
            .collect()
    };
    let common = [
        "verifier_mode",
        "backend",
        "online_workers",
        "total_workers",
        "busy_slots",
        "total_slots",
        "jobs",
        "jobs_reported",
        "capacity",
        "capacity_status",
    ];
    // Never overwrite `project_verifier_pool`'s real capacity output: assert it
    // matches the shared projection and keep the actual endpoint payload.
    assert_eq!(full_verifiers["capacity"], lane_capacity);
    assert_eq!(full_verifiers["capacity_status"], capacity_status);
    let mut verifiers_map = pick(&full_verifiers, &common);
    verifiers_map.insert(
        "workers".into(),
        Value::Array(sorted_by_worker_id(
            full_verifiers["workers"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        )),
    );
    let verifiers = Value::Object(verifiers_map);
    let mut live_subset = pick(&live, &common);
    live_subset.insert("queued".into(), live["queued"].clone());

    let live_container = json!({
        "runtime": {"version": "fixture"},
        "outcomes": {},
        "alerts": [],
        "online": {
            "total_nodes": 0,
            "role_counts": {},
            "planners": {"count": 0},
            "provers": {"count": 0},
            "verifiers": live,
        }
    });
    let admin = project_admin_live_with_workers(
        &live_container,
        "remote",
        pool.map(|p| p.workers.as_slice()),
    );
    assert_eq!(admin["online"]["verifiers"]["capacity"], lane_capacity);
    assert_eq!(
        admin["online"]["verifiers"]["capacity_status"],
        capacity_status
    );

    json!({
        "verifiers": verifiers,
        "cluster_live_online_verifiers": Value::Object(live_subset),
        "admin_workers": sorted_by_worker_id(admin["workers"].as_array().cloned().unwrap_or_default()),
    })
}

fn scenario_by_name<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["scenarios"]
        .as_array()
        .expect("scenarios array")
        .iter()
        .find(|s| s["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("missing scenario {name}"))
}

fn assert_scenario_semantics(name: &str, expected: &Value) {
    let v = &expected["verifiers"];
    let live = &expected["cluster_live_online_verifiers"];
    assert_eq!(v["capacity"], live["capacity"], "{name}: two APIs capacity");
    assert_eq!(
        v["capacity_status"], live["capacity_status"],
        "{name}: two APIs capacity_status"
    );
    for lane in crate::verifier::lanes::CAPACITY_LANES {
        let row = &v["capacity"][lane];
        assert!(row["workers"].is_i64(), "{name} {lane} workers numeric");
        assert!(
            row["free_slots"].is_i64(),
            "{name} {lane} free_slots numeric"
        );
        assert!(row["queued"].is_i64(), "{name} {lane} queued numeric");
        assert!(row["reported"].is_boolean());
        assert!(row["partial"].is_boolean());
        assert!(row["free_slots_reported"].is_boolean());
    }
    let admin_workers = expected["admin_workers"].as_array().unwrap();
    let full_workers = v["workers"].as_array().unwrap();
    assert_eq!(admin_workers.len(), full_workers.len(), "{name} admin len");
    for admin_w in admin_workers {
        assert!(
            admin_w.get("hardware").is_none(),
            "{name} hardware excluded"
        );
        assert!(admin_w.get("hardware_at").is_none());
        assert!(admin_w.get("effective_kinds").is_none());
        assert!(admin_w.get("jobs_completed").is_none());
        let wid = admin_w["worker_id"].as_str().unwrap();
        let full_w = full_workers
            .iter()
            .find(|w| w["worker_id"].as_str() == Some(wid))
            .unwrap();
        for field in [
            "active_jobs",
            "max_concurrency",
            "ready",
            "available_slots",
            "available_trusted_slots",
            "available_draft_slots",
            "capacity_reason",
            "capacity_expires_at",
        ] {
            assert_eq!(
                admin_w.get(field),
                full_w.get(field),
                "{name} {wid} {field}"
            );
        }
    }

    match name {
        "legacy_shared_4slot_trusted_1_running" | "pmev_shared_4slot_full_report" => {
            assert_eq!(v["online_workers"], 1);
            assert_eq!(v["busy_slots"], 1);
            assert_eq!(v["total_slots"], 4);
            assert_eq!(v["workers"][0]["active_jobs"], 1);
            assert_eq!(v["workers"][0]["max_concurrency"], 4);
            assert_eq!(v["workers"][0]["available_slots"], 3);
            assert_eq!(v["workers"][0]["available_trusted_slots"], 0);
            assert_eq!(v["workers"][0]["available_draft_slots"], 3);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 0);
            assert_eq!(v["capacity"]["L1"]["reported"], true);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["L1"]["partial"], false);
            assert_eq!(v["capacity"]["L1_MATHLIB"]["free_slots"], 3);
            assert_eq!(v["capacity"]["L1_MATHLIB"]["free_slots_reported"], true);
            assert_eq!(live["busy_slots"], 1);
            assert_eq!(live["total_slots"], 4);
            assert_eq!(live["capacity"]["L1"]["free_slots"], 0);
            assert_eq!(live["capacity"]["L1_MATHLIB"]["free_slots"], 3);
            if name == "legacy_shared_4slot_trusted_1_running" {
                assert_eq!(v["jobs_reported"], true);
                assert_eq!(v["workers"][0]["jobs_reported"], true);
            } else {
                assert_eq!(v["jobs_reported"], false);
                assert_eq!(v["workers"][0]["jobs_reported"], false);
                assert_eq!(v["workers"][0]["jobs_completed"], 0);
            }
        }
        "measured_zero_and_unknown_lanes" => {
            assert_eq!(v["jobs_reported"], true);
            assert_eq!(v["jobs"]["DONE"], 0);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 0);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["L1"]["reported"], true);
            for lane in ["AXIOMS", "L2", "CERTIFICATE"] {
                assert_eq!(v["capacity"][lane]["reported"], false);
                assert_eq!(v["capacity"][lane]["free_slots_reported"], false);
            }
            assert_eq!(v["capacity_status"]["complete"], true);
        }
        "old_pmev_shared_l1_capability" => {
            // Owning lean4:l1 + shared marker without effective_kinds: L1 shown,
            // L1_MATHLIB conservatively unknown (no mathlib:true / Mathlib module).
            assert_eq!(v["capacity"]["L1"]["reported"], true);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 1);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["L1_MATHLIB"]["reported"], false);
            assert_eq!(v["capacity"]["L1_MATHLIB"]["free_slots"], 0);
            assert_eq!(v["capacity"]["L1_MATHLIB"]["free_slots_reported"], false);
            assert_eq!(v["capacity"]["L2"]["reported"], false);
            assert_eq!(v["capacity"]["AXIOMS"]["reported"], false);
            assert_eq!(v["jobs_reported"], false);
            assert_eq!(v["workers"][0]["jobs_reported"], false);
            assert!(v["workers"][0].get("capacity_expires_at").is_none());
        }
        "multi_capability_idle" | "multi_capability_l2_active" => {
            assert_eq!(v["total_slots"], 4, "physical slots counted once");
            for lane in ["L1", "L1_MATHLIB", "L2"] {
                assert_eq!(v["capacity"][lane]["reported"], true, "{lane}");
                assert_eq!(v["capacity"][lane]["workers"], 1, "{lane}");
            }
            let expected_free = if name == "multi_capability_idle" {
                4
            } else {
                3
            };
            assert_eq!(v["capacity"]["L1"]["free_slots"], expected_free);
            assert_eq!(v["capacity"]["L2"]["free_slots"], expected_free);
        }
        "multi_source_order_ab" | "multi_source_order_ba" => {
            assert_eq!(v["online_workers"], 3);
            assert_eq!(v["total_workers"], 3);
            assert_eq!(v["total_slots"], 10);
            assert_eq!(v["busy_slots"], 1);
            assert_eq!(v["jobs"]["CLAIMED"], 1);
            assert_eq!(v["jobs"]["QUEUED"], 0);
            assert_eq!(v["jobs"]["DONE"], 0);
            assert_eq!(v["jobs"]["FAILED"], 0);
            assert_eq!(v["jobs_reported"], false);
            assert_eq!(live["jobs"]["CLAIMED"], 1);
            assert_eq!(live["jobs_reported"], false);
            assert_eq!(v["workers"].as_array().unwrap().len(), 3);
            assert_eq!(v["capacity"]["L1"]["workers"], 2);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 7);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["L2"]["workers"], 1);
            assert_eq!(v["capacity"]["L2"]["free_slots"], 3);
            assert_eq!(v["capacity"]["AXIOMS"]["workers"], 1);
            assert_eq!(v["capacity"]["AXIOMS"]["free_slots"], 2);
            assert_eq!(v["capacity_status"]["complete"], true);
            assert_eq!(v["capacity_status"]["partial"], false);
        }
        "quarantine_and_expiry_excluded" => {
            assert_eq!(v["capacity"]["L1"]["reported"], true);
            assert_eq!(v["capacity"]["L1"]["workers"], 1);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 2);
            assert_eq!(v["capacity_status"]["complete"], true);
        }
        "large_pool_10k_with_full_lane_summary" => {
            assert_eq!(v["total_workers"], 10_000);
            assert_eq!(v["online_workers"], 4_000);
            assert_eq!(v["total_slots"], 4_001);
            assert_eq!(v["busy_slots"], 1);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 1_500);
            assert_eq!(v["capacity"]["L1"]["workers"], 2_000);
            assert_eq!(v["capacity"]["L1"]["partial"], false);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["L2"]["free_slots"], 0);
            assert_eq!(v["capacity"]["L2"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["BUILD_L1"]["reported"], false);
            assert_eq!(v["capacity_status"]["details_truncated"], true);
            assert_eq!(v["capacity_status"]["complete"], true);
            assert_eq!(v["capacity_status"]["partial"], false);
        }
        "large_pool_10k_partial_sample_no_summary" => {
            assert_eq!(v["total_workers"], 10_000);
            assert_eq!(v["online_workers"], 4_000);
            assert_eq!(v["busy_slots"], 1);
            assert_eq!(v["total_slots"], 4_001);
            assert_eq!(v["capacity_status"]["details_truncated"], true);
            assert_eq!(v["capacity_status"]["complete"], false);
            assert_eq!(v["capacity_status"]["partial"], true);
            assert_eq!(v["capacity"]["L1"]["partial"], true);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], false);
            assert_eq!(v["capacity"]["CERTIFICATE"]["partial"], true);
        }
        "byte_truncated_explicit_flag_with_summary" => {
            assert_eq!(v["capacity_status"]["details_truncated"], true);
            assert_eq!(v["capacity_status"]["partial"], true);
            assert_eq!(v["capacity_status"]["complete"], false);
            assert_eq!(v["capacity"]["L1"]["partial"], false);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 2);
            assert_eq!(v["capacity"]["L1"]["free_slots_reported"], true);
            assert_eq!(v["capacity"]["L2"]["partial"], true);
            assert_eq!(v["capacity"]["L2"]["free_slots_reported"], false);
        }
        "partial_source_outage" => {
            assert_eq!(v["capacity_status"]["sources_total"], 2);
            assert_eq!(v["capacity_status"]["sources_reported"], 1);
            assert_eq!(v["capacity_status"]["sources_unavailable"], 1);
            assert_eq!(v["capacity_status"]["complete"], false);
            assert_eq!(v["capacity_status"]["partial"], true);
            assert_eq!(v["capacity_status"]["unavailable"], false);
            assert_eq!(v["capacity"]["AXIOMS"]["partial"], true);
            assert_eq!(v["capacity"]["AXIOMS"]["free_slots_reported"], false);
        }
        "all_sources_unavailable" => {
            assert_eq!(v["capacity_status"]["unavailable"], true);
            assert_eq!(v["capacity_status"]["complete"], false);
            assert_eq!(v["capacity_status"]["partial"], false);
            assert_eq!(v["capacity_status"]["sources_total"], 2);
            assert_eq!(v["capacity_status"]["sources_reported"], 0);
            assert_eq!(v["capacity_status"]["sources_unavailable"], 2);
            assert_eq!(v["jobs_reported"], false);
            assert!(v["workers"].as_array().unwrap().is_empty());
            for lane in crate::verifier::lanes::CAPACITY_LANES {
                assert_eq!(v["capacity"][lane]["reported"], false);
                assert_eq!(v["capacity"][lane]["free_slots_reported"], false);
            }
        }
        "unconfigured_pool" => {
            assert_eq!(v["capacity_status"]["complete"], false);
            assert_eq!(v["capacity_status"]["partial"], false);
            assert_eq!(v["capacity_status"]["unavailable"], false);
            assert_eq!(v["capacity_status"]["sources_total"], 0);
        }
        "shadow_relay_same_main_pool_once" => {
            assert_eq!(v["online_workers"], 1);
            assert_eq!(v["total_slots"], 4);
            assert_eq!(v["busy_slots"], 1);
            assert_eq!(v["capacity_status"]["sources_reported"], 2);
            assert_eq!(v["capacity_status"]["sources_unavailable"], 0);
            assert_eq!(v["capacity"]["L1"]["free_slots"], 3);
        }
        other => panic!("missing semantic assertions for fixture scenario {other}"),
    }
}

#[tokio::test]
async fn shared_capacity_v1_fixtures_match_host_contract() {
    let mut fixture: Value = serde_json::from_str(FIXTURE_JSON).expect("valid fixture JSON");
    let now = fixture["now"].as_f64().expect("fixture now");
    assert_eq!(
        fixture["capacity_lanes"],
        json!(crate::verifier::lanes::CAPACITY_LANES)
    );
    let write_mode = std::env::var("PROOFMESH_WRITE_CAPACITY_FIXTURE")
        .ok()
        .as_deref()
        == Some("1");

    let scenarios = fixture["scenarios"]
        .as_array()
        .expect("scenarios array")
        .clone();
    assert_eq!(scenarios.len(), 16, "expected 16 curated scenarios");

    let mut computed_all = Vec::new();
    for scenario in &scenarios {
        let name = scenario["name"].as_str().unwrap();
        let configured_flag = scenario
            .get("pool_configured")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let sources = scenario["sources"].as_array().unwrap();
        let (pool, pool_configured, sources_total) =
            fetch_from_sources(sources, configured_flag).await;
        let expected = compute_expected(pool.as_ref(), pool_configured, sources_total, now);
        assert_scenario_semantics(name, &expected);
        computed_all.push((name.to_string(), expected));
    }

    if write_mode {
        for scenario in fixture["scenarios"].as_array_mut().unwrap().iter_mut() {
            let name = scenario["name"].as_str().unwrap().to_string();
            let (_, expected) = computed_all.iter().find(|(n, _)| n == &name).unwrap();
            scenario["expected"] = expected.clone();
        }
        let mut text = serde_json::to_string_pretty(&fixture).unwrap();
        text.push('\n');
        std::fs::write(fixture_path(), text).expect("write updated fixture");
        return;
    }

    for (scenario, (_, computed)) in scenarios.iter().zip(computed_all.iter()) {
        assert_eq!(
            &scenario["expected"], computed,
            "scenario {} expected block must match Host projection (run PROOFMESH_WRITE_CAPACITY_FIXTURE=1 to refresh after intentional contract change)",
            scenario["name"]
        );
    }

    // Cross-scenario acceptance invariants.
    let legacy = &computed_all
        .iter()
        .find(|(n, _)| n == "legacy_shared_4slot_trusted_1_running")
        .unwrap()
        .1;
    let pmev = &computed_all
        .iter()
        .find(|(n, _)| n == "pmev_shared_4slot_full_report")
        .unwrap()
        .1;
    assert_eq!(
        legacy["verifiers"]["busy_slots"],
        pmev["verifiers"]["busy_slots"]
    );
    assert_eq!(
        legacy["verifiers"]["total_slots"],
        pmev["verifiers"]["total_slots"]
    );
    assert_eq!(
        legacy["verifiers"]["capacity"]["L1"]["free_slots"],
        pmev["verifiers"]["capacity"]["L1"]["free_slots"]
    );
    assert_eq!(
        legacy["verifiers"]["capacity"]["L1_MATHLIB"]["free_slots"],
        pmev["verifiers"]["capacity"]["L1_MATHLIB"]["free_slots"]
    );

    let ab = scenario_by_name_value(&computed_all, "multi_source_order_ab");
    let ba = scenario_by_name_value(&computed_all, "multi_source_order_ba");
    // For this fixed conflict-free fixture, order-invariant projections and
    // pool counters, including jobs and jobs_reported (and jobs.CLAIMED
    // self-consistent with busy_slots).
    for key in [
        "capacity",
        "capacity_status",
        "jobs",
        "jobs_reported",
        "online_workers",
        "total_workers",
        "total_slots",
        "busy_slots",
    ] {
        assert_eq!(
            ab["verifiers"][key], ba["verifiers"][key],
            "source order must not change {key}"
        );
    }
    assert_eq!(
        ab["cluster_live_online_verifiers"]["jobs"],
        ab["verifiers"]["jobs"]
    );
    assert_eq!(
        ba["cluster_live_online_verifiers"]["jobs"],
        ba["verifiers"]["jobs"]
    );
    assert_eq!(ab["verifiers"]["jobs"]["CLAIMED"], 1);
    assert_eq!(ba["verifiers"]["jobs"]["CLAIMED"], 1);
    assert_eq!(
        ab["verifiers"]["jobs"]["CLAIMED"],
        ab["verifiers"]["busy_slots"]
    );
    // `pool.workers` keeps configured-priority first row verbatim (in AB the
    // higher-priority row carries effective_kinds, in BA it does not). Admin
    // rows exclude effective_kinds and must be byte-identical across orders.
    assert_eq!(ab["admin_workers"], ba["admin_workers"]);

    // Three distinct semantics (plus unconfigured) are pairwise distinguishable
    // on (lane object, pool capacity_status) and on explicit lane flags.
    let z = zero_pair(&computed_all);
    let u = unknown_pair(&computed_all);
    let out = unavailable_pair(&computed_all);
    let unconf = unconfigured_pair(&computed_all);
    assert_ne!(z.0, u.0);
    assert_ne!(z.0["free_slots_reported"], u.0["free_slots_reported"]);
    assert_ne!(z, out);
    assert_ne!(u, out);
    assert_ne!(z, unconf);
    assert_ne!(u, unconf);
    assert_ne!(out, unconf);
    assert_eq!(z.0["free_slots"], 0);
    assert_eq!(out.0["free_slots"], 0);
    assert_eq!(u.0["free_slots"], 0);
}

fn scenario_by_name_value<'a>(computed: &'a [(String, Value)], name: &str) -> &'a Value {
    &computed.iter().find(|(n, _)| n == name).unwrap().1
}

fn pair_for(computed: &[(String, Value)], scenario: &str, lane: &str) -> (Value, Value) {
    let v = &scenario_by_name_value(computed, scenario)["verifiers"];
    (v["capacity"][lane].clone(), v["capacity_status"].clone())
}

fn zero_pair(computed: &[(String, Value)]) -> (Value, Value) {
    pair_for(computed, "measured_zero_and_unknown_lanes", "L1")
}

fn unknown_pair(computed: &[(String, Value)]) -> (Value, Value) {
    pair_for(computed, "measured_zero_and_unknown_lanes", "AXIOMS")
}

fn unavailable_pair(computed: &[(String, Value)]) -> (Value, Value) {
    pair_for(computed, "all_sources_unavailable", "AXIOMS")
}

fn unconfigured_pair(computed: &[(String, Value)]) -> (Value, Value) {
    pair_for(computed, "unconfigured_pool", "AXIOMS")
}

/// Reproduce PMEV `host_stats` (SQL row limit 2,000 by seen_at DESC, excluding
/// older "busy" worker) and `encode_stats` (byte limit < 256 KiB dropping rows
/// from the end without a flag on current PMEV). Full-window totals stay 10,000.
fn build_pmev_10k_replies() -> (Value, Value, usize, usize) {
    let now_ms = 1_700_000_100_000i64;
    let mut owned = Vec::new();
    for i in 0..10_000i32 {
        let (ready, status, quarantined, probe_pending, mut age_ms, active) = match i % 5 {
            0 | 1 => (true, "ONLINE", false, false, 0i64, 0u64),
            2 => (false, "PROBING", false, true, 0i64, 0u64),
            3 => (false, "QUARANTINED", true, false, 0i64, 0u64),
            _ => (false, "OFFLINE", false, false, 180_000i64, 0u64),
        };
        if i == 0 {
            age_ms = 60_000;
        }
        let id = if i == 0 {
            "busy".to_string()
        } else {
            format!("node-{i}")
        };
        let active = if i == 0 { 1u64 } else { active };
        let max_concurrency = active.max(1);
        let row = json!({
            "worker_id": id,
            "member_id": id,
            "status": status,
            "health_status": if status == "ONLINE" { "HEALTHY" } else { status },
            "ready": if status == "PROBING" { true } else { ready },
            "probe_pending": probe_pending,
            "trusted": ready,
            "participant_shared_drafts": ready,
            "capability": "lean4:l1",
            "active_jobs": active,
            "max_concurrency": max_concurrency,
            "available_slots": if ready { max_concurrency - active } else { 0 },
            "canary_passed": 1,
            "canary_failed": 0,
            "quarantined": quarantined,
            "last_seen": (now_ms - age_ms) / 1000,
            "seen_at_ms": now_ms - age_ms,
        });
        owned.push((now_ms - age_ms, row, ready, status == "ONLINE", quarantined));
    }
    // SQL ORDER BY seen_at DESC LIMIT 2000 (idle ready rows have age 0, node-0 is
    // older than node-1..9999 in tie-break order, mirroring upstream test).
    owned.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1["worker_id"].as_str().cmp(&b.1["worker_id"].as_str()))
    });
    let total_workers = owned.len() as u64;
    let online_workers = owned.iter().filter(|r| r.3).count() as u64;
    let quarantined_workers = owned.iter().filter(|r| r.4).count() as u64;

    // Full SQL window detail before LIMIT 2000.
    let sql_all: Vec<Value> = owned.iter().map(|r| r.1.clone()).collect();
    let sql_limited: Vec<Value> = sql_all.into_iter().take(2_000).collect();
    assert!(sql_limited.iter().all(|r| r["worker_id"] != "busy"));

    let encode = |rows: Vec<Value>| -> Value {
        let mut answer = json!({
            "online_workers": online_workers,
            "total_workers": total_workers,
            "trusted_workers": online_workers,
            "draft_workers": online_workers,
            "quarantined_workers": quarantined_workers,
            "busy_slots": 1,
            "total_slots": online_workers,
            "queued_jobs": 2,
            "queued_trusted_jobs": 1,
            "queued_draft_jobs": 1,
            "leased_jobs": 1,
            "workers": rows,
        });
        loop {
            let bytes = serde_json::to_vec(&answer).unwrap();
            if bytes.len() < PMEV_ENCODE_STATS_MAX_BYTES {
                break;
            }
            let len = answer["workers"].as_array().unwrap().len();
            assert!(len > 0);
            let keep = len * (PMEV_ENCODE_STATS_MAX_BYTES - 1) / bytes.len();
            let truncate_to = keep.min(len - 1);
            answer["workers"]
                .as_array_mut()
                .unwrap()
                .truncate(truncate_to);
        }
        answer
    };
    let byte_truncated = encode(sql_limited);
    assert!(serde_json::to_vec(&byte_truncated).unwrap().len() < PMEV_ENCODE_STATS_MAX_BYTES);
    let rows_len = byte_truncated["workers"].as_array().unwrap().len();
    assert!(
        rows_len < 2_000 && rows_len > 100,
        "byte-truncated to {rows_len} rows"
    );
    assert!(byte_truncated["workers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["worker_id"] != "busy"));

    // Also a second row-truncated overlapping window: it explicitly reports
    // total_workers=500 but carries only 80 detail rows (all shared with source
    // 1's sample). This is NOT complete detail for a 500-worker window.
    let mut overlap_rows: Vec<Value> = Vec::new();
    for r in byte_truncated["workers"]
        .as_array()
        .unwrap()
        .iter()
        .take(80)
    {
        overlap_rows.push(r.clone());
    }
    let overlapping_second = json!({
        "online_workers": 500,
        "total_workers": 500,
        "busy_slots": 0,
        "total_slots": 500,
        "leased_jobs": 0,
        "workers": overlap_rows,
    });
    (
        byte_truncated,
        overlapping_second,
        total_workers as usize,
        rows_len,
    )
}

#[tokio::test]
async fn pmev_10k_byte_truncated_samples_preserve_totals_and_mark_partial_or_summary() {
    let (truncated_body, overlap_body, total_workers, sample_rows) = build_pmev_10k_replies();
    assert_eq!(total_workers, 10_000);
    assert!(sample_rows > 80);

    // 1) Single byte-truncated PMEV source without summary: explicit partial.
    let s1 = spawn_mock_bytes(200, serde_json::to_vec(&truncated_body).unwrap()).await;
    let client =
        ExternalVerifierPoolClient::new(None, [(s1.url.clone(), "tok-0123456789abcdef".into())])
            .unwrap();
    let pool = client.fetch().await.unwrap();
    assert_eq!(
        pool.workers.len(),
        sample_rows,
        "dedup sample rows retained"
    );
    assert_eq!(pool.total_workers, 10_000);
    assert!(pool.details_truncated);
    let expected_online = truncated_body["online_workers"].as_u64().unwrap();
    assert_eq!(pool.online_workers as u64, expected_online);
    let (_, status) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool),
        pool_configured: true,
        sources_total: 1,
        now: 1_700_000_100.0,
    });
    assert_eq!(status["details_truncated"], true);
    assert_eq!(status["partial"], true);
    assert_eq!(status["complete"], false);
    assert_eq!(status["unavailable"], false);

    // 2) Overlapping second source with INCOMPLETE details (total_workers=500
    // but only 80 rows, all a subset of source 1's sample): must neither collapse
    // to sample increments NOR sum overlapping full-window totals to 10500.
    // Conservative max keeps source 1's full-window figures and marks partial.
    let s2 = spawn_mock_bytes(200, serde_json::to_vec(&overlap_body).unwrap()).await;
    let overlap_client = ExternalVerifierPoolClient::new(
        None,
        [
            (s1.url.clone(), "tok-a-0123456789abcdef".into()),
            (s2.url.clone(), "tok-b-0123456789abcdef".into()),
        ],
    )
    .unwrap();
    let overlap_pool = overlap_client.fetch().await.unwrap();
    assert_eq!(
        overlap_pool.total_workers, 10_000,
        "overlapping truncated total_workers must never sum to 10_500"
    );
    assert_eq!(overlap_pool.online_workers as u64, expected_online);
    assert_eq!(overlap_pool.busy_slots, 1);
    assert_eq!(
        overlap_pool.total_slots,
        truncated_body["total_slots"].as_i64().unwrap()
    );
    assert_eq!(
        overlap_pool.workers.len(),
        sample_rows,
        "all 80 overlapping rows are already in source 1 sample; zero new rows added"
    );
    assert!(overlap_pool.details_truncated);
    assert!(overlap_pool.telemetry_partial);
    let (overlap_lanes, overlap_status) = capacity::project(capacity::ProjectArgs {
        pool: Some(&overlap_pool),
        pool_configured: true,
        sources_total: 2,
        now: 1_700_000_100.0,
    });
    assert_eq!(overlap_status["partial"], true);
    assert_eq!(overlap_status["complete"], false);
    assert_eq!(overlap_status["unavailable"], false);
    assert_eq!(overlap_lanes["L1"]["partial"], true);
    assert_eq!(overlap_lanes["L1"]["free_slots_reported"], false);

    // 3) Same 10k byte-truncated detail WITH complete upstream lane summary:
    // return complete summary rather than partial sample.
    let mut with_summary = truncated_body.clone();
    with_summary["capacity_by_lane"] = json!({
        "L1": {"reported": true, "workers": 3600, "free_slots": 2500},
        "L1_MATHLIB": {"reported": true, "workers": 3500, "free_slots": 2400},
    });
    let s3 = spawn_mock_bytes(200, serde_json::to_vec(&with_summary).unwrap()).await;
    let summary_client =
        ExternalVerifierPoolClient::new(None, [(s3.url.clone(), "tok-c-0123456789abcdef".into())])
            .unwrap();
    let summary_pool = summary_client.fetch().await.unwrap();
    assert_eq!(summary_pool.total_workers, 10_000);
    assert_eq!(summary_pool.workers.len(), sample_rows);
    let (lanes, st) = capacity::project(capacity::ProjectArgs {
        pool: Some(&summary_pool),
        pool_configured: true,
        sources_total: 1,
        now: 1_700_000_100.0,
    });
    assert_eq!(lanes["L1"]["free_slots"], 2_500);
    assert_eq!(lanes["L1"]["workers"], 3_600);
    assert_eq!(lanes["L1"]["partial"], false);
    assert_eq!(lanes["L1"]["free_slots_reported"], true);
    assert_eq!(st["details_truncated"], true);
    assert_eq!(
        st["partial"], true,
        "uncovered lanes without summary remain partial"
    );
    assert_eq!(st["unavailable"], false);
}

#[tokio::test]
async fn pool_response_byte_limit_boundary_is_preserved() {
    // Exactly MAX_POOL_RESPONSE_BYTES is accepted (<= limit).
    let exact_len = MAX_POOL_RESPONSE_BYTES;
    let prefix = b"{\"pad\":\"";
    let suffix = b"\"}";
    let mut exact_body = Vec::with_capacity(exact_len);
    exact_body.extend_from_slice(prefix);
    exact_body.resize(exact_len - suffix.len(), b'b');
    exact_body.extend_from_slice(suffix);
    assert_eq!(exact_body.len(), exact_len);
    serde_json::from_slice::<Value>(&exact_body).unwrap();

    let s_exact = spawn_mock_bytes(200, exact_body).await;
    let client_exact = ExternalVerifierPoolClient::new(
        None,
        [(s_exact.url.clone(), "tok-d-0123456789abcdef".into())],
    )
    .unwrap();
    let exact_pool = client_exact.fetch().await;
    assert!(exact_pool.is_some(), "exact limit must be accepted");

    let s_over = spawn_mock_bytes(200, {
        let mut v = Vec::with_capacity(MAX_POOL_RESPONSE_BYTES + 1);
        v.extend_from_slice(prefix);
        v.resize(MAX_POOL_RESPONSE_BYTES + 1 - suffix.len(), b'b');
        v.extend_from_slice(suffix);
        v
    })
    .await;
    let client_over = ExternalVerifierPoolClient::new(
        None,
        [(s_over.url.clone(), "tok-e-0123456789abcdef".into())],
    )
    .unwrap();
    let over_pool = client_over.fetch().await;
    assert!(over_pool.is_none(), "limit + 1 must be rejected");

    // Over-limit alone is source-unavailable, never measured 0 or plain unknown.
    let (lanes, st) = capacity::project(capacity::ProjectArgs {
        pool: over_pool.as_ref(),
        pool_configured: true,
        sources_total: 1,
        now: 1_700_000_100.0,
    });
    assert_eq!(st["unavailable"], true);
    assert_eq!(st["complete"], false);
    assert_eq!(st["partial"], false);
    assert_eq!(lanes["L1"]["free_slots_reported"], false);
}

struct StubClusterRepo;

#[async_trait::async_trait]
impl ClusterRepository for StubClusterRepo {
    async fn health_check(&self) -> Result<(), DataError> {
        Ok(())
    }
    async fn maintenance(&self) -> Result<pm_domain::MaintenanceState, DataError> {
        Ok(pm_domain::MaintenanceState::default())
    }
    async fn schedule_policy(&self, _now: f64) -> Result<SchedulePolicyRecord, DataError> {
        Ok(SchedulePolicyRecord::default())
    }
    async fn notice_feed(
        &self,
        _now: f64,
        _query: &pm_domain::NoticeFeedQuery,
    ) -> Result<Vec<pm_domain::SiteNoticeRecord>, DataError> {
        Ok(Vec::new())
    }
    async fn cluster_live_snapshot(
        &self,
        _now: f64,
        _online_window_seconds: f64,
    ) -> Result<ClusterLiveRaw, DataError> {
        Ok(ClusterLiveRaw::default())
    }
    async fn live_projection_with_details(
        &self,
        _now: f64,
        _online_window_seconds: f64,
        _private: bool,
        _task_details: bool,
    ) -> Result<ClusterLiveRaw, DataError> {
        Ok(ClusterLiveRaw::default())
    }
    async fn dispatch_tasks(
        &self,
        _backend: &str,
    ) -> Result<Vec<pm_domain::DispatchTaskRow>, DataError> {
        Ok(Vec::new())
    }
    async fn dispatch_read_batch(
        &self,
        _task_ids: &[String],
        _now: f64,
        _include_failures: bool,
        _include_holes: bool,
    ) -> Result<pm_domain::DispatchReadBatch, DataError> {
        Ok(Default::default())
    }
    async fn broadcasts_overview(
        &self,
        _now: f64,
    ) -> Result<pm_domain::BroadcastOverviewRaw, DataError> {
        Ok(pm_domain::BroadcastOverviewRaw {
            schedule: SchedulePolicyRecord::default(),
            notices: Vec::new(),
            leases: Vec::new(),
        })
    }
}

#[tokio::test]
async fn live_service_endpoints_agree_on_legacy_shared_slots_and_outage() {
    let fixture: Value = serde_json::from_str(FIXTURE_JSON).unwrap();
    let scenario = scenario_by_name(&fixture, "legacy_shared_4slot_trusted_1_running");
    let body = scenario["sources"][0]["body"].to_string();
    let server = spawn_mock_bytes(200, body.into_bytes()).await;

    let svc = LiveService::new(
        StubClusterRepo,
        pm_data::MockSystemRepository::new(runtime_info()),
        &StaticTokenConfig {
            public_dashboard: true,
            ..Default::default()
        },
        TierConfig::default(),
    )
    .with_trusted_verifier_stats(
        server.url.clone(),
        "trusted-submit-secret-0123456789abcdef".into(),
    );
    let admin = admin_auth();
    let now = 1_700_000_100.0;
    let verifiers = svc.cluster_verifiers(&admin, now).await.unwrap().payload;
    let cluster_live = svc
        .cluster_live(&admin, now, false, Some(now - 100.0), 300.0)
        .await
        .unwrap()
        .payload;
    let admin_live = svc
        .admin_live_summary(&admin, now, Some(now - 100.0), 300.0)
        .await
        .unwrap();

    assert_eq!(
        verifiers["capacity"],
        cluster_live["online"]["verifiers"]["capacity"]
    );
    assert_eq!(
        verifiers["capacity"],
        admin_live["online"]["verifiers"]["capacity"]
    );
    assert_eq!(
        verifiers["capacity_status"],
        cluster_live["online"]["verifiers"]["capacity_status"]
    );
    assert_eq!(
        verifiers["capacity_status"],
        admin_live["online"]["verifiers"]["capacity_status"]
    );
    for v in [
        &verifiers,
        &cluster_live["online"]["verifiers"],
        &admin_live["online"]["verifiers"],
    ] {
        assert_eq!(v["busy_slots"], 1);
        assert_eq!(v["total_slots"], 4);
        assert_eq!(v["capacity"]["L1"]["free_slots"], 0);
        assert_eq!(v["capacity"]["L1_MATHLIB"]["free_slots"], 3);
    }

    let full_w = &verifiers["workers"][0];
    let admin_w = &admin_live["workers"][0];
    for field in [
        "active_jobs",
        "max_concurrency",
        "available_slots",
        "available_trusted_slots",
        "available_draft_slots",
        "capacity_reason",
        "capacity_expires_at",
        "ready",
    ] {
        assert_eq!(
            admin_w.get(field),
            full_w.get(field),
            "admin vs full {field}"
        );
    }
    assert_eq!(admin_w["available_slots"], 3);
    assert_eq!(admin_w["available_trusted_slots"], 0);
    assert_eq!(admin_w["available_draft_slots"], 3);
    assert!(admin_w.get("hardware").is_none());
    assert!(admin_w.get("effective_kinds").is_none());
    // Simulated Web mergeWorkers fallback (adminRaw when pool lacks value) and
    // summary-only display must yield identical capacity fields.
    assert_eq!(
        admin_w["available_draft_slots"],
        full_w["available_draft_slots"]
    );

    // Outage on a configured pool must report unavailable on all three endpoints.
    let down = spawn_mock_bytes(503, b"{\"error\":\"down\"}".to_vec()).await;
    let svc_down = LiveService::new(
        StubClusterRepo,
        pm_data::MockSystemRepository::new(runtime_info()),
        &StaticTokenConfig {
            public_dashboard: true,
            ..Default::default()
        },
        TierConfig::default(),
    )
    .with_trusted_verifier_stats(
        down.url.clone(),
        "trusted-submit-secret-0123456789abcdef".into(),
    );
    let v_down = svc_down
        .cluster_verifiers(&admin, now)
        .await
        .unwrap()
        .payload;
    let l_down = svc_down
        .cluster_live(&admin, now, false, Some(now - 100.0), 300.0)
        .await
        .unwrap()
        .payload;
    let a_down = svc_down
        .admin_live_summary(&admin, now, Some(now - 100.0), 300.0)
        .await
        .unwrap();
    for v in [
        &v_down,
        &l_down["online"]["verifiers"],
        &a_down["online"]["verifiers"],
    ] {
        assert_eq!(v["capacity_status"]["unavailable"], true);
        assert_eq!(v["capacity_status"]["complete"], false);
        assert_eq!(v["capacity_status"]["partial"], false);
        assert_eq!(v["jobs_reported"], false);
        assert_eq!(v["capacity"]["L1"]["free_slots_reported"], false);
    }
}

#[tokio::test]
async fn duplicate_worker_keeps_first_row_workers_and_merges_lane_kinds_in_side_view() {
    let row_a = json!({
        "worker_id": "w-dup", "status": "ONLINE", "ready": true, "trusted": true,
        "effective_kinds": ["L1", "L2"], "max_concurrency": 4, "active_jobs": 1,
        "available_trusted_slots": 3, "last_seen": 1700000090
    });
    let mut row_b = row_a.clone();
    row_b.as_object_mut().unwrap().remove("effective_kinds");
    row_b["last_seen"] = json!(1700000095);
    row_b["capability"] = json!("lean4:l2");

    for reversed in [false, true] {
        let body_a = json!({"online_workers": 1, "total_workers": 1, "busy_slots": 1, "total_slots": 4, "workers": [row_a.clone()]});
        let body_b = json!({"online_workers": 1, "total_workers": 1, "busy_slots": 1, "total_slots": 4, "workers": [row_b.clone()]});
        let (first, second, expected_primary) = if reversed {
            (body_b, body_a, &row_b)
        } else {
            (body_a, body_b, &row_a)
        };
        let s1 = spawn_mock_bytes(200, first.to_string().into_bytes()).await;
        let s2 = spawn_mock_bytes(200, second.to_string().into_bytes()).await;
        let client = ExternalVerifierPoolClient::new(
            None,
            [
                (s1.url.clone(), "tok-f-0123456789abcdef".into()),
                (s2.url.clone(), "tok-g-0123456789abcdef".into()),
            ],
        )
        .unwrap();
        let pool = client.fetch().await.unwrap();
        assert_eq!(pool.workers.len(), 1);
        assert_eq!(pool.online_workers, 1);
        assert_eq!(pool.total_slots, 4);
        // `pool.workers` (also returned by MCP `get_cluster_verifiers`) is the
        // verbatim normalized configured-priority first row, never merged.
        assert_eq!(
            pool.workers[0],
            normalize_worker_row(expected_primary, true),
            "pool.workers row must stay first-row verbatim"
        );
        let imports_before = extract_worker_import_states(&pool.workers);
        assert_eq!(
            imports_before,
            vec![WorkerImportState {
                mathlib: false,
                modules: BTreeSet::new(),
            }]
        );
        let lanes = capacity::lanes_only(Some(&pool));
        assert_eq!(lanes["L1"]["free_slots"], 3);
        assert_eq!(
            lanes["L2"]["reported"], true,
            "explicit effective_kinds from one source is merged only in capacity side view"
        );
        assert_eq!(lanes["L2"]["free_slots"], 3);
        assert_eq!(extract_worker_import_states(&pool.workers), imports_before);
        assert_eq!(
            pool.workers[0],
            normalize_worker_row(expected_primary, true)
        );
    }
}

async fn fetch_trusted_with_client(
    bodies: &[Value],
) -> (ExternalVerifierPoolClient, ExternalVerifierPoolSnapshot) {
    let mut servers = Vec::new();
    let mut trusted_urls = Vec::new();
    for body in bodies {
        let server = spawn_mock_bytes(200, serde_json::to_vec(body).unwrap()).await;
        trusted_urls.push((
            server.url.clone(),
            "fixture-token-0123456789abcdef".to_string(),
        ));
        servers.push(server);
    }
    let client = ExternalVerifierPoolClient::new(None, trusted_urls).unwrap();
    let pool = client.fetch().await.unwrap();
    (client, pool)
}

#[tokio::test]
async fn capacity_merge_never_mutates_import_evidence_or_resurrects_disabled_kinds() {
    let now = 1_700_000_100.0;
    let body_a = json!({
        "online_workers": 4, "total_workers": 4, "busy_slots": 1, "total_slots": 12,
        "workers": [
            {
                "worker_id": "w-nm", "trusted": true, "status": "ONLINE", "ready": true,
                "mathlib": false, "effective_kinds": ["L1"], "max_concurrency": 4, "active_jobs": 0,
                "available_trusted_slots": 4, "available_draft_slots": 4,
            },
            {
                "worker_id": "w-empty", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": [], "max_concurrency": 2, "available_trusted_slots": 2,
            },
            {
                "worker_id": "w-null", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": null, "max_concurrency": 2, "available_trusted_slots": 2,
            },
            {
                "worker_id": "w-merge", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": ["L1"], "max_concurrency": 4, "active_jobs": 1,
                "available_trusted_slots": 3,
            },
        ],
    });
    let body_b = json!({
        "online_workers": 3, "total_workers": 3, "busy_slots": 0, "total_slots": 12,
        "workers": [
            {
                "worker_id": "w-nm", "trusted": true, "status": "ONLINE", "ready": true,
                "mathlib": true, "effective_kinds": ["L1_MATHLIB"], "max_concurrency": 4, "active_jobs": 0,
                "available_trusted_slots": 4, "available_draft_slots": 4,
            },
            {
                "worker_id": "w-empty", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": ["AXIOMS"], "max_concurrency": 2,
            },
            {
                "worker_id": "w-null", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": ["AXIOMS"], "max_concurrency": 2,
            },
        ],
    });
    let body_offline = json!({
        "online_workers": 0, "total_workers": 1,
        "workers": [{
            "worker_id": "w-merge", "trusted": true, "status": "OFFLINE", "ready": false,
            "effective_kinds": ["BUILD_L1"], "max_concurrency": 4,
        }],
    });
    let body_quarantined = json!({
        "online_workers": 0, "total_workers": 1,
        "workers": [{
            "worker_id": "w-merge", "trusted": true, "status": "QUARANTINED", "quarantined": true,
            "effective_kinds": ["BUILD_L2"], "max_concurrency": 4,
        }],
    });
    let body_expired = json!({
        "online_workers": 1, "total_workers": 1,
        "workers": [{
            "worker_id": "w-merge", "trusted": true, "status": "ONLINE", "ready": true,
            "capacity_expires_at": now - 10.0,
            "effective_kinds": ["CERTIFICATE"], "max_concurrency": 4,
        }],
    });
    let body_healthy_secondary = json!({
        "online_workers": 1, "total_workers": 1,
        "workers": [{
            "worker_id": "w-merge", "trusted": true, "status": "ONLINE", "ready": true,
            "effective_kinds": ["L2"], "max_concurrency": 4,
        }],
    });

    // Counterfactual guard: source B's row alone would admit Mathlib in import evidence.
    let b_nm_only = extract_worker_import_states(&body_b["workers"].as_array().unwrap()[0..1]);
    assert!(b_nm_only[0].mathlib);

    let (client, pool) = fetch_trusted_with_client(&[
        body_a,
        body_b,
        body_offline,
        body_quarantined,
        body_expired,
        body_healthy_secondary,
    ])
    .await;

    // `pool.workers` holds only the 4 first rows from highest-priority source A,
    // with hardcoded verbatim fields (no capability merge).
    assert_eq!(pool.workers.len(), 4);
    assert_eq!(pool.workers[0]["worker_id"], "w-nm");
    assert_eq!(pool.workers[0]["mathlib"], false);
    assert_eq!(pool.workers[0]["effective_kinds"], json!(["L1"]));
    assert_eq!(pool.workers[1]["effective_kinds"], json!([]));
    assert_eq!(pool.workers[2]["effective_kinds"], Value::Null);
    assert_eq!(pool.workers[3]["effective_kinds"], json!(["L1"]));

    // Hardcoded import states BEFORE any capacity projection / merge helper runs.
    let expected_imports: Vec<WorkerImportState> = (0..4)
        .map(|_| WorkerImportState {
            mathlib: false,
            modules: BTreeSet::new(),
        })
        .collect();
    let imports_before = extract_worker_import_states(&pool.workers);
    assert_eq!(imports_before, expected_imports);

    let task = pm_domain::TaskSummaryRecord::default();
    let mathlib_imports = BTreeSet::from(["Mathlib"]);
    assert!(
        !client
            .import_evidence()
            .check(&task, &mathlib_imports)
            .environment_ready,
        "duplicate worker's mathlib:true from lower-priority source must never admit import evidence"
    );

    let (lanes, status) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool),
        pool_configured: true,
        sources_total: 6,
        now,
    });
    assert_eq!(lanes["L1"]["workers"], 2);
    assert_eq!(lanes["L1"]["free_slots"], 7);
    assert_eq!(lanes["L2"]["workers"], 1);
    assert_eq!(lanes["L2"]["free_slots"], 3);
    for unreported in [
        "L1_MATHLIB",
        "AXIOMS",
        "BUILD_L1",
        "BUILD_L2",
        "CERTIFICATE",
    ] {
        assert_eq!(lanes[unreported]["reported"], false, "{unreported}");
        assert_eq!(lanes[unreported]["workers"], 0, "{unreported}");
        assert_eq!(
            lanes[unreported]["free_slots_reported"], false,
            "{unreported}"
        );
    }
    // L1 has 1 overlapping non-replica... sources are overlapping in worker_id,
    // so pool-level jobs_reported is conservative false, but details are complete.
    assert_eq!(status["details_truncated"], false);

    // Hardcoded assertion: after capacity projection, pool.workers and its
    // import states are byte-for-byte / value-for-value identical to before.
    assert_eq!(
        extract_worker_import_states(&pool.workers),
        expected_imports
    );
    assert_eq!(extract_worker_import_states(&pool.workers), imports_before);
    assert!(
        !client
            .import_evidence()
            .check(&task, &mathlib_imports)
            .environment_ready
    );
}

#[tokio::test]
async fn overlapping_sources_never_double_count_nonzero_queue_done_failed_or_claimed() {
    let a = json!({
        "online_workers": 2, "total_workers": 2, "busy_slots": 1, "total_slots": 8,
        "leased_jobs": 1, "queued_jobs": 5, "done_jobs": 10, "failed_jobs": 2,
        "jobs": {"QUEUED": 5, "CLAIMED": 1, "DONE": 10, "FAILED": 2},
        "workers": [
            {"worker_id": "w-shared", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 4, "active_jobs": 1, "available_trusted_slots": 3, "jobs_completed": 8, "jobs_failed": 2},
            {"worker_id": "w-a-only", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 4, "active_jobs": 0, "available_trusted_slots": 4, "jobs_completed": 2, "jobs_failed": 0},
        ],
    });
    let b = json!({
        "online_workers": 2, "total_workers": 2, "busy_slots": 1, "total_slots": 6,
        "leased_jobs": 1, "queued_jobs": 5, "done_jobs": 10, "failed_jobs": 2,
        "jobs": {"QUEUED": 5, "CLAIMED": 1, "DONE": 10, "FAILED": 2},
        "workers": [
            {"worker_id": "w-shared", "trusted": true, "status": "ONLINE", "ready": true, "capability": "lean4:l1", "max_concurrency": 4, "active_jobs": 1, "available_trusted_slots": 3, "last_seen": 1700000999, "jobs_completed": 8, "jobs_failed": 2},
            {"worker_id": "w-b-only", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["AXIOMS"], "max_concurrency": 2, "active_jobs": 0, "available_trusted_slots": 2, "jobs_completed": 0, "jobs_failed": 0},
        ],
    });
    let (ab_pool, _, _) = fetch_from_sources(
        &[
            json!({"kind": "trusted", "body": a.clone()}),
            json!({"kind": "trusted", "body": b.clone()}),
        ],
        true,
    )
    .await;
    let (ba_pool, _, _) = fetch_from_sources(
        &[
            json!({"kind": "trusted", "body": b}),
            json!({"kind": "trusted", "body": a}),
        ],
        true,
    )
    .await;
    let ab_pool = ab_pool.unwrap();
    let ba_pool = ba_pool.unwrap();
    for pool in [&ab_pool, &ba_pool] {
        assert_eq!(pool.workers.len(), 3);
        assert_eq!(pool.online_workers, 3);
        assert_eq!(pool.total_workers, 3);
        assert_eq!(pool.total_slots, 10);
        assert_eq!(pool.busy_slots, 1);
        assert_eq!(pool.queued_draft_jobs, 5, "QUEUED must not double to 10");
        assert_eq!(
            pool.job_counts.get("DONE").copied(),
            Some(10),
            "DONE not 20"
        );
        assert_eq!(
            pool.job_counts.get("FAILED").copied(),
            Some(2),
            "FAILED not 4"
        );
        assert!(!pool.jobs_reported);
        let (lanes, st) = capacity::project(capacity::ProjectArgs {
            pool: Some(pool),
            pool_configured: true,
            sources_total: 2,
            now: 1_700_000_100.0,
        });
        assert_eq!(lanes["L1"]["free_slots"], 7);
        assert_eq!(lanes["L1"]["workers"], 2);
        assert_eq!(lanes["L2"]["reported"], false);
        assert_eq!(lanes["AXIOMS"]["free_slots"], 2);
        assert_eq!(st["complete"], true);
        assert_eq!(st["partial"], false);
        assert_eq!(st["sources_total"], 2);
        assert_eq!(st["sources_reported"], 2);
        assert_eq!(st["sources_unavailable"], 0);
    }
    let svc = LiveService::new(
        (),
        pm_data::MockSystemRepository::new(runtime_info()),
        &StaticTokenConfig::default(),
        TierConfig::default(),
    );
    let ab_v = project_verifier_pool(&svc, Some(&ab_pool), true, 2, 1_700_000_100.0)
        .unwrap()
        .payload;
    let ba_v = project_verifier_pool(&svc, Some(&ba_pool), true, 2, 1_700_000_100.0)
        .unwrap()
        .payload;
    assert_eq!(ab_v["jobs"], ba_v["jobs"]);
    assert_eq!(ab_v["jobs_reported"], ba_v["jobs_reported"]);
    assert_eq!(ab_v["capacity"], ba_v["capacity"]);
    assert_eq!(ab_v["jobs"]["QUEUED"], 5);
    assert_eq!(ab_v["jobs"]["CLAIMED"], 1);
    assert_eq!(ab_v["busy_slots"], 1);
    assert_eq!(ab_v["jobs"]["DONE"], 10);
    assert_eq!(ab_v["jobs"]["FAILED"], 2);
}

#[tokio::test]
async fn shadow_volatile_only_differences_dedup_but_unknown_identity_fields_prevent_replica() {
    let primary = json!({
        "pool_id": "main-pool", "vendor_ext": {"zone": "z1"},
        "online_workers": 1, "total_workers": 1, "busy_slots": 1, "total_slots": 4,
        "leased_jobs": 1, "queued_jobs": 2,
        "jobs": {"QUEUED": 2, "CLAIMED": 1, "DONE": 7, "FAILED": 1},
        "queue_wait_ms": {"p50": 10, "max": 50},
        "queued": {"count": 2, "max_wait_ms": 80},
        "workers": [{
            "worker_id": "w-main", "trusted": true, "status": "ONLINE", "ready": true,
            "effective_kinds": ["L1"], "max_concurrency": 4, "active_jobs": 1,
            "available_trusted_slots": 3, "last_seen": 1700000000, "last_heartbeat_at": 1700000000,
            "jobs_completed": 7, "jobs_failed": 1,
        }],
    });
    let mut shadow_volatile = primary.clone();
    shadow_volatile["queue_wait_ms"] = json!({"p50": 999, "max": 9999});
    shadow_volatile["queued"]["max_wait_ms"] = json!(9999);
    shadow_volatile["workers"][0]["last_seen"] = json!(1700000999);
    shadow_volatile["workers"][0]["last_heartbeat_at"] = json!(1700000999);

    // Reverse order as well so volatile-only replica detection is symmetric.
    for sources in [
        json!([{"body": primary.clone()}, {"body": shadow_volatile.clone()}]),
        json!([{"body": shadow_volatile.clone()}, {"body": primary.clone()}]),
    ] {
        let list = sources.as_array().unwrap();
        let (pool, _, _) = fetch_from_sources(list, true).await;
        let pool = pool.unwrap();
        assert_eq!(pool.distinct_sources_reported, 1);
        assert_eq!(pool.sources_reported, 2);
        assert_eq!(pool.sources_total, 2);
        assert_eq!(pool.sources_unavailable, 0);
        assert_eq!(pool.online_workers, 1);
        assert_eq!(pool.total_workers, 1);
        assert_eq!(pool.total_slots, 4);
        assert_eq!(pool.busy_slots, 1);
        assert_eq!(pool.queued_draft_jobs, 2);
        assert_eq!(pool.job_counts.get("DONE").copied(), Some(7));
        assert_eq!(pool.job_counts.get("FAILED").copied(), Some(1));
        assert!(pool.jobs_reported);
        assert_eq!(pool.queued_max_wait_ms, Some(9999));
        let lanes = capacity::lanes_only(Some(&pool));
        assert_eq!(lanes["L1"]["free_slots"], 3);
    }

    // Same rows, different explicit pool_id: NOT replicas (unknown/identity field
    // participates in full-raw comparison). Never guessed by URL.
    let mut diff_pool_id = shadow_volatile.clone();
    diff_pool_id["pool_id"] = json!("candidate-or-other-pool");
    let (p1, _, _) = fetch_from_sources(
        &[
            json!({"body": primary.clone()}),
            json!({"body": diff_pool_id.clone()}),
        ],
        true,
    )
    .await;
    let p1 = p1.unwrap();
    assert_eq!(
        p1.distinct_sources_reported, 2,
        "different pool_id is not a replica"
    );
    assert!(
        !p1.jobs_reported,
        "non-replica overlapping sources conservatively merge history"
    );

    // Same rows, different UNKNOWN extension field only: PartialEq on a typed
    // struct would have ignored it; raw Value comparison must not ignore it.
    let mut diff_unknown = shadow_volatile;
    diff_unknown["vendor_ext"]["zone"] = json!("z2");
    let (p2, _, _) = fetch_from_sources(
        &[json!({"body": primary}), json!({"body": diff_unknown})],
        true,
    )
    .await;
    let p2 = p2.unwrap();
    assert_eq!(
        p2.distinct_sources_reported, 2,
        "unknown field difference prevents replica classification"
    );
}

#[tokio::test]
async fn jobs_reported_requires_done_failed_pair_and_reachable_sources() {
    let base_worker =
        json!({"worker_id": "w1", "trusted": true, "status": "ONLINE", "ready": true});
    for jobs in [json!({"DONE": 5}), json!({"FAILED": 2})] {
        let body = json!({"total_workers": 1, "online_workers": 1, "jobs": jobs, "workers": [base_worker.clone()]});
        let (pool, _, _) = fetch_from_sources(&[json!({"body": body})], true).await;
        let pool = pool.unwrap();
        assert!(
            !pool.jobs_reported,
            "unpaired DONE/FAILED must not mark jobs_reported"
        );
    }
    let only_done_jobs = json!({"total_workers": 1, "online_workers": 1, "done_jobs": 5, "workers": [base_worker.clone()]});
    let (pool, _, _) = fetch_from_sources(&[json!({"body": only_done_jobs})], true).await;
    assert!(!pool.unwrap().jobs_reported);

    // Paired real zeros ARE measured history.
    let paired_zero = json!({"total_workers": 1, "online_workers": 1, "jobs": {"DONE": 0, "FAILED": 0}, "workers": [base_worker.clone()]});
    let (pool, _, _) = fetch_from_sources(&[json!({"body": paired_zero})], true).await;
    let pool = pool.unwrap();
    assert!(pool.jobs_reported);
    assert_eq!(pool.job_counts.get("DONE").copied(), Some(0));

    // Partial source outage conservatively forces jobs_reported=false even when
    // the surviving source reports a DONE/FAILED pair.
    let paired_nonzero = json!({"total_workers": 1, "online_workers": 1, "jobs": {"DONE": 3, "FAILED": 1}, "workers": [base_worker]});
    let (pool, pool_configured, sources_total) = fetch_from_sources(
        &[
            json!({"kind": "trusted", "body": paired_nonzero, "status": 200}),
            json!({"kind": "trusted", "body": {"error": "down"}, "status": 503}),
        ],
        true,
    )
    .await;
    let pool = pool.unwrap();
    assert!(!pool.jobs_reported);
    assert_eq!(pool.sources_total, 2);
    assert_eq!(pool.sources_reported, 1);
    assert_eq!(pool.sources_unavailable, 1);
    assert_eq!(pool.job_counts.get("DONE").copied(), Some(3));
    assert!(pool_configured);
    assert_eq!(sources_total, 2);
}

#[tokio::test]
async fn non_boolean_extension_fields_never_drop_source_or_import_evidence() {
    for bad in [json!("yes"), json!(1), json!({"flag": true}), json!([])] {
        let body = json!({
            "online_workers": 1, "total_workers": 1,
            "workers_truncated": bad.clone(), "jobs_reported": bad,
            "workers": [{
                "worker_id": "w-imp", "trusted": true, "status": "ONLINE", "ready": true,
                "mathlib": true, "verified_modules": ["Mathlib"],
                "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2,
            }],
        });
        let (client, pool) = fetch_trusted_with_client(&[body]).await;
        assert_eq!(
            pool.workers.len(),
            1,
            "source must not be dropped for {bad}"
        );
        assert_eq!(pool.sources_reported, 1);
        assert_eq!(pool.sources_unavailable, 0);
        assert!(pool.telemetry_partial);
        assert!(!pool.jobs_reported);
        let task = pm_domain::TaskSummaryRecord::default();
        assert!(
            client
                .import_evidence()
                .check(&task, &BTreeSet::from(["Mathlib"]))
                .environment_ready,
            "import evidence must survive non-boolean extensions ({bad})"
        );
        let (lanes, st) = capacity::project(capacity::ProjectArgs {
            pool: Some(&pool),
            pool_configured: true,
            sources_total: 1,
            now: 1_700_000_100.0,
        });
        assert_eq!(lanes["L1"]["partial"], true);
        assert_eq!(lanes["L1"]["free_slots_reported"], false);
        assert_eq!(st["partial"], true);
        assert_eq!(st["unavailable"], false);
    }

    // Explicit JSON null is treated as absent (not malformed): no forced partial.
    let null_flags = json!({
        "online_workers": 1, "total_workers": 1,
        "workers_truncated": null, "jobs_reported": null,
        "workers": [{
            "worker_id": "w-null-flag", "trusted": true, "status": "ONLINE", "ready": true,
            "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2,
        }],
    });
    let (client, pool) = fetch_trusted_with_client(&[null_flags]).await;
    assert_eq!(pool.workers.len(), 1);
    assert!(!pool.telemetry_partial);
    let (lanes, st) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool),
        pool_configured: true,
        sources_total: 1,
        now: 1_700_000_100.0,
    });
    assert_eq!(lanes["L1"]["partial"], false);
    assert_eq!(lanes["L1"]["free_slots_reported"], true);
    assert_eq!(st["partial"], false);
    drop(client);
}

#[tokio::test]
async fn lane_summary_unreported_without_free_slots_and_missing_workers_rules() {
    let sample_rows = vec![
        json!({"worker_id": "s1", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 1}),
        json!({"worker_id": "s2", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L2"], "max_concurrency": 2, "available_trusted_slots": 1}),
    ];
    assert_eq!(sample_rows.len(), 2);
    let body = json!({
        "online_workers": 50, "total_workers": 100, "total_slots": 200,
        "workers": sample_rows,
        "capacity_by_lane": {
            "L1": {"reported": true, "free_slots": 42},
            "L2": {"reported": false},
        },
    });
    let (pool, pool_configured, sources_total) =
        fetch_from_sources(&[json!({"body": body})], true).await;
    let pool = pool.unwrap();
    assert!(pool.details_truncated);
    let (lanes, st) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool),
        pool_configured,
        sources_total,
        now: 1_700_000_100.0,
    });
    // Complete summary free_slots is NOT dragged into partial by missing `workers`.
    assert_eq!(lanes["L1"]["reported"], true);
    assert_eq!(lanes["L1"]["free_slots"], 42);
    assert_eq!(lanes["L1"]["partial"], false);
    assert_eq!(lanes["L1"]["free_slots_reported"], true);
    // And truncated sample `workers` (2) is NEVER mixed into a complete row:
    // compatibility placeholder 0 is emitted when summary omits workers.
    assert_eq!(lanes["L1"]["workers"], 0);
    // `reported: false` summary accepted without `free_slots`.
    assert_eq!(lanes["L2"]["reported"], false);
    assert_eq!(lanes["L2"]["free_slots"], 0);
    assert_eq!(lanes["L2"]["free_slots_reported"], false);
    // Uncovered lanes without summary are still partial from detail truncation.
    assert_eq!(lanes["AXIOMS"]["partial"], true);
    assert_eq!(st["partial"], true);
    assert_eq!(st["complete"], false);

    // Multi-source summary coverage incomplete: only source A reports L1 summary.
    let src_a = json!({
        "online_workers": 1, "total_workers": 1, "total_slots": 2,
        "capacity_by_lane": {"L1": {"reported": true, "workers": 5, "free_slots": 10}},
        "workers": [{"worker_id": "a1", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2}],
    });
    let src_b_no_summary = json!({
        "online_workers": 1, "total_workers": 1, "total_slots": 2,
        "workers": [{"worker_id": "b1", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2}],
    });
    let (pool_cov, pc, stot) = fetch_from_sources(
        &[
            json!({"body": src_a.clone()}),
            json!({"body": src_b_no_summary}),
        ],
        true,
    )
    .await;
    let pool_cov = pool_cov.unwrap();
    let (lanes_cov, st_cov) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool_cov),
        pool_configured: pc,
        sources_total: stot,
        now: 1_700_000_100.0,
    });
    assert_eq!(pool_cov.distinct_sources_reported, 2);
    assert_eq!(
        lanes_cov["L1"]["partial"], true,
        "incomplete multi-source summary coverage must be partial"
    );
    assert_eq!(lanes_cov["L1"]["free_slots_reported"], false);
    assert_eq!(st_cov["partial"], true);
    assert_eq!(st_cov["complete"], false);

    // Both distinct sources report identical complete L1 summary: coverage complete.
    let src_b_same_summary = json!({
        "online_workers": 1, "total_workers": 1, "total_slots": 2,
        "capacity_by_lane": {"L1": {"reported": true, "workers": 5, "free_slots": 10}},
        "workers": [{"worker_id": "b2", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2}],
    });
    let (pool_same, pc2, stot2) = fetch_from_sources(
        &[json!({"body": src_a}), json!({"body": src_b_same_summary})],
        true,
    )
    .await;
    let pool_same = pool_same.unwrap();
    let (lanes_same, st_same) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool_same),
        pool_configured: pc2,
        sources_total: stot2,
        now: 1_700_000_100.0,
    });
    assert_eq!(lanes_same["L1"]["partial"], false);
    assert_eq!(lanes_same["L1"]["free_slots"], 10);
    assert_eq!(lanes_same["L1"]["free_slots_reported"], true);
    assert_eq!(st_same["complete"], true);
}

#[tokio::test]
async fn source_invariants_anomalous_totals_and_anonymous_worker_ids() {
    for bad_total in [0, 1] {
        let body = json!({
            "online_workers": 0, "total_workers": bad_total,
            "workers": [
                {"worker_id": "r1", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2},
                {"worker_id": "r2", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2},
            ],
        });
        let (pool, _, _) = fetch_from_sources(&[json!({"body": body})], true).await;
        let pool = pool.unwrap();
        assert!(
            pool.telemetry_partial,
            "total_workers {bad_total} < rows 2 is inconsistent"
        );
        assert_eq!(pool.total_workers, 2);
        assert_eq!(pool.workers.len(), 2);
        assert!(pool.total_workers >= pool.workers.len());
        let (_, st) = capacity::project(capacity::ProjectArgs {
            pool: Some(&pool),
            pool_configured: true,
            sources_total: 1,
            now: 1_700_000_100.0,
        });
        assert_eq!(st["partial"], true);
        assert_eq!(st["complete"], false);
        assert_eq!(st["sources_total"], 1);
        assert_eq!(st["sources_reported"], 1);
        assert_eq!(st["sources_unavailable"], 0);
    }

    // Hand-built snapshot violating raw source fields still normalizes output invariants.
    let weird = ExternalVerifierPoolSnapshot {
        sources_total: 2,
        sources_reported: 5,
        sources_unavailable: 9,
        workers: vec![normalize_worker_row(
            &json!({"worker_id": "ok", "effective_kinds": ["L1"], "available_trusted_slots": 1}),
            true,
        )],
        ..Default::default()
    };
    let (_, st) = capacity::project(capacity::ProjectArgs {
        pool: Some(&weird),
        pool_configured: true,
        sources_total: 2,
        now: 1_700_000_100.0,
    });
    let t = st["sources_total"].as_u64().unwrap();
    let r = st["sources_reported"].as_u64().unwrap();
    let u = st["sources_unavailable"].as_u64().unwrap();
    assert!(t >= r);
    assert_eq!(u, t - r);

    // Empty `worker_id: ""` and missing `worker_id` follow one identical rule:
    // never deduplicated against other rows by empty identity and each kept once
    // in `pool.workers`, but (as in baseline) never counted in lane capacity.
    let src_a = json!({
        "online_workers": 3,
        "workers": [
            {"worker_id": "", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2},
            {"trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 3, "available_trusted_slots": 3},
            {"worker_id": "dup-id", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 2, "available_trusted_slots": 2},
        ],
    });
    let src_b = json!({
        "online_workers": 3,
        "workers": [
            {"worker_id": "", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 5, "available_trusted_slots": 5},
            {"trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 4, "available_trusted_slots": 4},
            {"worker_id": "dup-id", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1"], "max_concurrency": 9, "available_trusted_slots": 9},
        ],
    });
    let (pool, _, _) =
        fetch_from_sources(&[json!({"body": src_a}), json!({"body": src_b})], true).await;
    let pool = pool.unwrap();
    assert_eq!(
        pool.workers.len(),
        5,
        "empty and missing worker_id stay in pool.workers without dedup; dup-id dedups once"
    );
    let lanes = capacity::lanes_only(Some(&pool));
    assert_eq!(
        lanes["L1"]["workers"], 1,
        "only non-empty worker_id (dup-id) counts in lane workers"
    );
    assert_eq!(lanes["L1"]["free_slots"], 2);
    assert_eq!(lanes["L1"]["reported"], true);

    // Pure anonymous rows (missing or empty worker_id) remain in `pool.workers`
    // without empty-identity dedup, but never make any lane reported or
    // contribute lane workers/free_slots.
    let anon_a = json!({
        "online_workers": 2, "total_workers": 2,
        "workers": [
            {"worker_id": "", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["L1", "L2"], "max_concurrency": 4, "available_trusted_slots": 4, "available_draft_slots": 4},
            {"trusted": true, "status": "ONLINE", "ready": true, "participant_shared_drafts": true, "mathlib": true, "max_concurrency": 3, "available_slots": 3},
        ],
    });
    let anon_b = json!({
        "online_workers": 1, "total_workers": 1,
        "workers": [
            {"worker_id": "", "trusted": true, "status": "ONLINE", "ready": true, "effective_kinds": ["AXIOMS", "L1_MATHLIB"], "max_concurrency": 2, "available_slots": 2},
        ],
    });
    let (anon_pool, _, _) =
        fetch_from_sources(&[json!({"body": anon_a}), json!({"body": anon_b})], true).await;
    let anon_pool = anon_pool.unwrap();
    assert_eq!(
        anon_pool.workers.len(),
        3,
        "pure anonymous rows are retained in pool.workers without dedup"
    );
    let (anon_lanes, _) = capacity::project(capacity::ProjectArgs {
        pool: Some(&anon_pool),
        pool_configured: true,
        sources_total: 2,
        now: 1_700_000_100.0,
    });
    for lane in crate::verifier::lanes::CAPACITY_LANES {
        assert_eq!(
            anon_lanes[lane]["reported"], false,
            "anonymous-only {lane} must not be reported"
        );
        assert_eq!(anon_lanes[lane]["workers"], 0, "anonymous-only {lane}");
        assert_eq!(anon_lanes[lane]["free_slots"], 0, "anonymous-only {lane}");
    }
}

#[tokio::test]
async fn untrusted_primary_never_borrows_non_draft_effective_kinds_via_side_map() {
    // 1) Single-source real fetch: the row's own observation is stored in
    // `capacity_capability_rows`, so non-empty `effective_kinds` used to bypass
    // `supports`'s non-draft `trusted == true` gate via the side-map loop.
    let single_body = json!({
        "online_workers": 1, "total_workers": 1, "total_slots": 8,
        "workers": [{
            "worker_id": "w-unt-single", "trusted": false, "status": "ONLINE", "ready": true,
            "effective_kinds": ["L1", "L2", "AXIOMS", "BUILD_L1", "BUILD_L2", "CERTIFICATE"],
            "max_concurrency": 8, "active_jobs": 0,
            "available_slots": 8, "available_trusted_slots": 8, "available_draft_slots": 8,
        }],
    });
    let (client_single, pool_single) = fetch_trusted_with_client(&[single_body]).await;
    assert_eq!(pool_single.workers.len(), 1);
    assert_eq!(pool_single.workers[0]["trusted"], false);
    assert!(
        pool_single
            .capacity_capability_rows
            .get("w-unt-single")
            .is_some_and(|rows| !rows.is_empty()),
        "real fetch must populate a non-empty side map for this worker"
    );
    let lanes_single = capacity::lanes_only(Some(&pool_single));
    assert_eq!(lanes_single["L1"]["reported"], true);
    assert_eq!(lanes_single["L1"]["workers"], 1);
    assert_eq!(lanes_single["L1"]["free_slots"], 8);
    for lane in ["L2", "AXIOMS", "BUILD_L1", "BUILD_L2", "CERTIFICATE"] {
        assert_eq!(lanes_single[lane]["reported"], false, "single {lane}");
        assert_eq!(lanes_single[lane]["workers"], 0, "single {lane}");
        assert_eq!(lanes_single[lane]["free_slots"], 0, "single {lane}");
        assert_eq!(
            lanes_single[lane]["free_slots_reported"], false,
            "single {lane}"
        );
    }
    drop(client_single);

    // 2) Cross-source side-map borrowing into untrusted primary rows: primary
    // does not block borrowing (`effective_kinds` absent or non-empty array),
    // while a healthy `trusted: true` secondary row claims `L2` (and `L1_MATHLIB`).
    let src_a = json!({
        "online_workers": 2, "total_workers": 2, "total_slots": 6,
        "workers": [
            {
                "worker_id": "w-unt-shared", "trusted": false, "status": "ONLINE", "ready": true,
                "effective_kinds": ["L1"], "max_concurrency": 2, "active_jobs": 0,
                "available_trusted_slots": 2, "available_draft_slots": 2,
            },
            {
                "worker_id": "w-unt-glue", "trusted": false, "status": "ONLINE", "ready": true,
                "capability": "lean4:l1-glue", "participant_shared_drafts": false,
                "max_concurrency": 4, "active_jobs": 0,
                "available_trusted_slots": 4, "available_draft_slots": 4,
            },
        ],
    });
    let src_b = json!({
        "online_workers": 2, "total_workers": 2, "total_slots": 12,
        "workers": [
            {
                "worker_id": "w-unt-shared", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": ["L2", "AXIOMS"], "max_concurrency": 6, "active_jobs": 0,
                "available_trusted_slots": 6,
            },
            {
                "worker_id": "w-unt-glue", "trusted": true, "status": "ONLINE", "ready": true,
                "effective_kinds": ["L2", "L1_MATHLIB"], "max_concurrency": 6, "active_jobs": 0,
                "available_trusted_slots": 6, "available_draft_slots": 6,
            },
        ],
    });
    let (client_cross, pool_cross) = fetch_trusted_with_client(&[src_a, src_b]).await;
    assert_eq!(
        pool_cross.workers.len(),
        2,
        "shared worker_ids keep only primary rows in pool.workers"
    );
    for wid in ["w-unt-shared", "w-unt-glue"] {
        assert_eq!(
            pool_cross.capacity_capability_rows.get(wid).map(Vec::len),
            Some(2),
            "side map must carry both sources' observations for {wid}"
        );
    }
    let (lanes_cross, _) = capacity::project(capacity::ProjectArgs {
        pool: Some(&pool_cross),
        pool_configured: true,
        sources_total: 2,
        now: 1_700_000_100.0,
    });
    assert_eq!(lanes_cross["L2"]["reported"], false);
    assert_eq!(lanes_cross["L2"]["workers"], 0);
    assert_eq!(lanes_cross["L2"]["free_slots"], 0);
    assert_eq!(lanes_cross["L2"]["free_slots_reported"], false);
    assert_eq!(lanes_cross["AXIOMS"]["reported"], false);
    assert_eq!(lanes_cross["AXIOMS"]["workers"], 0);
    assert_eq!(lanes_cross["AXIOMS"]["free_slots"], 0);
    // Draft lanes still borrow normally on untrusted primary rows: L1_MATHLIB is
    // absent from w-unt-glue's own support (lean4:l1-glue maps to L1 only) and
    // must come from the side-map borrow.
    assert_eq!(lanes_cross["L1"]["reported"], true);
    assert_eq!(lanes_cross["L1"]["workers"], 2);
    assert_eq!(lanes_cross["L1"]["free_slots"], 6);
    assert_eq!(lanes_cross["L1_MATHLIB"]["reported"], true);
    assert_eq!(lanes_cross["L1_MATHLIB"]["workers"], 1);
    assert_eq!(lanes_cross["L1_MATHLIB"]["free_slots"], 4);
    drop(client_cross);
}
