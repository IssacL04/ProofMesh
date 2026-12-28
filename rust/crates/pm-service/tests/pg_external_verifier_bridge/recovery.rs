use super::*;
use pm_data::{LeaseReclaimer, PlannerWriteRepository};
use pm_domain::{ClaimCandidate, ClaimNextNodeRequest, PlannerActor, ResetNodeReplanRequest};
use pm_service::verifier::SubmissionRecovery;

const NOW: f64 = T0 + 3601.;
const NODE: &str = "recovery-node";

fn admin() -> AuthContext {
    AuthContext {
        member_id: Some("operator".into()),
        primary_role: Some("admin".into()),
        ..Default::default()
    }
}

async fn failed() -> Option<(BridgeRig, String)> {
    let r = rig().await?;
    let (id, deadline) = queued_proof(&r, NODE).await;
    r.api
        .set_completed("infra_fault", false, Some("environment"));
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(T0 + 2.).await, 1);
    assert_eq!(
        r.repo
            .reclaim_if_leader(deadline + 1.)
            .await
            .unwrap()
            .expired_nodes,
        1
    );
    Some((r, id))
}

async fn recover(r: &BridgeRig, id: &str, now: f64) -> Value {
    let batch = r
        .bridge
        .recover_submissions(&admin(), &[id.into()], true, now)
        .await
        .unwrap();
    batch["items"][0].clone()
}

async fn execute(r: &BridgeRig, id: &str) -> String {
    let item = recover(r, id, NOW + 2.).await;
    assert_eq!(item["status"], "submitted", "{item}");
    item["new_job_id"].as_str().unwrap().into()
}

#[tokio::test]
async fn preview_and_concurrent_recovery_credit_the_original_author_once() {
    let Some((r, id)) = failed().await else {
        return;
    };
    let source = r.repo.get_external_job(&id).await.unwrap().unwrap();
    assert!(!source.pending);
    let db = r.pool.pool();
    sqlx::query("UPDATE tasks SET merge_mode='multi_file'")
        .execute(db)
        .await
        .unwrap();
    let preview = r
        .bridge
        .recover_submissions(&admin(), std::slice::from_ref(&id), false, NOW)
        .await
        .unwrap();
    assert_eq!(preview["items"][0]["status"], "eligible", "{preview}");
    assert!(!preview.to_string().contains("proof_body"));
    assert_eq!(r.job_count_for_node(NODE).await, 1);
    assert_eq!(r.api.enqueue_count(), 1);
    let (a, b) = tokio::join!(recover(&r, &id, NOW), recover(&r, &id, NOW));
    let (ok, skip) = if a["status"] == "submitted" {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(skip["status"], "skipped");
    let new_id = ok["new_job_id"].as_str().unwrap();
    let job = r.repo.get_external_job(new_id).await.unwrap().unwrap();
    let payload: Value = serde_json::from_str(&job.payload_json).unwrap();
    assert_eq!(payload["recovery"]["operator"], "operator");
    assert_eq!(payload["recovery"]["source_job_id"], id);
    assert_eq!(job.lease_epoch, source.lease_epoch + 1);
    assert_eq!(r.api.enqueue_count(), 2);
    assert_eq!(
        r.api.enqueued.lock().unwrap()[1]
            .submitter_member_id
            .as_deref(),
        Some("Ada")
    );
    r.api.set_completed("passed", true, None);
    tokio::join!(
        r.bridge.reconcile_pending_mcp_jobs(NOW + 3.),
        r.bridge.reconcile_pending_mcp_jobs(NOW + 3.)
    );
    assert_eq!(r.repo.get_external_job(&id).await.unwrap().unwrap(), source);
    let credit: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT contributor,verified_body,member_key,reported_total_tokens::bigint
         FROM nodes JOIN contribution_sessions USING(node_id,lease_epoch)
         WHERE status='VERIFIED' AND outcome='VERIFIED'",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(
        credit,
        vec![("Ada:1".into(), "by trivial".into(), "Ada".into(), 30)]
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM submission_receipts")
            .fetch_one(db)
            .await
            .unwrap(),
        1
    );
    let node = sqlx::query_scalar::<_, sqlx::types::Json<pm_domain::ContributionNode>>(
        "SELECT to_jsonb(n) FROM nodes n",
    )
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(
        pm_service::live::settlement_weights(&[node.0]).unwrap(),
        [("Ada", 6_000_000)].into()
    );
    r.finish().await;
}

#[tokio::test]
async fn invalid_sources_do_not_dispatch() {
    let Some((r, id)) = failed().await else {
        return;
    };
    let member = prover_session("Ada", "1");
    assert!(matches!(
        r.bridge
            .recover_submissions(&member.auth, std::slice::from_ref(&id), true, NOW)
            .await,
        Err(DomainError::Forbidden(_))
    ));
    let original = r.repo.get_external_job(&id).await.unwrap().unwrap();
    let db = r.pool.pool();
    for mutation in [
        "UPDATE external_verification_jobs SET operation='verify_draft'",
        "UPDATE external_verification_jobs SET result_json=jsonb_set(result_json::jsonb,'{outcome}','\"failed\"')::text",
        "UPDATE external_verification_jobs SET payload_json=(payload_json::jsonb - 'proof_body')::text",
        "UPDATE external_verification_jobs SET authenticated_member='other'",
        "UPDATE nodes SET version=version+1",
        "UPDATE nodes SET statement='False'",
        "UPDATE nodes SET status='VERIFIED'",
        "UPDATE tasks SET dispatch_enabled=0",
    ] {
        sqlx::query(mutation).execute(db).await.unwrap();
        assert_eq!(recover(&r, &id, NOW).await["status"], "skipped", "{mutation}");
        sqlx::query("UPDATE external_verification_jobs SET operation='submit_proof',authenticated_member='Ada',result_json=$1,payload_json=$2")
            .bind(&original.result_json).bind(&original.payload_json).execute(db).await.unwrap();
        sqlx::query("UPDATE nodes SET version=1,statement='theorem t : True',status='OPEN'").execute(db).await.unwrap();
    }
    assert_eq!(r.api.enqueue_count(), 1);
    r.finish().await;
}

#[tokio::test]
async fn ordinary_claim_excludes_recovery() {
    let Some((r, id)) = failed().await else {
        return;
    };
    let claim = ClaimNodeRequest {
        node_id: NODE.into(),
        agent_id: "Bob:1".into(),
        member_key: "Bob".into(),
        model_id: "test-model".into(),
        model_family: "test".into(),
        harness: "cli".into(),
        lease_ttl_seconds: 900.,
        now: NOW,
        ..Default::default()
    };
    let (item, lease) = tokio::join!(recover(&r, &id, NOW), r.repo.claim_node(&claim, &|_| false));
    assert_ne!(
        item["status"] == "submitted",
        lease.is_ok(),
        "{item} {lease:?}"
    );
    r.finish().await;
}

#[tokio::test]
async fn only_latest_fault_can_retry_and_changed_dependencies_block_commit() {
    let Some((r, id)) = failed().await else {
        return;
    };
    let new_id = execute(&r, &id).await;
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW + 3.).await, 1);
    assert_eq!(recover(&r, &id, NOW + 4.).await["status"], "skipped");
    assert_eq!(recover(&r, &new_id, NOW + 5.).await["status"], "submitted");
    r.api.set_completed("passed", true, None);
    sqlx::query("UPDATE nodes SET depends_on='[\"missing\"]'")
        .execute(r.pool.pool())
        .await
        .unwrap();
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW + 6.).await, 1);
    let state: (String, Option<String>) = sqlx::query_as("SELECT status,verified_body FROM nodes")
        .fetch_one(r.pool.pool())
        .await
        .unwrap();
    assert_eq!(state, ("OPEN".into(), None));
    r.finish().await;
}

#[tokio::test]
async fn lost_ack_expires_without_credit_or_admin_replay() {
    let Some((r, id)) = failed().await else {
        return;
    };
    r.api.reject_enqueue.store(true, Ordering::SeqCst);
    assert_eq!(
        recover(&r, &id, NOW - 0.5).await["status"],
        "dispatch_failed"
    );
    r.api.reject_enqueue.store(false, Ordering::SeqCst);
    r.api.lost_ack.store(true, Ordering::SeqCst);
    let item = recover(&r, &id, NOW).await;
    assert_eq!(item["status"], "pending_reconciliation");
    let new_id = item["new_job_id"].as_str().unwrap();
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW + 599.).await, 0);
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW + 601.).await, 1);
    let job = r.repo.get_external_job(new_id).await.unwrap().unwrap();
    let result: Value = serde_json::from_str(&job.result_json.unwrap()).unwrap();
    assert_eq!(result["execution_class"], "LEASE_CONFLICT");
    assert_eq!(result["retryable"], false);
    assert_eq!(
        recover(&r, &id, NOW + 602.).await["reason"],
        "already_recovered_or_busy"
    );
    assert_eq!(
        recover(&r, new_id, NOW + 602.).await["reason"],
        "not_retryable_environment_fault"
    );
    r.claim(NODE, "Bob:1", "Bob", NOW + 603., 900.).await;
    r.finish().await;
}

#[tokio::test]
async fn late_result_cannot_release_replacement_lease() {
    let Some((r, id)) = failed().await else {
        return;
    };
    execute(&r, &id).await;
    r.claim(NODE, "Bob:1", "Bob", NOW + 610., 900.).await;
    r.api.set_completed("passed", true, None);
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW + 620.).await, 1);
    let owner: String = sqlx::query_scalar("SELECT claimed_by FROM nodes WHERE status='LEASED'")
        .fetch_one(r.pool.pool())
        .await
        .unwrap();
    assert_eq!(owner, "Bob:1");
    r.finish().await;
}

#[tokio::test]
async fn duplicate_submissions_share_a_single_recovery() {
    let Some(r) = rig().await else { return };
    let (id, deadline) = queued_proof(&r, NODE).await;
    let other = r
        .bridge
        .dispatch_mcp_proof(mcp_dispatch_input(
            NODE,
            "by trivial",
            "Ada:1",
            "Ada",
            Some(1),
            Some("second"),
            true,
            T0 + 2.,
        ))
        .await
        .unwrap();
    r.api
        .set_completed("infra_fault", false, Some("environment"));
    r.bridge.poll_mcp_job(&id, T0 + 3.).await.unwrap();
    r.repo.reclaim_if_leader(deadline + 1.).await.unwrap();
    assert_eq!(
        recover(&r, &id, NOW).await["reason"],
        "already_recovered_or_busy"
    );
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW).await, 1);
    let batch = r
        .bridge
        .recover_submissions(&admin(), &[id, other.job_id.clone()], true, NOW)
        .await
        .unwrap();
    assert_eq!(batch["items"][0]["status"], "submitted");
    assert_eq!(batch["items"][1]["reason"], "duplicate_proof");
    r.bridge.reconcile_pending_mcp_jobs(NOW + 1.).await;
    assert_eq!(
        recover(&r, &other.job_id, NOW + 2.).await["reason"],
        "already_recovered_or_busy"
    );
    r.finish().await;
}

#[tokio::test]
async fn recovery_expiry_preserves_prover_cooldown_before_and_after_sweep() {
    let Some((r, id)) = failed().await else {
        return;
    };
    let repo = r.repo.clone().with_lease_reclaim_cooldown(900);
    execute(&r, &id).await;

    // Author released at NOW - 1. Recovery expires around NOW + 602.
    let mut direct = ClaimNodeRequest {
        node_id: NODE.into(),
        agent_id: "Ada:new".into(),
        member_key: "Ada".into(),
        model_id: "model".into(),
        model_family: "family".into(),
        harness: "cli".into(),
        allowed_tiers: vec!["S".into(), "A".into(), "B".into()],
        lease_ttl_seconds: 900.0,
        now: NOW + 610.0,
        ..Default::default()
    };
    let auto = ClaimNextNodeRequest {
        candidates: vec![ClaimCandidate {
            node_id: direct.node_id.clone(),
            version: 1,
        }],
        member_key: direct.member_key.clone(),
        agent_id: direct.agent_id.clone(),
        allowed_tiers: direct.allowed_tiers.clone(),
        lease_ttl_seconds: direct.lease_ttl_seconds,
        now: direct.now,
        ..Default::default()
    };
    for sweep in [false, true] {
        if sweep {
            let report = repo.reclaim_if_leader(direct.now).await.unwrap();
            assert_eq!(report.expired_nodes, 1);
        }
        assert_eq!(
            repo.claim_node(&direct, &|_| false).await.unwrap_err(),
            DataError::ReclaimCooldown(289)
        );
        assert_eq!(
            repo.claim_next_node(&auto).await.unwrap_err(),
            DataError::ReclaimCooldown(289)
        );
    }
    direct.now = NOW + 899.0;
    let lease = repo.claim_node(&direct, &|_| false).await.unwrap();
    assert_eq!(lease.lease_epoch, 3);
    r.finish().await;
}

#[tokio::test]
async fn planner_release_and_replan_do_not_restart_the_previous_members_cooldown() {
    let actor = PlannerActor {
        role: "admin".into(),
        member_id: Some("operator".into()),
    };
    for replan in [false, true] {
        let Some((r, id)) = failed().await else {
            return;
        };
        let repo = r.repo.clone().with_lease_reclaim_cooldown(900);
        execute(&r, &id).await;
        if replan {
            repo.replan_node(
                &actor,
                &ResetNodeReplanRequest {
                    node_id: NODE.into(),
                    now: NOW + 100.0,
                },
            )
            .await
            .unwrap();
        } else {
            repo.force_release_node(&actor, "recovery-node", "", Some(2), NOW + 100.0)
                .await
                .unwrap();
        }
        r.api.set_completed("passed", true, None);
        assert_eq!(r.bridge.reconcile_pending_mcp_jobs(NOW + 101.0).await, 1);
        let state: (String, String, f64, Option<String>) = sqlx::query_as(
            "SELECT status, lease_member_key, lease_released_at, verified_body FROM nodes WHERE node_id='recovery-node'",
        )
        .fetch_one(r.pool.pool())
        .await
        .unwrap();
        assert_eq!(state, ("OPEN".into(), "Ada".into(), NOW - 1.0, None));
        r.finish().await;
    }
}
