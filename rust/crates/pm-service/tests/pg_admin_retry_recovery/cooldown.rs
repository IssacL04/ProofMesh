use super::*;
use pm_data::{DataError, NodeWriteRepository, PlannerWriteRepository};
use pm_domain::{
    ClaimCandidate, ClaimNextNodeRequest, ClaimNodeRequest, PlannerActor, ResetNodeReplanRequest,
};

#[tokio::test]
async fn recovery_expiry_preserves_prover_cooldown_before_and_after_sweep() {
    let Some((pool, cleanup)) = fixture().await else {
        return;
    };
    let api = Arc::new(RecordingVerifier::default());
    let repo = PgRepositories::new(pool.clone()).with_lease_reclaim_cooldown(900);
    let bridge = ExternalVerifierBridge::new(repo.clone(), api.clone());
    let id = failed_submission(&pool, &bridge, &api).await;
    let batch = bridge
        .recover_submissions(&admin_auth(), &[id], true, NOW + 2.0)
        .await
        .unwrap();
    assert_eq!(batch["items"][0]["status"], "submitted", "{batch}");

    // Author released at NOW - 1. Recovery expires around NOW + 602.
    let mut direct = ClaimNodeRequest {
        node_id: "recovery-node".into(),
        agent_id: "original-author:new".into(),
        member_key: "original-author".into(),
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
    assert_eq!(lease.lease_epoch, 6);
    cleanup.finish().await;
}

#[tokio::test]
async fn planner_release_and_replan_do_not_restart_the_previous_members_cooldown() {
    let actor = PlannerActor {
        role: "admin".into(),
        member_id: Some("operator".into()),
    };
    for replan in [false, true] {
        let Some((pool, cleanup)) = fixture().await else {
            return;
        };
        let api = Arc::new(RecordingVerifier::default());
        let repo = PgRepositories::new(pool.clone()).with_lease_reclaim_cooldown(900);
        let bridge = ExternalVerifierBridge::new(repo.clone(), api.clone());
        let id = failed_submission(&pool, &bridge, &api).await;
        let batch = bridge
            .recover_submissions(&admin_auth(), &[id], true, NOW + 2.0)
            .await
            .unwrap();
        assert_eq!(batch["items"][0]["status"], "submitted", "{batch}");
        if replan {
            repo.replan_node(
                &actor,
                &ResetNodeReplanRequest {
                    node_id: "recovery-node".into(),
                    now: NOW + 100.0,
                },
            )
            .await
            .unwrap();
        } else {
            repo.force_release_node(&actor, "recovery-node", "", Some(5), NOW + 100.0)
                .await
                .unwrap();
        }
        *api.fault_on_poll.lock().unwrap() = false;
        assert_eq!(bridge.reconcile_pending_mcp_jobs(NOW + 101.0).await, 1);
        let state: (String, String, f64, Option<String>) = sqlx::query_as(
            "SELECT status, lease_member_key, lease_released_at, verified_body FROM nodes WHERE node_id='recovery-node'",
        )
        .fetch_one(pool.pool())
        .await
        .unwrap();
        assert_eq!(
            state,
            ("OPEN".into(), "original-author".into(), NOW - 1.0, None)
        );
        cleanup.finish().await;
    }
}
