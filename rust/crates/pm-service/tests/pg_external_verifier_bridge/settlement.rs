//! Two-connection settlement regressions. Only the verifier is simulated.
use super::*;

#[tokio::test]
async fn fault_waits_on_node_before_taking_job_lock() {
    let Some(r) = rig_with_connections(2).await else {
        return;
    };
    let (id, _) = queued_proof(&r, "locked").await;
    let mut holder = r.pool.begin_read_write().await.unwrap();
    sqlx::query("SELECT 1 FROM nodes WHERE node_id = 'locked' FOR UPDATE")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    let fault = r.settle_job(
        &id,
        r#"{"ok":false,"execution_class":"ENV_FAULT","retryable":true}"#,
        T0 + 55.,
    );
    let check_order = async {
        wait_for_blocked(&mut holder).await;
        // NOWAIT fails if the blocked transaction already updated the job.
        sqlx::query("SELECT 1 FROM external_verification_jobs WHERE job_id = $1 FOR UPDATE NOWAIT")
            .bind(&id)
            .fetch_one(&mut *holder)
            .await
            .unwrap();
        holder.commit().await.unwrap();
    };
    let ((), released) = tokio::join!(
        fault,
        tokio::time::timeout(Duration::from_secs(5), check_order)
    );
    released.unwrap();
    r.finish().await;
}

#[tokio::test]
async fn missing_status_cannot_consume_proof_or_duplicate_its_receipt() {
    let Some(r) = rig_with_connections(2).await else {
        return;
    };
    let missing = ExternalVerifierBridge::new(r.repo.clone(), Arc::new(RecordingTrustedApi::new()));
    let (id, _) = queued_proof(&r, "passed").await;
    let pending = missing.poll_mcp_job(&id, T0 + 55.).await.unwrap().unwrap();
    assert!(pending.pending && pending.result_json.is_none());
    let poll = || r.bridge.poll_mcp_job(&id, T0 + 65.);
    let (first, duplicate, late_miss) =
        tokio::join!(poll(), poll(), missing.poll_mcp_job(&id, T0 + 65.));
    let settled = first.unwrap().unwrap();
    assert!(!settled.pending);
    assert_eq!(duplicate.unwrap().unwrap().result_json, settled.result_json);
    let other = late_miss.unwrap().unwrap();
    assert!(other.pending || other.result_json == settled.result_json);
    let state: (String, String, i64, i64, String) = sqlx::query_as(
        "SELECT n.status, j.status,
                    (SELECT count(*) FROM verifications WHERE node_id=n.node_id),
                    (SELECT count(*) FROM submission_receipts WHERE node_id=n.node_id), s.outcome
             FROM nodes n JOIN external_verification_jobs j USING(node_id)
             JOIN contribution_sessions s USING(node_id) WHERE j.job_id=$1",
    )
    .bind(&id)
    .fetch_one(r.pool.pool())
    .await
    .unwrap();
    assert_eq!(
        state,
        ("VERIFIED".into(), "DONE".into(), 1, 1, "VERIFIED".into())
    );
    r.finish().await;
}

#[tokio::test]
async fn ambiguous_enqueue_survives_missing_status_until_original_lease_ends() {
    let Some(r) = rig_with_connections(2).await else {
        return;
    };
    let (input, deadline) = claimed_proof(&r, "orphan").await;
    r.api.fail_enqueue.store(true, Ordering::SeqCst);
    assert!(matches!(
        r.bridge.dispatch_mcp_proof(input).await,
        Err(DomainError::ServiceUnavailable(_))
    ));
    let ids = r.repo.pending_proof_job_ids().await.unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(T0 + 55.).await, 0);
    assert_eq!(r.bridge.reconcile_pending_mcp_jobs(deadline + 1.).await, 1);
    let retired = r.repo.get_external_job(&ids[0]).await.unwrap().unwrap();
    assert!(retired.is_retryable_failure());
    assert!(r.repo.pending_proof_job_ids().await.unwrap().is_empty());
    let runs: Vec<(String,i32)> = sqlx::query_as(
        "SELECT execution_class, counts_toward_job_outcome FROM verifications WHERE node_id='orphan'",
    ).fetch_all(r.pool.pool()).await.unwrap();
    assert_eq!(runs, vec![("ENV_FAULT".into(), 0)]);
    r.finish().await;
}

#[tokio::test]
async fn confirmed_rejection_stays_terminal_after_a_missing_poll() {
    let Some(r) = rig_with_connections(2).await else {
        return;
    };
    let (id, _) = queued_proof(&r, "failed").await;
    let missing = ExternalVerifierBridge::new(r.repo.clone(), Arc::new(RecordingTrustedApi::new()));
    assert_eq!(missing.reconcile_pending_mcp_jobs(T0 + 55.).await, 0);
    r.api.set_completed("failed", false, None);
    let rejected = r.bridge.poll_mcp_job(&id, T0 + 60.).await.unwrap().unwrap();
    let result: Value = serde_json::from_str(rejected.result_json.as_deref().unwrap()).unwrap();
    assert_eq!(result["execution_class"], "PROOF_REJECTED");
    assert_eq!(result["retryable"], false);
    r.api.set_completed("passed", true, None);
    let replay = r.bridge.poll_mcp_job(&id, T0 + 65.).await.unwrap().unwrap();
    assert_eq!(rejected.result_json, replay.result_json);
    r.finish().await;
}
