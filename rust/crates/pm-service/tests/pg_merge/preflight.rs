#[tokio::test]
async fn preflight_pending_keeps_active_and_retries_same_request() {
    let Some((admin, pool, schema)) = merge_fixture().await else {
        return;
    };
    let repo = PgRepositories::new(pool.clone());
    let verifier = Arc::new(Verifier(
        Mutex::new(None),
        vec![
            TrustedJobStatus::Pending {
                state: "queued".into(),
            },
            completed(None, true),
        ],
        AtomicUsize::new(0),
    ));
    let bridge = ExternalVerifierBridge::new(repo.clone(), verifier.clone());
    assert_eq!(
        bridge.reconcile_merge(&mut String::new()).await.unwrap(),
        MergeSweep::Pending
    );
    assert_eq!(verifier.2.load(Ordering::SeqCst), 1);
    assert_eq!(task_merge_state(&pool, "L-test").await.0, "ACTIVE");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        bridge.reconcile_merge(&mut String::new()).await.unwrap(),
        MergeSweep::Applied
    );
    assert_eq!(verifier.2.load(Ordering::SeqCst), 2);
    assert_eq!(
        task_merge_state(&pool, "L-test").await.0,
        "PREFLIGHT_PASSED"
    );
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn preflight_not_found_enqueues_then_retries_after_backoff() {
    let Some((admin, pool, schema)) = merge_fixture().await else {
        return;
    };
    let repo = PgRepositories::new(pool.clone());
    let verifier = Arc::new(Verifier(Mutex::new(None), Vec::new(), AtomicUsize::new(0)));
    let bridge = ExternalVerifierBridge::new(repo.clone(), verifier.clone());
    assert_eq!(
        bridge.reconcile_merge(&mut String::new()).await.unwrap(),
        MergeSweep::Enqueued
    );
    assert_eq!(verifier.2.load(Ordering::SeqCst), 1);
    assert_eq!(task_merge_state(&pool, "L-test").await.0, "ACTIVE");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        bridge.reconcile_merge(&mut String::new()).await.unwrap(),
        MergeSweep::Applied
    );
    assert_eq!(verifier.2.load(Ordering::SeqCst), 2);
    assert_eq!(
        task_merge_state(&pool, "L-test").await.0,
        "PREFLIGHT_PASSED"
    );
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn preflight_infra_fault_not_run_and_untrusted_rejection_retry_past_three_attempts() {
    let Some((admin, pool, schema)) = merge_fixture().await else {
        return;
    };
    let repo = PgRepositories::new(pool.clone());
    let verifier = Arc::new(Verifier(
        Mutex::new(None),
        vec![
            completed(Some("infra_fault"), true),
            completed(Some("not_run"), true),
            completed(Some("proof_rejected"), false),
            completed(None, true),
        ],
        AtomicUsize::new(0),
    ));
    let bridge = ExternalVerifierBridge::new(repo.clone(), verifier.clone());
    for attempt in 1..=3 {
        bridge.reconcile_merge(&mut String::new()).await.unwrap();
        assert_eq!(verifier.2.load(Ordering::SeqCst), attempt);
        let (status, source) = task_merge_state(&pool, "L-test").await;
        assert_eq!(status, "ACTIVE");
        assert!(source.is_none());
        assert!(repo.next_merge_task("").await.unwrap().is_some());
        bridge.reconcile_merge(&mut String::new()).await.unwrap();
        assert_eq!(
            verifier.2.load(Ordering::SeqCst),
            attempt,
            "backoff must suppress polling"
        );
        tokio::time::sleep(Duration::from_secs(1 << (attempt - 1))).await;
    }
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    assert_eq!(verifier.2.load(Ordering::SeqCst), 4);
    let (status, source) = task_merge_state(&pool, "L-test").await;
    assert_eq!(status, "PREFLIGHT_PASSED");
    assert!(source.is_some());
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn preflight_trusted_proof_rejected_is_terminal() {
    let Some((admin, pool, schema)) = merge_fixture().await else {
        return;
    };
    let repo = PgRepositories::new(pool.clone());
    let verifier = Arc::new(Verifier(
        Mutex::new(None),
        vec![completed(Some("proof_rejected"), true)],
        AtomicUsize::new(0),
    ));
    ExternalVerifierBridge::new(repo.clone(), verifier)
        .reconcile_merge(&mut String::new())
        .await
        .unwrap();
    assert_eq!(task_merge_state(&pool, "L-test").await.0, "MERGE_FAILED");
    assert!(repo.next_merge_task("").await.unwrap().is_none());
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn preflight_exhausted_retry_resets_on_new_generation() {
    let Some((admin, pool, schema)) = merge_fixture().await else {
        return;
    };
    let repo = PgRepositories::new(pool.clone());
    let verifier = Arc::new(Verifier(
        Mutex::new(None),
        vec![TrustedJobStatus::Exhausted],
        AtomicUsize::new(0),
    ));
    let bridge = ExternalVerifierBridge::new(repo.clone(), verifier.clone());
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    assert_eq!(task_merge_state(&pool, "L-test").await.0, "ACTIVE");
    sqlx::query("UPDATE tasks SET merge_version=2 WHERE task_id='L-test'")
        .execute(pool.pool())
        .await
        .unwrap();
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    assert_eq!(verifier.2.load(Ordering::SeqCst), 2);
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn preflight_pending_after_transient_faults_does_not_sleep_exponential_backoff() {
    let Some((admin, pool, schema)) = merge_fixture().await else {
        return;
    };
    let repo = PgRepositories::new(pool.clone());
    let verifier = Arc::new(Verifier(
        Mutex::new(None),
        vec![
            completed(Some("infra_fault"), true),
            completed(Some("infra_fault"), true),
            TrustedJobStatus::Pending {
                state: "queued".into(),
            },
            completed(None, true),
        ],
        AtomicUsize::new(0),
    ));
    let bridge = ExternalVerifierBridge::new(repo.clone(), verifier.clone());
    // Attempt 1 fault -> 1s backoff; attempt 2 fault -> 2s backoff.
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Attempt 3 returns Pending: must poll again after 1s, NOT 4s exponential backoff.
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    assert_eq!(verifier.2.load(Ordering::SeqCst), 3);
    tokio::time::sleep(Duration::from_secs(1)).await;
    bridge.reconcile_merge(&mut String::new()).await.unwrap();
    assert_eq!(verifier.2.load(Ordering::SeqCst), 4);
    assert_eq!(
        task_merge_state(&pool, "L-test").await.0,
        "PREFLIGHT_PASSED"
    );
    pool.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn resource_streak_is_generation_local_and_recovery_never_promotes() {
    let timeout = TrustedJobStatus::Completed {
        outcome: "infra_fault".into(),
        trusted: true,
        verified: false,
        failure_class: Some("timeout".into()),
        receipt_json: serde_json::Value::Null,
    };
    let exhausted = TrustedJobStatus::Exhausted;
    for (recovery, polls, expected) in [
        (
            false,
            vec![exhausted.clone(), exhausted.clone(), timeout.clone()],
            Some(1),
        ),
        (
            true,
            vec![exhausted.clone(), exhausted.clone(), timeout.clone()],
            Some(1),
        ),
        (
            false,
            vec![timeout.clone(), exhausted, timeout.clone()],
            Some(1),
        ),
        (true, vec![timeout.clone(); 3], Some(3)),
        (
            false,
            vec![
                timeout.clone(),
                TrustedJobStatus::Pending {
                    state: "queued".into(),
                },
                timeout.clone(),
                timeout.clone(),
            ],
            None,
        ),
    ] {
        let Some((admin, pool, schema)) = merge_fixture().await else {
            return;
        };
        sqlx::query("UPDATE tasks SET single_file_recovery=$1 WHERE task_id='L-test'")
            .bind(recovery)
            .execute(pool.pool())
            .await
            .unwrap();
        for status in polls {
            sqlx::query("UPDATE task_merge_retries SET retry_at=0 WHERE task_id='L-test'")
                .execute(pool.pool())
                .await
                .unwrap();
            let api = Arc::new(Verifier(
                Mutex::new(None),
                vec![status],
                AtomicUsize::new(0),
            ));
            ExternalVerifierBridge::new(PgRepositories::new(pool.clone()), api.clone())
                .reconcile_merge(&mut String::new())
                .await
                .unwrap();
            assert_eq!(api.2.load(Ordering::SeqCst), 1);
        }
        let (status, mode, error): (String, String, Option<String>) = sqlx::query_as(
            "SELECT status,merge_mode,merge_error FROM tasks WHERE task_id='L-test'",
        )
        .fetch_one(pool.pool())
        .await
        .unwrap();
        assert_eq!(status, "ACTIVE");
        let retry:Option<(i32,i64,bool)>=sqlx::query_as("SELECT resource_streak,attempt,retry_at>updated_at FROM task_merge_retries WHERE task_id='L-test'").fetch_optional(pool.pool()).await.unwrap();
        assert_eq!(retry, expected.map(|s| (s, 4, true)));
        assert_eq!(
            mode,
            if expected.is_some() {
                "single_file"
            } else {
                "multi_file"
            }
        );
        if recovery {
            assert!(error.unwrap().contains("backoff"));
        }
        pool.close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(admin.pool())
            .await
            .unwrap();
        admin.close().await;
    }
}

#[tokio::test]
async fn private_helper_preserves_scope_reason_during_recovery() {
    for recovery in [false, true] {
        let Some((admin, pool, schema)) = merge_fixture().await else {
            return;
        };
        sqlx::query("UPDATE tasks SET single_file_recovery=$1 WHERE task_id='L-test'")
            .bind(recovery)
            .execute(pool.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE nodes SET verified_helpers='private theorem aux : True := by trivial' WHERE node_id='root'").execute(pool.pool()).await.unwrap();
        let bridge = ExternalVerifierBridge::new(
            PgRepositories::new(pool.clone()),
            Arc::new(Verifier::default()),
        );
        bridge.reconcile_merge(&mut String::new()).await.unwrap();
        let (status, mode, error): (String, String, Option<String>) = sqlx::query_as(
            "SELECT status, merge_mode, merge_error FROM tasks WHERE task_id='L-test'",
        )
        .fetch_one(pool.pool())
        .await
        .unwrap();
        if recovery {
            assert_eq!(
                (status.as_str(), mode.as_str()),
                ("MERGE_FAILED", "single_file")
            );
            let reason = error.unwrap();
            assert!(
                reason.contains("private") && !reason.contains("2 MiB"),
                "{reason}"
            );
        } else {
            assert_eq!(
                (status.as_str(), mode.as_str(), error),
                ("ACTIVE", "multi_file", None)
            );
        }
        pool.close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(admin.pool())
            .await
            .unwrap();
        admin.close().await;
    }
}
