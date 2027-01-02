use super::*;

impl<R, S> RegistryService<R, S>
where
    R: Clone + AuthRepository + TaskRepository + ClusterRepository + Send + Sync + 'static,
    S: SystemRepository + Send + Sync + 'static,
{
    pub(super) async fn coalesced_list_tasks(
        &self,
        auth: &AuthContext,
        now: f64,
        query: TaskQuery,
    ) -> Result<Vec<Value>, DomainError> {
        auth.authorize(ReadRoute::Tasks)?;
        if query.managed_only && !auth.planner() {
            return Err(DomainError::Forbidden("planner role required".into()));
        }
        let managed_member = if query.managed_only && !auth.roles.contains("admin") {
            auth.member_id.clone()
        } else {
            None
        };
        let key = TasksCoalesceKey {
            scope: query.scope,
            managed_member: managed_member.clone(),
            ready_only: query.ready_only,
        };
        let shared_auth;
        let (load_auth, load_query) = if managed_member.is_some() {
            (auth, query)
        } else {
            shared_auth = AuthContext {
                member_id: None,
                roles: BTreeSet::from(["prover".to_string()]),
                primary_role: Some("prover".to_string()),
                ..Default::default()
            };
            (
                &shared_auth,
                TaskQuery {
                    managed_only: false,
                    ..query
                },
            )
        };
        let (tasks, _) = self
            .tasks_coalescer
            .get_or_load(
                key,
                self.registry
                    .workbench
                    .list_tasks(load_auth, now, load_query),
            )
            .await?;
        Ok(tasks)
    }

    pub(super) async fn coalesced_dispatch_queue(
        &self,
        auth: &AuthContext,
        now: f64,
        query: &pm_service::dispatch::DispatchQuery,
    ) -> Result<Value, DomainError> {
        auth.authorize(ReadRoute::DispatchQueue)?;
        let backend = self.registry.live.runtime()?.backend;
        let tier_snapshot = self.registry.live.tier_snapshot();
        let personal_member = auth.member_id.as_deref().and_then(|member_id| {
            self.member_overrides
                .has_personal_override(&tier_snapshot, member_id)
                .then(|| member_id.to_owned())
        });
        let shared_auth;
        let load_auth = if personal_member.is_some() {
            auth
        } else {
            shared_auth = AuthContext {
                member_id: None,
                roles: BTreeSet::from(["prover".to_string()]),
                primary_role: Some("prover".to_string()),
                ..Default::default()
            };
            &shared_auth
        };
        let key = DispatchCoalesceKey {
            tier_digest: tier_snapshot.digest.clone(),
            personal_member,
            backend: backend.clone(),
            model_family: query.model_family.clone(),
            model_id: query.model_id.clone(),
            required_tags: query.required_tags.clone(),
            limit: query.limit,
            ready_only: query.ready_only,
            task_ids: query.task_ids.clone(),
            exclude_task_ids: query.exclude_task_ids.clone(),
            preferred_task_id: query.preferred_task_id.clone(),
        };
        let (payload, _) = self
            .dispatch_coalescer
            .get_or_load(
                key,
                self.registry.workbench.dispatch_queue_for_snapshot(
                    load_auth,
                    now,
                    query,
                    &backend,
                    &tier_snapshot,
                ),
            )
            .await?;
        Ok(payload)
    }

    pub(super) async fn coalesced_task_overview(
        &self,
        auth: &AuthContext,
        now: f64,
        task_id: &str,
        include_proofs: bool,
    ) -> Result<Value, DomainError> {
        auth.authorize(ReadRoute::Tasks)?;
        let can_read_history = matches!(
            auth.primary_role.as_deref(),
            Some("prover" | "planner" | "admin")
        );
        let include_pending_proposals = auth.planner() || auth.roles.contains("prover");
        let include_planner_fields = auth.planner();
        let key = TaskOverviewCoalesceKey {
            task_id: task_id.to_owned(),
            include_proofs,
            can_read_history,
            include_pending_proposals,
            include_planner_fields,
        };
        let (mut payload, hit) = self
            .task_overview_coalescer
            .get_or_load(
                key,
                self.registry.workbench.get_task_overview_with_options(
                    auth,
                    now,
                    task_id,
                    include_proofs,
                ),
            )
            .await?;
        if hit {
            // Recompute per-caller `draft_lease_matches` from `claimed_by` so
            // coalesced provers never observe another agent's lease flag.
            let draft_agent = auth.agent_id.as_deref().or(auth.member_id.as_deref());
            if let Some(nodes) = payload.get_mut("nodes").and_then(Value::as_array_mut) {
                for node in nodes {
                    let leased = node.get("status").and_then(Value::as_str) == Some("LEASED");
                    let claimed_by = node.get("claimed_by").and_then(Value::as_str);
                    let matches = leased && draft_agent.is_some() && claimed_by == draft_agent;
                    node["draft_lease_matches"] = Value::Bool(matches);
                }
            }
        }
        Ok(payload)
    }
}
