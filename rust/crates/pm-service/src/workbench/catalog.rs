use super::*;
use pm_data::TaskCatalogueRows;
use pm_domain::{CatalogQuery, CatalogSort};

fn scope(auth: &AuthContext, flags: TaskQuery) -> Result<TaskListFilter, DomainError> {
    auth.authorize(ReadRoute::Tasks)?;
    if flags.managed_only && !auth.planner() {
        return Err(DomainError::Forbidden("planner role required".into()));
    }
    Ok(TaskListFilter {
        include_internal: flags.scope.include_internal,
        include_archived: flags.scope.include_archived,
        managed_member: if flags.managed_only && !auth.roles.contains("admin") {
            auth.member_id.clone()
        } else {
            None
        },
    })
}

fn matches(entry: &TaskCatalogueEntry, query: &CatalogQuery, include_private_fields: bool) -> bool {
    let t = &entry.task;
    if !t.listed(query.flags.scope)
        || (query.leased && t.leased_nodes == 0)
        || (query.attention
            && t.needs_replan_nodes == 0
            && t.paused_count == 0
            && t.dispatch_enabled)
    {
        return false;
    }
    let status = match query.status.as_deref() {
        Some("NEEDS_REPLAN") => t.needs_replan_nodes > 0,
        Some("PENDING_PROPOSALS") => t.pending_replan_proposals > 0,
        Some(status) => status == t.status,
        None => true,
    };
    if !status || query.q.is_empty() {
        return status;
    }
    // Match TaskDirectory's literal substring search, including computed tags.
    // Never index private planner handles or internal tags on public views.
    let mut fields = vec![t.task_id.as_str(), &t.module_name];
    if include_private_fields {
        if let Some(owner) = t.owner_planner.as_deref() {
            fields.push(owner);
        }
        fields.extend(t.tags.iter().map(String::as_str));
    }
    fields.extend(entry.solvability_tags.iter().map(String::as_str));
    fields.join(" ").to_lowercase().contains(&query.q)
}

fn sort_entries(entries: &mut [TaskCatalogueEntry], sort: CatalogSort) {
    match sort {
        CatalogSort::Recent | CatalogSort::TaskIdAsc => (),
        // Stable sort retains task_id as the final tie-breaker.
        CatalogSort::TaskIdDesc => entries.reverse(),
        CatalogSort::LeasedAsc => entries.sort_by_key(|e| e.task.leased_nodes),
        CatalogSort::LeasedDesc => entries.sort_by_key(|e| std::cmp::Reverse(e.task.leased_nodes)),
        CatalogSort::PriorityAsc => entries.sort_by_key(|e| e.task.priority),
        CatalogSort::PriorityDesc => entries.sort_by_key(|e| std::cmp::Reverse(e.task.priority)),
        CatalogSort::StatusAsc => entries.sort_by(|a, b| a.task.status.cmp(&b.task.status)),
        CatalogSort::StatusDesc => entries.sort_by(|a, b| b.task.status.cmp(&a.task.status)),
    }
}

impl<R: TaskRepository> WorkbenchService<R> {
    fn entries(
        &self,
        (tasks, nodes, failures): TaskCatalogueRows,
        ready_only: bool,
        include_private_failures: bool,
    ) -> impl Iterator<Item = TaskCatalogueEntry> + '_ {
        tasks.into_iter().filter_map(move |t| {
            let task_nodes = if t.open_nodes > 0 {
                nodes.get(&t.task_id).map(Vec::as_slice).unwrap_or(&[])
            } else {
                &[]
            };
            let history = failures.get(&t.task_id).map(Vec::as_slice).unwrap_or(&[]);
            let entry = summary(
                t,
                task_nodes,
                self.evidence.as_ref(),
                include_private_failures.then_some(history),
            );
            (!ready_only || entry.solvability.ready_open_nodes > 0).then_some(entry)
        })
    }

    pub async fn list_tasks(
        &self,
        auth: &AuthContext,
        now: f64,
        query: TaskQuery,
    ) -> Result<Vec<Value>, DomainError> {
        let filter = scope(auth, query)?;
        let rows = self
            .repo
            .task_catalogue(now, &filter)
            .await
            .map_err(DataError::into_domain)?;
        Ok(self
            .entries(rows, query.ready_only, true)
            .filter(|entry| entry.task.listed(query.scope))
            .map(|entry| json!(entry))
            .collect())
    }

    pub async fn task_catalog(
        &self,
        auth: &AuthContext,
        now: f64,
        query: CatalogQuery,
    ) -> Result<Value, DomainError> {
        let filter = scope(auth, query.flags)?;
        self.build_catalog_page(now, &filter, query, false).await
    }

    /// Public/dual-mode paginated task catalog for `GET /api/cluster/tasks`.
    /// Shares the `/api/cluster/live` auth & redaction contract so Monitor's
    /// Tasks tab can paginate 20k+ tasks without downloading the full
    /// `tasks_summary` snapshot.
    pub async fn public_task_catalog(
        &self,
        auth: &AuthContext,
        now: f64,
        query: CatalogQuery,
        public: bool,
        public_dashboard: bool,
    ) -> Result<Value, DomainError> {
        let route = if public {
            ReadRoute::PublicLive
        } else {
            ReadRoute::PrivateLive
        };
        if !auth.authenticated() && !public_dashboard {
            return Err(DomainError::Unauthorized("bearer token required".into()));
        }
        auth.authorize(route)?;
        let public_effective = public || !auth.authenticated() || auth.verifier_only();
        if query.flags.managed_only {
            return Err(DomainError::Forbidden(
                "managed_only is not supported on cluster tasks".into(),
            ));
        }
        let filter = TaskListFilter {
            managed_member: None,
            include_archived: query.flags.scope.include_archived,
            include_internal: query.flags.scope.include_internal,
        };
        self.build_catalog_page(now, &filter, query, public_effective)
            .await
    }

    async fn build_catalog_page(
        &self,
        now: f64,
        filter: &TaskListFilter,
        query: CatalogQuery,
        public_redacted: bool,
    ) -> Result<Value, DomainError> {
        let offset = query.offset();
        let limit = i64::from(query.limit);
        let include_private = !public_redacted;
        // Topic classification uses the domain's desk/module/tag precedence.
        // Like readiness and computed search tags, it must run before paging.
        let sql_pushdown =
            !query.flags.ready_only && query.q.is_empty() && query.flags.scope.topic.is_none();
        let (mut items, total, pill_counts) = if sql_pushdown {
            let (rows, total, counts) = self
                .repo
                .task_catalogue_filtered_page(now, filter, &query)
                .await
                .map_err(DataError::into_domain)?;
            (
                self.entries(rows, false, include_private)
                    .collect::<Vec<_>>(),
                total,
                counts,
            )
        } else {
            let (mut rows, mut counts) = self
                .repo
                .task_catalogue_for_search(now, filter)
                .await
                .map_err(DataError::into_domain)?;
            if query.flags.scope.topic.is_some() {
                rows.0.retain(|task| task.listed(query.flags.scope));
                counts = Some(pm_data::compute_pill_counts(&rows.0));
            }
            let mut entries: Vec<_> = self
                .entries(rows, query.flags.ready_only, include_private)
                .filter(|entry| matches(entry, &query, include_private))
                .collect();
            sort_entries(&mut entries, query.sort);
            let total = entries.len() as i64;
            let mut page_entries: Vec<_> = entries
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .collect();
            let mut page_tasks: Vec<_> = page_entries.iter().map(|e| e.task.clone()).collect();
            self.repo
                .populate_recent_activity(&mut page_tasks)
                .await
                .map_err(DataError::into_domain)?;
            for (entry, hydrated) in page_entries.iter_mut().zip(page_tasks) {
                entry.task.recent_activity_at = hydrated.recent_activity_at;
            }
            (page_entries, total, counts)
        };
        if public_redacted {
            for entry in &mut items {
                entry.task.owner_planner = None;
                entry.task.co_planners.clear();
                entry.task.tags.clear();
            }
        }
        let mut response = json!({
            "items": items,
            "page": query.page,
            "limit": query.limit,
            "total": total,
            "has_more": offset + limit < total,
        });
        if let Some(c) = pill_counts {
            response["status_counts"] = json!({
                "ALL": c.all,
                "ACTIVE": c.active,
                "NEEDS_REPLAN": c.needs_replan,
                "PENDING_PROPOSALS": c.pending_proposals,
                "MERGED": c.merged,
                "MERGE_FAILED": c.merge_failed,
                "ARCHIVED": c.archived,
            });
            response["attention_count"] = json!(c.attention);
        }
        Ok(response)
    }

    /// MCP offsets need not align to the REST catalogue's page boundaries.
    pub(crate) async fn task_discovery_page(
        &self,
        auth: &AuthContext,
        now: f64,
        flags: TaskQuery,
        offset: i64,
        limit: i64,
        required_tags: &[String],
    ) -> Result<(Vec<TaskCatalogueEntry>, i64), DomainError> {
        let filter = scope(auth, flags)?;
        if !flags.ready_only && required_tags.is_empty() {
            let (rows, total) = self
                .repo
                .task_catalogue_page(now, &filter, None, offset, limit)
                .await
                .map_err(DataError::into_domain)?;
            return Ok((self.entries(rows, false, true).collect(), total));
        }

        // Evaluate live readiness and tags before paging. MCP summaries do not
        // expose recent activity, so avoid hydrating it for the whole catalogue.
        let (rows, _) = self
            .repo
            .task_catalogue_for_search(now, &filter)
            .await
            .map_err(DataError::into_domain)?;
        let mut page = Vec::new();
        let mut total = 0;
        for entry in self.entries(rows, flags.ready_only, true) {
            if required_tags
                .iter()
                .all(|tag| entry.task.tags.contains(tag))
            {
                if total >= offset && total < offset + limit {
                    page.push(entry);
                }
                total += 1;
            }
        }
        Ok((page, total))
    }
}
