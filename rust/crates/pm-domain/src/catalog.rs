//! Opt-in Web task directory. Legacy callers still use TaskQuery directly.
use crate::{DomainError, TaskQuery};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogSort {
    Recent,
    LeasedAsc,
    LeasedDesc,
    TaskIdAsc,
    TaskIdDesc,
    PriorityAsc,
    PriorityDesc,
    StatusAsc,
    StatusDesc,
}

#[derive(Debug, Clone)]
pub struct CatalogQuery {
    pub flags: TaskQuery,
    pub page: u32,
    pub limit: u32,
    pub status: Option<String>,
    pub q: String,
    pub attention: bool,
    pub leased: bool,
    pub sort: CatalogSort,
}

impl CatalogQuery {
    pub fn parse(pairs: &[(String, String)]) -> Result<Self, DomainError> {
        let invalid = || DomainError::BadRequest("invalid task catalog query".into());
        let mut query = Self {
            flags: TaskQuery::default(),
            page: 1,
            limit: 10,
            status: None,
            q: String::new(),
            attention: false,
            leased: false,
            sort: CatalogSort::Recent,
        };
        let mut seen = HashSet::new();
        let mut flags = Vec::new();
        for (key, value) in pairs {
            if !seen.insert(key.as_str()) {
                return Err(invalid());
            }
            let raw = value.as_str();
            match key.as_str() {
                "view" if raw == "catalog" => (),
                "ready_only" | "managed_only" | "topic" | "include_internal"
                | "include_archived" => flags.push((key.as_str(), raw)),
                "page" => query.page = raw.parse().map_err(|_| invalid())?,
                "limit" => query.limit = raw.parse().map_err(|_| invalid())?,
                "q" if raw.len() <= 512 && !raw.contains('\0') => {
                    query.q = raw.trim().to_lowercase()
                }
                "status" => match raw {
                    "ALL" => (),
                    "ACTIVE" | "PREFLIGHT_PASSED" | "PREFLIGHT_FAILED" | "MERGED"
                    | "MERGE_FAILED" | "ARCHIVED" | "NEEDS_REPLAN" | "PENDING_PROPOSALS" => {
                        query.status = Some(value.clone())
                    }
                    _ => return Err(invalid()),
                },
                "attention" | "leased" if matches!(raw, "1" | "0") => {
                    if key == "attention" {
                        query.attention = raw == "1";
                    } else {
                        query.leased = raw == "1";
                    }
                }
                "sort" => {
                    query.sort = match raw {
                        "recent" => CatalogSort::Recent,
                        "leased-asc" => CatalogSort::LeasedAsc,
                        "leased-desc" => CatalogSort::LeasedDesc,
                        "task_id-asc" => CatalogSort::TaskIdAsc,
                        "task_id-desc" => CatalogSort::TaskIdDesc,
                        "priority-asc" => CatalogSort::PriorityAsc,
                        "priority-desc" => CatalogSort::PriorityDesc,
                        "status-asc" => CatalogSort::StatusAsc,
                        "status-desc" => CatalogSort::StatusDesc,
                        _ => return Err(invalid()),
                    }
                }
                _ => return Err(invalid()),
            }
        }
        if !seen.contains("view") || query.page == 0 || !(1..=100).contains(&query.limit) {
            return Err(invalid());
        }
        query.flags = TaskQuery::parse(flags)?;
        // A direct archive search is itself an explicit opt-in.
        if query.status.as_deref() == Some("ARCHIVED") {
            query.flags.scope.include_archived = true;
        }
        Ok(query)
    }

    pub fn offset(&self) -> i64 {
        i64::from(self.page - 1) * i64::from(self.limit)
    }

    /// Parses query parameters for `GET /api/cluster/tasks` (optional `public=0|1`,
    /// implicit `view=catalog`, default `limit=25`).
    pub fn parse_cluster_tasks(pairs: &[(String, String)]) -> Result<(Self, bool), DomainError> {
        let invalid = || DomainError::BadRequest("invalid task catalog query".into());
        let mut public_flag: Option<bool> = None;
        let mut has_limit = false;
        let mut filtered: Vec<(String, String)> = Vec::with_capacity(pairs.len() + 2);
        filtered.push(("view".to_string(), "catalog".to_string()));
        for (key, value) in pairs {
            if key == "public" {
                if public_flag.is_some() {
                    return Err(invalid());
                }
                public_flag = match value.as_str() {
                    "1" | "true" => Some(true),
                    "0" | "false" => Some(false),
                    _ => return Err(invalid()),
                };
                continue;
            }
            if key == "view" {
                if value != "catalog" {
                    return Err(invalid());
                }
                continue;
            }
            if key == "limit" {
                has_limit = true;
            }
            filtered.push((key.clone(), value.clone()));
        }
        if !has_limit {
            filtered.push(("limit".to_string(), "25".to_string()));
        }
        let query = Self::parse(&filtered)?;
        Ok((query, public_flag.unwrap_or(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cluster_tasks_defaults_and_sorts() {
        let (q, public) = CatalogQuery::parse_cluster_tasks(&[]).expect("default query");
        assert!(public);
        assert_eq!(q.page, 1);
        assert_eq!(q.limit, 25);
        assert_eq!(q.sort, CatalogSort::Recent);

        let pairs = vec![
            ("public".into(), "0".into()),
            ("page".into(), "3".into()),
            ("limit".into(), "50".into()),
            ("status".into(), "ACTIVE".into()),
            ("sort".into(), "priority-desc".into()),
            ("q".into(), "Goldbach".into()),
        ];
        let (q, public) = CatalogQuery::parse_cluster_tasks(&pairs).expect("custom query");
        assert!(!public);
        assert_eq!(q.page, 3);
        assert_eq!(q.limit, 50);
        assert_eq!(q.status.as_deref(), Some("ACTIVE"));
        assert_eq!(q.sort, CatalogSort::PriorityDesc);
        assert_eq!(q.q, "goldbach");
    }
}
