// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn should_rewake_late_package_retry(exit: LatePackageRetryExit, has_late: bool) -> bool {
    has_late && exit != LatePackageRetryExit::Suspended
}

pub(super) fn rejected_package_from_notification(
    item: &DiscoveryNotificationItem,
    reason: impl Into<String>,
    last_error: Option<String>,
) -> Value {
    let reason = reason.into();
    let now = Utc::now().to_rfc3339();
    let mut rejected = json!({
        "resourceDid": item.resource_did,
        "cursor": item.publication_cursor,
        "packageVersion": item.package_version,
        "packageHash": item.package_hash,
        "metadataHash": item.metadata_hash,
        "didDocumentHash": item.did_document_hash,
        "resourceType": item.resource_type,
        "capabilityTags": item.capability_tags,
        "authorizedDomains": item.authorized_domains,
        "reason": reason
    });
    if rejected["reason"] == REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE {
        rejected["status"] = json!(REJECT_STATUS_LATE);
        rejected["retryCount"] = json!(0);
        rejected["firstSeenAt"] = json!(now);
        rejected["lastRetryAt"] = Value::Null;
        rejected["lastError"] = last_error.map(Value::String).unwrap_or(Value::Null);
    }
    rejected
}

pub(super) fn rejected_package_with_reason(
    item: &DiscoveryNotificationItem,
    reason: impl Into<String>,
) -> Value {
    rejected_package_from_notification(item, reason, None)
}

pub(super) fn rejected_package_status(item: &Value) -> &str {
    item.get("status")
        .and_then(Value::as_str)
        .unwrap_or(REJECT_STATUS_LATE)
}

pub(super) fn rejected_package_retry_count(item: &Value) -> u64 {
    item.get("retryCount")
        .and_then(Value::as_u64)
        .unwrap_or_default()
}

pub(super) fn rejected_package_cursor(item: &Value) -> Option<i64> {
    item.get("cursor").and_then(Value::as_i64)
}

pub(super) fn rejected_package_version(item: &Value) -> Option<&str> {
    item.get("packageVersion").and_then(Value::as_str)
}

pub(super) fn is_stale_rejected_for_indexed_did(
    item: &Value,
    resource_did: &str,
    indexed_cursor: i64,
    indexed_version: Option<&str>,
) -> bool {
    if rejected_package_resource_did(item) != resource_did {
        return false;
    }
    if rejected_package_cursor(item).is_some_and(|cursor| cursor <= indexed_cursor) {
        return true;
    }
    if let Some(indexed_version) = indexed_version {
        if !indexed_version.is_empty()
            && rejected_package_version(item).is_some_and(|version| version == indexed_version)
        {
            return true;
        }
    }
    rejected_package_cursor(item).is_none()
}

pub(super) fn rejected_package_to_notification(item: &Value) -> Option<DiscoveryNotificationItem> {
    Some(DiscoveryNotificationItem {
        resource_did: item
            .get("resourceDid")
            .or_else(|| item.get("did"))
            .and_then(Value::as_str)?
            .to_owned(),
        package_version: item
            .get("packageVersion")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        publication_cursor: item
            .get("cursor")
            .and_then(Value::as_i64)
            .unwrap_or_default(),
        package_hash: item
            .get("packageHash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        metadata_hash: item
            .get("metadataHash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        did_document_hash: item
            .get("didDocumentHash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        resource_type: item
            .get("resourceType")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        capability_tags: item
            .get("capabilityTags")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        authorized_domains: item
            .get("authorizedDomains")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

pub(super) fn rejected_package_retry_summary(items: &[Value]) -> Value {
    let late_count = items
        .iter()
        .filter(|item| {
            item.get("reason").and_then(Value::as_str)
                == Some(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
                && rejected_package_status(item) == REJECT_STATUS_LATE
        })
        .count();
    let dead_count = items
        .iter()
        .filter(|item| {
            item.get("reason").and_then(Value::as_str)
                == Some(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
                && rejected_package_status(item) == REJECT_STATUS_DEAD
        })
        .count();
    rejected_package_retry_summary_from_counts(late_count, dead_count)
}

pub(super) fn rejected_package_retry_summary_from_counts(
    late_count: usize,
    dead_count: usize,
) -> Value {
    json!({
        "enabled": true,
        "state": if late_count > LATE_PACKAGE_MAX_ITEMS {
            "suspended"
        } else if late_count > 0 {
            "running"
        } else {
            "idle"
        },
        "intervalSeconds": LATE_PACKAGE_RETRY_INTERVAL_SECONDS,
        "lateCount": late_count,
        "deadCount": dead_count,
        "consecutiveEmptyCycles": 0,
        "maxLatePackages": LATE_PACKAGE_MAX_ITEMS,
        "suspendedReason": if late_count > LATE_PACKAGE_MAX_ITEMS {
            json!("late_package_limit_exceeded")
        } else {
            Value::Null
        }
    })
}

pub(super) async fn api_rejected_packages(
    State(state): State<AppState>,
    Query(query): Query<DiscoveryPageQuery>,
) -> ApiResult<Value> {
    let limit = validated_discovery_page_limit(query.limit)?;
    let page = read_rejected_packages_page(
        &state,
        query.after_key.as_deref(),
        limit,
        query.status.as_deref(),
    )
    .await
    .map_err(ApiError::internal)?;
    let retry = rejected_package_retry_summary_from_store(&state)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "items": page.items,
        "count": page.items.len(),
        "afterKey": query.after_key,
        "nextKey": page.next_key,
        "hasMore": page.has_more,
        "retry": retry
    })))
}

pub(super) async fn api_backfill_rejected_packages(
    State(state): State<AppState>,
    Json(request): Json<RejectedPackageBackfillRequest>,
) -> ApiResult<Value> {
    let _sync_guard = state.resource_sync_lock.lock().await;
    let cdn_base = state
        .config
        .upstream
        .cdn_endpoint
        .clone()
        .unwrap_or_else(|| state.config.upstream.root_endpoint.clone())
        .trim_end_matches('/')
        .to_owned();
    backfill_rejected_resource_packages(&state, &cdn_base, request)
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn api_audit_resolved_rejected_packages(
    State(state): State<AppState>,
    Json(request): Json<ResolvedRejectedPackageCleanupRequest>,
) -> ApiResult<Value> {
    audit_resolved_rejected_packages(&state, request)
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn backfill_rejected_resource_packages(
    state: &AppState,
    cdn_base: &str,
    request: RejectedPackageBackfillRequest,
) -> Result<Value> {
    let max_items = request.max_items.unwrap_or(100).max(1);
    let requested_dids = request.resource_dids.into_iter().collect::<BTreeSet<_>>();
    let mut attempted = 0usize;
    let mut recovered = Vec::<Value>::new();
    let mut failed = Vec::<Value>::new();
    let mut skipped = 0usize;
    let mut after_key = None::<String>;
    loop {
        let page = read_rejected_packages_page(
            state,
            after_key.as_deref(),
            DISCOVERY_DEFAULT_PAGE_SIZE,
            None,
        )
        .await?;
        if page.items.is_empty() {
            break;
        }
        for item in page.items {
            let reason = item
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let resource_did = item
                .get("resourceDid")
                .or_else(|| item.get("did"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if reason != REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE
                || rejected_package_status(&item) == REJECT_STATUS_DEAD
                || resource_did.is_empty()
                || (!requested_dids.is_empty() && !requested_dids.contains(resource_did))
            {
                skipped += 1;
                continue;
            }
            if attempted >= max_items {
                skipped += 1;
                continue;
            }
            attempted += 1;
            let cursor = item
                .get("cursor")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            match recover_rejected_package_once(state, cdn_base, &item).await? {
                RejectedPackageRecoveryResult::Recovered => {
                    recovered.push(json!({
                        "resourceDid": resource_did,
                        "cursor": cursor
                    }));
                }
                RejectedPackageRecoveryResult::StillLate(updated)
                | RejectedPackageRecoveryResult::Dead(updated) => failed.push(json!({
                    "resourceDid": resource_did,
                    "cursor": cursor,
                    "reason": REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE,
                    "status": updated["status"],
                    "retryCount": updated["retryCount"],
                    "lastError": updated["lastError"]
                })),
                RejectedPackageRecoveryResult::ReplacementRejected(updated) => failed.push(json!({
                    "resourceDid": resource_did,
                    "cursor": cursor,
                    "reason": updated["reason"],
                    "status": updated["status"],
                    "lastError": updated["lastError"]
                })),
            }
        }
        if !page.has_more {
            break;
        }
        after_key = page.next_key;
    }

    let remaining_rejected_count = count_rejected_packages(state).await?;

    Ok(json!({
        "status": "backfilled",
        "reason": "resource_package_unavailable",
        "attemptedCount": attempted,
        "recoveredCount": recovered.len(),
        "skippedCount": skipped,
        "failedCount": failed.len(),
        "remainingRejectedCount": remaining_rejected_count,
        "recovered": recovered,
        "failed": failed
    }))
}

pub(super) async fn retry_late_resource_packages_once(
    state: &AppState,
    max_items: usize,
) -> Result<Value> {
    let _sync_guard = state.resource_sync_lock.lock().await;
    let late_items = read_late_rejected_packages(state, LATE_PACKAGE_MAX_ITEMS + 1).await?;
    if late_items.len() > LATE_PACKAGE_MAX_ITEMS {
        return Ok(json!({
            "state": "suspended",
            "lateCount": late_items.len(),
            "attemptedCount": 0,
            "recoveredCount": 0,
            "failedCount": 0,
            "suspendedReason": "late_package_limit_exceeded"
        }));
    }
    let cdn_base = state
        .config
        .upstream
        .cdn_endpoint
        .clone()
        .unwrap_or_else(|| state.config.upstream.root_endpoint.clone())
        .trim_end_matches('/')
        .to_owned();
    let mut attempted = 0usize;
    let mut recovered = 0usize;
    let mut failed = 0usize;
    for item in late_items.into_iter().take(max_items.max(1)) {
        attempted += 1;
        match recover_rejected_package_once(state, &cdn_base, &item).await? {
            RejectedPackageRecoveryResult::Recovered => recovered += 1,
            RejectedPackageRecoveryResult::StillLate(_)
            | RejectedPackageRecoveryResult::Dead(_)
            | RejectedPackageRecoveryResult::ReplacementRejected(_) => failed += 1,
        }
    }
    let late_count = count_late_rejected_packages(state).await?;
    Ok(json!({
        "state": if late_count > 0 { "running" } else { "idle" },
        "lateCount": late_count,
        "attemptedCount": attempted,
        "recoveredCount": recovered,
        "failedCount": failed
    }))
}

pub(super) async fn read_late_rejected_packages(
    state: &AppState,
    limit: usize,
) -> Result<Vec<Value>> {
    let limit = limit.max(1);
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT item_json
            FROM {DISCOVERY_REJECTED_TABLE}
            WHERE json_extract(item_json, '$.reason') = ?
              AND COALESCE(json_extract(item_json, '$.status'), ?) = ?
            ORDER BY reject_key
            LIMIT ?
            "#
        ))
        .bind(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        .bind(REJECT_STATUS_LATE)
        .bind(REJECT_STATUS_LATE)
        .bind(limit as i64)
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| serde_json::from_str::<Value>(&row.get::<String, _>(0)).map_err(Into::into))
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT item_json::text
            FROM {DISCOVERY_REJECTED_TABLE}
            WHERE item_json->>'reason' = $1
              AND COALESCE(item_json->>'status', $2) = $2
            ORDER BY reject_key
            LIMIT $3
            "#
        ))
        .bind(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        .bind(REJECT_STATUS_LATE)
        .bind(limit as i64)
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| serde_json::from_str::<Value>(&row.get::<String, _>(0)).map_err(Into::into))
            .collect();
    }
    Ok(read_rejected_packages(state)
        .await?
        .into_iter()
        .filter(|item| {
            item.get("reason").and_then(Value::as_str)
                == Some(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
                && rejected_package_status(item) == REJECT_STATUS_LATE
        })
        .take(limit)
        .collect())
}

pub(super) async fn count_late_rejected_packages(state: &AppState) -> Result<usize> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            r#"
            SELECT COUNT(*)
            FROM {DISCOVERY_REJECTED_TABLE}
            WHERE json_extract(item_json, '$.reason') = ?
              AND COALESCE(json_extract(item_json, '$.status'), ?) = ?
            "#
        ))
        .bind(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        .bind(REJECT_STATUS_LATE)
        .bind(REJECT_STATUS_LATE)
        .fetch_one(sqlite.pool())
        .await?;
        return Ok(row.get::<i64, _>(0) as usize);
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            r#"
            SELECT COUNT(*)
            FROM {DISCOVERY_REJECTED_TABLE}
            WHERE item_json->>'reason' = $1
              AND COALESCE(item_json->>'status', $2) = $2
            "#
        ))
        .bind(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        .bind(REJECT_STATUS_LATE)
        .fetch_one(postgres.pool())
        .await?;
        return Ok(row.get::<i64, _>(0) as usize);
    }
    Ok(read_rejected_packages(state)
        .await?
        .into_iter()
        .filter(|item| {
            item.get("reason").and_then(Value::as_str)
                == Some(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
                && rejected_package_status(item) == REJECT_STATUS_LATE
        })
        .count())
}

pub(super) async fn count_rejected_packages(state: &AppState) -> Result<usize> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!("SELECT COUNT(*) FROM {DISCOVERY_REJECTED_TABLE}"))
            .fetch_one(sqlite.pool())
            .await?;
        return Ok(row.get::<i64, _>(0) as usize);
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!("SELECT COUNT(*) FROM {DISCOVERY_REJECTED_TABLE}"))
            .fetch_one(postgres.pool())
            .await?;
        return Ok(row.get::<i64, _>(0) as usize);
    }
    Ok(state
        .index
        .read::<Vec<Value>>("rejected-packages.json")
        .unwrap_or_default()
        .len())
}

pub(super) async fn recover_rejected_package_once(
    state: &AppState,
    cdn_base: &str,
    item: &Value,
) -> Result<RejectedPackageRecoveryResult> {
    let resource_did = rejected_package_resource_did(item).to_owned();
    let cursor = item
        .get("cursor")
        .and_then(Value::as_i64)
        .unwrap_or_default();
    if resource_did.is_empty() || resource_did == "unknown" {
        let replacement = update_rejected_package_validation_failure(
            item,
            "missing_resource_did",
            "missing_resource_did",
        );
        write_rejected_packages(state, std::slice::from_ref(&replacement)).await?;
        return Ok(RejectedPackageRecoveryResult::ReplacementRejected(
            replacement,
        ));
    }
    if let Some(indexed) = read_indexed_resource_package(state, &resource_did).await? {
        let indexed_cursor = read_indexed_resource_cursor(state, &resource_did)
            .await?
            .unwrap_or_default();
        if indexed_cursor >= cursor || indexed.package_version == item["packageVersion"] {
            delete_stale_rejected_packages_for_indexed_did(
                state,
                &resource_did,
                indexed_cursor,
                Some(&indexed.package_version),
            )
            .await?;
            return Ok(RejectedPackageRecoveryResult::Recovered);
        }
    }
    let Some(notification) = rejected_package_to_notification(item) else {
        let replacement = update_rejected_package_validation_failure(
            item,
            "missing_notification_context",
            "missing_notification_context",
        );
        write_rejected_packages(state, std::slice::from_ref(&replacement)).await?;
        return Ok(RejectedPackageRecoveryResult::ReplacementRejected(
            replacement,
        ));
    };
    if notification.package_hash.is_empty()
        || notification.metadata_hash.is_empty()
        || notification.did_document_hash.is_empty()
        || notification.authorized_domains.is_empty()
    {
        let replacement = update_rejected_package_validation_failure(
            item,
            "missing_notification_context",
            "missing_notification_context",
        );
        write_rejected_packages(state, std::slice::from_ref(&replacement)).await?;
        return Ok(RejectedPackageRecoveryResult::ReplacementRejected(
            replacement,
        ));
    }
    match fetch_cdn_resource_package_classified(state, cdn_base, &resource_did).await? {
        PackageFetchOutcome::Found(fetched) => {
            let fetched = *fetched;
            let package = fetched.package;
            let discovery_domains = local_discovery_authorized_domains(state)?;
            let reject_reason = if package.resource_did != resource_did {
                Some("resource_did_mismatch".to_owned())
            } else if let Err(reason) = validate_notified_resource_package(&notification, &package)
            {
                Some(reason)
            } else if !authorized_domains_cover(
                &discovery_domains,
                &package.metadata.authorized_domains,
            ) {
                Some("unauthorized_domains".to_owned())
            } else {
                validate_fetched_resource_package_for_index(
                    &package,
                    fetched.raw_did_document.as_ref(),
                )
                .err()
            };
            if let Some(reason) = reject_reason {
                let replacement =
                    update_rejected_package_validation_failure(item, &reason, &reason);
                write_rejected_packages(state, std::slice::from_ref(&replacement)).await?;
                return Ok(RejectedPackageRecoveryResult::ReplacementRejected(
                    replacement,
                ));
            }
            let package_version = package.package_version.clone();
            upsert_indexed_resource_package_without_reject_cleanup(state, cursor, package).await?;
            delete_stale_rejected_packages_for_indexed_did(
                state,
                &resource_did,
                cursor,
                Some(&package_version),
            )
            .await?;
            Ok(RejectedPackageRecoveryResult::Recovered)
        }
        PackageFetchOutcome::Unavailable(reason) => {
            let updated = update_rejected_package_retry_failure(item, &reason);
            write_rejected_packages(state, std::slice::from_ref(&updated)).await?;
            if rejected_package_status(&updated) == REJECT_STATUS_DEAD {
                Ok(RejectedPackageRecoveryResult::Dead(updated))
            } else {
                Ok(RejectedPackageRecoveryResult::StillLate(updated))
            }
        }
        PackageFetchOutcome::PermanentFailure(reason) => {
            let replacement =
                update_rejected_package_validation_failure(item, "cdn_fetch_failed", &reason);
            write_rejected_packages(state, std::slice::from_ref(&replacement)).await?;
            Ok(RejectedPackageRecoveryResult::ReplacementRejected(
                replacement,
            ))
        }
    }
}

pub(super) fn update_rejected_package_retry_failure(item: &Value, last_error: &str) -> Value {
    let mut updated = item.clone();
    let retry_count = rejected_package_retry_count(item) + 1;
    updated["status"] = json!(if retry_count >= LATE_PACKAGE_MAX_RETRY_COUNT {
        REJECT_STATUS_DEAD
    } else {
        REJECT_STATUS_LATE
    });
    updated["retryCount"] = json!(retry_count);
    updated["lastRetryAt"] = json!(Utc::now().to_rfc3339());
    updated["lastError"] = json!(last_error);
    if updated.get("firstSeenAt").and_then(Value::as_str).is_none() {
        updated["firstSeenAt"] = json!(Utc::now().to_rfc3339());
    }
    updated
}

pub(super) fn update_rejected_package_validation_failure(
    item: &Value,
    reason: &str,
    last_error: &str,
) -> Value {
    let mut updated = item.clone();
    updated["reason"] = json!(reason);
    updated["status"] = Value::Null;
    updated["lastRetryAt"] = json!(Utc::now().to_rfc3339());
    updated["lastError"] = json!(last_error);
    updated
}

pub(super) async fn audit_resolved_rejected_packages(
    state: &AppState,
    request: ResolvedRejectedPackageCleanupRequest,
) -> Result<Value> {
    let max_items = request.max_items.unwrap_or(1_000).max(1);
    let requested_dids = request.resource_dids.into_iter().collect::<BTreeSet<_>>();
    let mut resolved = Vec::new();
    let mut reject_keys = Vec::new();
    let mut resource_cursor = 0_i64;
    let mut resource_did = None::<String>;
    while resolved.len() < max_items {
        let page = read_visible_indexed_resource_did_page(
            state,
            resource_cursor,
            resource_did.as_deref(),
            DISCOVERY_DEFAULT_PAGE_SIZE,
        )
        .await?;
        if page.items.is_empty() {
            break;
        }
        let visible_dids = page.items.into_iter().collect::<HashSet<_>>();
        let mut reject_cursor = None::<String>;
        while resolved.len() < max_items {
            let rejected_page = read_rejected_packages_page(
                state,
                reject_cursor.as_deref(),
                DISCOVERY_DEFAULT_PAGE_SIZE,
                None,
            )
            .await?;
            if rejected_page.items.is_empty() {
                break;
            }
            for item in rejected_page.items {
                if resolved.len() >= max_items {
                    break;
                }
                let reason = item
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !is_resolvable_historical_reject_reason(reason) {
                    continue;
                }
                let resource_did = rejected_package_resource_did(&item);
                if resource_did.is_empty()
                    || !visible_dids.contains(resource_did)
                    || (!requested_dids.is_empty() && !requested_dids.contains(resource_did))
                {
                    continue;
                }
                resolved.push(json!({
                    "resourceDid": resource_did,
                    "cursor": item.get("cursor").cloned().unwrap_or(Value::Null),
                    "reason": reason,
                    "rejectKey": rejected_package_key(&item)
                }));
                reject_keys.push(rejected_package_key(&item));
            }
            if !rejected_page.has_more {
                break;
            }
            reject_cursor = rejected_page.next_key;
        }
        if !page.has_more {
            break;
        }
        resource_cursor = page.next_cursor;
        resource_did = page.next_resource_did;
    }

    if !request.dry_run {
        delete_rejected_packages(state, &reject_keys).await?;
    }

    Ok(json!({
        "status": if request.dry_run { "audited" } else { "cleaned" },
        "dryRun": request.dry_run,
        "resolvedRejectedCount": resolved.len(),
        "deletedCount": if request.dry_run { 0 } else { reject_keys.len() },
        "reasons": resolvable_historical_reject_reasons(),
        "items": resolved
    }))
}

pub(super) fn resolvable_historical_reject_reasons() -> &'static [&'static str] {
    &[
        "package_version_mismatch",
        "capability_tags_mismatch",
        "package_hash_mismatch",
    ]
}

pub(super) fn is_resolvable_historical_reject_reason(reason: &str) -> bool {
    resolvable_historical_reject_reasons().contains(&reason)
}

pub(super) async fn write_rejected_packages(state: &AppState, rejected: &[Value]) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        let now = Utc::now().to_rfc3339();
        let mut tx = sqlite.pool().begin().await?;
        for item in rejected {
            let reject_key = rejected_package_key(item);
            sqlx::query(&format!(
                r#"
                INSERT INTO {DISCOVERY_REJECTED_TABLE}(reject_key, item_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(reject_key)
                DO UPDATE SET item_json = excluded.item_json, updated_at = excluded.updated_at
                "#
            ))
            .bind(reject_key)
            .bind(serde_json::to_string(item)?)
            .bind(now.clone())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let now = Utc::now();
        let mut tx = postgres.pool().begin().await?;
        for item in rejected {
            let reject_key = rejected_package_key(item);
            sqlx::query(&format!(
                r#"
                INSERT INTO {DISCOVERY_REJECTED_TABLE}(reject_key, item_json, updated_at)
                VALUES ($1, $2::jsonb, $3::timestamptz)
                ON CONFLICT(reject_key)
                DO UPDATE SET item_json = excluded.item_json, updated_at = excluded.updated_at
                "#
            ))
            .bind(reject_key)
            .bind(serde_json::to_string(item)?)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    state.index.write("rejected-packages.json", &rejected)?;
    Ok(())
}

pub(super) async fn merge_rejected_packages(state: &AppState, rejected: &[Value]) -> Result<()> {
    if rejected.is_empty() {
        return Ok(());
    }
    let keys = rejected
        .iter()
        .map(rejected_package_key)
        .collect::<Vec<_>>();
    let existing_by_key = read_rejected_packages_by_keys(state, &keys).await?;
    let merged = rejected
        .iter()
        .map(|item| {
            let key = rejected_package_key(item);
            merge_rejected_package_item(existing_by_key.get(&key), item)
        })
        .collect::<Vec<_>>();
    write_rejected_packages(state, &merged).await
}

pub(super) async fn read_rejected_packages_by_keys(
    state: &AppState,
    reject_keys: &[String],
) -> Result<BTreeMap<String, Value>> {
    if reject_keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut out = BTreeMap::new();
        for reject_key in reject_keys {
            if let Some(row) = sqlx::query(&format!(
                "SELECT item_json FROM {DISCOVERY_REJECTED_TABLE} WHERE reject_key = ?"
            ))
            .bind(reject_key)
            .fetch_optional(sqlite.pool())
            .await?
            {
                out.insert(
                    reject_key.clone(),
                    serde_json::from_str::<Value>(&row.get::<String, _>(0))?,
                );
            }
        }
        return Ok(out);
    }
    if let Some(postgres) = &state.postgres {
        let mut out = BTreeMap::new();
        for reject_key in reject_keys {
            if let Some(row) = sqlx::query(&format!(
                "SELECT item_json::text FROM {DISCOVERY_REJECTED_TABLE} WHERE reject_key = $1"
            ))
            .bind(reject_key)
            .fetch_optional(postgres.pool())
            .await?
            {
                out.insert(
                    reject_key.clone(),
                    serde_json::from_str::<Value>(&row.get::<String, _>(0))?,
                );
            }
        }
        return Ok(out);
    }
    let key_set = reject_keys.iter().collect::<HashSet<_>>();
    Ok(read_rejected_packages(state)
        .await?
        .into_iter()
        .filter_map(|item| {
            let key = rejected_package_key(&item);
            key_set.contains(&key).then_some((key, item))
        })
        .collect())
}

pub(super) fn merge_rejected_package_item(existing: Option<&Value>, incoming: &Value) -> Value {
    let Some(existing) = existing else {
        return incoming.clone();
    };
    let mut merged = incoming.clone();
    if existing.get("reason").and_then(Value::as_str)
        == Some(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        && incoming.get("reason").and_then(Value::as_str)
            == Some(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
    {
        merged["status"] = existing
            .get("status")
            .cloned()
            .unwrap_or_else(|| json!(REJECT_STATUS_LATE));
        merged["retryCount"] = existing
            .get("retryCount")
            .cloned()
            .unwrap_or_else(|| json!(0));
        merged["firstSeenAt"] = existing
            .get("firstSeenAt")
            .cloned()
            .unwrap_or_else(|| json!(Utc::now().to_rfc3339()));
        merged["lastRetryAt"] = existing.get("lastRetryAt").cloned().unwrap_or(Value::Null);
        merged["lastError"] = incoming
            .get("lastError")
            .cloned()
            .or_else(|| existing.get("lastError").cloned())
            .unwrap_or(Value::Null);
    }
    merged
}

pub(super) fn rejected_package_key(item: &Value) -> String {
    format!(
        "{}:{}",
        rejected_package_resource_did(item),
        item["cursor"].as_i64().unwrap_or_default()
    )
}

pub(super) fn rejected_package_resource_did(item: &Value) -> &str {
    item["resourceDid"]
        .as_str()
        .or_else(|| item["did"].as_str())
        .unwrap_or("unknown")
}

pub(super) async fn delete_rejected_packages_by_did(
    state: &AppState,
    resource_dids: &[String],
) -> Result<()> {
    if resource_dids.is_empty() {
        return Ok(());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut tx = sqlite.pool().begin().await?;
        for resource_did in resource_dids {
            sqlx::query(&format!(
                "DELETE FROM {DISCOVERY_REJECTED_TABLE} WHERE json_extract(item_json, '$.resourceDid') = ? OR json_extract(item_json, '$.did') = ?"
            ))
            .bind(resource_did)
            .bind(resource_did)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let mut tx = postgres.pool().begin().await?;
        for resource_did in resource_dids {
            sqlx::query(&format!(
                "DELETE FROM {DISCOVERY_REJECTED_TABLE} WHERE item_json->>'resourceDid' = $1 OR item_json->>'did' = $1"
            ))
            .bind(resource_did)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    let dids = resource_dids
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let rejected = read_rejected_packages(state)
        .await?
        .into_iter()
        .filter(|item| !dids.contains(rejected_package_resource_did(item)))
        .collect::<Vec<_>>();
    state.index.write("rejected-packages.json", &rejected)?;
    Ok(())
}

pub(super) async fn delete_stale_rejected_packages_for_indexed_did(
    state: &AppState,
    resource_did: &str,
    indexed_cursor: i64,
    indexed_version: Option<&str>,
) -> Result<()> {
    if resource_did.is_empty() || resource_did == "unknown" {
        return Ok(());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut query = QueryBuilder::<Sqlite>::new(format!(
            "DELETE FROM {DISCOVERY_REJECTED_TABLE} WHERE (json_extract(item_json, '$.resourceDid') = "
        ));
        query.push_bind(resource_did);
        query.push(" OR json_extract(item_json, '$.did') = ");
        query.push_bind(resource_did);
        query.push(") AND (json_extract(item_json, '$.cursor') IS NULL OR json_extract(item_json, '$.cursor') <= ");
        query.push_bind(indexed_cursor);
        if let Some(indexed_version) = indexed_version.filter(|version| !version.is_empty()) {
            query.push(" OR json_extract(item_json, '$.packageVersion') = ");
            query.push_bind(indexed_version);
        }
        query.push(")");
        query.build().execute(sqlite.pool()).await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let mut query = QueryBuilder::<Postgres>::new(format!(
            "DELETE FROM {DISCOVERY_REJECTED_TABLE} WHERE (item_json->>'resourceDid' = "
        ));
        query.push_bind(resource_did);
        query.push(" OR item_json->>'did' = ");
        query.push_bind(resource_did);
        query.push(") AND (item_json->>'cursor' IS NULL OR (item_json->>'cursor')::bigint <= ");
        query.push_bind(indexed_cursor);
        if let Some(indexed_version) = indexed_version.filter(|version| !version.is_empty()) {
            query.push(" OR item_json->>'packageVersion' = ");
            query.push_bind(indexed_version);
        }
        query.push(")");
        query.build().execute(postgres.pool()).await?;
        return Ok(());
    }
    let keys = read_rejected_packages(state)
        .await?
        .into_iter()
        .filter(|item| {
            is_stale_rejected_for_indexed_did(item, resource_did, indexed_cursor, indexed_version)
        })
        .map(|item| rejected_package_key(&item))
        .collect::<Vec<_>>();
    delete_rejected_packages(state, &keys).await
}

pub(super) async fn delete_rejected_packages(
    state: &AppState,
    reject_keys: &[String],
) -> Result<()> {
    if reject_keys.is_empty() {
        return Ok(());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut tx = sqlite.pool().begin().await?;
        for reject_key in reject_keys {
            sqlx::query(&format!(
                "DELETE FROM {DISCOVERY_REJECTED_TABLE} WHERE reject_key = ?"
            ))
            .bind(reject_key)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let mut tx = postgres.pool().begin().await?;
        for reject_key in reject_keys {
            sqlx::query(&format!(
                "DELETE FROM {DISCOVERY_REJECTED_TABLE} WHERE reject_key = $1"
            ))
            .bind(reject_key)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    let reject_key_set = reject_keys.iter().collect::<HashSet<_>>();
    let rejected = read_rejected_packages(state)
        .await?
        .into_iter()
        .filter(|item| !reject_key_set.contains(&rejected_package_key(item)))
        .collect::<Vec<_>>();
    state.index.write("rejected-packages.json", &rejected)?;
    Ok(())
}

pub(super) async fn read_rejected_packages(state: &AppState) -> Result<Vec<Value>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            "SELECT item_json FROM {DISCOVERY_REJECTED_TABLE} ORDER BY updated_at, reject_key"
        ))
        .fetch_all(sqlite.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                serde_json::from_str::<Value>(&row.get::<String, _>(0)).map_err(anyhow::Error::from)
            })
            .collect();
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT item_json::text FROM {DISCOVERY_REJECTED_TABLE} ORDER BY updated_at, reject_key"
        ))
        .fetch_all(postgres.pool())
        .await?;
        return rows
            .into_iter()
            .map(|row| {
                serde_json::from_str::<Value>(&row.get::<String, _>(0)).map_err(anyhow::Error::from)
            })
            .collect();
    }
    Ok(state
        .index
        .read("rejected-packages.json")
        .unwrap_or_default())
}

pub(super) async fn read_rejected_packages_page(
    state: &AppState,
    after_key: Option<&str>,
    limit: u32,
    status: Option<&str>,
) -> Result<KeyPage<Value>> {
    let fetch_limit = i64::from(limit.max(1) + 1);
    let mut rows = Vec::<(String, Value)>::new();
    if let Some(sqlite) = &state.sqlite {
        let mut builder = QueryBuilder::<Sqlite>::new(format!(
            "SELECT reject_key, item_json FROM {DISCOVERY_REJECTED_TABLE}"
        ));
        let mut separated = false;
        if let Some(after_key) = after_key {
            builder.push(" WHERE reject_key > ");
            builder.push_bind(after_key);
            separated = true;
        }
        if let Some(status) = status {
            builder.push(if separated { " AND " } else { " WHERE " });
            builder.push("COALESCE(json_extract(item_json, '$.status'), ");
            builder.push_bind(REJECT_STATUS_LATE);
            builder.push(") = ");
            builder.push_bind(status);
        }
        builder.push(" ORDER BY reject_key LIMIT ");
        builder.push_bind(fetch_limit);
        let db_rows = builder.build().fetch_all(sqlite.pool()).await?;
        for row in db_rows {
            let item = serde_json::from_str::<Value>(&row.get::<String, _>(1))?;
            rows.push((row.get::<String, _>(0), item));
        }
    } else if let Some(postgres) = &state.postgres {
        let mut builder = QueryBuilder::<Postgres>::new(format!(
            "SELECT reject_key, item_json::text FROM {DISCOVERY_REJECTED_TABLE}"
        ));
        let mut separated = false;
        if let Some(after_key) = after_key {
            builder.push(" WHERE reject_key > ");
            builder.push_bind(after_key);
            separated = true;
        }
        if let Some(status) = status {
            builder.push(if separated { " AND " } else { " WHERE " });
            builder.push("COALESCE(item_json->>'status', ");
            builder.push_bind(REJECT_STATUS_LATE);
            builder.push(") = ");
            builder.push_bind(status);
        }
        builder.push(" ORDER BY reject_key LIMIT ");
        builder.push_bind(fetch_limit);
        let db_rows = builder.build().fetch_all(postgres.pool()).await?;
        for row in db_rows {
            let item = serde_json::from_str::<Value>(&row.get::<String, _>(1))?;
            rows.push((row.get::<String, _>(0), item));
        }
    } else {
        rows = state
            .index
            .read::<Vec<Value>>("rejected-packages.json")
            .unwrap_or_default()
            .into_iter()
            .map(|item| (rejected_package_key(&item), item))
            .filter(|(key, item)| {
                after_key
                    .map(|cursor| key.as_str() > cursor)
                    .unwrap_or(true)
                    && status_matches_rejected_item(item, status)
            })
            .collect();
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows.truncate(fetch_limit as usize);
    }
    key_page_from_rows(rows, limit)
}

pub(super) fn key_page_from_rows<T>(mut rows: Vec<(String, T)>, limit: u32) -> Result<KeyPage<T>> {
    let page_limit = limit.max(1) as usize;
    let has_more = rows.len() > page_limit;
    if has_more {
        rows.truncate(page_limit);
    }
    let next_key = rows.last().map(|(key, _)| key.clone());
    Ok(KeyPage {
        items: rows.into_iter().map(|(_, item)| item).collect(),
        next_key,
        has_more,
    })
}

pub(super) fn status_matches_rejected_item(item: &Value, status: Option<&str>) -> bool {
    status
        .map(|status| rejected_package_status(item) == status)
        .unwrap_or(true)
}

pub(super) async fn rejected_package_retry_summary_from_store(state: &AppState) -> Result<Value> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            r#"
            SELECT COALESCE(json_extract(item_json, '$.status'), ?), COUNT(*)
            FROM {DISCOVERY_REJECTED_TABLE}
            WHERE json_extract(item_json, '$.reason') = ?
            GROUP BY COALESCE(json_extract(item_json, '$.status'), ?)
            "#
        ))
        .bind(REJECT_STATUS_LATE)
        .bind(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        .bind(REJECT_STATUS_LATE)
        .fetch_all(sqlite.pool())
        .await?;
        let late_count = rows
            .iter()
            .find(|row| row.get::<Option<String>, _>(0).as_deref() == Some(REJECT_STATUS_LATE))
            .map(|row| row.get::<i64, _>(1) as usize)
            .unwrap_or_default();
        let dead_count = rows
            .iter()
            .find(|row| row.get::<Option<String>, _>(0).as_deref() == Some(REJECT_STATUS_DEAD))
            .map(|row| row.get::<i64, _>(1) as usize)
            .unwrap_or_default();
        return Ok(rejected_package_retry_summary_from_counts(
            late_count, dead_count,
        ));
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            r#"
            SELECT COALESCE(item_json->>'status', $1), COUNT(*)
            FROM {DISCOVERY_REJECTED_TABLE}
            WHERE item_json->>'reason' = $2
            GROUP BY COALESCE(item_json->>'status', $1)
            "#
        ))
        .bind(REJECT_STATUS_LATE)
        .bind(REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE)
        .fetch_all(postgres.pool())
        .await?;
        let late_count = rows
            .iter()
            .find(|row| row.get::<Option<String>, _>(0).as_deref() == Some(REJECT_STATUS_LATE))
            .map(|row| row.get::<i64, _>(1) as usize)
            .unwrap_or_default();
        let dead_count = rows
            .iter()
            .find(|row| row.get::<Option<String>, _>(0).as_deref() == Some(REJECT_STATUS_DEAD))
            .map(|row| row.get::<i64, _>(1) as usize)
            .unwrap_or_default();
        return Ok(rejected_package_retry_summary_from_counts(
            late_count, dead_count,
        ));
    }
    Ok(rejected_package_retry_summary(
        &state
            .index
            .read::<Vec<Value>>("rejected-packages.json")
            .unwrap_or_default(),
    ))
}
