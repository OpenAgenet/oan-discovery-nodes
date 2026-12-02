// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn api_index_resources(
    State(state): State<AppState>,
    Query(query): Query<DiscoveryPageQuery>,
) -> ApiResult<Value> {
    let limit = validated_discovery_page_limit(query.limit)?;
    let after_cursor = query.after_cursor.unwrap_or(0).max(0);
    let page = read_indexed_resource_summary_page(
        &state,
        after_cursor,
        query.after_resource_did.as_deref(),
        limit,
    )
    .await
    .map_err(|error| match error.to_string().as_str() {
        "discovery_index_package_too_large" | "discovery_index_page_too_large" => {
            ApiError::bad_request(error.to_string())
        }
        _ => ApiError::internal(error),
    })?;
    Ok(Json(json!({
        "items": page.items,
        "count": page.items.len(),
        "afterCursor": after_cursor,
        "afterResourceDid": query.after_resource_did,
        "nextCursor": page.next_cursor,
        "nextResourceDid": page.next_resource_did,
        "hasMore": page.has_more
    })))
}

pub(super) async fn api_index_resource_visibility(
    State(state): State<AppState>,
    Json(request): Json<IndexedResourceVisibilityRequest>,
) -> ApiResult<Value> {
    let visible = indexed_resource_visibility(&state, &request.resource_dids)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "resourceDids": request.resource_dids,
        "visible": visible,
        "visibleCount": visible.len()
    })))
}

pub(super) async fn api_index_resource_detail(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<Value> {
    let package = read_indexed_resource_package(&state, &did)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "resourceDid": did, "package": package })))
}


pub(super) async fn upsert_indexed_resource_packages_batch(
    state: &AppState,
    packages: &[(i64, ResourcePackage)],
) -> Result<()> {
    upsert_indexed_resource_packages_batch_with_cleanup(state, packages, true).await
}

pub(super) async fn upsert_indexed_resource_packages_batch_with_cleanup(
    state: &AppState,
    packages: &[(i64, ResourcePackage)],
    cleanup_rejected_by_did: bool,
) -> Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let packages = latest_resource_packages_by_did(packages);
    let accepted_dids = packages
        .iter()
        .map(|(_, package)| package.resource_did.clone())
        .collect::<Vec<_>>();
    let updated_at = Utc::now();
    let updated_at_text = updated_at.to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        let rows = packages
            .iter()
            .map(|(cursor, package)| {
                Ok::<_, anyhow::Error>((
                    package.resource_did.clone(),
                    *cursor,
                    package.package_version.clone(),
                    serde_json::to_string(package)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut tx = sqlite.pool().begin().await?;
        for chunk in rows.chunks(250) {
            let mut builder = QueryBuilder::<Sqlite>::new(format!(
                "INSERT INTO {DISCOVERY_PACKAGE_TABLE}(resource_did, cursor, version, package_json, updated_at) "
            ));
            builder.push_values(
                chunk,
                |mut row, (resource_did, cursor, version, package_json)| {
                    row.push_bind(resource_did)
                        .push_bind(cursor)
                        .push_bind(version)
                        .push_bind(package_json)
                        .push_bind(&updated_at_text);
                },
            );
            builder.push(
                r#"
                ON CONFLICT(resource_did)
                DO UPDATE SET
                    cursor = excluded.cursor,
                    version = excluded.version,
                    package_json = excluded.package_json,
                    updated_at = excluded.updated_at
                "#,
            );
            builder.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        if cleanup_rejected_by_did {
            delete_rejected_packages_by_did(state, &accepted_dids).await?;
        }
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        let projected = packages
            .iter()
            .map(|(cursor, package)| {
                Ok::<_, anyhow::Error>(DiscoveryProjectedPackage {
                    cursor: *cursor,
                    package,
                    package_json: serde_json::to_value(package)?,
                    projection: discovery_package_projection(package),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut tx = postgres.pool().begin().await?;
        for chunk in projected.chunks(250) {
            let mut builder = QueryBuilder::<Postgres>::new(format!(
                r#"
                INSERT INTO {DISCOVERY_PACKAGE_TABLE}(
                    resource_did, cursor, version, resource_type, lifecycle_state,
                    capability_tags, protocols, service_endpoints, tag_text, search_text,
                    package_json, updated_at
                )
                "#
            ));
            builder.push_values(chunk, |mut row, item| {
                row.push_bind(&item.package.resource_did)
                    .push_bind(item.cursor)
                    .push_bind(&item.package.package_version)
                    .push_bind(&item.projection.resource_type)
                    .push_bind(&item.projection.lifecycle_state)
                    .push_bind(&item.projection.capability_tags)
                    .push_bind(&item.projection.protocols)
                    .push_bind(&item.projection.service_endpoints)
                    .push_bind(&item.projection.tag_text)
                    .push_bind(&item.projection.search_text)
                    .push_bind(&item.package_json)
                    .push_bind(updated_at);
            });
            builder.push(
                r#"
                ON CONFLICT(resource_did)
                DO UPDATE SET
                    cursor = excluded.cursor,
                    version = excluded.version,
                    resource_type = excluded.resource_type,
                    lifecycle_state = excluded.lifecycle_state,
                    capability_tags = excluded.capability_tags,
                    protocols = excluded.protocols,
                    service_endpoints = excluded.service_endpoints,
                    tag_text = excluded.tag_text,
                    search_text = excluded.search_text,
                    package_json = excluded.package_json,
                    updated_at = excluded.updated_at
                "#,
            );
            builder.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        if cleanup_rejected_by_did {
            delete_rejected_packages_by_did(state, &accepted_dids).await?;
        }
        wake_semantic_index_worker(state);
        return Ok(());
    }
    let mut indexed = read_indexed_resource_packages(state).await?;
    for (_, package) in packages {
        indexed.retain(|candidate| candidate.resource_did != package.resource_did);
        indexed.push(package.clone());
    }
    state.index.write("resource-capabilities.json", &indexed)?;
    if cleanup_rejected_by_did {
        delete_rejected_packages_by_did(state, &accepted_dids).await?;
    }
    Ok(())
}

pub(super) async fn upsert_indexed_resource_package_without_reject_cleanup(
    state: &AppState,
    cursor: i64,
    package: ResourcePackage,
) -> Result<()> {
    upsert_indexed_resource_packages_batch_with_cleanup(state, &[(cursor, package)], false).await
}

pub(super) fn latest_resource_packages_by_did(
    packages: &[(i64, ResourcePackage)],
) -> Vec<(i64, ResourcePackage)> {
    let mut latest = BTreeMap::<String, (i64, ResourcePackage)>::new();
    for (cursor, package) in packages {
        latest
            .entry(package.resource_did.clone())
            .and_modify(|existing| {
                if *cursor >= existing.0 {
                    *existing = (*cursor, package.clone());
                }
            })
            .or_insert_with(|| (*cursor, package.clone()));
    }
    latest.into_values().collect()
}

pub(super) async fn count_visible_indexed_resource_packages(state: &AppState) -> Result<usize> {
    let mut count = 0usize;
    let mut cursor = 0_i64;
    let mut resource_did = None::<String>;
    loop {
        let page = read_visible_indexed_resource_page(
            state,
            cursor,
            resource_did.as_deref(),
            DISCOVERY_SEMANTIC_REBUILD_PAGE_SIZE,
        )
        .await?;
        count += page.items.len();
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
        resource_did = page.next_resource_did;
    }
    Ok(count)
}

pub(super) async fn read_visible_indexed_resource_page(
    state: &AppState,
    after_cursor: i64,
    after_resource_did: Option<&str>,
    limit: u32,
) -> Result<CursorPage<(i64, ResourcePackage)>> {
    let discovery_domains = local_discovery_authorized_domains(state)?;
    let mut visible = Vec::new();
    let mut cursor = after_cursor;
    let mut resource_did = after_resource_did.map(ToOwned::to_owned);
    loop {
        let page = read_indexed_resource_page(state, cursor, resource_did.as_deref(), limit.max(1))
            .await?;
        if page.items.is_empty() {
            return Ok(CursorPage {
                items: visible,
                next_cursor: cursor,
                next_resource_did: resource_did,
                has_more: false,
            });
        }
        cursor = page.next_cursor;
        resource_did = page.next_resource_did.clone();
        visible.extend(page.items.into_iter().filter(|(_, package)| {
            package.metadata.lifecycle_state == "active"
                && is_user_consumable_resource_type(&package.resource_type)
                && authorized_domains_cover(
                    &discovery_domains,
                    &package.metadata.authorized_domains,
                )
        }));
        if visible.len() >= limit.max(1) as usize {
            visible.truncate(limit.max(1) as usize);
            let next_cursor = visible.last().map(|(cursor, _)| *cursor).unwrap_or(cursor);
            let next_resource_did = visible
                .last()
                .map(|(_, package)| package.resource_did.clone());
            return Ok(CursorPage {
                items: visible,
                next_cursor,
                next_resource_did,
                has_more: true,
            });
        }
        if !page.has_more {
            return Ok(CursorPage {
                items: visible,
                next_cursor: cursor,
                next_resource_did: resource_did,
                has_more: false,
            });
        }
    }
}

pub(super) fn projected_discovery_packages<'a>(
    packages: &'a [(i64, ResourcePackage)],
) -> Vec<DiscoveryProjectedPackage<'a>> {
    packages
        .iter()
        .map(|(cursor, package)| DiscoveryProjectedPackage {
            cursor: *cursor,
            package,
            package_json: serde_json::to_value(package).unwrap_or_else(|_| json!({})),
            projection: discovery_package_projection(package),
        })
        .collect()
}

pub(super) async fn count_indexed_resource_packages(state: &AppState) -> Result<usize> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!("SELECT COUNT(*) FROM {DISCOVERY_PACKAGE_TABLE}"))
            .fetch_one(sqlite.pool())
            .await?;
        return Ok(row.get::<i64, _>(0) as usize);
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!("SELECT COUNT(*) FROM {DISCOVERY_PACKAGE_TABLE}"))
            .fetch_one(postgres.pool())
            .await?;
        return Ok(row.get::<i64, _>(0) as usize);
    }
    Ok(state
        .index
        .read::<Vec<ResourcePackage>>("resource-capabilities.json")
        .unwrap_or_default()
        .len())
}

pub(super) async fn read_indexed_resource_package(
    state: &AppState,
    did: &str,
) -> Result<Option<ResourcePackage>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT package_json FROM {DISCOVERY_PACKAGE_TABLE} WHERE resource_did = ?"
        ))
        .bind(did)
        .fetch_optional(sqlite.pool())
        .await?;
        return row
            .map(|row| {
                serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0))
                    .map_err(anyhow::Error::from)
            })
            .transpose();
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT package_json::text FROM {DISCOVERY_PACKAGE_TABLE} WHERE resource_did = $1"
        ))
        .bind(did)
        .fetch_optional(postgres.pool())
        .await?;
        return row
            .map(|row| {
                serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0))
                    .map_err(anyhow::Error::from)
            })
            .transpose();
    }
    Ok(state
        .index
        .read::<Vec<ResourcePackage>>("resource-capabilities.json")
        .unwrap_or_default()
        .into_iter()
        .find(|package| package.resource_did == did))
}

pub(super) async fn read_indexed_resource_cursor(
    state: &AppState,
    did: &str,
) -> Result<Option<i64>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT cursor FROM {DISCOVERY_PACKAGE_TABLE} WHERE resource_did = ?"
        ))
        .bind(did)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT cursor FROM {DISCOVERY_PACKAGE_TABLE} WHERE resource_did = $1"
        ))
        .bind(did)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row.map(|row| row.get::<i64, _>(0)));
    }
    Ok(read_indexed_resource_package(state, did).await?.map(|_| 0))
}

pub(super) async fn indexed_resource_visibility(
    state: &AppState,
    dids: &[String],
) -> Result<Vec<String>> {
    if dids.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(sqlite) = &state.sqlite {
        let mut visible = Vec::new();
        for chunk in dids.chunks(500) {
            let mut builder = QueryBuilder::<Sqlite>::new(format!(
                "SELECT resource_did FROM {DISCOVERY_PACKAGE_TABLE} WHERE resource_did IN ("
            ));
            let mut separated = builder.separated(", ");
            for did in chunk {
                separated.push_bind(did);
            }
            separated.push_unseparated(")");
            let rows = builder.build().fetch_all(sqlite.pool()).await?;
            visible.extend(rows.into_iter().map(|row| row.get::<String, _>(0)));
        }
        return Ok(visible);
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT resource_did FROM {DISCOVERY_PACKAGE_TABLE} WHERE resource_did = ANY($1)"
        ))
        .bind(dids)
        .fetch_all(postgres.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .map(|row| row.get::<String, _>(0))
            .collect());
    }
    let visible = state
        .index
        .read::<Vec<ResourcePackage>>("resource-capabilities.json")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|package| {
            dids.iter()
                .any(|did| did == &package.resource_did)
                .then_some(package.resource_did)
        })
        .collect();
    Ok(visible)
}

pub(super) async fn read_indexed_resource_page(
    state: &AppState,
    after_cursor: i64,
    after_resource_did: Option<&str>,
    limit: u32,
) -> Result<CursorPage<(i64, ResourcePackage)>> {
    let page_limit = i64::from(limit.max(1));
    let mut items = Vec::new();
    let mut page_bytes = 0_usize;
    let has_more;
    if let Some(sqlite) = &state.sqlite {
        if let Some(after_resource_did) = after_resource_did {
            let query = format!(
                r#"
                SELECT cursor, package_json
                FROM {DISCOVERY_PACKAGE_TABLE}
                WHERE cursor > ? OR (cursor = ? AND resource_did > ?)
                ORDER BY cursor, resource_did
                LIMIT ?
                "#
            );
            let mut rows = sqlx::query(&query)
                .bind(after_cursor)
                .bind(after_cursor)
                .bind(after_resource_did)
                .bind(page_limit)
                .fetch(sqlite.pool());
            while let Some(row) = rows.try_next().await? {
                push_indexed_resource_page_item(
                    &mut items,
                    &mut page_bytes,
                    row.get::<i64, _>(0),
                    &row.get::<String, _>(1),
                )?;
            }
            has_more = indexed_resource_page_has_more_sqlite(
                state,
                items
                    .last()
                    .map(|(cursor, package)| (*cursor, package.resource_did.as_str()))
                    .or(Some((after_cursor, after_resource_did))),
            )
            .await?;
        } else {
            let query = format!(
                r#"
                SELECT cursor, package_json
                FROM {DISCOVERY_PACKAGE_TABLE}
                WHERE cursor > ?
                ORDER BY cursor, resource_did
                LIMIT ?
                "#
            );
            let mut rows = sqlx::query(&query)
                .bind(after_cursor)
                .bind(page_limit)
                .fetch(sqlite.pool());
            while let Some(row) = rows.try_next().await? {
                push_indexed_resource_page_item(
                    &mut items,
                    &mut page_bytes,
                    row.get::<i64, _>(0),
                    &row.get::<String, _>(1),
                )?;
            }
            has_more = indexed_resource_page_has_more_sqlite(
                state,
                items
                    .last()
                    .map(|(cursor, package)| (*cursor, package.resource_did.as_str())),
            )
            .await?;
        }
    } else if let Some(postgres) = &state.postgres {
        if let Some(after_resource_did) = after_resource_did {
            let query = format!(
                r#"
                SELECT cursor, package_json::text
                FROM {DISCOVERY_PACKAGE_TABLE}
                WHERE cursor > $1 OR (cursor = $1 AND resource_did > $2)
                ORDER BY cursor, resource_did
                LIMIT $3
                "#
            );
            let mut rows = sqlx::query(&query)
                .bind(after_cursor)
                .bind(after_resource_did)
                .bind(page_limit)
                .fetch(postgres.pool());
            while let Some(row) = rows.try_next().await? {
                push_indexed_resource_page_item(
                    &mut items,
                    &mut page_bytes,
                    row.get::<i64, _>(0),
                    &row.get::<String, _>(1),
                )?;
            }
            has_more = indexed_resource_page_has_more_postgres(
                state,
                items
                    .last()
                    .map(|(cursor, package)| (*cursor, package.resource_did.as_str()))
                    .or(Some((after_cursor, after_resource_did))),
            )
            .await?;
        } else {
            let query = format!(
                r#"
                SELECT cursor, package_json::text
                FROM {DISCOVERY_PACKAGE_TABLE}
                WHERE cursor > $1
                ORDER BY cursor, resource_did
                LIMIT $2
                "#
            );
            let mut rows = sqlx::query(&query)
                .bind(after_cursor)
                .bind(page_limit)
                .fetch(postgres.pool());
            while let Some(row) = rows.try_next().await? {
                push_indexed_resource_page_item(
                    &mut items,
                    &mut page_bytes,
                    row.get::<i64, _>(0),
                    &row.get::<String, _>(1),
                )?;
            }
            has_more = indexed_resource_page_has_more_postgres(
                state,
                items
                    .last()
                    .map(|(cursor, package)| (*cursor, package.resource_did.as_str())),
            )
            .await?;
        }
    } else {
        let mut indexed = state
            .index
            .read::<Vec<ResourcePackage>>("resource-capabilities.json")
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, package)| (index as i64 + 1, package))
            .filter(|(cursor, package)| {
                *cursor > after_cursor
                    || (*cursor == after_cursor
                        && after_resource_did
                            .map(|did| package.resource_did.as_str() > did)
                            .unwrap_or(false))
            })
            .collect::<Vec<_>>();
        indexed.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then(left.1.resource_did.cmp(&right.1.resource_did))
        });
        has_more = indexed.len() > page_limit as usize;
        items = indexed.into_iter().take(page_limit as usize).collect();
        let mut bounded_items = Vec::with_capacity(items.len());
        for (cursor, package) in items {
            let package_json = serde_json::to_vec(&package)?;
            if package_json.len() > DISCOVERY_INDEX_PACKAGE_BYTES {
                return Err(anyhow!("discovery_index_package_too_large"));
            }
            page_bytes = page_bytes.saturating_add(package_json.len());
            if page_bytes > DISCOVERY_INDEX_PAGE_BYTES {
                return Err(anyhow!("discovery_index_page_too_large"));
            }
            bounded_items.push((cursor, package));
        }
        items = bounded_items;
    }
    let next_cursor = items
        .last()
        .map(|(cursor, _)| *cursor)
        .unwrap_or(after_cursor);
    let next_resource_did = items
        .last()
        .map(|(_, package)| package.resource_did.clone());
    Ok(CursorPage {
        items,
        next_cursor,
        next_resource_did,
        has_more,
    })
}

pub(super) async fn read_indexed_resource_summary_page(
    state: &AppState,
    after_cursor: i64,
    after_resource_did: Option<&str>,
    limit: u32,
) -> Result<CursorPage<Value>> {
    let page = read_indexed_resource_page(state, after_cursor, after_resource_did, limit).await?;
    Ok(CursorPage {
        next_cursor: page.next_cursor,
        next_resource_did: page.next_resource_did,
        has_more: page.has_more,
        items: page
            .items
            .into_iter()
            .map(|(cursor, package)| resource_package_summary(cursor, &package))
            .collect(),
    })
}

pub(super) async fn indexed_resource_page_has_more_sqlite(
    state: &AppState,
    position: Option<(i64, &str)>,
) -> Result<bool> {
    let Some(sqlite) = &state.sqlite else {
        return Ok(false);
    };
    let Some((cursor, resource_did)) = position else {
        return Ok(false);
    };
    Ok(sqlx::query(&format!(
        "SELECT 1 FROM {DISCOVERY_PACKAGE_TABLE}
         WHERE cursor > ? OR (cursor = ? AND resource_did > ?)
         LIMIT 1"
    ))
    .bind(cursor)
    .bind(cursor)
    .bind(resource_did)
    .fetch_optional(sqlite.pool())
    .await?
    .is_some())
}

pub(super) async fn indexed_resource_page_has_more_postgres(
    state: &AppState,
    position: Option<(i64, &str)>,
) -> Result<bool> {
    let Some(postgres) = &state.postgres else {
        return Ok(false);
    };
    let Some((cursor, resource_did)) = position else {
        return Ok(false);
    };
    Ok(sqlx::query(&format!(
        "SELECT 1 FROM {DISCOVERY_PACKAGE_TABLE}
         WHERE cursor > $1 OR (cursor = $1 AND resource_did > $2)
         LIMIT 1"
    ))
    .bind(cursor)
    .bind(resource_did)
    .fetch_optional(postgres.pool())
    .await?
    .is_some())
}

pub(super) fn push_indexed_resource_page_item(
    items: &mut Vec<(i64, ResourcePackage)>,
    page_bytes: &mut usize,
    cursor: i64,
    package_json: &str,
) -> Result<()> {
    let package_bytes = package_json.len();
    if package_bytes > DISCOVERY_INDEX_PACKAGE_BYTES {
        return Err(anyhow!("discovery_index_package_too_large"));
    }
    *page_bytes = page_bytes.saturating_add(package_bytes);
    if *page_bytes > DISCOVERY_INDEX_PAGE_BYTES {
        return Err(anyhow!("discovery_index_page_too_large"));
    }
    items.push((
        cursor,
        serde_json::from_str::<ResourcePackage>(package_json)?,
    ));
    Ok(())
}

pub(super) async fn read_visible_indexed_resource_did_page(
    state: &AppState,
    after_cursor: i64,
    after_resource_did: Option<&str>,
    limit: u32,
) -> Result<CursorPage<String>> {
    let page =
        read_visible_indexed_resource_page(state, after_cursor, after_resource_did, limit).await?;
    let next_cursor = page.next_cursor;
    let has_more = page.has_more;
    Ok(CursorPage {
        items: page
            .items
            .into_iter()
            .map(|(_, package)| package.resource_did)
            .collect(),
        has_more,
        next_cursor,
        next_resource_did: page.next_resource_did,
    })
}

pub(super) async fn read_indexed_resource_packages(
    state: &AppState,
) -> Result<Vec<ResourcePackage>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            "SELECT package_json FROM {DISCOVERY_PACKAGE_TABLE} ORDER BY updated_at, resource_did"
        ))
        .fetch_all(sqlite.pool())
        .await?;
        if !rows.is_empty() {
            let packages = rows
                .into_iter()
                .map(|row| serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0)))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            return Ok(packages);
        }
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT package_json::text FROM {DISCOVERY_PACKAGE_TABLE} ORDER BY updated_at, resource_did"
        ))
        .fetch_all(postgres.pool())
        .await?;
        if !rows.is_empty() {
            let packages = rows
                .into_iter()
                .map(|row| serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0)))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            return Ok(packages);
        }
    }
    Ok(state
        .index
        .read("resource-capabilities.json")
        .unwrap_or_default())
}

pub(super) async fn write_indexed_resource_packages(
    state: &AppState,
    packages: &[ResourcePackage],
) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!("DELETE FROM {DISCOVERY_PACKAGE_TABLE}"))
            .execute(sqlite.pool())
            .await?;
        let items = packages
            .iter()
            .enumerate()
            .map(|(cursor, package)| (cursor as i64 + 1, package.clone()))
            .collect::<Vec<_>>();
        upsert_indexed_resource_packages_batch(state, &items).await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!("DELETE FROM {DISCOVERY_PACKAGE_TABLE}"))
            .execute(postgres.pool())
            .await?;
        let items = packages
            .iter()
            .enumerate()
            .map(|(cursor, package)| (cursor as i64 + 1, package.clone()))
            .collect::<Vec<_>>();
        upsert_indexed_resource_packages_batch(state, &items).await?;
        return Ok(());
    }
    state
        .index
        .write("resource-capabilities.json", &packages.to_vec())?;
    Ok(())
}

pub(super) fn resource_package_summary(cursor: i64, package: &ResourcePackage) -> Value {
    json!({
        "cursor": cursor,
        "resourceDid": package.resource_did,
        "resourceType": package.resource_type,
        "name": package.metadata.name,
        "description": package.metadata.description,
        "capabilityTags": package.metadata.capability_tags,
        "services": package.metadata.services,
        "lifecycleState": package.metadata.lifecycle_state,
        "version": package.package_version,
        "updatedAt": package.metadata.updated_at
    })
}
