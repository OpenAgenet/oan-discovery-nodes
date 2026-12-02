// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        node_type: "discovery".to_owned(),
        did: Some(state.did),
    })
}

pub(super) async fn ready(State(state): State<AppState>) -> Response {
    let mode = state
        .config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()
        .unwrap_or(AdmissionMode::Required);
    let ready = state.infrastructure_admission.ready(mode);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if ready { "ready" } else { "not_ready" },
            "admissionMode": state.config.security.infrastructure_admission.mode,
            "rootAdmissionReady": ready,
        })),
    )
        .into_response()
}

pub(super) async fn discovery_did_document(
    State(state): State<AppState>,
) -> ApiResult<DidDocument> {
    state
        .data
        .read("did-document.json")
        .map(Json)
        .map_err(|err| ApiError::internal(err.into()))
}

pub(super) async fn discovery_debug_export_loop(state: AppState) {
    loop {
        if let Err(err) = export_discovery_debug_snapshot(&state).await {
            eprintln!("discovery debug export failed: {err}");
        }
        sleep(TokioDuration::from_millis(
            state.config.debug.export_interval_ms.max(100),
        ))
        .await;
    }
}

pub(super) async fn api_status(State(state): State<AppState>) -> ApiResult<Value> {
    let indexed_resource_count = count_indexed_resource_packages(&state)
        .await
        .map_err(ApiError::internal)?;
    let last_sync = read_latest_sync_history_item(&state)
        .await
        .map_err(ApiError::internal)?;
    let bulletin = fetch_bulletin(&state).await.ok();
    let semantic_indexing = semantic_indexing_status_json(&state).await;
    Ok(Json(json!({
        "discoveryDid": state.did,
        "rootEndpoint": state.config.upstream.root_endpoint,
        "cdnEndpoint": state.config.upstream.cdn_endpoint,
        "indexedResourceCount": indexed_resource_count,
        "lastSync": last_sync,
        "rootAuthorizationStatus": bulletin.as_ref().map(|b| discovery_authorization_status(b, &state.did)).unwrap_or_else(|| "unknown".to_owned()),
        "semanticSearch": semantic_status_json(&state, false, None),
        "semanticIndexing": semantic_indexing
    })))
}

pub(super) async fn api_root_authorization(State(state): State<AppState>) -> ApiResult<Value> {
    let bulletin = fetch_bulletin(&state).await;
    match bulletin {
        Ok(bulletin) => Ok(Json(json!({
            "discoveryDid": state.did,
            "rootReachable": true,
            "status": discovery_authorization_status(&bulletin, &state.did),
            "authorizedDomains": discovery_authorized_domains(&bulletin, &state.did)
        }))),
        Err(err) => Ok(Json(json!({
            "discoveryDid": state.did,
            "rootReachable": false,
            "status": "unknown",
            "error": err.to_string()
        }))),
    }
}

pub(super) async fn api_authorized_domains(State(state): State<AppState>) -> ApiResult<Value> {
    let bulletin = fetch_bulletin(&state).await.map_err(ApiError::internal)?;
    let domains = discovery_authorized_domains(&bulletin, &state.did);
    Ok(Json(json!({
        "discoveryDid": state.did,
        "authorizedDomains": domains
    })))
}

pub(super) async fn api_sync_history(
    State(state): State<AppState>,
    Query(query): Query<DiscoveryPageQuery>,
) -> ApiResult<Value> {
    let limit = validated_discovery_page_limit(query.limit)?;
    let page = read_sync_history_page(&state, query.after_key.as_deref(), limit)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({
        "items": page.items,
        "count": page.items.len(),
        "afterKey": query.after_key,
        "nextKey": page.next_key,
        "hasMore": page.has_more
    })))
}

pub(super) async fn api_index_stats(State(state): State<AppState>) -> ApiResult<Value> {
    discovery_index_stats_body(&state)
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn discovery_index_stats_body(state: &AppState) -> Result<Value> {
    // Hold the async lock through collection: simultaneous readers/reporters
    // must not each launch the same expensive database aggregations.
    let mut cache = state.index_stats_cache.lock().await;
    if let Some(cached) = cache.as_ref() {
        if cached.captured_at.elapsed()
            <= StdDuration::from_millis(DISCOVERY_INDEX_STATS_CACHE_TTL_MS)
        {
            return Ok(cached.body.clone());
        }
    }
    let generated_at = Utc::now();
    let sync_cursor = read_sync_cursor(state).await?;
    let mut body = if let Some(postgres) = &state.postgres {
        let total_row = sqlx::query(&format!("SELECT COUNT(*) FROM {DISCOVERY_PACKAGE_TABLE}"))
            .fetch_one(postgres.pool())
            .await?;
        let type_rows = sqlx::query(&format!(
            "SELECT resource_type, COUNT(*) FROM {DISCOVERY_PACKAGE_TABLE} GROUP BY resource_type"
        ))
        .fetch_all(postgres.pool())
        .await?;
        let tag_rows = sqlx::query(&format!(
            "SELECT tag, COUNT(*) FROM {DISCOVERY_PACKAGE_TABLE}, unnest(capability_tags) AS tag GROUP BY tag"
        ))
        .fetch_all(postgres.pool())
        .await?;
        let mut resource_type_counts = serde_json::Map::new();
        for row in type_rows {
            resource_type_counts.insert(row.get::<String, _>(0), json!(row.get::<i64, _>(1)));
        }
        let mut tag_counts = serde_json::Map::new();
        for row in tag_rows {
            tag_counts.insert(row.get::<String, _>(0), json!(row.get::<i64, _>(1)));
        }
        json!({
            "indexedResourceCount": total_row.get::<i64, _>(0),
            "resourceTypeCounts": resource_type_counts,
            "capabilityTagCounts": tag_counts,
            "backend": "postgres",
            "indexedStats": true,
            "syncCursor": sync_cursor
        })
    } else {
        let packages = read_indexed_resource_packages(state).await?;
        let mut tag_counts = serde_json::Map::new();
        let mut resource_type_counts = serde_json::Map::new();
        for package in &packages {
            let resource_type = package.resource_type.as_str();
            let next_type = resource_type_counts
                .get(resource_type)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                + 1;
            resource_type_counts.insert(resource_type.to_owned(), json!(next_type));
            for tag in &package.metadata.capability_tags {
                let next = tag_counts.get(tag).and_then(Value::as_u64).unwrap_or(0) + 1;
                tag_counts.insert(tag.clone(), json!(next));
            }
        }
        json!({
            "indexedResourceCount": packages.len(),
            "resourceTypeCounts": resource_type_counts,
            "capabilityTagCounts": tag_counts,
            "backend": if state.sqlite.is_some() { "sqlite" } else { "json" },
            "indexedStats": state.sqlite.is_some(),
            "syncCursor": sync_cursor
        })
    };
    if let Value::Object(map) = &mut body {
        map.insert("generatedAt".to_owned(), json!(generated_at.to_rfc3339()));
        map.insert("windowTimezone".to_owned(), json!("UTC"));
        map.insert(
            "semanticSearch".to_owned(),
            semantic_status_json(state, false, None),
        );
        map.insert(
            "semanticIndexedCount".to_owned(),
            match count_semantic_indexed_resources(state).await {
                Ok(Some(count)) => json!(count),
                Ok(None) => Value::Null,
                Err(err) => json!({ "error": err.to_string() }),
            },
        );
        map.insert(
            "semanticIndexing".to_owned(),
            semantic_indexing_status_json(state).await,
        );
    }
    *cache = Some(CachedIndexStats {
        captured_at: Instant::now(),
        body: body.clone(),
    });
    Ok(body)
}

pub(super) async fn discovery_stats_report_loop(state: AppState) {
    loop {
        if let Err(err) = report_discovery_stats_once(&state).await {
            eprintln!("discovery stats report failed: {err}");
        }
        sleep(TokioDuration::from_secs(
            state.config.stats_report.interval_seconds,
        ))
        .await;
    }
}

pub(super) async fn report_discovery_stats_once(state: &AppState) -> Result<()> {
    let config = &state.config.stats_report;
    let query_stats = discovery_query_stats_body(state).await?;
    let index_stats = discovery_index_stats_body(state).await?;
    let endpoint = config
        .endpoint
        .as_deref()
        .ok_or_else(|| anyhow!("stats_report.endpoint is required"))?;
    let token = config
        .token
        .as_deref()
        .ok_or_else(|| anyhow!("stats_report.token is required"))?;
    let type_counts = &index_stats["resourceTypeCounts"];
    let indexed_resource_count = json_number_or_null(&index_stats["indexedResourceCount"]);
    let payload = json!({
        "nodeId": config
            .node_id
            .as_deref()
            .ok_or_else(|| anyhow!("stats_report.node_id is required"))?,
        "role": "discovery",
        "status": "online",
        "generatedAt": index_stats["generatedAt"],
        "resourceTotals": {
            "visibleResources": indexed_resource_count.clone(),
            "indexedResources": indexed_resource_count
        },
        "resourcesByType": {
            "agentService": json_number_or_zero(&type_counts["agent_service"]),
            "skill": json_number_or_zero(&type_counts["skill"]),
            "mcpServer": json_number_or_zero(&type_counts["mcp_server"]),
            "toolApi": json_number_or_zero(&type_counts["tool_api"])
        },
        "discoveryCallWindows": {
            "today": json_number_or_zero(&query_stats["todayQueryCount"]),
            "thisWeek": json_number_or_zero(&query_stats["weekQueryCount"]),
            "thisMonth": json_number_or_zero(&query_stats["monthQueryCount"])
        },
        "indexState": {
            "lastIndexedAt": index_stats["generatedAt"],
            "semanticEnabled": index_stats["semanticSearch"]["enabled"],
            "semanticIndexedResources": json_number_or_null(&index_stats["semanticIndexedCount"])
        }
    });
    let response = state
        .client
        .post(endpoint)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(anyhow!("homepage returned {status}: {body}"));
    }
    Ok(())
}

pub(super) fn json_number_or_zero(value: &Value) -> Value {
    json!(nonnegative_json_number(value).unwrap_or(0))
}

pub(super) fn json_number_or_null(value: &Value) -> Value {
    nonnegative_json_number(value).map_or(Value::Null, |number| json!(number))
}

pub(super) fn nonnegative_json_number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_i64()
            .and_then(|number| (number >= 0).then_some(number as u64))
    })
}

pub(super) async fn read_latest_sync_history_item(state: &AppState) -> Result<Option<Value>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(
            "SELECT value_json FROM json_records WHERE namespace = ? ORDER BY updated_at DESC, record_key DESC LIMIT 1",
        )
        .bind("discovery.sync_history")
        .fetch_optional(sqlite.pool())
        .await?;
        return row
            .map(|row| {
                serde_json::from_str::<Value>(&row.get::<String, _>(0)).map_err(anyhow::Error::from)
            })
            .transpose();
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(
            "SELECT value_json::text FROM json_records WHERE namespace = $1 ORDER BY updated_at DESC, record_key DESC LIMIT 1",
        )
        .bind("discovery.sync_history")
        .fetch_optional(postgres.pool())
        .await?;
        return row
            .map(|row| {
                serde_json::from_str::<Value>(&row.get::<String, _>(0)).map_err(anyhow::Error::from)
            })
            .transpose();
    }
    Ok(state
        .index
        .read::<Vec<Value>>("sync-history.json")
        .unwrap_or_default()
        .into_iter()
        .last())
}

pub(super) async fn export_discovery_debug_snapshot(state: &AppState) -> Result<()> {
    if state.sqlite.is_none() && state.postgres.is_none() {
        return Ok(());
    }
    fs::create_dir_all(state.index.root())?;

    let resource_path = state.index.resolve("resource-capabilities.json");
    let resource_tmp_path = state.index.resolve("resource-capabilities.json.tmp");
    let mut resource_writer = BufWriter::new(fs::File::create(&resource_tmp_path)?);
    resource_writer.write_all(b"[\n")?;
    let mut first = true;
    let mut cursor = 0_i64;
    loop {
        let page =
            read_indexed_resource_page(state, cursor, None, DISCOVERY_DEFAULT_PAGE_SIZE).await?;
        if page.items.is_empty() {
            break;
        }
        for (_, package) in page.items {
            if !first {
                resource_writer.write_all(b",\n")?;
            }
            serde_json::to_writer_pretty(&mut resource_writer, &package)?;
            first = false;
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
    }
    resource_writer.write_all(b"\n]\n")?;
    resource_writer.flush()?;
    fs::rename(&resource_tmp_path, &resource_path)?;

    let rejected_path = state.index.resolve("rejected-packages.json");
    let rejected_tmp_path = state.index.resolve("rejected-packages.json.tmp");
    let mut rejected_writer = BufWriter::new(fs::File::create(&rejected_tmp_path)?);
    rejected_writer.write_all(b"[\n")?;
    let mut first = true;
    let mut key = None::<String>;
    loop {
        let page =
            read_rejected_packages_page(state, key.as_deref(), DISCOVERY_DEFAULT_PAGE_SIZE, None)
                .await?;
        if page.items.is_empty() {
            break;
        }
        for item in page.items {
            if !first {
                rejected_writer.write_all(b",\n")?;
            }
            serde_json::to_writer_pretty(&mut rejected_writer, &item)?;
            first = false;
        }
        if !page.has_more {
            break;
        }
        key = page.next_key;
    }
    rejected_writer.write_all(b"\n]\n")?;
    rejected_writer.flush()?;
    fs::rename(&rejected_tmp_path, &rejected_path)?;

    let history_path = state.index.resolve("sync-history.json");
    let history_tmp_path = state.index.resolve("sync-history.json.tmp");
    let mut history_writer = BufWriter::new(fs::File::create(&history_tmp_path)?);
    history_writer.write_all(b"[\n")?;
    let mut first = true;
    let mut key = None::<String>;
    loop {
        let page =
            read_sync_history_page(state, key.as_deref(), DISCOVERY_DEFAULT_PAGE_SIZE).await?;
        if page.items.is_empty() {
            break;
        }
        for item in page.items {
            if !first {
                history_writer.write_all(b",\n")?;
            }
            serde_json::to_writer_pretty(&mut history_writer, &item)?;
            first = false;
        }
        if !page.has_more {
            break;
        }
        key = page.next_key;
    }
    history_writer.write_all(b"\n]\n")?;
    history_writer.flush()?;
    fs::rename(&history_tmp_path, &history_path)?;
    Ok(())
}
