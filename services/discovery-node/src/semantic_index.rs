// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn upsert_semantic_index_batch(
    state: &AppState,
    projected: &[DiscoveryProjectedPackage<'_>],
    stage: SemanticRebuildStage,
) -> Result<()> {
    let engine = DiscoverySearchEngine::from_config(&state.config.semantic_search)?;
    engine.upsert_batch(state, projected, stage).await
}

pub(super) async fn upsert_semantic_index_batch_with_retries(
    state: &AppState,
    projected: &[DiscoveryProjectedPackage<'_>],
    stage: SemanticRebuildStage,
) -> Result<()> {
    if projected.is_empty() {
        return Ok(());
    }
    match upsert_semantic_index_batch(state, projected, stage).await {
        Ok(()) => {
            for item in projected {
                clear_semantic_rebuild_skip_record(state, stage, &item.package.resource_did)
                    .await?;
            }
            Ok(())
        }
        Err(err) => {
            eprintln!("semantic index batch upsert failed: {err}; retrying individually");
            let mut failed = 0usize;
            for item in projected {
                match upsert_semantic_index_batch(state, std::slice::from_ref(item), stage).await {
                    Ok(()) => {
                        clear_semantic_rebuild_skip_record(
                            state,
                            stage,
                            &item.package.resource_did,
                        )
                        .await?;
                    }
                    Err(item_err) => {
                        failed += 1;
                        store_semantic_rebuild_skip(
                            state,
                            stage,
                            item.cursor,
                            item.package.resource_did.clone(),
                            item_err.to_string(),
                        )
                        .await?;
                    }
                }
            }
            if failed > 0 {
                eprintln!("semantic index single-item retries recorded {failed} skipped packages");
            }
            Ok(())
        }
    }
}

pub(super) async fn semantic_index_compensation_loop(state: AppState) {
    loop {
        match compensate_semantic_indexes(&state).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(err) => eprintln!("semantic index compensation failed: {err}"),
        }
        tokio::select! {
            _ = state.semantic_index_notify.notified() => {}
            _ = sleep(TokioDuration::from_secs(300)) => {}
        }
    }
}

pub(super) fn wake_semantic_index_worker(state: &AppState) {
    if state.postgres.is_some() && semantic_search_available(state) {
        state.semantic_index_notify.notify_one();
    }
}

pub(super) async fn compensate_semantic_indexes(state: &AppState) -> Result<bool> {
    if state.postgres.is_none() || !semantic_search_available(state) {
        return Ok(false);
    }
    if state
        .semantic_index_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(false);
    }
    let result = compensate_semantic_indexes_once(state).await;
    state.semantic_index_running.store(false, Ordering::SeqCst);
    result.map(|outcome| {
        outcome.processed >= DISCOVERY_SEMANTIC_REBUILD_PAGE_SIZE as usize && outcome.failed == 0
    })
}

pub(super) async fn compensate_semantic_indexes_once(
    state: &AppState,
) -> Result<SemanticCompensationOutcome> {
    backfill_skipped_semantic_indexes(state, SemanticRebuildStage::Both).await?;
    let pending = read_semantic_index_pending_packages(state, 100).await?;
    if pending.is_empty() {
        return Ok(SemanticCompensationOutcome::default());
    }
    let processed = pending.len();
    let projected = pending
        .iter()
        .map(|(cursor, package)| DiscoveryProjectedPackage {
            cursor: *cursor,
            package,
            package_json: serde_json::to_value(package).unwrap_or_else(|_| json!({})),
            projection: discovery_package_projection(package),
        })
        .collect::<Vec<_>>();
    upsert_semantic_index_batch_with_retries(state, &projected, SemanticRebuildStage::Both).await?;
    let failed = load_semantic_rebuild_skip_records(state, Some(SemanticRebuildStage::Both))
        .await?
        .len();
    Ok(SemanticCompensationOutcome { processed, failed })
}

pub(super) async fn upsert_pgvector_semantic_index_batch(
    state: &AppState,
    projected: &[DiscoveryProjectedPackage<'_>],
    stage: SemanticRebuildStage,
) -> Result<()> {
    let Some(postgres) = &state.postgres else {
        return Ok(());
    };
    if !semantic_search_available(state) || projected.is_empty() {
        return Ok(());
    }

    let updated_at = Utc::now();
    let docs = projected
        .iter()
        .map(|item| search_document_from_package(item.cursor, item.package, &item.projection))
        .collect::<Vec<_>>();

    if stage.includes_context() {
        let existing_hashes = read_semantic_source_hashes(state, &docs).await?;
        for chunk in docs.chunks(100) {
            let changed = chunk
                .iter()
                .filter(|doc| {
                    existing_hashes
                        .get(&doc.resource_did)
                        .map(|hash| hash != &doc.semantic_source_hash)
                        .unwrap_or(true)
                })
                .collect::<Vec<_>>();
            if changed.is_empty() {
                continue;
            }
            let texts = changed
                .iter()
                .map(|doc| semantic_document_text(doc))
                .collect::<Vec<_>>();
            let embeddings =
                embed_semantic_texts(&state.config.semantic_search, &state.client, &texts).await?;
            let embedded = changed.into_iter().zip(embeddings).collect::<Vec<_>>();

            let mut builder = QueryBuilder::<Postgres>::new(format!(
                r#"
            INSERT INTO {DISCOVERY_SEMANTIC_INDEX_TABLE}(
                resource_did, cursor, package_version, did_document_hash, metadata_hash,
                package_hash, resource_type, lifecycle_state, capability_tags, protocols,
                service_endpoints, name, description, examples, use_cases, search_text,
                tag_text,
                semantic_source_hash, embedding, embedding_model, embedding_version, updated_at
            )
            "#
            ));
            builder.push_values(embedded, |mut row, (doc, embedding)| {
                row.push_bind(&doc.resource_did)
                    .push_bind(doc.cursor)
                    .push_bind(&doc.package_version)
                    .push_bind(&doc.did_document_hash)
                    .push_bind(&doc.metadata_hash)
                    .push_bind(&doc.package_hash)
                    .push_bind(&doc.resource_type)
                    .push_bind(&doc.lifecycle_state)
                    .push_bind(&doc.capability_tags)
                    .push_bind(&doc.protocols)
                    .push_bind(&doc.service_endpoints)
                    .push_bind(&doc.name)
                    .push_bind(&doc.description)
                    .push_bind(serde_json::to_value(&doc.examples).unwrap_or_else(|_| json!([])))
                    .push_bind(serde_json::to_value(&doc.use_cases).unwrap_or_else(|_| json!([])))
                    .push_bind(&doc.tag_text)
                    .push_bind(&doc.search_text)
                    .push_bind(&doc.semantic_source_hash)
                    .push(format!("{}::vector", pgvector_literal(&embedding)))
                    .push_bind(&state.semantic.embedding_model)
                    .push_bind(&state.semantic.embedding_version)
                    .push_bind(updated_at);
            });
            builder.push(
                r#"
            ON CONFLICT(resource_did)
            DO UPDATE SET
                cursor = excluded.cursor,
                package_version = excluded.package_version,
                did_document_hash = excluded.did_document_hash,
                metadata_hash = excluded.metadata_hash,
                package_hash = excluded.package_hash,
                resource_type = excluded.resource_type,
                lifecycle_state = excluded.lifecycle_state,
                capability_tags = excluded.capability_tags,
                protocols = excluded.protocols,
                service_endpoints = excluded.service_endpoints,
                name = excluded.name,
                description = excluded.description,
                examples = excluded.examples,
                use_cases = excluded.use_cases,
                tag_text = excluded.tag_text,
                search_text = excluded.search_text,
                semantic_source_hash = excluded.semantic_source_hash,
                embedding = excluded.embedding,
                embedding_model = excluded.embedding_model,
                embedding_version = excluded.embedding_version,
                updated_at = excluded.updated_at
            "#,
            );
            builder.build().execute(postgres.pool()).await?;
        }
    }
    if stage.includes_intent() {
        upsert_pgvector_intent_index_batch(state, &docs).await?;
    }
    Ok(())
}

pub(super) async fn upsert_pgvector_intent_index_batch(
    state: &AppState,
    docs: &[SearchDocument],
) -> Result<()> {
    let Some(postgres) = &state.postgres else {
        return Ok(());
    };
    if docs.is_empty() {
        return Ok(());
    }
    let updated_at = Utc::now();
    for chunk in docs.chunks(50) {
        let mut intents = Vec::new();
        for doc in chunk {
            for intent in semantic_intent_documents(doc) {
                intents.push(intent);
            }
        }
        if intents.is_empty() {
            continue;
        }
        let texts = intents
            .iter()
            .map(|intent| intent.intent_text.clone())
            .collect::<Vec<_>>();
        let embeddings =
            embed_semantic_texts(&state.config.semantic_search, &state.client, &texts).await?;
        let embedded = intents.into_iter().zip(embeddings).collect::<Vec<_>>();
        let resource_dids = chunk
            .iter()
            .map(|doc| doc.resource_did.clone())
            .collect::<Vec<_>>();

        let mut transaction = postgres.pool().begin().await?;
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_INTENT_INDEX_TABLE} WHERE resource_did = ANY($1) AND embedding_model = $2 AND embedding_version = $3"
        ))
        .bind(&resource_dids)
        .bind(&state.semantic.embedding_model)
        .bind(&state.semantic.embedding_version)
        .execute(&mut *transaction)
        .await?;

        let mut builder = QueryBuilder::<Postgres>::new(format!(
            r#"
            INSERT INTO {DISCOVERY_INTENT_INDEX_TABLE}(
                resource_did, intent_id, intent_kind, intent_text, resource_type,
                lifecycle_state, semantic_source_hash, embedding, embedding_model,
                embedding_version, updated_at
            )
            "#
        ));
        builder.push_values(embedded, |mut row, (intent, embedding)| {
            row.push_bind(intent.resource_did)
                .push_bind(intent.intent_id)
                .push_bind(intent.intent_kind)
                .push_bind(intent.intent_text)
                .push_bind(intent.resource_type)
                .push_bind(intent.lifecycle_state)
                .push_bind(intent.semantic_source_hash)
                .push(format!("{}::vector", pgvector_literal(&embedding)))
                .push_bind(&state.semantic.embedding_model)
                .push_bind(&state.semantic.embedding_version)
                .push_bind(updated_at);
        });
        builder.push(
            r#"
            ON CONFLICT(resource_did, intent_id, embedding_model, embedding_version)
            DO UPDATE SET
                intent_kind = excluded.intent_kind,
                intent_text = excluded.intent_text,
                resource_type = excluded.resource_type,
                lifecycle_state = excluded.lifecycle_state,
                semantic_source_hash = excluded.semantic_source_hash,
                embedding = excluded.embedding,
                updated_at = excluded.updated_at
            "#,
        );
        builder.build().execute(&mut *transaction).await?;
        transaction.commit().await?;
    }
    Ok(())
}

pub(super) async fn read_semantic_source_hashes(
    state: &AppState,
    docs: &[SearchDocument],
) -> Result<BTreeMap<String, String>> {
    let Some(postgres) = &state.postgres else {
        return Ok(BTreeMap::new());
    };
    if docs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let dids = docs
        .iter()
        .map(|doc| doc.resource_did.clone())
        .collect::<Vec<_>>();
    let rows = sqlx::query(&format!(
        "SELECT resource_did, semantic_source_hash FROM {DISCOVERY_SEMANTIC_INDEX_TABLE} WHERE resource_did = ANY($1) AND embedding_model = $2 AND embedding_version = $3"
    ))
    .bind(&dids)
    .bind(&state.semantic.embedding_model)
    .bind(&state.semantic.embedding_version)
    .fetch_all(postgres.pool())
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get::<String, _>(0), row.get::<String, _>(1)))
        .collect())
}

pub(super) async fn count_semantic_indexed_resources(state: &AppState) -> Result<Option<i64>> {
    let Some(postgres) = &state.postgres else {
        return Ok(None);
    };
    if !state.semantic.enabled {
        return Ok(None);
    }
    let row = sqlx::query(&format!(
        "SELECT COUNT(*) FROM {DISCOVERY_SEMANTIC_INDEX_TABLE} WHERE embedding_model = $1 AND embedding_version = $2"
    ))
    .bind(&state.semantic.embedding_model)
    .bind(&state.semantic.embedding_version)
    .fetch_one(postgres.pool())
    .await?;
    Ok(Some(row.get::<i64, _>(0)))
}

pub(super) async fn count_intent_indexed_rows(state: &AppState) -> Result<Option<i64>> {
    let Some(postgres) = &state.postgres else {
        return Ok(None);
    };
    if !state.semantic.enabled {
        return Ok(None);
    }
    let row = sqlx::query(&format!(
        "SELECT COUNT(*) FROM {DISCOVERY_INTENT_INDEX_TABLE} WHERE embedding_model = $1 AND embedding_version = $2"
    ))
    .bind(&state.semantic.embedding_model)
    .bind(&state.semantic.embedding_version)
    .fetch_one(postgres.pool())
    .await?;
    Ok(Some(row.get::<i64, _>(0)))
}

pub(super) async fn count_semantic_pending_resources(state: &AppState) -> Result<Option<i64>> {
    let Some(postgres) = &state.postgres else {
        return Ok(None);
    };
    if !state.semantic.enabled {
        return Ok(None);
    }
    let missing_row = sqlx::query(&format!(
        r#"
        SELECT COUNT(*)
        FROM {DISCOVERY_PACKAGE_TABLE} p
        LEFT JOIN {DISCOVERY_SEMANTIC_INDEX_TABLE} s
          ON p.resource_did = s.resource_did
         AND s.embedding_model = $1
         AND s.embedding_version = $2
        WHERE p.lifecycle_state = 'active'
          AND p.resource_type = ANY($3)
          AND s.resource_did IS NULL
        "#
    ))
    .bind(&state.semantic.embedding_model)
    .bind(&state.semantic.embedding_version)
    .bind(default_discoverable_resource_type_names())
    .fetch_one(postgres.pool())
    .await?;
    let mut pending = missing_row.get::<i64, _>(0);

    let rows = sqlx::query(&format!(
        r#"
        SELECT p.package_json::text, s.semantic_source_hash
        FROM {DISCOVERY_PACKAGE_TABLE} p
        JOIN {DISCOVERY_SEMANTIC_INDEX_TABLE} s
          ON p.resource_did = s.resource_did
         AND s.embedding_model = $1
         AND s.embedding_version = $2
        WHERE p.lifecycle_state = 'active'
          AND p.resource_type = ANY($3)
          AND p.updated_at > s.updated_at
        "#
    ))
    .bind(&state.semantic.embedding_model)
    .bind(&state.semantic.embedding_version)
    .bind(default_discoverable_resource_type_names())
    .fetch_all(postgres.pool())
    .await?;
    for row in rows {
        let package = serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0))?;
        let projection = discovery_package_projection(&package);
        let doc = search_document_from_package(0, &package, &projection);
        let indexed_hash = row.get::<Option<String>, _>(1);
        if indexed_hash.as_deref() != Some(doc.semantic_source_hash.as_str()) {
            pending += 1;
        }
    }
    Ok(Some(pending))
}

pub(super) async fn count_semantic_failed_resources(state: &AppState) -> Result<Option<i64>> {
    if !state.semantic.enabled {
        return Ok(None);
    }
    Ok(Some(
        load_semantic_rebuild_skip_records(state, Some(SemanticRebuildStage::Both))
            .await?
            .len() as i64,
    ))
}

pub(super) async fn semantic_indexing_status_json(state: &AppState) -> Value {
    let pending_count = count_semantic_pending_resources(state).await;
    let failed_count = count_semantic_failed_resources(state).await;
    let lag_may_exist = pending_count
        .as_ref()
        .ok()
        .and_then(|count| *count)
        .unwrap_or_default()
        > 0
        || failed_count
            .as_ref()
            .ok()
            .and_then(|count| *count)
            .unwrap_or_default()
            > 0;
    json!({
        "enabled": semantic_search_available(state),
        "workerRunning": state.semantic_index_running.load(Ordering::SeqCst),
        "semanticIndexedResourceCount": match count_semantic_indexed_resources(state).await {
            Ok(Some(count)) => json!(count),
            Ok(None) => Value::Null,
            Err(err) => json!({ "error": err.to_string() }),
        },
        "semanticIntentIndexedRowCount": match count_intent_indexed_rows(state).await {
            Ok(Some(count)) => json!(count),
            Ok(None) => Value::Null,
            Err(err) => json!({ "error": err.to_string() }),
        },
        "semanticPendingCount": match pending_count {
            Ok(Some(count)) => json!(count),
            Ok(None) => Value::Null,
            Err(err) => json!({ "error": err.to_string() }),
        },
        "semanticFailedCount": match failed_count {
            Ok(Some(count)) => json!(count),
            Ok(None) => Value::Null,
            Err(err) => json!({ "error": err.to_string() }),
        },
        "semanticLagMayExist": lag_may_exist,
        "embeddingRequestBatchSize": state.config.semantic_search.embedding.batch_size,
    })
}

pub(super) async fn read_semantic_index_pending_packages(
    state: &AppState,
    limit: i64,
) -> Result<Vec<(i64, ResourcePackage)>> {
    let Some(postgres) = &state.postgres else {
        return Ok(vec![]);
    };
    if !state.semantic.enabled {
        return Ok(vec![]);
    }
    let limit = limit.max(1) as usize;
    let mut pending = Vec::new();
    let mut after_cursor = 0_i64;
    loop {
        let rows = sqlx::query(&format!(
            r#"
            SELECT p.cursor, p.package_json::text, s.semantic_source_hash
            FROM {DISCOVERY_PACKAGE_TABLE} p
            LEFT JOIN {DISCOVERY_SEMANTIC_INDEX_TABLE} s
              ON p.resource_did = s.resource_did
             AND s.embedding_model = $1
             AND s.embedding_version = $2
            WHERE p.cursor > $3
              AND p.lifecycle_state = 'active'
              AND p.resource_type = ANY($4)
              AND (s.resource_did IS NULL OR p.updated_at > s.updated_at)
            ORDER BY p.cursor, p.resource_did
            LIMIT $5
            "#
        ))
        .bind(&state.semantic.embedding_model)
        .bind(&state.semantic.embedding_version)
        .bind(after_cursor)
        .bind(default_discoverable_resource_type_names())
        .bind(i64::from(DISCOVERY_SEMANTIC_REBUILD_PAGE_SIZE))
        .fetch_all(postgres.pool())
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let cursor = row.get::<i64, _>(0);
            after_cursor = cursor;
            let package = serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(1))?;
            let projection = discovery_package_projection(&package);
            let doc = search_document_from_package(cursor, &package, &projection);
            let indexed_hash = row.get::<Option<String>, _>(2);
            if indexed_hash.as_deref() != Some(doc.semantic_source_hash.as_str()) {
                pending.push((cursor, package));
                if pending.len() >= limit {
                    return Ok(pending);
                }
            }
        }
    }
    Ok(pending)
}
