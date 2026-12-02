// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn semantic_rebuild_progress_key(stage: SemanticRebuildStage) -> String {
    format!("semantic_rebuild_progress:{}", stage.as_str())
}

pub(super) fn semantic_rebuild_skip_prefix(stage: Option<SemanticRebuildStage>) -> String {
    match stage {
        Some(stage) => format!("semantic_rebuild_skip:{}:", stage.as_str()),
        None => "semantic_rebuild_skip:".to_owned(),
    }
}

pub(super) async fn clear_semantic_indexes_for_current_model(
    state: &AppState,
    stage: SemanticRebuildStage,
) -> Result<()> {
    let Some(postgres) = &state.postgres else {
        return Ok(());
    };
    if stage.includes_intent() {
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_INTENT_INDEX_TABLE} WHERE embedding_model = $1 AND embedding_version = $2"
        ))
        .bind(&state.semantic.embedding_model)
        .bind(&state.semantic.embedding_version)
        .execute(postgres.pool())
        .await?;
    }
    if stage.includes_context() {
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_SEMANTIC_INDEX_TABLE} WHERE embedding_model = $1 AND embedding_version = $2"
        ))
        .bind(&state.semantic.embedding_model)
        .bind(&state.semantic.embedding_version)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

pub(super) async fn process_semantic_rebuild_batch(
    state: &AppState,
    stage: SemanticRebuildStage,
    page: &[(i64, ResourcePackage)],
    batch_size: usize,
) -> Result<usize> {
    let mut processed = 0usize;
    for chunk in page.chunks(batch_size.max(1)) {
        let projected = projected_discovery_packages(chunk);
        upsert_semantic_index_batch(state, &projected, stage).await?;
        processed += chunk.len();
    }
    Ok(processed)
}

pub(super) async fn process_semantic_rebuild_skip_batch(
    state: &AppState,
    stage: SemanticRebuildStage,
    page: &[(i64, ResourcePackage)],
    skipped_packages: &mut usize,
) -> Result<usize> {
    let mut processed = 0usize;
    for (cursor, package) in page {
        let single = [(*cursor, package.clone())];
        let projected = projected_discovery_packages(&single);
        match upsert_semantic_index_batch(state, &projected, stage).await {
            Ok(()) => {
                processed += 1;
            }
            Err(err) => {
                *skipped_packages += 1;
                processed += 1;
                store_semantic_rebuild_skip(
                    state,
                    stage,
                    *cursor,
                    package.resource_did.clone(),
                    err.to_string(),
                )
                .await?;
            }
        }
    }
    Ok(processed)
}

pub(super) async fn rebuild_semantic_indexes(
    state: &AppState,
    reset: bool,
    stage: SemanticRebuildStage,
) -> Result<SemanticRebuildReport> {
    if !semantic_search_available(state) {
        return Ok(SemanticRebuildReport {
            stage: stage.as_str().to_owned(),
            phase: "skipped".to_owned(),
            backend: discovery_backend_name(state),
            semantic_enabled: false,
            package_count: 0,
            context_indexed_count: 0,
            intent_indexed_count: 0,
            skipped_packages: 0,
            recovered_packages: 0,
            retries: 0,
            last_cursor: None,
            safe_to_delete_old_indexes: false,
            skipped_reason: state.semantic.fallback_reason.clone(),
        });
    }
    let progress = if reset {
        None
    } else {
        load_semantic_rebuild_progress(state, stage).await?
    };
    let mut skipped_packages = 0usize;
    let mut retries = 0usize;
    let mut processed = progress
        .as_ref()
        .map(|record| record.processed)
        .unwrap_or(0);
    let total = count_visible_indexed_resource_packages(state).await?;
    let mut cursor = progress
        .as_ref()
        .and_then(|record| record.last_cursor)
        .unwrap_or(0);
    let mut last_cursor = progress.as_ref().and_then(|record| record.last_cursor);
    let mut last_resource_did = progress
        .as_ref()
        .and_then(|record| record.last_resource_did.clone());
    let resource_batch_size = DISCOVERY_SEMANTIC_RESOURCE_BATCH_SIZE;
    if cursor > 0 {
        skipped_packages = 0;
        retries = 0;
    } else {
        clear_semantic_indexes_for_current_model(state, stage).await?;
        clear_semantic_rebuild_progress(state, stage).await?;
        clear_semantic_rebuild_skip_records(state, Some(stage)).await?;
    }
    loop {
        let page_limit = resource_batch_size
            .min(DISCOVERY_SEMANTIC_REBUILD_PAGE_SIZE as usize)
            .max(1) as u32;
        let page = read_visible_indexed_resource_page(
            state,
            cursor,
            last_resource_did.as_deref(),
            page_limit,
        )
        .await?;
        if page.items.is_empty() {
            break;
        }
        match process_semantic_rebuild_batch(state, stage, &page.items, resource_batch_size).await {
            Ok(done) => {
                processed += done;
                last_cursor = page.items.last().map(|(cursor, _)| *cursor);
                last_resource_did = page.next_resource_did.clone();
                cursor = page.next_cursor;
                store_semantic_rebuild_progress(
                    state,
                    stage,
                    "running",
                    last_cursor,
                    last_resource_did.clone(),
                    processed,
                    total,
                    skipped_packages,
                    retries,
                    resource_batch_size,
                )
                .await?;
            }
            Err(err) => {
                if is_embedding_timeout_error(&err) {
                    retries += 1;
                }
                processed += process_semantic_rebuild_skip_batch(
                    state,
                    stage,
                    &page.items,
                    &mut skipped_packages,
                )
                .await?;
                last_cursor = page.items.last().map(|(cursor, _)| *cursor);
                last_resource_did = page.next_resource_did.clone();
                cursor = page.next_cursor;
                if last_cursor.is_some() {
                    store_semantic_rebuild_progress(
                        state,
                        stage,
                        "skip",
                        last_cursor,
                        last_resource_did.clone(),
                        processed,
                        total,
                        skipped_packages,
                        retries,
                        resource_batch_size,
                    )
                    .await?;
                }
            }
        }
        if !page.has_more {
            break;
        }
    }
    let final_phase = if skipped_packages == 0 {
        "completed"
    } else {
        "completed-with-skips"
    };
    store_semantic_rebuild_progress(
        state,
        stage,
        final_phase,
        last_cursor,
        last_resource_did.clone(),
        processed,
        total,
        skipped_packages,
        retries,
        resource_batch_size,
    )
    .await?;
    Ok(SemanticRebuildReport {
        phase: final_phase.to_owned(),
        stage: stage.as_str().to_owned(),
        backend: discovery_backend_name(state),
        semantic_enabled: true,
        package_count: total,
        context_indexed_count: count_semantic_indexed_resources(state)
            .await?
            .unwrap_or_default() as usize,
        intent_indexed_count: count_intent_indexed_rows(state).await?.unwrap_or_default() as usize,
        skipped_packages,
        recovered_packages: 0,
        retries,
        last_cursor,
        safe_to_delete_old_indexes: skipped_packages == 0
            && matches!(stage, SemanticRebuildStage::Both),
        skipped_reason: None,
    })
}

pub(super) async fn backfill_skipped_semantic_indexes(
    state: &AppState,
    stage: SemanticRebuildStage,
) -> Result<SemanticRebuildReport> {
    if !semantic_search_available(state) {
        return Ok(SemanticRebuildReport {
            stage: stage.as_str().to_owned(),
            phase: "skipped".to_owned(),
            backend: discovery_backend_name(state),
            semantic_enabled: false,
            package_count: 0,
            context_indexed_count: 0,
            intent_indexed_count: 0,
            skipped_packages: 0,
            recovered_packages: 0,
            retries: 0,
            last_cursor: None,
            safe_to_delete_old_indexes: false,
            skipped_reason: state.semantic.fallback_reason.clone(),
        });
    }

    let skipped = load_semantic_rebuild_skip_records(state, Some(stage)).await?;
    if skipped.is_empty() {
        return Ok(SemanticRebuildReport {
            stage: stage.as_str().to_owned(),
            phase: "completed".to_owned(),
            backend: discovery_backend_name(state),
            semantic_enabled: true,
            package_count: 0,
            context_indexed_count: count_semantic_indexed_resources(state)
                .await?
                .unwrap_or_default() as usize,
            intent_indexed_count: count_intent_indexed_rows(state).await?.unwrap_or_default()
                as usize,
            skipped_packages: 0,
            recovered_packages: 0,
            retries: 0,
            last_cursor: None,
            safe_to_delete_old_indexes: matches!(stage, SemanticRebuildStage::Both),
            skipped_reason: None,
        });
    }

    let mut recovered = 0usize;
    let mut skipped_packages = 0usize;
    let mut retries = 0usize;
    let mut last_cursor = None;

    for record in skipped {
        if let Some(package) = read_indexed_resource_package(state, &record.resource_did).await? {
            let cursor = record.cursor.max(1);
            let projected = DiscoveryProjectedPackage {
                cursor,
                package: &package,
                package_json: serde_json::to_value(&package).unwrap_or_else(|_| json!({})),
                projection: discovery_package_projection(&package),
            };
            match upsert_semantic_index_batch(state, &[projected], stage).await {
                Ok(()) => {
                    recovered += 1;
                    last_cursor = Some(cursor);
                    clear_semantic_rebuild_skip_record(state, stage, &record.resource_did).await?;
                }
                Err(err) => {
                    skipped_packages += 1;
                    retries += 1;
                    store_semantic_rebuild_skip(
                        state,
                        stage,
                        cursor,
                        record.resource_did.clone(),
                        err.to_string(),
                    )
                    .await?;
                }
            }
        }
    }

    Ok(SemanticRebuildReport {
        stage: stage.as_str().to_owned(),
        phase: "backfilled".to_owned(),
        backend: discovery_backend_name(state),
        semantic_enabled: true,
        package_count: recovered,
        context_indexed_count: count_semantic_indexed_resources(state)
            .await?
            .unwrap_or_default() as usize,
        intent_indexed_count: count_intent_indexed_rows(state).await?.unwrap_or_default() as usize,
        skipped_packages,
        recovered_packages: recovered,
        retries,
        last_cursor,
        safe_to_delete_old_indexes: skipped_packages == 0
            && matches!(stage, SemanticRebuildStage::Both),
        skipped_reason: None,
    })
}

pub(super) async fn clear_semantic_rebuild_progress(
    state: &AppState,
    stage: SemanticRebuildStage,
) -> Result<()> {
    clear_discovery_sync_state_like(
        state,
        &format!("semantic_rebuild_progress:{}%", stage.as_str()),
    )
    .await
}

pub(super) async fn clear_semantic_rebuild_skip_records(
    state: &AppState,
    stage: Option<SemanticRebuildStage>,
) -> Result<()> {
    clear_discovery_sync_state_like(state, &format!("{}%", semantic_rebuild_skip_prefix(stage)))
        .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn store_semantic_rebuild_progress(
    state: &AppState,
    stage: SemanticRebuildStage,
    phase: &str,
    last_cursor: Option<i64>,
    last_resource_did: Option<String>,
    processed: usize,
    total: usize,
    skipped_packages: usize,
    retries: usize,
    batch_size: usize,
) -> Result<()> {
    let record = SemanticRebuildProgressRecord {
        stage: stage.as_str().to_owned(),
        phase: phase.to_owned(),
        last_cursor,
        last_resource_did,
        processed,
        total,
        skipped_packages,
        retries,
        batch_size,
        updated_at: Utc::now().to_rfc3339(),
    };
    upsert_discovery_sync_state(state, &semantic_rebuild_progress_key(stage), &record).await
}

pub(super) async fn store_semantic_rebuild_skip(
    state: &AppState,
    stage: SemanticRebuildStage,
    cursor: i64,
    resource_did: String,
    reason: String,
) -> Result<()> {
    let record = SemanticRebuildSkipRecord {
        stage: stage.as_str().to_owned(),
        resource_did,
        cursor,
        reason,
        updated_at: Utc::now().to_rfc3339(),
    };
    upsert_discovery_sync_state(
        state,
        &format!("semantic_rebuild_skip:{}:{cursor}", stage.as_str()),
        &record,
    )
    .await
}

pub(super) async fn clear_semantic_rebuild_skip_record(
    state: &AppState,
    stage: SemanticRebuildStage,
    resource_did: &str,
) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key LIKE ? AND json_extract(sync_value, '$.resourceDid') = ?"
        ))
        .bind(format!("semantic_rebuild_skip:{}:%", stage.as_str()))
        .bind(resource_did)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key LIKE $1 AND sync_value->>'resourceDid' = $2"
        ))
        .bind(format!("semantic_rebuild_skip:{}:%", stage.as_str()))
        .bind(resource_did)
        .execute(postgres.pool())
        .await?;
    }
    Ok(())
}

pub(super) async fn load_semantic_rebuild_skip_records(
    state: &AppState,
    stage: Option<SemanticRebuildStage>,
) -> Result<Vec<SemanticRebuildSkipRecord>> {
    let prefix = semantic_rebuild_skip_prefix(stage);
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query(&format!(
            "SELECT sync_value FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key LIKE ? ORDER BY sync_key"
        ))
        .bind(format!("{prefix}%"))
        .fetch_all(sqlite.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .filter_map(|row| {
                serde_json::from_str::<SemanticRebuildSkipRecord>(&row.get::<String, _>(0)).ok()
            })
            .collect());
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query(&format!(
            "SELECT sync_value::text FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key LIKE $1 ORDER BY sync_key"
        ))
        .bind(format!("{prefix}%"))
        .fetch_all(postgres.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .filter_map(|row| {
                serde_json::from_str::<SemanticRebuildSkipRecord>(&row.get::<String, _>(0)).ok()
            })
            .collect());
    }
    Ok(vec![])
}

pub(super) async fn clear_discovery_sync_state_like(state: &AppState, pattern: &str) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key LIKE ?"
        ))
        .bind(pattern)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            "DELETE FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key LIKE $1"
        ))
        .bind(pattern)
        .execute(postgres.pool())
        .await?;
        return Ok(());
    }
    Ok(())
}

pub(super) async fn load_semantic_rebuild_progress(
    state: &AppState,
    stage: SemanticRebuildStage,
) -> Result<Option<SemanticRebuildProgressRecord>> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT sync_value FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key = ?"
        ))
        .bind(semantic_rebuild_progress_key(stage))
        .fetch_optional(sqlite.pool())
        .await?;
        if let Some(row) = row {
            let value = row.get::<String, _>(0);
            return Ok(serde_json::from_str::<SemanticRebuildProgressRecord>(&value).ok());
        }
        return Ok(None);
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT sync_value::text FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE sync_key = $1"
        ))
        .bind(semantic_rebuild_progress_key(stage))
        .fetch_optional(postgres.pool())
        .await?;
        if let Some(row) = row {
            let value = row.get::<String, _>(0);
            return Ok(serde_json::from_str::<SemanticRebuildProgressRecord>(&value).ok());
        }
        return Ok(None);
    }
    Ok(None)
}

pub(super) async fn upsert_discovery_sync_state<T: Serialize>(
    state: &AppState,
    key: &str,
    value: &T,
) -> Result<()> {
    let payload = serde_json::to_value(value)?;
    let updated_at = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {DISCOVERY_SYNC_STATE_TABLE}(state_key, state_value, sync_key, sync_value, updated_at)
            VALUES (?1, ?2, ?1, ?2, ?3)
            ON CONFLICT(state_key)
            DO UPDATE SET
                state_value = excluded.state_value,
                sync_key = excluded.sync_key,
                sync_value = excluded.sync_value,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(key)
        .bind(payload.to_string())
        .bind(updated_at)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {DISCOVERY_SYNC_STATE_TABLE}(state_key, state_value, sync_key, sync_value, updated_at)
            VALUES ($1, $2::jsonb, $1, $2::jsonb, $3)
            ON CONFLICT(state_key)
            DO UPDATE SET
                state_value = excluded.state_value,
                sync_key = excluded.sync_key,
                sync_value = excluded.sync_value,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(key)
        .bind(payload.to_string())
        .bind(updated_at)
        .execute(postgres.pool())
        .await?;
        return Ok(());
    }
    Ok(())
}

pub(super) fn is_embedding_timeout_error(err: &anyhow::Error) -> bool {
    let text = err.to_string().to_ascii_lowercase();
    text.contains("timed out") || text.contains("timeout")
}

pub(super) async fn seed_semantic_evaluation_packages(
    state: &AppState,
    suite_path: &Path,
) -> Result<usize> {
    let suite: SemanticEvaluationSuite =
        serde_json::from_str(&read_utf8_text_allowing_bom(suite_path)?)?;
    let mut packages = suite.seed_packages;
    packages.extend(
        suite
            .seed_resources
            .iter()
            .map(seed_resource_package)
            .collect::<Result<Vec<_>>>()?,
    );
    if packages.is_empty() {
        return Ok(0);
    }
    for package in &packages {
        validate_resource_package_for_index(package)
            .map_err(|reason| anyhow!("invalid_seed_package:{}:{reason}", package.resource_did))?;
    }
    let count = packages.len();
    write_indexed_resource_packages(state, &packages).await?;
    Ok(count)
}

pub(super) fn seed_resource_package(
    seed: &SemanticEvaluationSeedResource,
) -> Result<ResourcePackage> {
    let did = seed.resource_did.clone();
    let service_endpoint = seed.service_endpoint.clone().unwrap_or_else(|| {
        format!(
            "https://example.org/oan/resources/{}",
            did.replace(':', "/")
        )
    });
    let protocol = seed
        .protocols
        .first()
        .cloned()
        .unwrap_or_else(|| "https".to_owned());
    let service = ServiceEndpoint {
        id: format!("{did}#service-1"),
        service_type: format!("{}Service", seed.resource_type.as_str()),
        service_endpoint: service_endpoint.clone(),
        version: Some(seed.package_version.clone()),
        protocol: Some(protocol.clone()),
        server_type: None,
        port: None,
    };
    let binding = ProtocolBinding {
        id: format!("{did}#binding-{protocol}"),
        protocol: protocol.clone(),
        version: None,
        transport: Some(if protocol.eq_ignore_ascii_case("https") {
            "http".to_owned()
        } else {
            protocol.clone()
        }),
        service_ref: Some(service.id.clone()),
        schema_ref: None,
        extra: Default::default(),
    };
    let authorized_domains = if seed.authorized_domains.is_empty() {
        vec!["examples".to_owned()]
    } else {
        seed.authorized_domains.clone()
    };
    let description = ResourceDescription {
        name: Some(seed.name.clone()),
        description: Some(seed.description.clone()),
        capability_description: Some(seed.capability_description.clone()),
        capability_tags: seed.capability_tags.clone(),
        use_case_examples: seed.use_case_examples.clone(),
        examples: seed.examples.clone(),
        version: Some(seed.package_version.clone()),
        ..Default::default()
    };
    let key = generate_ed25519_keypair();
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let key_id = format!("{did}#key-1");
    let mut did_document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.clone(),
        controller: Some(oan_core::DidController::Did(did.clone())),
        verification_method: vec![VerificationMethod {
            id: key_id.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: did.clone(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: None,
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![key_id.clone()],
        assertion_method: vec![key_id.clone()],
        capability_invocation: vec![key_id.clone()],
        service: vec![service.clone()],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: match seed.resource_type {
                ResourceType::AgentService => SubjectType::AgentService,
                ResourceType::Skill => SubjectType::Skill,
                ResourceType::McpServer => SubjectType::McpServer,
                ResourceType::ToolApi => SubjectType::ToolApi,
                _ => SubjectType::Unspecified,
            },
            resource_type: seed.resource_type.clone(),
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: Some("did:oan:R4tYu:semantic-evaluation-publisher".to_owned()),
            issuer_did: None,
            ttl: None,
            resource_description: Some(description),
            agent_description: None,
            capability_tags: seed.capability_tags.clone(),
            authorized_domains: authorized_domains.clone(),
            protocol_bindings: vec![binding],
            implementation_links: vec![ImplementationLink {
                relation: "service".to_owned(),
                target_did: did.clone(),
                target_type: Some(seed.resource_type.clone()),
                target_service: Some(service.id.clone()),
                version_constraint: Some(seed.package_version.clone()),
            }],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: Some("oan-evaluation".to_owned()),
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    did_document = sign_did_document_with_key(&did_document, key)?;
    let mut package = ResourcePackage {
        package_version: seed.package_version.clone(),
        resource_did: did.clone(),
        resource_type: seed.resource_type.clone(),
        did_document,
        did_document_raw: None,
        did_document_hash: String::new(),
        metadata_hash: String::new(),
        package_hash: String::new(),
        hash_algorithm: "sha256".to_owned(),
        metadata: ResourceMetadata {
            resource_did: did.clone(),
            resource_type: seed.resource_type.clone(),
            subject_type: match seed.resource_type {
                ResourceType::AgentService => SubjectType::AgentService,
                ResourceType::Skill => SubjectType::Skill,
                ResourceType::McpServer => SubjectType::McpServer,
                ResourceType::ToolApi => SubjectType::ToolApi,
                _ => SubjectType::Unspecified,
            },
            publisher_did: Some("did:oan:R4tYu:semantic-evaluation-publisher".to_owned()),
            subject_did: Some(did.clone()),
            name: seed.name.clone(),
            description: seed.description.clone(),
            capability_tags: seed.capability_tags.clone(),
            authorized_domains,
            protocol_bindings: vec![json!({"protocol": protocol, "role": "service"})],
            services: vec![service],
            lifecycle_state: "active".to_owned(),
            package_version: seed.package_version.clone(),
            package_hash: String::new(),
            metadata_hash: String::new(),
            hash_algorithm: "sha256".to_owned(),
            updated_at: Utc::now(),
        },
        root_proof: RootProof {
            root_did: "did:oan:QwErT:semantic-evaluation-root".to_owned(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: None,
            proof: None,
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            hash_algorithm: Some("sha256".to_owned()),
        },
        created_at: Utc::now(),
    };
    refresh_resource_package_hashes(&mut package)?;
    Ok(package)
}

pub(super) fn refresh_resource_package_hashes(package: &mut ResourcePackage) -> Result<()> {
    package.did_document_hash =
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &package.did_document)
            .map(|hash| format!("sha256:{hash}"))?;
    package.metadata.metadata_hash.clear();
    package.metadata.package_hash.clear();
    package.metadata_hash =
        hash_resource_metadata_with_suite(CryptoSuite::Ed25519Sha256, &package.metadata)
            .map(|hash| format!("sha256:{hash}"))?;
    package.metadata.metadata_hash = package.metadata_hash.clone();
    package.package_hash = hash_json_with_suite(
        CryptoSuite::Ed25519Sha256,
        &json!({
            "packageVersion": package.package_version,
            "resourceDid": package.resource_did,
            "resourceType": package.resource_type,
            "didDocumentHash": package.did_document_hash,
            "metadataHash": package.metadata_hash,
            "hashAlgorithm": package.hash_algorithm,
        }),
    )
    .map(|hash| format!("sha256:{hash}"))?;
    package.metadata.package_hash = package.package_hash.clone();
    package.root_proof.package_claims = Some(serde_json::to_value(ResourcePackageClaims {
        resource_did: package.resource_did.clone(),
        resource_type: package.resource_type.clone(),
        version: package.package_version.clone(),
        did_document_hash: package.did_document_hash.clone(),
        metadata_hash: package.metadata_hash.clone(),
        package_hash: package.package_hash.clone(),
        hash_algorithm: package.hash_algorithm.clone(),
        lifecycle_state: package.metadata.lifecycle_state.clone(),
        authorized_domains: package.metadata.authorized_domains.clone(),
        bulletin_ref: None,
    })?);
    Ok(())
}

pub(super) fn sign_did_document_with_key(
    document: &DidDocument,
    key: ed25519_dalek::SigningKey,
) -> Result<DidDocument> {
    for _ in 0..10 {
        let mut unsigned = document.clone();
        unsigned.proof = None;
        let did = unsigned.id.clone();
        let signing_key = SigningKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key: key.clone(),
        };
        let private_jwk = private_key_jwk(&signing_key);
        let signed = std::thread::Builder::new()
            .name("discovery-did-signer".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(sign_oan_data_integrity(
                        serde_json::to_value(&unsigned).unwrap(),
                        &did,
                        private_jwk,
                    ))
            })?
            .join()
            .map_err(|_| anyhow!("DID document signing thread panicked"))??;
        let signed_document: DidDocument = serde_json::from_value(signed)?;
        if verify_did_document_proof_standard_value_blocking(serde_json::to_value(
            &signed_document,
        )?)
        .is_ok()
        {
            return Ok(signed_document);
        }
    }
    Err(anyhow!("signed DID document proof is invalid"))
}

pub(super) fn read_utf8_text_allowing_bom(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path)?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned())
}
