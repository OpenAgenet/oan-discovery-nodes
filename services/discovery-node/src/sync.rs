// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

#[cfg(not(test))]
pub(super) fn wake_late_package_retry_task(state: AppState) {
    let preflight = state.clone();
    if state
        .late_package_retry_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        if !has_late_resource_packages(&preflight).await {
            preflight
                .late_package_retry_running
                .store(false, Ordering::SeqCst);
            if has_late_resource_packages(&preflight).await {
                wake_late_package_retry_task(preflight);
            }
            return;
        }
        late_package_retry_loop(state).await;
    });
}

#[cfg(not(test))]
pub(super) async fn has_late_resource_packages(state: &AppState) -> bool {
    count_late_rejected_packages(state)
        .await
        .map(|count| count > 0)
        .unwrap_or(false)
}

#[cfg(not(test))]
pub(super) async fn late_package_retry_loop(state: AppState) {
    let mut empty_cycles = 0u64;
    let mut exit = LatePackageRetryExit::Idle;
    loop {
        match retry_late_resource_packages_once(&state, LATE_PACKAGE_MAX_ITEMS).await {
            Ok(report) => {
                if report["state"] == "suspended" {
                    exit = LatePackageRetryExit::Suspended;
                    break;
                }
                if report["lateCount"].as_u64().unwrap_or_default() == 0 {
                    empty_cycles += 1;
                    if empty_cycles >= LATE_PACKAGE_IDLE_STOP_CYCLES {
                        break;
                    }
                } else {
                    empty_cycles = 0;
                }
            }
            Err(err) => {
                eprintln!("late package retry failed: {err}");
            }
        }
        sleep(TokioDuration::from_secs(
            LATE_PACKAGE_RETRY_INTERVAL_SECONDS,
        ))
        .await;
    }
    state
        .late_package_retry_running
        .store(false, Ordering::SeqCst);
    if should_rewake_late_package_retry(exit, has_late_resource_packages(&state).await) {
        wake_late_package_retry_task(state);
    }
}

pub(super) async fn verify_root_sync_binding(
    state: &AppState,
    request: &DiscoverySyncRequest,
    binding: &InfrastructureAdmissionBinding,
) -> Result<(), String> {
    let unsigned_request = admission_notification_payload(request);
    let digest = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &unsigned_request)
            .map_err(|_| "admission_binding_invalid".to_owned())?
    );
    if binding.upstream_envelope_digest != digest
        || binding.method != "POST"
        || binding.path != "/discovery/resources/sync-authorized"
    {
        return Err("admission_binding_invalid".to_owned());
    }
    let signed_at = chrono::DateTime::parse_from_rfc3339(&binding.signed_at)
        .map_err(|_| "admission_binding_invalid".to_owned())?
        .with_timezone(&Utc);
    if (Utc::now() - signed_at).num_seconds().abs()
        > state
            .config
            .security
            .infrastructure_admission
            .max_clock_skew_seconds
            .max(0)
    {
        return Err("admission_binding_invalid".to_owned());
    }
    let response = state
        .client
        .get(format!(
            "{}/root/did",
            state.config.upstream.root_endpoint.trim_end_matches('/')
        ))
        .send()
        .await
        .map_err(|_| "admission_runtime_unavailable".to_owned())?;
    let document: DidDocument = response
        .json()
        .await
        .map_err(|_| "admission_node_signature_invalid".to_owned())?;
    if document.id != state.config.security.infrastructure_admission.root_did {
        return Err("admission_node_signature_invalid".to_owned());
    }
    let document_hash = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &document)
            .map_err(|_| "admission_node_signature_invalid".to_owned())?
    );
    if state
        .config
        .security
        .infrastructure_admission
        .root_did_document_hash
        .as_deref()
        != Some(document_hash.as_str())
    {
        return Err("admission_node_signature_invalid".to_owned());
    }
    let method = find_relationship_method(
        &document,
        VerificationRelationship::Authentication,
        Some(&binding.verification_method_id),
    )
    .map_err(|_| "admission_node_signature_invalid".to_owned())?;
    let key = verifying_key_from_method(method)
        .map_err(|_| "admission_node_signature_invalid".to_owned())?;
    let mut unsigned_binding =
        serde_json::to_value(binding).map_err(|_| "admission_binding_invalid".to_owned())?;
    unsigned_binding
        .as_object_mut()
        .ok_or_else(|| "admission_binding_invalid".to_owned())?
        .remove("proof");
    let bytes = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": unsigned_binding,
    }));
    verify_bytes_multibase(&key, bytes.as_bytes(), &binding.proof.proof_value)
        .map_err(|_| "admission_node_signature_invalid".to_owned())
}

pub(super) fn admission_notification_payload(request: &DiscoverySyncRequest) -> Value {
    json!({
        "maxPublications": request.max_publications,
        "cursorHint": request.cursor_hint,
        "items": request.items,
    })
}

pub(super) async fn sync_resources_from_authorized_summary(
    State(state): State<AppState>,
    Json(request): Json<DiscoverySyncRequest>,
) -> ApiResult<Value> {
    let admission_mode = state
        .config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()
        .map_err(ApiError::bad_request)?;
    let admission_enabled = admission_mode != AdmissionMode::Disabled;
    if admission_enabled {
        if let Some(binding) = request.admission_binding.as_ref() {
            let verification = verify_root_sync_binding(&state, &request, binding).await;
            if admission_mode != AdmissionMode::Observe {
                verification.map_err(ApiError::unauthorized)?;
            }
        }
    }
    state
        .infrastructure_admission
        .verify_root_request(
            admission_mode,
            &state.config.security.infrastructure_admission.root_did,
            request.admission_epoch,
            request.admission_binding.as_ref(),
            state
                .config
                .security
                .infrastructure_admission
                .allow_optional_legacy_fallback,
        )
        .map_err(ApiError::unauthorized)?;
    if request.items.is_empty() {
        return Err(ApiError::bad_request("empty_authorized_summary_items"));
    }
    let _sync_guard = state.resource_sync_lock.lock().await;
    let cdn_base = state
        .config
        .upstream
        .cdn_endpoint
        .clone()
        .unwrap_or_else(|| state.config.upstream.root_endpoint.clone())
        .trim_end_matches('/')
        .to_owned();
    sync_resources_from_cdn_items(state.clone(), cdn_base, request, Instant::now()).await
}

pub(super) async fn sync_resources_from_cdn_items(
    state: AppState,
    cdn_base: String,
    request: DiscoverySyncRequest,
    started: Instant,
) -> ApiResult<Value> {
    let start_cursor = read_sync_cursor(&state)
        .await
        .map_err(ApiError::internal)?
        .max(0);
    let target_cursor = request.cursor_hint.unwrap_or_else(|| {
        request
            .items
            .iter()
            .map(|item| item.publication_cursor)
            .max()
            .unwrap_or(start_cursor)
    });
    let max_publications = request.max_publications.unwrap_or(10_000).max(1);
    let mut rejected = Vec::new();
    let mut accepted = Vec::<(i64, ResourcePackage)>::new();
    let mut fetched_count = 0usize;
    let mut cursor = start_cursor;
    let mut blocked_cursor: Option<i64> = None;
    let discovery_domains =
        local_discovery_authorized_domains(&state).map_err(ApiError::internal)?;

    let mut items = request.items;
    items.sort_by_key(|item| item.publication_cursor);
    let candidate_items = items
        .into_iter()
        .take(max_publications)
        .filter(|item| {
            if request.repair {
                // Repair is a replay operation only.  Never let it consume a
                // future publication or advance the normal sync watermark.
                item.publication_cursor <= start_cursor
            } else {
                item.publication_cursor > start_cursor
            }
        })
        .take_while(|item| item.publication_cursor <= target_cursor)
        .collect::<Vec<_>>();
    let batch_packages = fetch_cdn_resource_packages_batch(&state, &cdn_base, &candidate_items)
        .await
        .unwrap_or_default();
    for item in candidate_items {
        if request.repair {
            if item.publication_cursor > start_cursor {
                continue;
            }
        } else if item.publication_cursor <= start_cursor {
            continue;
        }
        if item.publication_cursor > target_cursor {
            break;
        }
        fetched_count += 1;
        cursor = cursor.max(item.publication_cursor);
        let fetched = if let Some(package) = batch_packages.get(&item.resource_did) {
            package.clone()
        } else {
            match fetch_cdn_resource_package_classified(&state, &cdn_base, &item.resource_did).await
            {
                Ok(PackageFetchOutcome::Found(package)) => *package,
                Ok(PackageFetchOutcome::Unavailable(reason)) => {
                    rejected.push(rejected_package_from_notification(
                        &item,
                        REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE,
                        Some(reason),
                    ));
                    blocked_cursor.get_or_insert(item.publication_cursor);
                    continue;
                }
                Ok(PackageFetchOutcome::PermanentFailure(reason)) => {
                    rejected.push(rejected_package_from_notification(
                        &item,
                        "cdn_fetch_failed",
                        Some(reason),
                    ));
                    blocked_cursor.get_or_insert(item.publication_cursor);
                    continue;
                }
                Err(err) => {
                    rejected.push(rejected_package_from_notification(
                        &item,
                        REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE,
                        Some(err.to_string()),
                    ));
                    blocked_cursor.get_or_insert(item.publication_cursor);
                    continue;
                }
            }
        };
        let package = &fetched.package;
        if package.resource_did != item.resource_did {
            rejected.push(rejected_package_with_reason(&item, "resource_did_mismatch"));
            blocked_cursor.get_or_insert(item.publication_cursor);
            continue;
        }
        if let Err(reason) = validate_notified_resource_package(&item, package) {
            rejected.push(rejected_package_with_reason(&item, reason));
            blocked_cursor.get_or_insert(item.publication_cursor);
            continue;
        }
        if !authorized_domains_cover(&discovery_domains, &package.metadata.authorized_domains) {
            continue;
        }
        if let Err(reason) =
            validate_fetched_resource_package_for_index(package, fetched.raw_did_document.as_ref())
        {
            rejected.push(rejected_package_with_reason(&item, reason));
            blocked_cursor.get_or_insert(item.publication_cursor);
            continue;
        }
        accepted.push((item.publication_cursor, fetched.package));
    }

    let accepted_dids = accepted
        .iter()
        .map(|(_, package)| package.resource_did.as_str())
        .collect::<HashSet<_>>();
    rejected.retain(|item| !accepted_dids.contains(rejected_package_resource_did(item)));
    if !rejected.is_empty() {
        blocked_cursor = rejected
            .iter()
            .filter_map(|item| item.get("cursor").and_then(Value::as_i64))
            .min()
            .or(blocked_cursor);
    }

    let synced = accepted.len();
    upsert_indexed_resource_packages_batch(&state, &accepted)
        .await
        .map_err(ApiError::internal)?;
    write_sync_cursor(&state, cursor)
        .await
        .map_err(ApiError::internal)?;
    let history = json!({
        "syncedAt": Utc::now(),
        "status": "synced",
        "syncMode": "authorized-summary",
        "syncedResourceCount": synced,
        "rejectedCount": rejected.len(),
        "elapsedMs": started.elapsed().as_millis(),
        "fromCursor": start_cursor,
        "toCursor": cursor,
        "targetCursor": target_cursor,
        "pagesFetched": 0,
        "itemsFetched": fetched_count,
        "blockedCursor": blocked_cursor,
        "cursorLag": (target_cursor - cursor).max(0),
        "backend": if state.postgres.is_some() { "postgres" } else if state.sqlite.is_some() { "sqlite" } else { "json" },
        "deltaUpsert": true
    });
    write_sync_history_store(&state, history)
        .await
        .map_err(ApiError::internal)?;
    merge_rejected_packages(&state, &rejected)
        .await
        .map_err(ApiError::internal)?;
    #[cfg(not(test))]
    wake_late_package_retry_task(state.clone());
    let mut response = json!({
        "status": "synced",
        "syncMode": "authorized-summary",
        "syncedResourceCount": synced,
        "rejectedCount": rejected.len(),
        "elapsedMs": started.elapsed().as_millis(),
        "fromCursor": start_cursor,
        "toCursor": cursor,
        "targetCursor": target_cursor,
        "pagesFetched": 0,
        "itemsFetched": fetched_count,
        "blockedCursor": blocked_cursor,
        "cursorLag": (target_cursor - cursor).max(0),
        "deltaUpsert": true,
        "rejected": rejected
    });
    if state.config.security.infrastructure_admission.mode != "disabled" {
        if let Some(grant) = state.infrastructure_admission.active_grant() {
            let confirmation = build_discovery_sync_confirmation(&state, &grant, &response)
                .map_err(ApiError::internal)?;
            response["admissionEpoch"] = json!(grant.admission_epoch);
            response["admissionConfirmation"] = serde_json::to_value(confirmation)
                .map_err(|error| ApiError::internal(error.into()))?;
        }
    }
    Ok(Json(response))
}

pub(super) fn build_discovery_sync_confirmation(
    state: &AppState,
    grant: &oan_protocol::infrastructure_admission::InfrastructureAdmissionGrant,
    response: &Value,
) -> Result<InfrastructureAdmissionBinding> {
    let response_digest = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, response)?
    );
    let grant_digest = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, grant)?
    );
    let verification_method_id = format!("{}#key-1", state.did);
    let mut value = json!({
        "profile": oan_protocol::infrastructure_admission::INFRASTRUCTURE_ADMISSION_BINDING_PROFILE,
        "sessionId": grant.session_id,
        "grantDigest": grant_digest,
        "upstreamEnvelopeDigest": response_digest,
        "method": "POST",
        "path": "/discovery/resources/sync-confirm",
        "signedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "verificationMethodId": verification_method_id,
    });
    let bytes = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": value,
    }));
    value["proof"] = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": match state.signing_key.crypto_suite() {
            CryptoSuite::Sm2Sm3 => "oan-sm2-sm3-jcs-2026",
            _ => "eddsa-jcs-2022",
        },
        "verificationMethod": verification_method_id,
        "proofPurpose": "authentication",
        "proofValue": sign_bytes_multibase(&state.signing_key, bytes.as_bytes())?,
    });
    let binding = serde_json::from_value::<InfrastructureAdmissionBinding>(value)?;
    binding
        .validate_shape(&state.did)
        .map_err(|error| anyhow!(error))?;
    Ok(binding)
}

pub(super) async fn fetch_cdn_resource_packages_batch(
    state: &AppState,
    cdn_base: &str,
    items: &[DiscoveryNotificationItem],
) -> Result<BTreeMap<String, FetchedResourcePackage>> {
    if items.is_empty() {
        return Ok(BTreeMap::new());
    }
    let resource_dids = items
        .iter()
        .map(|item| item.resource_did.clone())
        .collect::<Vec<_>>();
    let response = state
        .client
        .post(format!("{cdn_base}/cdn/resources/batch-get"))
        .json(&json!({ "resourceDids": resource_dids }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Ok(BTreeMap::new());
    }
    let value: Value = response.json().await?;
    let mut packages = BTreeMap::new();
    for item in value
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let Some(resource_did) = item.get("resourceDid").and_then(Value::as_str) else {
            continue;
        };
        let Some(package_value) = item.get("package") else {
            continue;
        };
        let package = serde_json::from_value::<ResourcePackage>(package_value.clone())?;
        let raw_did_document = package
            .did_document_raw
            .clone()
            .or_else(|| package_value.get("didDocument").cloned());
        packages.insert(
            resource_did.to_owned(),
            FetchedResourcePackage {
                package,
                raw_did_document,
            },
        );
    }
    Ok(packages)
}

pub(super) async fn fetch_cdn_resource_package_classified(
    state: &AppState,
    cdn_base: &str,
    resource_did: &str,
) -> Result<PackageFetchOutcome> {
    let encoded_did =
        url::form_urlencoded::byte_serialize(resource_did.as_bytes()).collect::<String>();
    let response = match state
        .client
        .get(format!("{cdn_base}/cdn/resources/{encoded_did}"))
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) if err.is_timeout() => {
            return Ok(PackageFetchOutcome::Unavailable("cdn_timeout".to_owned()));
        }
        Err(err) if err.is_connect() => {
            return Ok(PackageFetchOutcome::Unavailable(
                "cdn_connect_failed".to_owned(),
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(PackageFetchOutcome::Unavailable("cdn_not_found".to_owned()));
    }
    let status = response.status();
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        return Ok(PackageFetchOutcome::Unavailable(format!(
            "cdn_status_{}",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        return Ok(PackageFetchOutcome::PermanentFailure(format!(
            "cdn_status_{}",
            status.as_u16()
        )));
    }
    let value = match response.json::<Value>().await {
        Ok(value) => value,
        Err(err) => {
            return Ok(PackageFetchOutcome::PermanentFailure(format!(
                "cdn_decode_failed:{err}"
            )))
        }
    };
    match serde_json::from_value::<ResourcePackage>(value) {
        Ok(package) => {
            let raw_did_document = package.did_document_raw.clone();
            Ok(PackageFetchOutcome::Found(Box::new(
                FetchedResourcePackage {
                    package,
                    raw_did_document,
                },
            )))
        }
        Err(err) => Ok(PackageFetchOutcome::PermanentFailure(format!(
            "cdn_decode_failed:{err}"
        ))),
    }
}

pub(super) fn validate_notified_resource_package(
    item: &DiscoveryNotificationItem,
    package: &ResourcePackage,
) -> std::result::Result<(), String> {
    if package.resource_did != item.resource_did {
        return Err("resource_did_mismatch".to_owned());
    }
    if let Some(resource_type) = item.resource_type.as_deref() {
        let package_resource_type = serde_json::to_value(&package.resource_type)
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        if package_resource_type != resource_type {
            return Err("resource_type_mismatch".to_owned());
        }
    }
    if !item.capability_tags.is_empty() && package.metadata.capability_tags != item.capability_tags
    {
        return Err("capability_tags_mismatch".to_owned());
    }
    if item.authorized_domains.is_empty() {
        return Err("resource_domains_required".to_owned());
    }
    validate_authorized_domain_list(&item.authorized_domains)?;
    if package.metadata.authorized_domains != item.authorized_domains {
        return Err("authorized_domains_mismatch".to_owned());
    }
    Ok(())
}

pub(super) async fn write_sync_history_store(state: &AppState, item: Value) -> Result<()> {
    if let Some(sqlite) = &state.sqlite {
        sqlite
            .upsert_json(
                "discovery.sync_history",
                &format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or_default()),
                &item,
            )
            .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        postgres
            .upsert_json(
                "discovery.sync_history",
                &format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or_default()),
                &item,
            )
            .await?;
    }
    Ok(())
}

pub(super) async fn read_sync_cursor(state: &AppState) -> Result<i64> {
    if let Some(sqlite) = &state.sqlite {
        let row = sqlx::query(&format!(
            "SELECT COALESCE(state_value, sync_value) FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE state_key = ? OR sync_key = ?"
        ))
        .bind(DISCOVERY_CDN_CURSOR_KEY)
        .bind(DISCOVERY_CDN_CURSOR_KEY)
        .fetch_optional(sqlite.pool())
        .await?;
        return Ok(row
            .and_then(|row| row.get::<String, _>(0).parse::<i64>().ok())
            .unwrap_or(0));
    }
    if let Some(postgres) = &state.postgres {
        let row = sqlx::query(&format!(
            "SELECT COALESCE(state_value::text, sync_value::text) FROM {DISCOVERY_SYNC_STATE_TABLE} WHERE state_key = $1 OR sync_key = $1"
        ))
        .bind(DISCOVERY_CDN_CURSOR_KEY)
        .fetch_optional(postgres.pool())
        .await?;
        return Ok(row
            .and_then(|row| row.get::<String, _>(0).parse::<i64>().ok())
            .unwrap_or(0));
    }
    Ok(state
        .index
        .read::<Value>("sync-state.json")
        .ok()
        .and_then(|value| value[DISCOVERY_CDN_CURSOR_KEY].as_i64())
        .unwrap_or(0))
}

pub(super) async fn write_sync_cursor(state: &AppState, cursor: i64) -> Result<()> {
    let updated_at = Utc::now();
    let updated_at_text = updated_at.to_rfc3339();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {DISCOVERY_SYNC_STATE_TABLE}(state_key, state_value, sync_key, sync_value, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(state_key)
            DO UPDATE SET
                state_value = excluded.state_value,
                sync_key = excluded.sync_key,
                sync_value = excluded.sync_value,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(DISCOVERY_CDN_CURSOR_KEY)
        .bind(cursor.to_string())
        .bind(DISCOVERY_CDN_CURSOR_KEY)
        .bind(cursor.to_string())
        .bind(&updated_at_text)
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {DISCOVERY_SYNC_STATE_TABLE}(state_key, state_value, sync_key, sync_value, updated_at)
            VALUES ($1, $2::jsonb, $1, $2::jsonb, $3::timestamptz)
            ON CONFLICT(state_key)
            DO UPDATE SET
                state_value = excluded.state_value,
                sync_key = excluded.sync_key,
                sync_value = excluded.sync_value,
                updated_at = excluded.updated_at
            "#
        ))
        .bind(DISCOVERY_CDN_CURSOR_KEY)
        .bind(cursor.to_string())
        .bind(updated_at)
        .execute(postgres.pool())
        .await?;
        return Ok(());
    }
    state.index.write(
        "sync-state.json",
        &json!({ DISCOVERY_CDN_CURSOR_KEY: cursor }),
    )?;
    Ok(())
}

pub(super) fn validate_resource_package_for_index(
    package: &ResourcePackage,
) -> std::result::Result<(), String> {
    validate_fetched_resource_package_for_index(package, None)
}

pub(super) fn validate_fetched_resource_package_for_index(
    package: &ResourcePackage,
    raw_did_document: Option<&Value>,
) -> std::result::Result<(), String> {
    package
        .did_document
        .validate_oan_resource()
        .map_err(|err| err.to_string())?;
    let standard_result = raw_did_document
        .cloned()
        .map(verify_did_document_proof_standard_value_blocking)
        .unwrap_or_else(|| verify_did_document_proof_standard_blocking(&package.did_document));
    if standard_result.is_err() {
        verify_did_document_proof(&package.did_document)
            .map_err(|_| "did_document_proof_invalid".to_owned())?;
    }
    package
        .verify_did_document_hash()
        .and_then(|_| package.verify_metadata_hash())
        .and_then(|_| package.verify_package_hash())
        .and_then(|_| package.verify_resource_type_consistency())
        .and_then(|_| package.verify_metadata_consistency())
        .and_then(|_| package.verify_root_claim_binding())
        .map_err(|err| err.to_string())?;
    if package.metadata.lifecycle_state != "active" {
        return Err("resource_not_active".to_owned());
    }
    if package.metadata.authorized_domains.is_empty() {
        return Err("resource_domains_required".to_owned());
    }
    validate_authorized_domain_list(&package.metadata.authorized_domains)?;
    Ok(())
}

pub(super) async fn read_sync_history_page(
    state: &AppState,
    after_key: Option<&str>,
    limit: u32,
) -> Result<KeyPage<Value>> {
    let fetch_limit = i64::from(limit.max(1) + 1);
    let mut rows = Vec::<(String, Value)>::new();
    if let Some(sqlite) = &state.sqlite {
        let db_rows = if let Some(after_key) = after_key {
            sqlx::query(
                "SELECT record_key, value_json FROM json_records WHERE namespace = ? AND record_key > ? ORDER BY record_key LIMIT ?",
            )
            .bind("discovery.sync_history")
            .bind(after_key)
            .bind(fetch_limit)
            .fetch_all(sqlite.pool())
            .await?
        } else {
            sqlx::query(
                "SELECT record_key, value_json FROM json_records WHERE namespace = ? ORDER BY record_key LIMIT ?",
            )
            .bind("discovery.sync_history")
            .bind(fetch_limit)
            .fetch_all(sqlite.pool())
            .await?
        };
        for row in db_rows {
            rows.push((
                row.get::<String, _>(0),
                serde_json::from_str::<Value>(&row.get::<String, _>(1))?,
            ));
        }
    } else if let Some(postgres) = &state.postgres {
        let db_rows = if let Some(after_key) = after_key {
            sqlx::query(
                "SELECT record_key, value_json::text FROM json_records WHERE namespace = $1 AND record_key > $2 ORDER BY record_key LIMIT $3",
            )
            .bind("discovery.sync_history")
            .bind(after_key)
            .bind(fetch_limit)
            .fetch_all(postgres.pool())
            .await?
        } else {
            sqlx::query(
                "SELECT record_key, value_json::text FROM json_records WHERE namespace = $1 ORDER BY record_key LIMIT $2",
            )
            .bind("discovery.sync_history")
            .bind(fetch_limit)
            .fetch_all(postgres.pool())
            .await?
        };
        for row in db_rows {
            rows.push((
                row.get::<String, _>(0),
                serde_json::from_str::<Value>(&row.get::<String, _>(1))?,
            ));
        }
    } else {
        rows = state
            .index
            .read::<Vec<Value>>("sync-history.json")
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, item)| ((index + 1).to_string(), item))
            .filter(|(key, _)| {
                after_key
                    .and_then(|cursor| cursor.parse::<usize>().ok())
                    .map(|cursor| key.parse::<usize>().unwrap_or_default() > cursor)
                    .unwrap_or(true)
            })
            .collect();
        rows.truncate(fetch_limit as usize);
    }
    key_page_from_rows(rows, limit)
}
