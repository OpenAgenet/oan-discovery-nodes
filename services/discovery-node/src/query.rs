// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn resource_query(
    State(state): State<AppState>,
    Json(query): Json<ResourceDiscoveryQuery>,
) -> ApiResult<ResourceDiscoveryResponse> {
    resource_query_with_policy(state, query, QueryDomainPolicy::Enforce).await
}

pub(super) async fn resource_query_with_policy(
    state: AppState,
    query: ResourceDiscoveryQuery,
    domain_policy: QueryDomainPolicy,
) -> ApiResult<ResourceDiscoveryResponse> {
    let started = Instant::now();
    record_discovery_query_stat(&state)
        .await
        .map_err(ApiError::internal)?;
    if let Some(resource_did) = query_resource_did(&query) {
        let package = read_indexed_resource_package(&state, resource_did)
            .await
            .map_err(ApiError::internal)?;
        let allowed_domains =
            local_discovery_authorized_domains(&state).map_err(ApiError::internal)?;
        let candidates = package
            .filter(|package| {
                resource_matches_exact_did_query(package, &query)
                    && query_authorized_domains_cover(
                        &allowed_domains,
                        &package.metadata.authorized_domains,
                        domain_policy,
                    )
            })
            .map(|package| discovery_candidate_from_package(package, 1.0))
            .into_iter()
            .collect::<Vec<_>>();
        println!(
            "discovery_query backend=exact-did indexed=true candidates={} returned={} elapsed_ms={}",
            candidates.len(),
            candidates.len(),
            started.elapsed().as_millis()
        );
        return Ok(Json(ResourceDiscoveryResponse {
            discovery_did: state.did,
            candidates,
            created_at: Utc::now(),
            proof: None,
        }));
    }
    let semantic_result = query_semantic_index(&state, &query).await;
    let (mut candidates, candidate_count, prefiltered, backend) = match semantic_result {
        Ok(Some(hits)) if !hits.is_empty() => {
            let candidate_count = hits.len();
            (
                hits.into_iter()
                    .map(|hit| discovery_candidate_from_package(hit.package, hit.final_score))
                    .collect::<Vec<_>>(),
                candidate_count,
                true,
                "semantic-pgvector".to_owned(),
            )
        }
        Ok(Some(_)) => {
            let (candidates, candidate_count, prefiltered) =
                keyword_discovery_candidates(&state, &query)
                    .await
                    .map_err(ApiError::internal)?;
            (
                candidates,
                candidate_count,
                prefiltered,
                discovery_backend_name(&state),
            )
        }
        Ok(None) => {
            let (candidates, candidate_count, prefiltered) =
                keyword_discovery_candidates(&state, &query)
                    .await
                    .map_err(ApiError::internal)?;
            (
                candidates,
                candidate_count,
                prefiltered,
                discovery_backend_name(&state),
            )
        }
        Err(err) => {
            eprintln!("semantic query failed: {err}");
            let (candidates, candidate_count, prefiltered) =
                keyword_discovery_candidates(&state, &query)
                    .await
                    .map_err(ApiError::internal)?;
            (
                candidates,
                candidate_count,
                prefiltered,
                discovery_backend_name(&state),
            )
        }
    };
    candidates.sort_by(|a, b| b.score.total_cmp(&a.score));
    candidates.truncate(query.limit as usize);
    let metrics = DiscoveryQueryMetrics {
        backend,
        candidate_count,
        returned_count: candidates.len(),
        elapsed_ms: started.elapsed().as_millis(),
        used_indexed_prefilter: prefiltered,
    };
    println!(
        "discovery_query backend={} indexed={} candidates={} returned={} elapsed_ms={}",
        metrics.backend,
        metrics.used_indexed_prefilter,
        metrics.candidate_count,
        metrics.returned_count,
        metrics.elapsed_ms
    );
    Ok(Json(ResourceDiscoveryResponse {
        discovery_did: state.did,
        candidates,
        created_at: Utc::now(),
        proof: None,
    }))
}

pub(super) async fn api_query_stats(State(state): State<AppState>) -> ApiResult<Value> {
    discovery_query_stats_body(&state)
        .await
        .map(Json)
        .map_err(ApiError::internal)
}

pub(super) async fn discovery_query_stats_body(state: &AppState) -> Result<Value> {
    let generated_at = Utc::now();
    let today = generated_at.date_naive();
    let week_start = today - chrono::Duration::days(today.weekday().num_days_from_monday() as i64);
    let month_start = today.with_day(1).unwrap_or(today);
    let records = read_discovery_query_stats(state).await?;
    let mut today_count = 0i64;
    let mut week_count = 0i64;
    let mut month_count = 0i64;
    for record in records {
        let Ok(stat_date) = chrono::NaiveDate::parse_from_str(&record.stat_date, "%Y-%m-%d") else {
            continue;
        };
        if stat_date == today {
            today_count += record.query_count;
        }
        if stat_date >= week_start {
            week_count += record.query_count;
        }
        if stat_date >= month_start {
            month_count += record.query_count;
        }
    }
    Ok(json!({
        "discoveryDid": state.did,
        "generatedAt": generated_at.to_rfc3339(),
        "windowTimezone": "UTC",
        "todayQueryCount": today_count,
        "weekQueryCount": week_count,
        "monthQueryCount": month_count
    }))
}

pub(super) async fn run_resource_query(
    state: &AppState,
    query: &ResourceDiscoveryQuery,
) -> Result<ResourceDiscoveryResponse> {
    resource_query(State(state.clone()), Json(query.clone()))
        .await
        .map(|response| response.0)
        .map_err(|err| anyhow!(err.message))
}

pub(super) fn query_resource_did(query: &ResourceDiscoveryQuery) -> Option<&str> {
    let value = query.query.as_ref()?.trim();
    if value.starts_with("did:oan:") && !value.chars().any(char::is_whitespace) {
        Some(value)
    } else {
        None
    }
}

pub(super) async fn keyword_discovery_candidates(
    state: &AppState,
    query: &ResourceDiscoveryQuery,
) -> Result<(Vec<ResourceDiscoveryCandidate>, usize, bool)> {
    let (packages, prefiltered) = query_indexed_resource_packages(state, query).await?;
    let allowed_domains = local_discovery_authorized_domains(state)?;
    let packages = packages
        .into_iter()
        .filter(|package| {
            authorized_domains_cover(&allowed_domains, &package.metadata.authorized_domains)
        })
        .collect::<Vec<_>>();
    let candidate_count = packages.len();
    let hits = rank_resource_packages_semantically(packages, query);
    let candidates = hits
        .into_iter()
        .filter(|hit| prefiltered || hit.final_score > 0.0 || query.query.is_none())
        .map(|hit| discovery_candidate_from_package(hit.package, hit.final_score))
        .collect::<Vec<_>>();
    Ok((candidates, candidate_count, prefiltered))
}

pub(super) fn discovery_candidate_from_package(
    package: ResourcePackage,
    score: f32,
) -> ResourceDiscoveryCandidate {
    ResourceDiscoveryCandidate {
        resource_did: package.resource_did.clone(),
        resource_type: package.resource_type.clone(),
        score,
        version: Some(package.package_version.clone()),
        lifecycle_state: Some(package.metadata.lifecycle_state.clone()),
        capability_tags: package.metadata.capability_tags.clone(),
        authorized_domains: package.metadata.authorized_domains.clone(),
        services: package.metadata.services.clone(),
        protocol_bindings: package.metadata.protocol_bindings.clone(),
        package_info: package
            .did_document
            .oan_metadata
            .as_ref()
            .and_then(|metadata| metadata.package_info.as_ref())
            .and_then(|info| serde_json::to_value(info).ok()),
        root_proof: serde_json::to_value(&package.root_proof).ok(),
    }
}

pub(super) fn discovery_backend_name(state: &AppState) -> String {
    if state.postgres.is_some() {
        "postgres".to_owned()
    } else if state.sqlite.is_some() {
        "sqlite".to_owned()
    } else {
        "json".to_owned()
    }
}

pub(super) async fn route_lookup(
    State(state): State<AppState>,
    AxumPath(did): AxumPath<String>,
) -> ApiResult<serde_json::Value> {
    let package = read_indexed_resource_package(&state, &did)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(match package {
        Some(package) => json!({
            "resourceDid": package.resource_did,
            "resourceType": package.resource_type,
            "lifecycleState": package.metadata.lifecycle_state,
            "services": package.metadata.services
        }),
        None => json!({"resourceDid": did, "status": "not-found"}),
    }))
}

pub(super) async fn api_query_suggestions(
    State(state): State<AppState>,
    Json(input): Json<DiscoverySuggestionInput>,
) -> ApiResult<Value> {
    let result = state
        .recommender
        .suggest_discovery_query(
            input,
            DiscoverySuggestionContext {
                discovery_did: state.did.clone(),
                searchable_domains: local_discovery_authorized_domains(&state)
                    .map_err(ApiError::internal)?,
                max_authorized_domain_hints: 8,
                max_capability_tag_candidates: 12,
            },
        )
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    Ok(Json(
        serde_json::to_value(result).map_err(|err| ApiError::internal(anyhow!(err)))?,
    ))
}

pub(super) async fn api_query_explain(
    State(state): State<AppState>,
    Json(query): Json<ResourceDiscoveryQuery>,
) -> ApiResult<Value> {
    if state.config.semantic_search.explain_enabled {
        match query_semantic_index(&state, &query).await {
            Ok(Some(hits)) if !hits.is_empty() => {
                let items = hits
                    .iter()
                    .map(|hit| {
                        json!({
                            "resourceDid": hit.package.resource_did,
                            "resourceType": hit.package.resource_type,
                            "matched": true,
                            "score": hit.final_score,
                            "semanticScore": hit.semantic_score,
                            "bm25Score": hit.bm25_score,
                            "tagScore": hit.tag_score,
                            "contextScore": hit.context_score,
                            "intentMaxSimScore": hit.intent_score,
                            "structuredScore": hit.structured_score,
                            "finalScore": hit.final_score,
                            "matchedIntent": hit.matched_intent,
                            "capabilityTagOverlap": query.capability_tags.iter()
                                .filter(|tag| hit.package.metadata.capability_tags.iter().any(|candidate| candidate == *tag))
                                .cloned()
                                .collect::<Vec<_>>(),
                            "resourceTypeMatched": query.resource_type.as_ref().map(|resource_type| {
                                resource_type == &hit.package.resource_type
                            }),
                            "protocolMatched": query.protocol.as_ref().map(|protocol| {
                                hit.package.metadata.services.iter().any(|service| {
                                    service
                                        .protocol
                                        .as_ref()
                                        .map(|candidate| candidate.eq_ignore_ascii_case(protocol))
                                        .unwrap_or(false)
                                }) || hit.package.metadata.protocol_bindings.iter().any(|binding| {
                                    binding["protocol"]
                                        .as_str()
                                        .map(|candidate| candidate.eq_ignore_ascii_case(protocol))
                                        .unwrap_or(false)
                                })
                            }),
                            "matchReason": semantic_match_reason(hit)
                        })
                    })
                    .collect::<Vec<_>>();
                return Ok(Json(json!({
                    "query": query,
                    "items": items,
                    "candidateCount": items.len(),
                    "usedIndexedPrefilter": true,
                    "semanticSearch": semantic_status_json(&state, false, None)
                })));
            }
            Ok(Some(_)) => {}
            Ok(None) => {}
            Err(err) => {
                eprintln!("semantic explain failed: {err}");
            }
        }
    }
    let (packages, prefiltered) = query_indexed_resource_packages(&state, &query)
        .await
        .map_err(ApiError::internal)?;
    let hits = rank_resource_packages_semantically(packages, &query);
    let explanations = hits
        .iter()
        .map(|hit| {
            let package = &hit.package;
            let matched = hit.final_score > 0.0 || query.query.is_none();
            json!({
                "resourceDid": package.resource_did,
                "resourceType": package.resource_type,
                "matched": matched,
                "score": if matched { hit.final_score } else { 0.0 },
                "textMatched": query.query.as_ref().map(|text| {
                    let needle = text.to_ascii_lowercase();
                    package.resource_did.to_ascii_lowercase().contains(&needle)
                        || package.metadata.name.to_ascii_lowercase().contains(&needle)
                        || package.metadata.description.to_ascii_lowercase().contains(&needle)
                        || package.metadata.capability_tags.iter().any(|tag| tag.to_ascii_lowercase().contains(&needle))
                }),
                "capabilityTagOverlap": query.capability_tags.iter()
                    .filter(|tag| package.metadata.capability_tags.iter().any(|candidate| candidate == *tag))
                    .cloned()
                    .collect::<Vec<_>>(),
                "resourceTypeMatched": query.resource_type.as_ref().map(|resource_type| {
                    resource_type == &package.resource_type
                }),
                "protocolMatched": query.protocol.as_ref().map(|protocol| {
                    package.metadata.services.iter().any(|service| {
                        service
                            .protocol
                            .as_ref()
                            .map(|candidate| candidate.eq_ignore_ascii_case(protocol))
                            .unwrap_or(false)
                    })
                }),
                "semanticScore": hit.semantic_score,
                "bm25Score": hit.bm25_score,
                "tagScore": hit.tag_score,
                "contextScore": hit.context_score,
                "intentMaxSimScore": hit.intent_score,
                "structuredScore": hit.structured_score,
                "finalScore": hit.final_score,
                "matchedIntent": hit.matched_intent,
                "matchReason": semantic_match_reason(hit),
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "query": query,
        "items": explanations,
        "candidateCount": explanations.len(),
        "usedIndexedPrefilter": prefiltered,
        "semanticSearch": semantic_status_json(&state, true, Some("keyword_explain_fallback".to_owned()))
    })))
}

pub(super) async fn record_discovery_query_stat(state: &AppState) -> Result<()> {
    let today = Utc::now().date_naive().to_string();
    let updated_at = Utc::now();
    if let Some(sqlite) = &state.sqlite {
        sqlx::query(&format!(
            r#"
            INSERT INTO {DISCOVERY_QUERY_STATS_TABLE}(stat_date, query_count, updated_at)
            VALUES (?1, 1, ?2)
            ON CONFLICT(stat_date)
            DO UPDATE SET query_count = query_count + 1, updated_at = excluded.updated_at
            "#
        ))
        .bind(&today)
        .bind(updated_at.to_rfc3339())
        .execute(sqlite.pool())
        .await?;
        return Ok(());
    }
    if let Some(postgres) = &state.postgres {
        sqlx::query(&format!(
            r#"
            INSERT INTO {DISCOVERY_QUERY_STATS_TABLE}(stat_date, query_count, updated_at)
            VALUES ($1, 1, $2)
            ON CONFLICT(stat_date)
            DO UPDATE SET query_count = {DISCOVERY_QUERY_STATS_TABLE}.query_count + 1, updated_at = excluded.updated_at
            "#
        ))
        .bind(&today)
        .bind(updated_at)
        .execute(postgres.pool())
        .await?;
        return Ok(());
    }
    let path = Path::new("query-stats").join(format!("{today}.json"));
    let mut record = state
        .data
        .read::<DiscoveryQueryStatRecord>(&path)
        .unwrap_or(DiscoveryQueryStatRecord {
            stat_date: today.clone(),
            query_count: 0,
            updated_at: String::new(),
        });
    record.query_count += 1;
    record.updated_at = updated_at.to_rfc3339();
    state.data.write(path, &record)?;
    Ok(())
}

pub(super) async fn read_discovery_query_stats(
    state: &AppState,
) -> Result<Vec<DiscoveryQueryStatRecord>> {
    if let Some(sqlite) = &state.sqlite {
        let rows = sqlx::query_as::<_, (String, i64, String)>(&format!(
            "SELECT stat_date, query_count, updated_at::text FROM {DISCOVERY_QUERY_STATS_TABLE}"
        ))
        .fetch_all(sqlite.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .map(
                |(stat_date, query_count, updated_at)| DiscoveryQueryStatRecord {
                    stat_date,
                    query_count,
                    updated_at,
                },
            )
            .collect());
    }
    if let Some(postgres) = &state.postgres {
        let rows = sqlx::query_as::<_, (String, i64, String)>(&format!(
            "SELECT stat_date, query_count, updated_at::text FROM {DISCOVERY_QUERY_STATS_TABLE}"
        ))
        .fetch_all(postgres.pool())
        .await?;
        return Ok(rows
            .into_iter()
            .map(
                |(stat_date, query_count, updated_at)| DiscoveryQueryStatRecord {
                    stat_date,
                    query_count,
                    updated_at,
                },
            )
            .collect());
    }
    let mut records = Vec::new();
    let dir = state.data.root().join("query-stats");
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(records),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let Ok(relative) = path.strip_prefix(state.data.root()) else {
            continue;
        };
        if let Ok(record) = state.data.read(relative) {
            records.push(record);
        }
    }
    Ok(records)
}

pub(super) fn filter_packages_for_local_discovery(
    state: &AppState,
    packages: Vec<ResourcePackage>,
) -> Result<Vec<ResourcePackage>> {
    let allowed_domains = local_discovery_authorized_domains(state)?;
    Ok(packages
        .into_iter()
        .filter(|package| {
            authorized_domains_cover(&allowed_domains, &package.metadata.authorized_domains)
        })
        .collect())
}

pub(super) fn local_discovery_authorized_domains(state: &AppState) -> Result<Vec<String>> {
    let document: DidDocument = state.data.read("did-document.json")?;
    let domains = document
        .oan_metadata
        .as_ref()
        .map(|metadata| metadata.authorized_domains.clone())
        .unwrap_or_default();
    validate_authorized_domain_list(&domains).map_err(anyhow::Error::msg)?;
    Ok(domains)
}

pub(super) fn validate_authorized_domain_list(
    domains: &[String],
) -> std::result::Result<(), String> {
    if domains.iter().any(|domain| domain == "*") {
        return if domains.len() == 1 {
            Ok(())
        } else {
            Err("invalid_authorized_domains".to_owned())
        };
    }
    for domain in domains {
        if domain.trim().is_empty()
            || domain != domain.trim()
            || domain.contains("..")
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err("invalid_authorized_domains".to_owned());
        }
    }
    if domains.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("invalid_authorized_domains".to_owned());
    }
    Ok(())
}

pub(super) fn authorized_domain_covers(granted: &str, requested: &str) -> bool {
    granted == requested
        || requested
            .strip_prefix(granted)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

pub(super) fn authorized_domains_cover(granted: &[String], requested: &[String]) -> bool {
    if requested.is_empty() {
        return false;
    }
    if granted.iter().any(|domain| domain == "*") {
        return true;
    }
    if granted.is_empty() {
        return false;
    }
    requested.iter().all(|requested_domain| {
        granted
            .iter()
            .any(|granted_domain| authorized_domain_covers(granted_domain, requested_domain))
    })
}

pub(super) fn query_authorized_domains_cover(
    granted: &[String],
    requested: &[String],
    policy: QueryDomainPolicy,
) -> bool {
    match policy {
        QueryDomainPolicy::Enforce => authorized_domains_cover(granted, requested),
    }
}

pub(super) fn validated_discovery_page_limit(
    limit: Option<u32>,
) -> std::result::Result<u32, ApiError> {
    let limit = limit.unwrap_or(DISCOVERY_DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > DISCOVERY_MAX_PAGE_SIZE {
        return Err(ApiError::bad_request("invalid_discovery_page_limit"));
    }
    Ok(limit)
}

pub(super) fn resource_matches_explicit_constraints(
    package: &ResourcePackage,
    query: &ResourceDiscoveryQuery,
) -> bool {
    if query
        .resource_type
        .as_ref()
        .is_some_and(|resource_type| resource_type != &package.resource_type)
    {
        return false;
    }
    if query
        .version
        .as_ref()
        .is_some_and(|version| version != &package.package_version)
    {
        return false;
    }
    if !query.capability_tags.is_empty()
        && !query
            .capability_tags
            .iter()
            .all(|tag| package.metadata.capability_tags.contains(tag))
    {
        return false;
    }
    if query.protocol.as_ref().is_some_and(|protocol| {
        let expected = protocol.to_ascii_lowercase();
        !package.metadata.protocol_bindings.iter().any(|binding| {
            binding["protocol"]
                .as_str()
                .map(|value| value.eq_ignore_ascii_case(&expected))
                .unwrap_or(false)
        }) && !package.metadata.services.iter().any(|service| {
            service
                .protocol
                .as_ref()
                .map(|value| value.eq_ignore_ascii_case(&expected))
                .unwrap_or(false)
        })
    }) {
        return false;
    }
    true
}

pub(super) fn resource_matches_exact_did_query(
    package: &ResourcePackage,
    query: &ResourceDiscoveryQuery,
) -> bool {
    let mut constraint_query = query.clone();
    constraint_query.query = None;
    resource_matches_explicit_constraints(package, &constraint_query)
}

pub(super) fn discovery_authorized_domains(bulletin: &Value, discovery_did: &str) -> Vec<String> {
    bulletin["events"]
        .as_array()
        .and_then(|events| {
            events
                .iter()
                .rev()
                .find(|event| {
                    event["subjectDid"] == discovery_did
                        && event["eventType"] == "DISCOVERY_NODE_DOMAINS_UPDATED"
                })
                .map(|event| event["payload"].clone())
        })
        .and_then(|payload| payload["authorizedDomains"].as_array().cloned())
        .map(|values| {
            values
                .into_iter()
                .filter_map(|value| value.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

pub(super) async fn query_indexed_resource_packages(
    state: &AppState,
    query: &ResourceDiscoveryQuery,
) -> Result<(Vec<ResourcePackage>, bool)> {
    if let Some(postgres) = &state.postgres {
        let mut builder: QueryBuilder<Postgres> = QueryBuilder::new(format!(
            "SELECT package_json::text FROM {DISCOVERY_PACKAGE_TABLE} WHERE lifecycle_state = "
        ));
        builder.push_bind("active");
        if let Some(resource_type) = &query.resource_type {
            builder.push(" AND resource_type = ");
            builder.push_bind(resource_type.as_str());
        } else {
            builder.push(" AND resource_type = ANY(");
            builder.push_bind(default_discoverable_resource_type_names());
            builder.push(")");
        }
        if let Some(version) = &query.version {
            builder.push(" AND version = ");
            builder.push_bind(version);
        }
        if !query.capability_tags.is_empty() {
            builder.push(" AND capability_tags @> ");
            builder.push_bind(query.capability_tags.clone());
        }
        if let Some(protocol) = &query.protocol {
            builder.push(" AND protocols && ");
            builder.push_bind(vec![protocol.to_ascii_lowercase()]);
        }
        let tag_tokens = semantic_query_tag_tokens(query);
        let query_text = query
            .query
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty());
        if let Some(text) = query_text {
            builder.push(" AND (");
            builder.push("to_tsvector('simple', tag_text) @@ plainto_tsquery('simple', ");
            builder.push_bind(text.to_ascii_lowercase());
            builder.push(") OR to_tsvector('simple', search_text) @@ plainto_tsquery('simple', ");
            builder.push_bind(text.to_ascii_lowercase());
            builder.push("))");
        }
        if !tag_tokens.is_empty() {
            builder.push(" ORDER BY ");
            builder.push("ts_rank_cd(to_tsvector('simple', tag_text), plainto_tsquery('simple', ");
            if let Some(text) = query_text {
                builder.push_bind(text.to_ascii_lowercase());
            } else {
                builder.push_bind(tag_tokens.join(" "));
            }
            builder.push(")) DESC, ");
            builder
                .push("ts_rank_cd(to_tsvector('simple', search_text), plainto_tsquery('simple', ");
            if let Some(text) = query_text {
                builder.push_bind(text.to_ascii_lowercase());
            } else {
                builder.push_bind(tag_tokens.join(" "));
            }
            builder.push(")) DESC, updated_at DESC, resource_did LIMIT ");
        } else if should_use_sql_text_prefilter(query) {
            let Some(text) = query
                .query
                .as_ref()
                .filter(|value| !value.trim().is_empty())
            else {
                unreachable!("text prefilter requires a non-empty query");
            };
            builder.push(
                " ORDER BY ts_rank_cd(to_tsvector('simple', search_text), plainto_tsquery('simple', ",
            );
            builder.push_bind(text.to_ascii_lowercase());
            builder.push(")) DESC, updated_at DESC, resource_did LIMIT ");
        } else {
            builder.push(" ORDER BY updated_at DESC, resource_did LIMIT ");
        }
        builder.push_bind(discovery_sql_candidate_limit_for_query(query));
        let rows = builder.build().fetch_all(postgres.pool()).await?;
        let packages = rows
            .into_iter()
            .map(|row| serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0)))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok((filter_packages_for_local_discovery(state, packages)?, true));
    }
    read_indexed_resource_packages(state)
        .await
        .and_then(|packages| {
            let packages = packages
                .into_iter()
                .filter(|package| should_search_resource_type(package, query))
                .collect::<Vec<_>>();
            Ok((filter_packages_for_local_discovery(state, packages)?, false))
        })
}

