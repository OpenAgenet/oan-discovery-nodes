// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn evaluate_semantic_discovery(
    state: &AppState,
    suite_path: &Path,
) -> Result<SemanticEvaluationReport> {
    let suite: SemanticEvaluationSuite =
        serde_json::from_str(&read_utf8_text_allowing_bom(suite_path)?)?;
    if suite.cases.is_empty() {
        return Err(anyhow!("semantic_evaluation_suite_empty"));
    }
    let mut reports = Vec::new();
    let mut recall5_hits = 0usize;
    let mut recall10_hits = 0usize;
    let mut reciprocal_rank_sum = 0.0_f32;
    for case in &suite.cases {
        let response = run_resource_query(state, &case.query).await?;
        let returned_dids = response
            .candidates
            .iter()
            .map(|candidate| candidate.resource_did.clone())
            .collect::<Vec<_>>();
        let first_rank = returned_dids
            .iter()
            .position(|did| case.expected_dids.iter().any(|expected| expected == did))
            .map(|index| index + 1);
        let recall_at_5 = first_rank.is_some_and(|rank| rank <= 5);
        let recall_at_10 = first_rank.is_some_and(|rank| rank <= 10);
        if recall_at_5 {
            recall5_hits += 1;
        }
        if recall_at_10 {
            recall10_hits += 1;
        }
        let reciprocal_rank = first_rank
            .filter(|rank| *rank <= 10)
            .map(|rank| 1.0 / rank as f32)
            .unwrap_or(0.0);
        reciprocal_rank_sum += reciprocal_rank;
        reports.push(SemanticEvaluationCaseReport {
            id: case.id.clone(),
            language: case.language.clone(),
            description: case.description.clone(),
            passed: recall_at_10,
            reciprocal_rank,
            returned_dids,
            expected_dids: case.expected_dids.clone(),
        });
    }
    let case_count = reports.len().max(1);
    Ok(SemanticEvaluationReport {
        suite: suite.suite,
        case_count: reports.len(),
        seed_package_count: suite.seed_packages.len() + suite.seed_resources.len(),
        recall_at_5: recall5_hits as f32 / case_count as f32,
        recall_at_10: recall10_hits as f32 / case_count as f32,
        mrr_at_10: reciprocal_rank_sum / case_count as f32,
        cases: reports,
    })
}

pub(super) async fn query_semantic_index(
    state: &AppState,
    query: &ResourceDiscoveryQuery,
) -> Result<Option<Vec<SemanticQueryHit>>> {
    if !semantic_search_available(state) {
        return Ok(None);
    }
    let engine = DiscoverySearchEngine::from_config(&state.config.semantic_search)?;
    engine.query(state, query).await
}

pub(super) async fn query_pgvector_semantic_index(
    state: &AppState,
    query: &ResourceDiscoveryQuery,
) -> Result<Option<Vec<SemanticQueryHit>>> {
    if !semantic_search_available(state) {
        return Ok(None);
    }
    let Some(text) = query
        .query
        .as_ref()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    let Some(postgres) = &state.postgres else {
        return Ok(None);
    };

    let query_embedding =
        embed_semantic_text(&state.config.semantic_search, &state.client, text).await?;
    let candidate_limit = semantic_candidate_limit(query.limit, &state.config.semantic_search);
    let mut builder = QueryBuilder::<Postgres>::new(format!(
        r#"
        SELECT
            p.package_json::text,
            (1 - (s.embedding <=> {}::vector))::float4 AS semantic_score
        FROM {DISCOVERY_SEMANTIC_INDEX_TABLE} s
        JOIN {DISCOVERY_PACKAGE_TABLE} p ON p.resource_did = s.resource_did
        WHERE p.lifecycle_state =
        "#,
        pgvector_literal(&query_embedding),
    ));
    builder.push_bind("active");
    builder.push(" AND s.lifecycle_state = ");
    builder.push_bind("active");
    builder.push(" AND s.embedding_model = ");
    builder.push_bind(&state.semantic.embedding_model);
    builder.push(" AND s.embedding_version = ");
    builder.push_bind(&state.semantic.embedding_version);

    if let Some(resource_type) = &query.resource_type {
        builder.push(" AND p.resource_type = ");
        builder.push_bind(resource_type.as_str());
    } else {
        builder.push(" AND p.resource_type = ANY(");
        builder.push_bind(default_discoverable_resource_type_names());
        builder.push(")");
    }
    if let Some(version) = &query.version {
        builder.push(" AND p.version = ");
        builder.push_bind(version);
    }
    if !query.capability_tags.is_empty()
        && state
            .config
            .semantic_search
            .filters
            .capability_tags
            .eq_ignore_ascii_case("hard")
    {
        builder.push(" AND p.capability_tags @> ");
        builder.push_bind(query.capability_tags.clone());
    }
    if let Some(protocol) = &query.protocol {
        if state
            .config
            .semantic_search
            .filters
            .protocol
            .eq_ignore_ascii_case("hard")
        {
            builder.push(" AND p.protocols && ");
            builder.push_bind(vec![protocol.to_ascii_lowercase()]);
        }
    }
    builder.push(format!(
        " ORDER BY s.embedding <=> {}::vector LIMIT ",
        pgvector_literal(&query_embedding)
    ));
    builder.push_bind(candidate_limit);

    let rows = builder.build().fetch_all(postgres.pool()).await?;
    let vector_hits = rows
        .into_iter()
        .map(|row| {
            let package = serde_json::from_str::<ResourcePackage>(&row.get::<String, _>(0))?;
            let vector_score = row.get::<f32, _>(1).clamp(0.0, 1.0);
            Ok::<_, anyhow::Error>((package, vector_score))
        })
        .collect::<Result<Vec<_>>>()?;
    let (lexical_packages, _) = query_indexed_resource_packages(state, query).await?;
    let mut hits = hybrid_semantic_hits(vector_hits, lexical_packages, query);
    if let Err(err) = apply_pgvector_intent_maxsim(state, &query_embedding, &mut hits).await {
        eprintln!("intent maxsim rerank skipped: {err}");
    }
    let allowed_domains = local_discovery_authorized_domains(state)?;
    hits.retain(|hit| {
        authorized_domains_cover(&allowed_domains, &hit.package.metadata.authorized_domains)
    });
    hits.sort_by(|a, b| b.final_score.total_cmp(&a.final_score));
    hits.truncate(query.limit as usize);
    Ok(Some(hits))
}

pub(super) async fn apply_pgvector_intent_maxsim(
    state: &AppState,
    query_embedding: &[f32],
    hits: &mut [SemanticQueryHit],
) -> Result<()> {
    let Some(postgres) = &state.postgres else {
        return Ok(());
    };
    if hits.is_empty() {
        return Ok(());
    }
    let dids = hits
        .iter()
        .map(|hit| hit.package.resource_did.clone())
        .collect::<Vec<_>>();
    let rows = sqlx::query(&format!(
        r#"
        SELECT resource_did, intent_text, intent_score
        FROM (
            SELECT
                resource_did,
                intent_text,
                (1 - (embedding <=> {}::vector))::float4 AS intent_score,
                ROW_NUMBER() OVER (
                    PARTITION BY resource_did
                    ORDER BY embedding <=> {}::vector
                ) AS rank
            FROM {DISCOVERY_INTENT_INDEX_TABLE}
            WHERE resource_did = ANY($1)
              AND lifecycle_state = 'active'
              AND embedding_model = $2
              AND embedding_version = $3
        ) ranked
        WHERE rank = 1
        "#,
        pgvector_literal(query_embedding),
        pgvector_literal(query_embedding),
    ))
    .bind(&dids)
    .bind(&state.semantic.embedding_model)
    .bind(&state.semantic.embedding_version)
    .fetch_all(postgres.pool())
    .await?;

    let maxsim_by_did = rows
        .into_iter()
        .map(|row| {
            (
                row.get::<String, _>("resource_did"),
                (
                    row.get::<f32, _>("intent_score").clamp(0.0, 1.0),
                    row.get::<String, _>("intent_text"),
                ),
            )
        })
        .collect::<HashMap<_, _>>();

    for hit in hits {
        if let Some((intent_score, intent_text)) = maxsim_by_did.get(&hit.package.resource_did) {
            if *intent_score > hit.intent_score {
                hit.intent_score = *intent_score;
                hit.matched_intent = Some(intent_text.clone());
                hit.semantic_score =
                    (0.80 * hit.semantic_score + 0.20 * intent_score).clamp(0.0, 1.0);
                hit.final_score =
                    (hit.semantic_score + hit.structured_score + 0.03).clamp(0.0, 1.0);
            }
        }
    }
    Ok(())
}

pub(super) fn hybrid_semantic_hits(
    vector_hits: Vec<(ResourcePackage, f32)>,
    lexical_packages: Vec<ResourcePackage>,
    query: &ResourceDiscoveryQuery,
) -> Vec<SemanticQueryHit> {
    let query_projection = semantic_query_projection(query);
    let mut vector_scores = HashMap::new();
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    for (package, vector_score) in vector_hits {
        vector_scores.insert(package.resource_did.clone(), vector_score.clamp(0.0, 1.0));
        if seen.insert(package.resource_did.clone()) {
            packages.push(package);
        }
    }
    for package in lexical_packages {
        if seen.insert(package.resource_did.clone()) {
            packages.push(package);
        }
    }
    let doc_tokens = packages
        .iter()
        .map(|package| {
            let projection = discovery_package_projection(package);
            let doc = search_document_from_package(0, package, &projection);
            semantic_tokens(&semantic_context_text(&doc))
        })
        .collect::<Vec<_>>();
    let mut hits = packages
        .into_iter()
        .enumerate()
        .map(|(index, package)| {
            let vector_score = vector_scores
                .get(&package.resource_did)
                .copied()
                .unwrap_or(0.0);
            let bm25_score = bm25_like_score(&query_projection.expanded_tokens, &doc_tokens, index);
            let mut hit = semantic_resource_scores(&package, query, &query_projection, bm25_score);
            hit.semantic_score = (0.45 * vector_score) + (0.55 * hit.semantic_score);
            hit.final_score = (hit.semantic_score + hit.structured_score + 0.03).clamp(0.0, 1.0);
            hit
        })
        .filter(|hit| resource_matches_explicit_constraints(&hit.package, query))
        .collect::<Vec<_>>();
    hits.sort_by(|a, b| b.final_score.total_cmp(&a.final_score));
    hits.truncate(query.limit as usize);
    hits
}

pub(super) fn semantic_candidate_limit(query_limit: u32, config: &SemanticSearchConfig) -> i64 {
    let requested = query_limit.max(1);
    let expanded = requested.saturating_mul(config.candidate_multiplier.max(1));
    expanded
        .max(25)
        .min(config.max_candidates.max(requested))
        .max(requested) as i64
}

pub(super) fn discovery_sql_candidate_limit(query_limit: u32) -> i64 {
    let requested = query_limit.max(1) as i64;
    (requested * 3).clamp(25, 5_000).max(requested)
}

pub(super) fn discovery_sql_candidate_limit_for_query(query: &ResourceDiscoveryQuery) -> i64 {
    if should_use_sql_text_prefilter(query) {
        return discovery_sql_candidate_limit(query.limit);
    }
    let requested = query.limit.max(1) as i64;
    (requested * 50).clamp(200, 5_000).max(requested)
}
