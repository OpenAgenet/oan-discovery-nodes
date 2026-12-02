// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) fn semantic_embedding_version(config: &SemanticSearchConfig) -> String {
    config.embedding.model_version.clone().unwrap_or_else(|| {
        format!(
            "1:{}:{}",
            config.embedding.provider, config.embedding.dimension
        )
    })
}

pub(super) fn semantic_search_available(state: &AppState) -> bool {
    state.config.semantic_search.enabled
        && state.semantic.enabled
        && state.semantic.healthy
        && state.postgres.is_some()
}

pub(super) fn semantic_diagnostics(
    state: &AppState,
    fallback_used: bool,
    fallback_reason: Option<String>,
) -> SemanticSearchDiagnostics {
    SemanticSearchDiagnostics {
        enabled: state.semantic.enabled,
        healthy: state.semantic.healthy,
        backend: state.semantic.backend.clone(),
        embedding_model: state.semantic.embedding_model.clone(),
        embedding_version: state.semantic.embedding_version.clone(),
        embedding_dtype: state.semantic.embedding_dtype.clone(),
        dimension: state.semantic.dimension,
        fallback_used,
        fallback_reason: fallback_reason.or_else(|| state.semantic.fallback_reason.clone()),
    }
}

pub(super) fn semantic_status_json(
    state: &AppState,
    fallback_used: bool,
    fallback_reason: Option<String>,
) -> Value {
    let diagnostics = semantic_diagnostics(state, fallback_used, fallback_reason);
    json!({
        "enabled": diagnostics.enabled,
        "healthy": diagnostics.healthy,
        "backend": diagnostics.backend,
        "fallback": state.config.semantic_search.fallback,
        "defaultMode": state.config.semantic_search.default_mode,
        "explainEnabled": state.config.semantic_search.explain_enabled,
        "embeddingProvider": state.config.semantic_search.embedding.provider,
        "embeddingModel": diagnostics.embedding_model,
        "embeddingVersion": diagnostics.embedding_version,
        "embeddingDtype": diagnostics.embedding_dtype,
        "modelPath": state.config.semantic_search.embedding.model_path,
        "dimension": diagnostics.dimension,
        "timeoutMs": state.config.semantic_search.embedding.timeout_ms,
        "batchSize": state.config.semantic_search.embedding.batch_size,
        "embeddingRequestBatchSize": state.config.semantic_search.embedding.batch_size,
        "filters": {
            "resourceType": state.config.semantic_search.filters.resource_type,
            "capabilityTags": state.config.semantic_search.filters.capability_tags,
            "protocol": state.config.semantic_search.filters.protocol
        },
        "fallbackUsed": diagnostics.fallback_used,
        "fallbackReason": diagnostics.fallback_reason,
    })
}

pub(super) fn normalize_semantic_text(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_owned()
}

pub(super) fn push_unique_text(values: &mut Vec<String>, value: impl AsRef<str>) {
    let normalized = normalize_semantic_text(value.as_ref());
    if !normalized.is_empty() && !values.iter().any(|existing| existing == &normalized) {
        values.push(normalized);
    }
}

pub(super) fn json_example_to_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            let normalized = normalize_semantic_text(text);
            (!normalized.is_empty()).then_some(normalized)
        }
        Value::Object(_) | Value::Array(_) => {
            let text = value.to_string();
            let normalized = normalize_semantic_text(&text);
            (!normalized.is_empty()).then_some(normalized.chars().take(1_000).collect())
        }
        _ => None,
    }
}

pub(super) fn search_document_from_package(
    cursor: i64,
    package: &ResourcePackage,
    projection: &DiscoveryPackageProjection,
) -> SearchDocument {
    let mut descriptions = Vec::new();
    push_unique_text(&mut descriptions, &package.metadata.description);
    let mut examples = Vec::new();
    let mut use_cases = Vec::new();
    let mut tags = package.metadata.capability_tags.clone();

    if let Some(metadata) = &package.did_document.oan_metadata {
        tags.extend(metadata.capability_tags.iter().cloned());
        if let Some(description) = &metadata.resource_description {
            if let Some(name) = &description.name {
                push_unique_text(&mut descriptions, name);
            }
            if let Some(text) = &description.description {
                push_unique_text(&mut descriptions, text);
            }
            if let Some(text) = &description.capability_description {
                push_unique_text(&mut descriptions, text);
            }
            tags.extend(description.capability_tags.iter().cloned());
            for item in description.use_case_examples.iter().take(20) {
                push_unique_text(&mut use_cases, item);
            }
            for value in description.examples.iter().take(20) {
                if let Some(text) = json_example_to_text(value) {
                    push_unique_text(&mut examples, text);
                }
            }
        }
        if let Some(description) = &metadata.agent_description {
            push_unique_text(&mut descriptions, &description.capability_description);
            tags.extend(description.capability_tags.iter().cloned());
            for item in description.use_case_examples.iter().take(20) {
                push_unique_text(&mut use_cases, item);
            }
        }
    }

    tags.sort();
    tags.dedup();
    let description = descriptions.join("\n");
    let name = package
        .did_document
        .oan_metadata
        .as_ref()
        .and_then(|metadata| metadata.resource_description.as_ref())
        .and_then(|description| description.name.clone())
        .unwrap_or_else(|| package.metadata.name.clone());
    let embedding_text = semantic_embedding_text(&SemanticEmbeddingTextInput {
        name: &name,
        resource_type: &projection.resource_type,
        description: &description,
        capability_tags: &tags,
        protocols: &projection.protocols,
        service_endpoints: &projection.service_endpoints,
        examples: &examples,
        use_cases: &use_cases,
    });
    SearchDocument {
        resource_did: package.resource_did.clone(),
        cursor,
        package_version: package.package_version.clone(),
        did_document_hash: package.did_document_hash.clone(),
        metadata_hash: package.metadata_hash.clone(),
        package_hash: package.package_hash.clone(),
        resource_type: projection.resource_type.clone(),
        lifecycle_state: projection.lifecycle_state.clone(),
        capability_tags: tags,
        protocols: projection.protocols.clone(),
        service_endpoints: projection.service_endpoints.clone(),
        name,
        description,
        examples,
        use_cases,
        tag_text: projection.tag_text.clone(),
        search_text: projection.search_text.clone(),
        semantic_source_hash: format!("sha256:{}", sha256_hex(embedding_text.as_bytes())),
    }
}

pub(super) fn semantic_search_text(values: &[String]) -> String {
    let raw_text = values
        .iter()
        .map(|value| normalize_semantic_text(value))
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let tokens = semantic_tokens(&raw_text);
    normalize_semantic_text(&format!("{} {}", raw_text.to_lowercase(), tokens.join(" ")))
}

pub(super) fn semantic_embedding_text(input: &SemanticEmbeddingTextInput<'_>) -> String {
    let mut text = String::new();
    text.push_str("Name:\n");
    text.push_str(input.name);
    text.push_str("\n\nResource type:\n");
    text.push_str(input.resource_type);
    text.push_str("\n\nDescription:\n");
    text.push_str(input.description);
    text.push_str("\n\nCapability tags:\n");
    text.push_str(&input.capability_tags.join(", "));
    text.push_str("\n\nProtocols:\n");
    text.push_str(&input.protocols.join(", "));
    text.push_str("\n\nServices:\n");
    text.push_str(&input.service_endpoints.join("\n"));
    text.push_str("\n\nExamples:\n");
    text.push_str(&input.examples.join("\n"));
    text.push_str("\n\nUse cases:\n");
    text.push_str(&input.use_cases.join("\n"));
    text.push_str("\n\nTag view:\n");
    for tag in input.capability_tags {
        text.push_str("capability ");
        text.push_str(tag);
        text.push('\n');
    }
    text.push_str("\nContext view:\n");
    text.push_str(input.name);
    text.push_str(" provides ");
    text.push_str(input.resource_type);
    text.push_str(" capabilities for ");
    text.push_str(input.description);
    text.push_str("\n\nIntent view:\n");
    for use_case in input.use_cases {
        text.push_str("User wants to ");
        text.push_str(use_case);
        text.push('\n');
    }
    for example in input.examples {
        text.push_str("Example request: ");
        text.push_str(example);
        text.push('\n');
    }
    text.chars().take(8_000).collect()
}

pub(super) fn semantic_document_text(doc: &SearchDocument) -> String {
    semantic_embedding_text(&SemanticEmbeddingTextInput {
        name: &doc.name,
        resource_type: &doc.resource_type,
        description: &doc.description,
        capability_tags: &doc.capability_tags,
        protocols: &doc.protocols,
        service_endpoints: &doc.service_endpoints,
        examples: &doc.examples,
        use_cases: &doc.use_cases,
    })
}

pub(super) fn semantic_alias_catalog() -> &'static SemanticAliasCatalog {
    static CATALOG: OnceLock<SemanticAliasCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let alias_file: SemanticAliasFile =
            serde_json::from_str(SEMANTIC_ALIASES_JSON).expect("semantic_aliases.v1.json is valid");
        let mut phrase_to_canonical = Vec::new();
        let mut canonical_to_terms = BTreeMap::new();
        for group in alias_file.groups {
            let canonical = normalize_semantic_token(&group.canonical);
            let mut terms = Vec::new();
            push_unique_text(&mut terms, &canonical);
            for term in group.terms {
                push_unique_text(&mut terms, term);
            }
            for term in &terms {
                phrase_to_canonical.push((term.to_lowercase(), canonical.clone()));
            }
            canonical_to_terms.insert(canonical, terms);
        }
        phrase_to_canonical.sort_by_key(|a| std::cmp::Reverse(a.0.chars().count()));
        SemanticAliasCatalog {
            phrase_to_canonical,
            canonical_to_terms,
        }
    })
}

pub(super) fn semantic_jieba() -> &'static Jieba {
    static JIEBA: OnceLock<Jieba> = OnceLock::new();
    JIEBA.get_or_init(Jieba::new)
}

pub(super) fn normalize_semantic_token(token: &str) -> String {
    token.trim().to_lowercase()
}

pub(super) fn technical_semantic_tokens(text: &str) -> Vec<String> {
    text.split(|ch: char| {
        !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '_' | '-' | '/' | '#'))
    })
    .filter_map(|token| {
        let token = normalize_semantic_token(token)
            .trim_matches(|ch: char| matches!(ch, '.' | ':' | '_' | '-' | '/' | '#'))
            .to_owned();
        (token.len() >= 2).then_some(token)
    })
    .collect()
}

pub(super) fn expand_semantic_aliases(tokens: &[String], raw_text: &str) -> Vec<String> {
    let catalog = semantic_alias_catalog();
    let lower_text = raw_text.to_lowercase();
    let mut expanded = tokens.to_vec();
    let mut seen = expanded.iter().cloned().collect::<HashSet<_>>();
    for (phrase, canonical) in &catalog.phrase_to_canonical {
        if lower_text.contains(phrase) || tokens.iter().any(|token| token == phrase) {
            if seen.insert(canonical.clone()) {
                expanded.push(canonical.clone());
            }
            if let Some(terms) = catalog.canonical_to_terms.get(canonical) {
                for term in terms.iter().take(8) {
                    for token in semantic_tokens_without_alias_expansion(term) {
                        if seen.insert(token.clone()) {
                            expanded.push(token);
                        }
                    }
                }
            }
        }
    }
    expanded
}

pub(super) fn semantic_tokens_without_alias_expansion(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut seen = HashSet::new();
    for token in technical_semantic_tokens(text) {
        if seen.insert(token.clone()) {
            tokens.push(token);
        }
    }
    for token in semantic_jieba().cut(text, false) {
        let normalized = normalize_semantic_token(token);
        if normalized.chars().count() >= 2 && seen.insert(normalized.clone()) {
            tokens.push(normalized);
        }
    }
    tokens
}

pub(super) fn deterministic_embedding(text: &str, dimension: usize) -> Vec<f32> {
    let dimension = dimension.max(1);
    let mut vector = vec![0.0_f32; dimension];
    let mut seen = HashSet::new();
    for token in semantic_tokens(text) {
        if !seen.insert(token.clone()) {
            continue;
        }
        let hash = sha256_hex(token.as_bytes());
        let index = usize::from_str_radix(&hash[0..8], 16).unwrap_or(0) % dimension;
        vector[index] += 1.0;
    }
    normalize_vector(vector)
}

pub(super) async fn validate_embedding_provider(
    config: &SemanticSearchConfig,
    client: &reqwest::Client,
) -> Result<()> {
    match EmbeddingProviderKind::from_config(&config.embedding)? {
        EmbeddingProviderKind::DeterministicLocal => {
            let probe = deterministic_embedding("oan semantic probe", config.embedding.dimension);
            validate_embedding_vector(&probe, config.embedding.dimension)?;
            Ok(())
        }
        EmbeddingProviderKind::HttpEmbedding => {
            let health_endpoint = config
                .embedding
                .health_endpoint
                .as_deref()
                .ok_or_else(|| anyhow!("http_embedding_health_endpoint_required"))?;
            let health = client
                .get(health_endpoint)
                .timeout(StdDuration::from_millis(config.embedding.timeout_ms))
                .send()
                .await?
                .error_for_status()?
                .json::<HttpEmbeddingHealthResponse>()
                .await?;
            if !health.ready {
                return Err(anyhow!("http_embedding_provider_not_ready"));
            }
            if health.model != config.embedding.model_name {
                return Err(anyhow!("http_embedding_model_mismatch:{}", health.model));
            }
            if health.dimension != config.embedding.dimension {
                return Err(anyhow!(
                    "http_embedding_dimension_mismatch:{}",
                    health.dimension
                ));
            }
            if config.embedding.strict_model_version {
                let expected = config
                    .embedding
                    .model_version
                    .as_deref()
                    .ok_or_else(|| anyhow!("strict_model_version_requires_modelVersion"))?;
                let actual = health
                    .embedding_version
                    .as_deref()
                    .ok_or_else(|| anyhow!("http_embedding_version_missing"))?;
                if actual != expected {
                    return Err(anyhow!("http_embedding_version_mismatch:{actual}"));
                }
            }
            if let Some(expected) = config.embedding.dtype.as_deref() {
                let actual = health
                    .dtype
                    .as_deref()
                    .ok_or_else(|| anyhow!("http_embedding_dtype_missing"))?;
                if actual != expected {
                    return Err(anyhow!("http_embedding_dtype_mismatch:{actual}"));
                }
            }
            let probe = embed_semantic_text(config, client, "oan semantic probe").await?;
            validate_embedding_vector(&probe, config.embedding.dimension)
        }
    }
}

pub(super) async fn embed_semantic_text(
    config: &SemanticSearchConfig,
    client: &reqwest::Client,
    text: &str,
) -> Result<Vec<f32>> {
    embed_semantic_texts(config, client, &[text.to_owned()])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("embedding_vector_missing"))
}

pub(super) async fn embed_semantic_texts(
    config: &SemanticSearchConfig,
    client: &reqwest::Client,
    texts: &[String],
) -> Result<Vec<Vec<f32>>> {
    if texts.is_empty() {
        return Ok(vec![]);
    }
    let texts = texts
        .iter()
        .map(|text| bounded_embedding_text(text, config.embedding.max_input_chars))
        .collect::<Vec<_>>();
    match EmbeddingProviderKind::from_config(&config.embedding)? {
        EmbeddingProviderKind::DeterministicLocal => Ok(texts
            .iter()
            .map(|text| deterministic_embedding(text, config.embedding.dimension))
            .collect()),
        EmbeddingProviderKind::HttpEmbedding => {
            let endpoint = config
                .embedding
                .endpoint
                .as_deref()
                .ok_or_else(|| anyhow!("http_embedding_endpoint_required"))?;
            let mut vectors = Vec::with_capacity(texts.len());
            for chunk in texts.chunks(config.embedding.batch_size.max(1)) {
                let response = client
                    .post(endpoint)
                    .timeout(StdDuration::from_millis(config.embedding.timeout_ms))
                    .json(&HttpEmbeddingRequest {
                        model: config.embedding.model_name.clone(),
                        input: chunk.to_vec(),
                    })
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<HttpEmbeddingResponse>()
                    .await?;
                if response.model != config.embedding.model_name {
                    return Err(anyhow!("http_embedding_model_mismatch:{}", response.model));
                }
                if response.dimension != config.embedding.dimension {
                    return Err(anyhow!(
                        "http_embedding_dimension_mismatch:{}",
                        response.dimension
                    ));
                }
                if config.embedding.strict_model_version {
                    let expected = config
                        .embedding
                        .model_version
                        .as_deref()
                        .ok_or_else(|| anyhow!("strict_model_version_requires_modelVersion"))?;
                    if response.embedding_version != expected {
                        return Err(anyhow!(
                            "http_embedding_version_mismatch:{}",
                            response.embedding_version
                        ));
                    }
                }
                if let Some(expected) = config.embedding.dtype.as_deref() {
                    let actual = response
                        .dtype
                        .as_deref()
                        .ok_or_else(|| anyhow!("http_embedding_response_dtype_missing"))?;
                    if actual != expected {
                        return Err(anyhow!("http_embedding_response_dtype_mismatch:{actual}"));
                    }
                }
                if response.vectors.len() != chunk.len() {
                    return Err(anyhow!(
                        "http_embedding_vectors_count_mismatch:{}:{}",
                        response.vectors.len(),
                        chunk.len()
                    ));
                }
                for vector in response.vectors {
                    validate_embedding_vector(&vector, config.embedding.dimension)?;
                    vectors.push(normalize_vector(vector));
                }
            }
            Ok(vectors)
        }
    }
}

pub(super) fn bounded_embedding_text(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars.max(1)).collect()
}

pub(super) fn validate_embedding_vector(vector: &[f32], dimension: usize) -> Result<()> {
    if vector.len() != dimension {
        return Err(anyhow!(
            "embedding_dimension_mismatch:{}:{}",
            vector.len(),
            dimension
        ));
    }
    if vector.iter().any(|value| !value.is_finite()) {
        return Err(anyhow!("embedding_vector_contains_non_finite_value"));
    }
    Ok(())
}

pub(super) fn semantic_tokens(text: &str) -> Vec<String> {
    let tokens = semantic_tokens_without_alias_expansion(text);
    expand_semantic_aliases(&tokens, text)
}

pub(super) fn semantic_query_projection(query: &ResourceDiscoveryQuery) -> SemanticQueryProjection {
    let raw_text = query.query.as_deref().unwrap_or_default().trim().to_owned();
    let mut explicit_terms = HashSet::new();
    if let Some(resource_type) = &query.resource_type {
        explicit_terms.insert(resource_type.as_str().to_owned());
    }
    if let Some(protocol) = &query.protocol {
        explicit_terms.insert(protocol.to_ascii_lowercase());
    }
    explicit_terms.extend(
        query
            .capability_tags
            .iter()
            .map(|tag| tag.to_ascii_lowercase()),
    );

    let tokens = semantic_tokens_without_alias_expansion(&raw_text);
    let mut expanded_tokens = expand_semantic_aliases(&tokens, &raw_text);
    for term in &explicit_terms {
        for token in semantic_tokens(term) {
            if !expanded_tokens.iter().any(|existing| existing == &token) {
                expanded_tokens.push(token);
            }
        }
    }
    SemanticQueryProjection { expanded_tokens }
}

pub(super) fn semantic_query_tag_tokens(query: &ResourceDiscoveryQuery) -> Vec<String> {
    let mut tokens = Vec::new();
    if let Some(resource_type) = &query.resource_type {
        tokens.extend(semantic_tokens(resource_type.as_str()));
    }
    if let Some(protocol) = &query.protocol {
        tokens.extend(semantic_tokens(protocol));
    }
    for tag in &query.capability_tags {
        tokens.extend(semantic_tokens(tag));
    }
    let query_text = query.query.as_deref().unwrap_or_default();
    if !query_text.trim().is_empty() {
        tokens.extend(semantic_tokens(query_text));
    }
    let mut seen = HashSet::new();
    tokens
        .into_iter()
        .filter(|token| seen.insert(token.clone()))
        .collect()
}

pub(super) fn semantic_tag_text(doc: &SearchDocument) -> String {
    [
        doc.resource_did.as_str(),
        doc.resource_type.as_str(),
        &doc.capability_tags.join(" "),
        &doc.protocols.join(" "),
        &doc.service_endpoints.join(" "),
        doc.tag_text.as_str(),
    ]
    .join(" ")
}

pub(super) fn semantic_context_text(doc: &SearchDocument) -> String {
    [
        doc.name.as_str(),
        doc.resource_type.as_str(),
        doc.description.as_str(),
        &doc.capability_tags.join(" "),
        &doc.protocols.join(" "),
        &doc.use_cases.join(" "),
        &doc.examples.join(" "),
        doc.search_text.as_str(),
    ]
    .join(" ")
}

pub(super) fn semantic_lexical_text(doc: &SearchDocument) -> String {
    let tag_text = semantic_tag_text(doc);
    let context_text = semantic_context_text(doc);
    format!("{tag_text} {tag_text} {context_text}")
}

pub(super) fn semantic_intent_texts(doc: &SearchDocument) -> Vec<String> {
    let mut texts = Vec::new();
    for value in &doc.use_cases {
        push_unique_text(&mut texts, value);
    }
    for value in &doc.examples {
        push_unique_text(&mut texts, value);
    }
    if !doc.description.is_empty() {
        push_unique_text(
            &mut texts,
            format!("Find a {} for {}", doc.resource_type, doc.description),
        );
        push_unique_text(
            &mut texts,
            format!("Use {} to {}", doc.name, doc.description),
        );
    }
    for tag in &doc.capability_tags {
        push_unique_text(&mut texts, format!("Find a resource for capability {tag}"));
    }
    texts.into_iter().take(16).collect()
}

pub(super) fn semantic_intent_documents(doc: &SearchDocument) -> Vec<IntentDocument> {
    semantic_intent_texts(doc)
        .into_iter()
        .enumerate()
        .map(|(index, intent_text)| {
            let intent_kind = if doc.use_cases.iter().any(|value| value == &intent_text) {
                "use_case"
            } else if doc.examples.iter().any(|value| value == &intent_text) {
                "example"
            } else {
                "pseudo_query"
            };
            let intent_id = format!("intent-{:02}", index + 1);
            IntentDocument {
                resource_did: doc.resource_did.clone(),
                intent_id,
                intent_kind: intent_kind.to_owned(),
                semantic_source_hash: format!("sha256:{}", sha256_hex(intent_text.as_bytes())),
                intent_text,
                resource_type: doc.resource_type.clone(),
                lifecycle_state: doc.lifecycle_state.clone(),
            }
        })
        .collect()
}

pub(super) fn token_counts(tokens: &[String]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for token in tokens {
        *counts.entry(token.clone()).or_insert(0) += 1;
    }
    counts
}

pub(super) fn weighted_token_similarity(query_tokens: &[String], text: &str) -> f32 {
    if query_tokens.is_empty() {
        return 0.0;
    }
    let doc_tokens = semantic_tokens(text);
    if doc_tokens.is_empty() {
        return 0.0;
    }
    let doc_counts = token_counts(&doc_tokens);
    let matched = query_tokens
        .iter()
        .filter(|token| doc_counts.contains_key(*token))
        .count();
    (matched as f32 / query_tokens.len() as f32).clamp(0.0, 1.0)
}

pub(super) fn bm25_like_score(
    query_tokens: &[String],
    documents: &[Vec<String>],
    index: usize,
) -> f32 {
    if query_tokens.is_empty() || documents.is_empty() || index >= documents.len() {
        return 0.0;
    }
    let doc_tokens = &documents[index];
    if doc_tokens.is_empty() {
        return 0.0;
    }
    let doc_counts = token_counts(doc_tokens);
    let avg_len = documents
        .iter()
        .map(|tokens| tokens.len() as f32)
        .sum::<f32>()
        / documents.len() as f32;
    let doc_len = doc_tokens.len() as f32;
    let k1 = 1.2_f32;
    let b = 0.75_f32;
    let mut score = 0.0;
    let mut unique_query_terms = HashSet::new();
    for token in query_tokens {
        if !unique_query_terms.insert(token) {
            continue;
        }
        let Some(tf) = doc_counts.get(token).copied() else {
            continue;
        };
        let doc_freq = documents
            .iter()
            .filter(|tokens| tokens.contains(token))
            .count() as f32;
        let idf = (((documents.len() as f32 - doc_freq + 0.5) / (doc_freq + 0.5)) + 1.0).ln();
        let tf = tf as f32;
        score += idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * doc_len / avg_len.max(1.0)));
    }
    (score / (score + 3.0)).clamp(0.0, 1.0)
}

pub(super) fn semantic_resource_scores(
    package: &ResourcePackage,
    query: &ResourceDiscoveryQuery,
    query_projection: &SemanticQueryProjection,
    bm25_score: f32,
) -> SemanticQueryHit {
    let projection = discovery_package_projection(package);
    let doc = search_document_from_package(0, package, &projection);
    let tag_score =
        weighted_token_similarity(&query_projection.expanded_tokens, &semantic_tag_text(&doc));
    let context_score = weighted_token_similarity(
        &query_projection.expanded_tokens,
        &semantic_context_text(&doc),
    );
    let (intent_score, matched_intent) = semantic_intent_texts(&doc)
        .into_iter()
        .map(|intent| {
            let score = weighted_token_similarity(&query_projection.expanded_tokens, &intent);
            (score, intent)
        })
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .filter(|(score, _)| *score > 0.0)
        .map(|(score, intent)| (score, Some(intent)))
        .unwrap_or((0.0, None));
    let structured_score = semantic_structured_score(package, query);
    let (tag_weight, context_weight, tag_bonus) = if query.resource_type.is_some() {
        (0.25, 0.25, 0.0)
    } else {
        let tag_bonus = if tag_score > 0.0 { 0.04 } else { 0.0 };
        (0.34, 0.16, tag_bonus)
    };
    let semantic_score = (0.30 * bm25_score)
        + (tag_weight * tag_score)
        + (context_weight * context_score)
        + (0.20 * intent_score);
    let final_score = (semantic_score + structured_score + tag_bonus).clamp(0.0, 1.0);
    SemanticQueryHit {
        package: package.clone(),
        semantic_score,
        bm25_score,
        tag_score,
        context_score,
        intent_score,
        structured_score,
        final_score,
        matched_intent,
    }
}

pub(super) fn text_has_cjk(text: &str) -> bool {
    text.chars()
        .any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch))
}

pub(super) fn should_use_sql_text_prefilter(query: &ResourceDiscoveryQuery) -> bool {
    query
        .query
        .as_deref()
        .map(|text| {
            let trimmed = text.trim();
            !trimmed.is_empty() && !text_has_cjk(trimmed)
        })
        .unwrap_or(false)
}

pub(super) fn rank_resource_packages_semantically(
    packages: Vec<ResourcePackage>,
    query: &ResourceDiscoveryQuery,
) -> Vec<SemanticQueryHit> {
    let query_projection = semantic_query_projection(query);
    let doc_tokens = packages
        .iter()
        .map(|package| {
            let projection = discovery_package_projection(package);
            let doc = search_document_from_package(0, package, &projection);
            semantic_tokens(&semantic_lexical_text(&doc))
        })
        .collect::<Vec<_>>();
    let has_semantic_terms = !query_projection.expanded_tokens.is_empty();
    let mut hits = packages
        .iter()
        .enumerate()
        .filter(|(_, package)| resource_matches_explicit_constraints(package, query))
        .map(|(index, package)| {
            let bm25_score = bm25_like_score(&query_projection.expanded_tokens, &doc_tokens, index);
            semantic_resource_scores(package, query, &query_projection, bm25_score)
        })
        .filter(|hit| !has_semantic_terms || hit.final_score > 0.0)
        .collect::<Vec<_>>();
    hits.sort_by(|a, b| {
        b.final_score
            .total_cmp(&a.final_score)
            .then_with(|| {
                b.package
                    .metadata
                    .updated_at
                    .cmp(&a.package.metadata.updated_at)
            })
            .then_with(|| a.package.resource_did.cmp(&b.package.resource_did))
    });
    hits
}

pub(super) fn semantic_match_reason(hit: &SemanticQueryHit) -> String {
    let mut reasons = Vec::new();
    if hit.bm25_score > 0.0 {
        reasons.push("lexical terms");
    }
    if hit.tag_score > 0.0 {
        reasons.push("capability tags or protocols");
    }
    if hit.context_score > 0.0 {
        reasons.push("resource context");
    }
    if hit.intent_score > 0.0 {
        reasons.push("examples or use cases");
    }
    if hit.structured_score > 0.0 {
        reasons.push("explicit filters");
    }
    if reasons.is_empty() {
        "No semantic match above zero; returned only by structured eligibility.".to_owned()
    } else {
        format!("Matched by {}.", reasons.join(", "))
    }
}

pub(super) fn normalize_vector(mut vector: Vec<f32>) -> Vec<f32> {
    let norm = vector.iter().map(|value| value * value).sum::<f32>().sqrt();
    if norm > 0.0 {
        for value in &mut vector {
            *value /= norm;
        }
    }
    vector
}

pub(super) fn pgvector_literal(vector: &[f32]) -> String {
    format!(
        "'[{}]'",
        vector
            .iter()
            .map(|value| format!("{value:.8}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

pub(super) fn semantic_structured_score(
    package: &ResourcePackage,
    query: &ResourceDiscoveryQuery,
) -> f32 {
    let mut score = 0.0;
    if query
        .resource_type
        .as_ref()
        .is_some_and(|resource_type| resource_type == &package.resource_type)
    {
        score += 0.10;
    }
    if !query.capability_tags.is_empty() {
        let overlap = query
            .capability_tags
            .iter()
            .filter(|tag| package.metadata.capability_tags.contains(tag))
            .count();
        score += (overlap as f32 / query.capability_tags.len() as f32) * 0.15;
    }
    if query.protocol.as_ref().is_some_and(|protocol| {
        package.metadata.services.iter().any(|service| {
            service
                .protocol
                .as_ref()
                .map(|candidate| candidate.eq_ignore_ascii_case(protocol))
                .unwrap_or(false)
        }) || package.metadata.protocol_bindings.iter().any(|binding| {
            binding["protocol"]
                .as_str()
                .map(|candidate| candidate.eq_ignore_ascii_case(protocol))
                .unwrap_or(false)
        })
    }) {
        score += 0.05;
    }
    score
}

pub(super) fn is_user_consumable_resource_type(resource_type: &ResourceType) -> bool {
    matches!(
        resource_type,
        ResourceType::AgentService
            | ResourceType::Skill
            | ResourceType::McpServer
            | ResourceType::ToolApi
    )
}

pub(super) fn should_search_resource_type(
    package: &ResourcePackage,
    query: &ResourceDiscoveryQuery,
) -> bool {
    query.resource_type.is_some() || is_user_consumable_resource_type(&package.resource_type)
}

pub(super) fn default_discoverable_resource_type_names() -> Vec<String> {
    ["agent_service", "skill", "mcp_server", "tool_api"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect()
}

pub(super) fn discovery_package_projection(
    package: &ResourcePackage,
) -> DiscoveryPackageProjection {
    let mut protocols = package
        .metadata
        .protocol_bindings
        .iter()
        .filter_map(|binding| binding["protocol"].as_str())
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>();
    protocols.extend(
        package
            .metadata
            .services
            .iter()
            .filter_map(|service| service.protocol.as_ref())
            .map(|value| value.to_ascii_lowercase()),
    );
    protocols.sort();
    protocols.dedup();

    let mut service_endpoints = package
        .metadata
        .services
        .iter()
        .map(|service| service.service_endpoint.clone())
        .collect::<Vec<_>>();
    service_endpoints.sort();
    service_endpoints.dedup();

    let search_text = semantic_search_text(&[
        package.resource_did.clone(),
        package.resource_type.as_str().to_owned(),
        package.metadata.name.clone(),
        package.metadata.description.clone(),
        package.metadata.capability_tags.join(" "),
        protocols.join(" "),
        service_endpoints.join(" "),
    ]);
    let tag_text = semantic_search_text(&[
        package.resource_did.clone(),
        package.resource_type.as_str().to_owned(),
        package.metadata.capability_tags.join(" "),
        protocols.join(" "),
        service_endpoints.join(" "),
    ]);

    DiscoveryPackageProjection {
        resource_type: package.resource_type.as_str().to_owned(),
        lifecycle_state: package.metadata.lifecycle_state.clone(),
        capability_tags: package.metadata.capability_tags.clone(),
        protocols,
        service_endpoints,
        tag_text,
        search_text,
    }
}
