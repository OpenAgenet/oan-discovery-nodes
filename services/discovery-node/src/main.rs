#![recursion_limit = "256"]

// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

mod admission;
mod app;
mod bootstrap;
mod capability;
mod config;
mod error;
mod index;
mod query;
mod rejected_packages;
mod runtime_config;
mod semantic_index;
mod semantic_query;
mod semantic_rebuild;
mod semantic_text;
mod status;
mod sync;
use admission::{spawn_worker, AdmissionMode, AdmissionState, WorkerInput};
use bootstrap::*;
use capability::*;
use config::*;
use error::{ApiError, ApiResult};
use index::*;
use query::*;
use rejected_packages::*;
use semantic_index::*;
use semantic_query::*;
use semantic_rebuild::*;
use semantic_text::*;
use status::*;
use sync::*;

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{Datelike, Utc};
use futures::TryStreamExt;
use jieba_rs::Jieba;
use oan_core::{
    CryptoSuite, DidDocument, ImplementationLink, OanMetadata, ProtocolBinding,
    ResourceDescription, ResourceType, ServiceEndpoint, SubjectType, VerificationMethod,
};
use oan_credentials::OanIdentity;
use oan_crypto::{
    canonical_json_value, generate_ed25519_keypair, hash_json_with_suite, private_key_jwk,
    public_key_jwk, public_key_multibase, sha256_hex, sign_bytes_multibase,
    sign_oan_data_integrity, signing_key_from_private_key_jwk, verify_bytes_multibase,
    verify_did_document_proof, verify_did_document_proof_standard_blocking,
    verify_did_document_proof_standard_value_blocking, verifying_key_from_method, SigningKey,
    VerifyingKey,
};
use oan_package::{
    hash_resource_metadata_with_suite, ResourceMetadata, ResourcePackage, ResourcePackageClaims,
    RootProof,
};
use oan_protocol::infrastructure_admission::InfrastructureAdmissionBinding;
use oan_protocol::{
    HealthResponse, ResourceDiscoveryCandidate, ResourceDiscoveryQuery, ResourceDiscoveryResponse,
};
use oan_semantic_recommender::{
    DiscoverySuggestionContext, DiscoverySuggestionInput, SemanticRecommender,
};
use oan_service_security::{find_relationship_method, VerificationRelationship};
use oan_storage::{DatabaseBackend, DatabaseConfig, JsonStore, PostgresJsonStore, SqliteJsonStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row, Sqlite};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    io::{BufWriter, Write},
    net::SocketAddr,
    path::Path,
    sync::{Arc, OnceLock},
    time::{Duration as StdDuration, Instant},
};
use tokio::sync::{Mutex, Notify};
use tokio::time::{sleep, Duration as TokioDuration};
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};

const DISCOVERY_SYNC_STATE_TABLE: &str = "discovery_sync_state";
const DISCOVERY_PACKAGE_TABLE: &str = "discovery_packages";
const DISCOVERY_REJECTED_TABLE: &str = "discovery_rejected_packages";
const DISCOVERY_SEMANTIC_INDEX_TABLE: &str = "discovery_semantic_index";
const DISCOVERY_INTENT_INDEX_TABLE: &str = "discovery_intent_index";
const DISCOVERY_INDEX_STATS_CACHE_TTL_MS: u64 = 60_000;
const DISCOVERY_CDN_CURSOR_KEY: &str = "cdn_publication_cursor";
const DISCOVERY_QUERY_STATS_TABLE: &str = "discovery_query_stats";
const DEFAULT_SEMANTIC_DIMENSION: usize = 64;
const SEMANTIC_ALIASES_JSON: &str = include_str!("semantic_aliases.v1.json");
const REJECT_REASON_RESOURCE_PACKAGE_UNAVAILABLE: &str = "resource_package_unavailable";
const REJECT_STATUS_LATE: &str = "late";
const REJECT_STATUS_DEAD: &str = "dead";
const LATE_PACKAGE_RETRY_INTERVAL_SECONDS: u64 = 120;
const LATE_PACKAGE_MAX_RETRY_COUNT: u64 = 3;
const LATE_PACKAGE_MAX_ITEMS: usize = 100;
const DISCOVERY_DEFAULT_PAGE_SIZE: u32 = 100;
const DISCOVERY_MAX_PAGE_SIZE: u32 = 500;
const DISCOVERY_SEMANTIC_REBUILD_PAGE_SIZE: u32 = 100;
const DISCOVERY_SEMANTIC_RESOURCE_BATCH_SIZE: usize = 40;
const DISCOVERY_INDEX_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
const DISCOVERY_INDEX_PAGE_BYTES: usize = 32 * 1024 * 1024;
#[cfg(not(test))]
const LATE_PACKAGE_IDLE_STOP_CYCLES: u64 = 5;

#[derive(Clone, Copy, Debug, Default)]
struct SemanticCompensationOutcome {
    processed: usize,
    failed: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LatePackageRetryExit {
    Idle,
    Suspended,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct DiscoverySyncRequest {
    #[serde(rename = "maxPublications", default)]
    max_publications: Option<usize>,
    #[serde(rename = "cursorHint", default)]
    cursor_hint: Option<i64>,

    /// Explicit operator-triggered repair replay. Repair items may have a
    /// publication cursor at or below the current watermark; the watermark
    /// itself is never moved backwards.
    #[serde(default)]
    repair: bool,
    #[serde(default)]
    items: Vec<DiscoveryNotificationItem>,
    #[serde(rename = "admissionEpoch", default)]
    admission_epoch: Option<u64>,
    #[serde(rename = "admissionBinding", default)]
    admission_binding: Option<InfrastructureAdmissionBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct DiscoveryNotificationItem {
    #[serde(rename = "resourceDid")]
    resource_did: String,
    // Kept in the notification contract for audit/compatibility. The discovery
    // node indexes the current CDN package and validates the package itself.
    #[allow(dead_code)]
    #[serde(rename = "packageVersion")]
    package_version: String,
    #[serde(rename = "publicationCursor")]
    publication_cursor: i64,
    #[allow(dead_code)]
    #[serde(rename = "packageHash")]
    package_hash: String,
    #[allow(dead_code)]
    #[serde(rename = "metadataHash")]
    metadata_hash: String,
    #[allow(dead_code)]
    #[serde(rename = "didDocumentHash")]
    did_document_hash: String,
    #[serde(rename = "resourceType", default)]
    resource_type: Option<String>,
    #[serde(rename = "capabilityTags", default)]
    capability_tags: Vec<String>,
    #[serde(rename = "authorizedDomains", default)]
    authorized_domains: Vec<String>,
}

#[derive(Clone, Debug)]
enum PackageFetchOutcome {
    Found(Box<FetchedResourcePackage>),
    Unavailable(String),
    PermanentFailure(String),
}

#[derive(Clone, Debug)]
struct FetchedResourcePackage {
    package: ResourcePackage,
    raw_did_document: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct RejectedPackageBackfillRequest {
    #[serde(rename = "maxItems", default)]
    max_items: Option<usize>,
    #[serde(rename = "resourceDids", default)]
    resource_dids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct ResolvedRejectedPackageCleanupRequest {
    #[serde(rename = "dryRun", default = "default_true")]
    dry_run: bool,
    #[serde(rename = "maxItems", default)]
    max_items: Option<usize>,
    #[serde(rename = "resourceDids", default)]
    resource_dids: Vec<String>,
}

impl Default for ResolvedRejectedPackageCleanupRequest {
    fn default() -> Self {
        Self {
            dry_run: true,
            max_items: None,
            resource_dids: vec![],
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct IndexedResourceVisibilityRequest {
    #[serde(rename = "resourceDids")]
    resource_dids: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct DiscoveryPageQuery {
    #[serde(rename = "afterCursor", default)]
    after_cursor: Option<i64>,
    #[serde(rename = "afterResourceDid", default)]
    after_resource_did: Option<String>,
    #[serde(rename = "afterKey", default)]
    after_key: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Clone)]
struct AppState {
    data: JsonStore,
    index: JsonStore,
    config: Config,
    did: String,
    signing_key: SigningKey,
    sqlite: Option<SqliteJsonStore>,
    postgres: Option<PostgresJsonStore>,
    semantic: SemanticRuntimeState,
    recommender: Arc<SemanticRecommender>,
    client: reqwest::Client,
    resource_sync_lock: Arc<Mutex<()>>,
    semantic_index_running: Arc<AtomicBool>,
    semantic_index_notify: Arc<Notify>,
    #[cfg(not(test))]
    late_package_retry_running: Arc<AtomicBool>,
    index_stats_cache: Arc<Mutex<Option<CachedIndexStats>>>,
    infrastructure_admission: AdmissionState,
}

#[derive(Clone, Debug)]
struct SemanticRuntimeState {
    enabled: bool,
    healthy: bool,
    backend: String,
    fallback_reason: Option<String>,
    embedding_model: String,
    embedding_version: String,
    embedding_dtype: Option<String>,
    dimension: usize,
}

impl SemanticRuntimeState {
    fn disabled(reason: impl Into<String>, config: &SemanticSearchConfig) -> Self {
        Self {
            enabled: false,
            healthy: false,
            backend: config.engine.clone(),
            fallback_reason: Some(reason.into()),
            embedding_model: config.embedding.model_name.clone(),
            embedding_version: semantic_embedding_version(config),
            embedding_dtype: config.embedding.dtype.clone(),
            dimension: config.embedding.dimension,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiscoverySearchEngine {
    PgVector,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SemanticRebuildStage {
    Both,
    Context,
    Intent,
}

impl SemanticRebuildStage {
    fn from_arg(value: &str) -> Result<Self> {
        match value {
            "both" => Ok(Self::Both),
            "context" => Ok(Self::Context),
            "intent" => Ok(Self::Intent),
            value => Err(anyhow!("unsupported_semantic_rebuild_stage:{value}")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::Context => "context",
            Self::Intent => "intent",
        }
    }

    fn includes_context(self) -> bool {
        matches!(self, Self::Both | Self::Context)
    }

    fn includes_intent(self) -> bool {
        matches!(self, Self::Both | Self::Intent)
    }
}

impl DiscoverySearchEngine {
    fn from_config(config: &SemanticSearchConfig) -> Result<Self> {
        match config.engine.as_str() {
            "pgvector" => Ok(Self::PgVector),
            "grail" => Err(anyhow!("grail_engine_not_implemented")),
            value => Err(anyhow!("unsupported_semantic_engine:{value}")),
        }
    }

    async fn initialize(
        &self,
        postgres: &PostgresJsonStore,
        config: &SemanticSearchConfig,
    ) -> Result<()> {
        match self {
            Self::PgVector => initialize_semantic_postgres(postgres, config).await,
        }
    }

    async fn upsert_batch(
        &self,
        state: &AppState,
        projected: &[DiscoveryProjectedPackage<'_>],
        stage: SemanticRebuildStage,
    ) -> Result<()> {
        match self {
            Self::PgVector => upsert_pgvector_semantic_index_batch(state, projected, stage).await,
        }
    }

    async fn query(
        &self,
        state: &AppState,
        query: &ResourceDiscoveryQuery,
    ) -> Result<Option<Vec<SemanticQueryHit>>> {
        match self {
            Self::PgVector => query_pgvector_semantic_index(state, query).await,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EmbeddingProviderKind {
    DeterministicLocal,
    HttpEmbedding,
}

impl EmbeddingProviderKind {
    fn from_config(config: &SemanticEmbeddingConfig) -> Result<Self> {
        match config.provider.as_str() {
            "deterministic-local" => Ok(Self::DeterministicLocal),
            "http-embedding" => Ok(Self::HttpEmbedding),
            "local" | "local-model" => Err(anyhow!("local_embedding_provider_not_wired")),
            value => Err(anyhow!("unsupported_embedding_provider:{value}")),
        }
    }
}

#[derive(Debug, Serialize)]
struct HttpEmbeddingRequest {
    model: String,
    input: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct HttpEmbeddingResponse {
    model: String,
    #[serde(rename = "embeddingVersion", alias = "embedding_version")]
    embedding_version: String,
    #[serde(default)]
    dtype: Option<String>,
    dimension: usize,
    vectors: Vec<Vec<f32>>,
}

#[derive(Debug, Deserialize)]
struct HttpEmbeddingHealthResponse {
    model: String,
    #[serde(rename = "embeddingVersion", alias = "embedding_version")]
    embedding_version: Option<String>,
    #[serde(default)]
    dtype: Option<String>,
    dimension: usize,
    #[serde(default)]
    ready: bool,
}

#[derive(Clone, Debug)]
struct CachedIndexStats {
    captured_at: Instant,
    body: Value,
}

#[derive(Clone, Debug)]
struct DiscoveryPackageProjection {
    resource_type: String,
    lifecycle_state: String,
    capability_tags: Vec<String>,
    protocols: Vec<String>,
    service_endpoints: Vec<String>,
    tag_text: String,
    search_text: String,
}

struct DiscoveryProjectedPackage<'a> {
    cursor: i64,
    package: &'a ResourcePackage,
    package_json: Value,
    projection: DiscoveryPackageProjection,
}

#[derive(Clone, Debug)]
struct CursorPage<T> {
    items: Vec<T>,
    next_cursor: i64,
    next_resource_did: Option<String>,
    has_more: bool,
}

#[derive(Clone, Debug)]
struct KeyPage<T> {
    items: Vec<T>,
    next_key: Option<String>,
    has_more: bool,
}

#[derive(Clone, Debug)]
struct SearchDocument {
    resource_did: String,
    cursor: i64,
    package_version: String,
    did_document_hash: String,
    metadata_hash: String,
    package_hash: String,
    resource_type: String,
    lifecycle_state: String,
    capability_tags: Vec<String>,
    protocols: Vec<String>,
    service_endpoints: Vec<String>,
    name: String,
    description: String,
    examples: Vec<String>,
    use_cases: Vec<String>,
    tag_text: String,
    search_text: String,
    semantic_source_hash: String,
}

#[derive(Clone, Debug)]
struct IntentDocument {
    resource_did: String,
    intent_id: String,
    intent_kind: String,
    intent_text: String,
    resource_type: String,
    lifecycle_state: String,
    semantic_source_hash: String,
}

#[derive(Clone, Debug)]
struct SemanticQueryHit {
    package: ResourcePackage,
    semantic_score: f32,
    bm25_score: f32,
    tag_score: f32,
    context_score: f32,
    intent_score: f32,
    structured_score: f32,
    final_score: f32,
    matched_intent: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SemanticAliasFile {
    groups: Vec<SemanticAliasGroup>,
}

#[derive(Debug, Deserialize)]
struct SemanticAliasGroup {
    canonical: String,
    terms: Vec<String>,
}

#[derive(Clone, Debug)]
struct SemanticAliasCatalog {
    phrase_to_canonical: Vec<(String, String)>,
    canonical_to_terms: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug)]
struct SemanticQueryProjection {
    expanded_tokens: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct SemanticSearchDiagnostics {
    enabled: bool,
    healthy: bool,
    backend: String,
    embedding_model: String,
    embedding_version: String,
    embedding_dtype: Option<String>,
    dimension: usize,
    fallback_used: bool,
    fallback_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct DiscoveryQueryMetrics {
    backend: String,
    candidate_count: usize,
    returned_count: usize,
    elapsed_ms: u128,
    used_indexed_prefilter: bool,
}

#[derive(Debug, Serialize)]
struct SemanticRebuildReport {
    stage: String,
    phase: String,
    backend: String,
    semantic_enabled: bool,
    package_count: usize,
    context_indexed_count: usize,
    intent_indexed_count: usize,
    skipped_packages: usize,
    recovered_packages: usize,
    retries: usize,
    last_cursor: Option<i64>,
    safe_to_delete_old_indexes: bool,
    skipped_reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct SemanticRebuildProgressRecord {
    #[serde(default)]
    stage: String,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    last_cursor: Option<i64>,
    #[serde(rename = "lastResourceDid", default)]
    last_resource_did: Option<String>,
    #[serde(default)]
    processed: usize,
    #[serde(default)]
    total: usize,
    #[serde(default)]
    skipped_packages: usize,
    #[serde(default)]
    retries: usize,
    #[serde(default)]
    batch_size: usize,
    #[serde(default)]
    updated_at: String,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
struct SemanticRebuildSkipRecord {
    #[serde(default)]
    stage: String,
    #[serde(rename = "resourceDid", default)]
    resource_did: String,
    #[serde(default)]
    cursor: i64,
    #[serde(default)]
    reason: String,
    #[serde(rename = "updatedAt", default)]
    updated_at: String,
}

#[derive(Debug, Deserialize)]
struct SemanticEvaluationSuite {
    suite: String,
    #[serde(default, rename = "seedPackages")]
    seed_packages: Vec<ResourcePackage>,
    #[serde(default, rename = "seedResources")]
    seed_resources: Vec<SemanticEvaluationSeedResource>,
    cases: Vec<SemanticEvaluationCase>,
}

#[derive(Clone, Debug, Deserialize)]
struct SemanticEvaluationSeedResource {
    #[serde(rename = "resourceDid")]
    resource_did: String,
    #[serde(rename = "resourceType")]
    resource_type: ResourceType,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(rename = "capabilityDescription", default)]
    capability_description: String,
    #[serde(rename = "capabilityTags", default)]
    capability_tags: Vec<String>,
    #[serde(rename = "authorizedDomains", default)]
    authorized_domains: Vec<String>,
    #[serde(default)]
    protocols: Vec<String>,
    #[serde(rename = "serviceEndpoint", default)]
    service_endpoint: Option<String>,
    #[serde(rename = "useCaseExamples", default)]
    use_case_examples: Vec<String>,
    #[serde(default)]
    examples: Vec<Value>,
    #[serde(
        default = "default_semantic_evaluation_package_version",
        rename = "packageVersion"
    )]
    package_version: String,
}

#[derive(Clone, Debug, Deserialize)]
struct SemanticEvaluationCase {
    id: String,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    description: Option<String>,
    query: ResourceDiscoveryQuery,
    #[serde(rename = "expectedDids")]
    expected_dids: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SemanticEvaluationReport {
    suite: String,
    case_count: usize,
    seed_package_count: usize,
    recall_at_5: f32,
    recall_at_10: f32,
    mrr_at_10: f32,
    cases: Vec<SemanticEvaluationCaseReport>,
}

#[derive(Debug, Serialize)]
struct SemanticEvaluationCaseReport {
    id: String,
    language: Option<String>,
    description: Option<String>,
    passed: bool,
    reciprocal_rank: f32,
    returned_dids: Vec<String>,
    expected_dids: Vec<String>,
}

fn main() -> Result<()> {
    let cli = oan_config::NodeCli::parse();
    if cli.legacy_config.is_some() {
        eprintln!("deprecated positional configuration path; use --config");
    }
    let path = cli.path("services/discovery-node/config.example.toml")?;
    let (config, sources) = load_config_details(path.to_string_lossy().into_owned())?;
    if cli.inspect(&config, &sources)? {
        return Ok(());
    }
    let runtime = config.runtime.build()?;
    oan_crypto::initialize_did_verification_executor(config.runtime.did_verification)
        .map_err(|e| anyhow!(e))?;
    runtime.block_on(async { tokio::spawn(async_main(config, cli.command)).await? })
}

async fn async_main(config: Config, command: Option<oan_config::NodeCommand>) -> Result<()> {
    use oan_config::NodeCommand;
    match command {
        Some(NodeCommand::SemanticRebuild(args)) => {
            let state = build_app_state(config).await?;
            let stage = SemanticRebuildStage::from_arg(&args.stage)?;
            let report = rebuild_semantic_indexes(&state, args.reset, stage).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        Some(NodeCommand::SemanticBackfillSkipped(args)) => {
            let state = build_app_state(config).await?;
            let stage = SemanticRebuildStage::from_arg(&args.stage)?;
            let report = backfill_skipped_semantic_indexes(&state, stage).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        Some(NodeCommand::SemanticEvaluate(args)) => {
            let suite =
                args.suite_path("services/discovery-node/evaluation/real-resource-smoke.v1.json");
            let state = build_app_state(config).await?;
            let report = evaluate_semantic_discovery(&state, &suite).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        Some(NodeCommand::SemanticRebuildEvaluate(args)) => {
            let suite =
                args.suite_path("services/discovery-node/evaluation/real-resource-smoke.v1.json");
            let state = build_app_state(config).await?;
            let seed_count = seed_semantic_evaluation_packages(&state, &suite).await?;
            let rebuild =
                rebuild_semantic_indexes(&state, true, SemanticRebuildStage::Both).await?;
            let evaluation = evaluate_semantic_discovery(&state, &suite).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({"seedPackageCount": seed_count, "rebuild": rebuild, "evaluation": evaluation})
                )?
            );
            return Ok(());
        }
        _ => {}
    }
    let state = build_app_state(config.clone()).await?;

    let app = app::build_router(&state)?;

    if (state.sqlite.is_some() || state.postgres.is_some()) && state.config.debug.export_snapshots {
        let debug_state = state.clone();
        tokio::spawn(async move {
            discovery_debug_export_loop(debug_state).await;
        });
    }
    if state.postgres.is_some() && semantic_search_available(&state) {
        let semantic_state = state.clone();
        tokio::spawn(async move {
            semantic_index_compensation_loop(semantic_state).await;
        });
    }
    if state.config.stats_report.enabled {
        let report_state = state.clone();
        tokio::spawn(async move {
            discovery_stats_report_loop(report_state).await;
        });
    }
    #[cfg(not(test))]
    wake_late_package_retry_task(state.clone());

    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port).parse()?;
    println!("discovery-node listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

struct SemanticEmbeddingTextInput<'a> {
    name: &'a str,
    resource_type: &'a str,
    description: &'a str,
    capability_tags: &'a [String],
    protocols: &'a [String],
    service_endpoints: &'a [String],
    examples: &'a [String],
    use_cases: &'a [String],
}

fn build_cors_layer(config: &CorsConfig) -> Result<CorsLayer> {
    let origins: Vec<HeaderValue> = config
        .allowed_origins
        .iter()
        .map(|origin| HeaderValue::from_str(origin))
        .collect::<std::result::Result<_, _>>()?;
    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers(AllowHeaders::any()))
}

#[derive(Clone, Copy)]
enum QueryDomainPolicy {
    Enforce,
}

enum RejectedPackageRecoveryResult {
    Recovered,
    StillLate(Value),
    Dead(Value),
    ReplacementRejected(Value),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoveryQueryStatRecord {
    #[serde(rename = "statDate")]
    stat_date: String,
    #[serde(rename = "queryCount")]
    query_count: i64,
    #[serde(rename = "updatedAt")]
    updated_at: String,
}

