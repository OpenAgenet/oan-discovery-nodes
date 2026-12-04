// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::runtime_config::RuntimeConfig;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub database: oan_config::DatabaseConfig,
    pub server: ServerConfig,
    #[serde(default)]
    pub cors: CorsConfig,
    #[serde(default)]
    pub debug: DebugConfig,
    #[serde(default)]
    pub stats_report: StatsReportConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default, rename = "semanticSearch")]
    pub semantic_search: SemanticSearchConfig,
    pub upstream: UpstreamConfig,
    pub paths: PathConfig,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SecurityConfig {
    #[serde(default)]
    pub infrastructure_admission: InfrastructureAdmissionConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InfrastructureAdmissionConfig {
    #[serde(default = "default_infrastructure_admission_mode")]
    pub mode: String,
    #[serde(default = "default_root_did")]
    pub root_did: String,
    #[serde(default)]
    pub allow_optional_legacy_fallback: bool,
    #[serde(default)]
    pub runtime_endpoint: Option<String>,
    #[serde(default)]
    pub runtime_bearer: Option<String>,
    #[serde(default)]
    pub runtime_owner_uid: Option<u32>,
    #[serde(default)]
    pub runtime_owner_pid: Option<u32>,
    #[serde(default)]
    pub root_did_document_hash: Option<String>,
    #[serde(default = "default_admission_vp_cryptosuites")]
    pub vp_cryptosuites: Vec<String>,
    #[serde(default = "default_admission_retry_seconds")]
    pub retry_seconds: u64,
    #[serde(default = "default_admission_clock_skew_seconds")]
    pub max_clock_skew_seconds: i64,
}

impl Default for InfrastructureAdmissionConfig {
    fn default() -> Self {
        Self {
            mode: default_infrastructure_admission_mode(),
            root_did: default_root_did(),
            allow_optional_legacy_fallback: false,
            runtime_endpoint: None,
            runtime_bearer: None,
            runtime_owner_uid: None,
            runtime_owner_pid: None,
            root_did_document_hash: None,
            vp_cryptosuites: default_admission_vp_cryptosuites(),
            retry_seconds: default_admission_retry_seconds(),
            max_clock_skew_seconds: default_admission_clock_skew_seconds(),
        }
    }
}

fn default_infrastructure_admission_mode() -> String {
    "disabled".to_owned()
}

fn default_admission_retry_seconds() -> u64 {
    5
}

fn default_admission_vp_cryptosuites() -> Vec<String> {
    vec!["eddsa-jcs-2022".to_owned()]
}

fn default_admission_clock_skew_seconds() -> i64 {
    300
}

fn default_root_did() -> String {
    "did:oan:QwErT:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz".to_owned()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CorsConfig {
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DebugConfig {
    #[serde(default)]
    pub export_snapshots: bool,
    #[serde(default = "default_debug_export_interval_ms")]
    pub export_interval_ms: u64,
}

impl Default for DebugConfig {
    fn default() -> Self {
        Self {
            export_snapshots: false,
            export_interval_ms: default_debug_export_interval_ms(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpstreamConfig {
    pub root_endpoint: String,
    #[serde(default)]
    pub cdn_endpoint: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PathConfig {
    pub data_dir: PathBuf,
    pub index_dir: PathBuf,
    #[serde(default = "default_identity_file")]
    pub identity_file: PathBuf,
    #[serde(default)]
    pub database_url: Option<String>,
}

pub(super) fn default_identity_file() -> PathBuf {
    PathBuf::from("../../data/discovery/identity.json")
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatsReportConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default = "default_stats_report_interval_seconds")]
    pub interval_seconds: u64,
}

impl Default for StatsReportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: None,
            endpoint: None,
            token: None,
            interval_seconds: default_stats_report_interval_seconds(),
        }
    }
}

pub(super) fn default_debug_export_interval_ms() -> u64 {
    2_000
}

pub(super) fn default_stats_report_interval_seconds() -> u64 {
    60
}

pub(super) fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SemanticSearchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_semantic_engine")]
    pub engine: String,
    #[serde(default = "default_semantic_fallback")]
    pub fallback: String,
    #[serde(default = "default_semantic_mode", rename = "defaultMode")]
    pub default_mode: String,
    #[serde(
        default = "default_semantic_candidate_multiplier",
        rename = "candidateMultiplier"
    )]
    pub candidate_multiplier: u32,
    #[serde(default = "default_semantic_max_candidates", rename = "maxCandidates")]
    pub max_candidates: u32,
    #[serde(
        default = "default_semantic_explain_enabled",
        rename = "explainEnabled"
    )]
    pub explain_enabled: bool,
    #[serde(default)]
    pub embedding: SemanticEmbeddingConfig,
    #[serde(default)]
    pub filters: SemanticFilterConfig,
}

impl Default for SemanticSearchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            engine: default_semantic_engine(),
            fallback: default_semantic_fallback(),
            default_mode: default_semantic_mode(),
            candidate_multiplier: default_semantic_candidate_multiplier(),
            max_candidates: default_semantic_max_candidates(),
            explain_enabled: default_semantic_explain_enabled(),
            embedding: SemanticEmbeddingConfig::default(),
            filters: SemanticFilterConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SemanticEmbeddingConfig {
    #[serde(default = "default_semantic_embedding_provider")]
    pub provider: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default, rename = "healthEndpoint")]
    pub health_endpoint: Option<String>,
    #[serde(default, rename = "modelPath")]
    pub model_path: Option<String>,
    #[serde(default = "default_semantic_embedding_model", rename = "modelName")]
    pub model_name: String,
    #[serde(default, rename = "modelVersion")]
    pub model_version: Option<String>,
    #[serde(default, rename = "strictModelVersion")]
    pub strict_model_version: bool,
    #[serde(default, rename = "dtype")]
    pub dtype: Option<String>,
    #[serde(default = "default_semantic_dimension")]
    pub dimension: usize,
    #[serde(
        default = "default_semantic_embedding_timeout_ms",
        rename = "timeoutMs"
    )]
    pub timeout_ms: u64,
    #[serde(
        default = "default_semantic_embedding_batch_size",
        rename = "batchSize"
    )]
    pub batch_size: usize,
    #[serde(
        default = "default_semantic_embedding_max_input_chars",
        rename = "maxInputChars"
    )]
    pub max_input_chars: usize,
}

impl Default for SemanticEmbeddingConfig {
    fn default() -> Self {
        Self {
            provider: default_semantic_embedding_provider(),
            endpoint: None,
            health_endpoint: None,
            model_path: None,
            model_name: default_semantic_embedding_model(),
            model_version: None,
            strict_model_version: false,
            dtype: None,
            dimension: default_semantic_dimension(),
            timeout_ms: default_semantic_embedding_timeout_ms(),
            batch_size: default_semantic_embedding_batch_size(),
            max_input_chars: default_semantic_embedding_max_input_chars(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SemanticFilterConfig {
    #[serde(
        default = "default_semantic_resource_type_filter",
        rename = "resourceType"
    )]
    pub resource_type: String,
    #[serde(
        default = "default_semantic_capability_tags_filter",
        rename = "capabilityTags"
    )]
    pub capability_tags: String,
    #[serde(default = "default_semantic_protocol_filter")]
    pub protocol: String,
}

impl Default for SemanticFilterConfig {
    fn default() -> Self {
        Self {
            resource_type: default_semantic_resource_type_filter(),
            capability_tags: default_semantic_capability_tags_filter(),
            protocol: default_semantic_protocol_filter(),
        }
    }
}

pub(super) fn default_semantic_engine() -> String {
    "pgvector".to_owned()
}

pub(super) fn default_semantic_fallback() -> String {
    "keyword".to_owned()
}

pub(super) fn default_semantic_mode() -> String {
    "hybrid".to_owned()
}

pub(super) fn default_semantic_candidate_multiplier() -> u32 {
    8
}

pub(super) fn default_semantic_max_candidates() -> u32 {
    500
}

pub(super) fn default_semantic_explain_enabled() -> bool {
    true
}

pub(super) fn default_semantic_embedding_provider() -> String {
    "deterministic-local".to_owned()
}

pub(super) fn default_semantic_embedding_model() -> String {
    "oan-deterministic-local-v1".to_owned()
}

pub(super) fn default_semantic_dimension() -> usize {
    super::DEFAULT_SEMANTIC_DIMENSION
}

pub(super) fn default_semantic_embedding_timeout_ms() -> u64 {
    2_000
}

pub(super) fn default_semantic_embedding_batch_size() -> usize {
    8
}

pub(super) fn default_semantic_embedding_max_input_chars() -> usize {
    6_000
}

pub(super) fn default_semantic_evaluation_package_version() -> String {
    "1".to_owned()
}

pub(super) fn default_semantic_resource_type_filter() -> String {
    "hard".to_owned()
}

pub(super) fn default_semantic_capability_tags_filter() -> String {
    "hard".to_owned()
}

pub(super) fn default_semantic_protocol_filter() -> String {
    "hard".to_owned()
}

pub(super) fn load_config_details(
    path: String,
) -> Result<(Config, std::collections::BTreeMap<String, String>)> {
    let path = oan_config::absolute(Path::new(&path))?;
    let loaded =
        oan_config::load::<Config>(&path, PREFIX, FIELDS, &oan_config::environment(), true)?;
    let mut config = loaded.value;
    for warning in &loaded.warnings {
        eprintln!("{warning}");
    }
    config.runtime.validate()?;
    if !matches!(
        config.security.infrastructure_admission.mode.as_str(),
        "disabled" | "observe" | "optional" | "required"
    ) {
        return Err(anyhow::anyhow!(
            "invalid security.infrastructure_admission.mode"
        ));
    }
    if config.security.infrastructure_admission.mode != "disabled"
        && config
            .security
            .infrastructure_admission
            .runtime_endpoint
            .is_some()
        && config
            .security
            .infrastructure_admission
            .root_did_document_hash
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Err(anyhow::anyhow!(
            "security.infrastructure_admission.root_did_document_hash is required when enabled"
        ));
    }
    if config
        .security
        .infrastructure_admission
        .vp_cryptosuites
        .is_empty()
        || config
            .security
            .infrastructure_admission
            .vp_cryptosuites
            .iter()
            .any(|suite| {
                !matches!(
                    suite.as_str(),
                    "eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024"
                )
            })
        || {
            let suites = &config.security.infrastructure_admission.vp_cryptosuites;
            suites
                .iter()
                .enumerate()
                .any(|(index, suite)| suites[..index].contains(suite))
        }
    {
        return Err(anyhow::anyhow!(
            "invalid security.infrastructure_admission.vp_cryptosuites"
        ));
    }
    if config.server.host.trim().is_empty() {
        return Err(anyhow::anyhow!("server.host is required"));
    }
    if let Some(url) = config
        .paths
        .database_url
        .as_deref()
        .filter(|u| !u.is_empty())
    {
        oan_storage::DatabaseConfig::parse(url)
            .map_err(|_| anyhow::anyhow!("invalid paths.database_url (value hidden)"))?;
    }
    config
        .database
        .pool
        .resolve(config.paths.database_url.as_deref())?;
    oan_config::validate_http_endpoint("upstream.root_endpoint", &config.upstream.root_endpoint)?;
    if let Some(endpoint) = config
        .upstream
        .cdn_endpoint
        .as_deref()
        .filter(|v| !v.is_empty())
    {
        oan_config::validate_http_endpoint("upstream.cdn_endpoint", endpoint)?;
    }
    validate_paths(&serde_json::to_value(&config)?)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    config.paths.data_dir = resolve_relative(base, &config.paths.data_dir);
    config.paths.index_dir = resolve_relative(base, &config.paths.index_dir);
    config.paths.identity_file = resolve_relative(base, &config.paths.identity_file);
    if let Some(database_url) = config.paths.database_url.as_mut() {
        *database_url = resolve_database_url(base, database_url);
    }
    super::validate_stats_report_config(&config.stats_report)?;
    Ok((config, loaded.sources))
}

pub(super) fn resolve_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        oan_config::absolute(path).expect("absolute path normalization")
    } else {
        // base is made absolute during configuration loading.
        oan_config::absolute(&base.join(path)).expect("configuration directory resolved")
    }
}

pub(super) fn resolve_database_url(base: &Path, url: &str) -> String {
    let Some(raw_path) = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
    else {
        return url.to_owned();
    };
    let resolved = resolve_relative(base, Path::new(raw_path));
    format!("sqlite:{}", resolved.display())
}

const PREFIX: &str = "OAN_DISCOVERY";
const FIELDS: &[oan_config::Field] = &[
    oan_config::Field {
        path: "server.endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.mode",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.root_did",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.allow_optional_legacy_fallback",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.runtime_endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.runtime_bearer",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.runtime_owner_uid",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.runtime_owner_pid",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.root_did_document_hash",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.vp_cryptosuites",
        kind: oan_config::Kind::List,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.retry_seconds",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "security.infrastructure_admission.max_clock_skew_seconds",
        kind: oan_config::Kind::I64,
    },
    oan_config::Field {
        path: "server.host",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "server.port",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "cors.allowed_origins",
        kind: oan_config::Kind::List,
    },
    oan_config::Field {
        path: "debug.export_snapshots",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "debug.export_interval_ms",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "stats_report.enabled",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "stats_report.node_id",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "stats_report.endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "stats_report.token",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "stats_report.interval_seconds",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.enabled",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "semanticSearch.engine",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.fallback",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.defaultMode",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.candidateMultiplier",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.maxCandidates",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.explainEnabled",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.provider",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.healthEndpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.modelPath",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.modelName",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.modelVersion",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.strictModelVersion",
        kind: oan_config::Kind::Bool,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.dtype",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.dimension",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.timeoutMs",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.batchSize",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.embedding.maxInputChars",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "semanticSearch.filters.resourceType",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.filters.capabilityTags",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "semanticSearch.filters.protocol",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "upstream.root_endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "upstream.cdn_endpoint",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "paths.data_dir",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "paths.index_dir",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "paths.identity_file",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "paths.database_url",
        kind: oan_config::Kind::String,
    },
    oan_config::Field {
        path: "runtime.tokio.worker_threads",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.tokio.thread_stack_size_mib",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.tokio.max_blocking_threads",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.did_verification.worker_count",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.did_verification.queue_capacity",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "runtime.did_verification.worker_stack_size_mib",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "database.pool.max_connections",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "database.pool.acquire_timeout_seconds",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "database.pool.idle_timeout_seconds",
        kind: oan_config::Kind::U64,
    },
    oan_config::Field {
        path: "database.pool.max_lifetime_seconds",
        kind: oan_config::Kind::U64,
    },
];

fn validate_paths(config: &serde_json::Value) -> Result<()> {
    if config
        .pointer("/paths/data_dir")
        .and_then(serde_json::Value::as_str)
        .is_some_and(str::is_empty)
    {
        return Err(anyhow::anyhow!("paths.data_dir must not be empty"));
    }
    if config
        .pointer("/paths/identity_file")
        .and_then(serde_json::Value::as_str)
        .is_some_and(str::is_empty)
    {
        return Err(anyhow::anyhow!("paths.identity_file must not be empty"));
    }
    if config
        .pointer("/paths/index_dir")
        .and_then(serde_json::Value::as_str)
        .is_some_and(str::is_empty)
    {
        return Err(anyhow::anyhow!("paths.index_dir must not be empty"));
    }
    Ok(())
}

