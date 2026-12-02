// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(super) async fn build_app_state(config: Config) -> Result<AppState> {
    let identity: OanIdentity = JsonStore::new(".").read(&config.paths.identity_file)?;
    identity
        .validate_data_integrity()
        .await
        .map_err(|err| anyhow!("invalid OAN Identity: {err}"))?;
    let did_doc: DidDocument = identity.did_document.clone();
    let signing_key =
        signing_key_from_private_key_jwk(CryptoSuite::Ed25519Sha256, &identity.private_key_jwk)?;
    #[cfg(not(test))]
    did_doc
        .validate_infrastructure_profile(ResourceType::DiscoveryNode)
        .map_err(|error| anyhow!("invalid discovery DID document profile: {error}"))?;
    // Public projection used by existing discovery paths; identity.json remains authoritative.
    JsonStore::new(&config.paths.data_dir).write("did-document.json", &did_doc)?;
    let mut semantic = SemanticRuntimeState::disabled("semantic_disabled", &config.semantic_search);
    let (sqlite, postgres) = match config.paths.database_url.as_deref() {
        Some(url) if !url.is_empty() => {
            let database = DatabaseConfig::parse(url)?;
            match database.backend() {
                DatabaseBackend::Sqlite => {
                    let sqlite = SqliteJsonStore::connect_with_pool(
                        url,
                        &runtime_config::pool_options(&config.database.pool, url)?,
                    )
                    .await?;
                    initialize_discovery_sqlite(&sqlite).await?;
                    if config.semantic_search.enabled {
                        semantic = SemanticRuntimeState::disabled(
                            "semantic_search_requires_postgres",
                            &config.semantic_search,
                        );
                    }
                    (Some(sqlite), None)
                }
                DatabaseBackend::Postgres => {
                    let postgres = PostgresJsonStore::connect_with_pool(
                        url,
                        &runtime_config::pool_options(&config.database.pool, url)?,
                    )
                    .await?;
                    initialize_discovery_postgres(&postgres).await?;
                    semantic = initialize_semantic_runtime(&config, Some(&postgres)).await;
                    (None, Some(postgres))
                }
            }
        }
        _ => {
            if config.semantic_search.enabled {
                semantic = SemanticRuntimeState::disabled(
                    "semantic_search_requires_postgres",
                    &config.semantic_search,
                );
            }
            (None, None)
        }
    };
    let state = AppState {
        data: JsonStore::new(&config.paths.data_dir),
        index: JsonStore::new(&config.paths.index_dir),
        config: config.clone(),
        did: identity.did,
        signing_key,
        sqlite,
        postgres,
        semantic,
        recommender: Arc::new(SemanticRecommender::new()?),
        client: reqwest::Client::new(),
        resource_sync_lock: Arc::new(Mutex::new(())),
        semantic_index_running: Arc::new(AtomicBool::new(false)),
        semantic_index_notify: Arc::new(Notify::new()),
        #[cfg(not(test))]
        late_package_retry_running: Arc::new(AtomicBool::new(false)),
        index_stats_cache: Arc::new(Mutex::new(None)),
        infrastructure_admission: AdmissionState::default(),
    };
    let admission_mode = config
        .security
        .infrastructure_admission
        .mode
        .parse::<AdmissionMode>()
        .map_err(|error| anyhow!(error))?;
    if admission_mode != AdmissionMode::Disabled
        && config
            .security
            .infrastructure_admission
            .runtime_endpoint
            .is_some()
    {
        let endpoint =
            config.server.endpoint.clone().ok_or_else(|| {
                anyhow!("server.endpoint is required for infrastructure admission")
            })?;
        let did_document_hash = format!(
            "sha256:{}",
            hash_json_with_suite(CryptoSuite::Ed25519Sha256, &did_doc)?
        );
        spawn_worker(WorkerInput {
            config: config.security.infrastructure_admission.clone(),
            root_endpoint: config.upstream.root_endpoint.clone(),
            root_did: config.security.infrastructure_admission.root_did.clone(),
            subject_did: state.did.clone(),
            endpoint,
            did_document_hash,
            signing_key: state.signing_key.clone(),
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(TokioDuration::from_secs(15))
                .build()?,
            state: state.infrastructure_admission.clone(),
        });
    }
    Ok(state)
}

pub(super) fn validate_stats_report_config(config: &StatsReportConfig) -> Result<()> {
    if !config.enabled {
        return Ok(());
    }
    if config
        .node_id
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(anyhow!("stats_report.node_id is required when enabled"));
    }
    if config
        .endpoint
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(anyhow!("stats_report.endpoint is required when enabled"));
    }
    if config
        .token
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return Err(anyhow!("stats_report.token is required when enabled"));
    }
    if config.interval_seconds == 0 {
        return Err(anyhow!(
            "stats_report.interval_seconds must be greater than 0"
        ));
    }
    Ok(())
}

pub(super) async fn initialize_discovery_sqlite(sqlite: &SqliteJsonStore) -> Result<()> {
    sqlite
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {DISCOVERY_SYNC_STATE_TABLE} (
                state_key TEXT PRIMARY KEY,
                state_value TEXT NOT NULL,
                sync_key TEXT UNIQUE,
                sync_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {DISCOVERY_PACKAGE_TABLE} (
                resource_did TEXT PRIMARY KEY,
                cursor INTEGER NOT NULL,
                version TEXT NOT NULL,
                resource_type TEXT NOT NULL DEFAULT '',
                lifecycle_state TEXT NOT NULL DEFAULT '',
                capability_tags TEXT NOT NULL DEFAULT '[]',
                protocols TEXT NOT NULL DEFAULT '[]',
                service_endpoints TEXT NOT NULL DEFAULT '[]',
                tag_text TEXT NOT NULL DEFAULT '',
                search_text TEXT NOT NULL DEFAULT '',
                package_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {DISCOVERY_REJECTED_TABLE} (
                reject_key TEXT PRIMARY KEY,
                item_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {DISCOVERY_QUERY_STATS_TABLE} (
                stat_date TEXT PRIMARY KEY,
                query_count INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#
        ))
        .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "resource_type",
        "resource_type TEXT NOT NULL DEFAULT ''",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "lifecycle_state",
        "lifecycle_state TEXT NOT NULL DEFAULT ''",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "capability_tags",
        "capability_tags TEXT NOT NULL DEFAULT '[]'",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "protocols",
        "protocols TEXT NOT NULL DEFAULT '[]'",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "service_endpoints",
        "service_endpoints TEXT NOT NULL DEFAULT '[]'",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "tag_text",
        "tag_text TEXT NOT NULL DEFAULT ''",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_PACKAGE_TABLE,
        "search_text",
        "search_text TEXT NOT NULL DEFAULT ''",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_SYNC_STATE_TABLE,
        "state_key",
        "state_key TEXT",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_SYNC_STATE_TABLE,
        "state_value",
        "state_value TEXT",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_SYNC_STATE_TABLE,
        "sync_key",
        "sync_key TEXT",
    )
    .await?;
    sqlite_add_column_if_missing(
        sqlite,
        DISCOVERY_SYNC_STATE_TABLE,
        "sync_value",
        "sync_value TEXT",
    )
    .await?;
    sqlite
        .execute_batch(&format!(
            r#"
            UPDATE {DISCOVERY_SYNC_STATE_TABLE}
            SET state_key = COALESCE(state_key, sync_key),
                state_value = COALESCE(state_value, sync_value),
                sync_key = COALESCE(sync_key, state_key),
                sync_value = COALESCE(sync_value, state_value)
            WHERE state_key IS NULL
               OR state_value IS NULL
               OR sync_key IS NULL
               OR sync_value IS NULL;
            "#
        ))
        .await?;
    Ok(())
}

pub(super) async fn sqlite_add_column_if_missing(
    sqlite: &SqliteJsonStore,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<()> {
    let escaped_table = table.replace('\'', "''");
    let rows = sqlx::query(&format!("PRAGMA table_info('{escaped_table}')"))
        .fetch_all(sqlite.pool())
        .await?;
    let exists = rows
        .iter()
        .any(|row| row.get::<String, _>("name") == column);
    if !exists {
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {definition}"))
            .execute(sqlite.pool())
            .await?;
    }
    Ok(())
}

pub(super) async fn initialize_discovery_postgres(postgres: &PostgresJsonStore) -> Result<()> {
    postgres
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {DISCOVERY_SYNC_STATE_TABLE} (
                state_key TEXT PRIMARY KEY,
                state_value JSONB NOT NULL,
                sync_key TEXT UNIQUE,
                sync_value JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {DISCOVERY_PACKAGE_TABLE} (
                resource_did TEXT PRIMARY KEY,
                cursor BIGINT NOT NULL,
                version TEXT NOT NULL,
                resource_type TEXT NOT NULL DEFAULT '',
                lifecycle_state TEXT NOT NULL DEFAULT '',
                capability_tags TEXT[] NOT NULL DEFAULT '{{}}',
                protocols TEXT[] NOT NULL DEFAULT '{{}}',
                service_endpoints TEXT[] NOT NULL DEFAULT '{{}}',
                tag_text TEXT NOT NULL DEFAULT '',
                search_text TEXT NOT NULL DEFAULT '',
                package_json JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS resource_type TEXT NOT NULL DEFAULT '';
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT '';
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS capability_tags TEXT[] NOT NULL DEFAULT '{{}}';
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS protocols TEXT[] NOT NULL DEFAULT '{{}}';
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS service_endpoints TEXT[] NOT NULL DEFAULT '{{}}';
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS tag_text TEXT NOT NULL DEFAULT '';
            ALTER TABLE {DISCOVERY_PACKAGE_TABLE}
                ADD COLUMN IF NOT EXISTS search_text TEXT NOT NULL DEFAULT '';
            CREATE TABLE IF NOT EXISTS {DISCOVERY_REJECTED_TABLE} (
                reject_key TEXT PRIMARY KEY,
                item_json JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {DISCOVERY_QUERY_STATS_TABLE} (
                stat_date TEXT PRIMARY KEY,
                query_count BIGINT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_cursor
            ON {DISCOVERY_PACKAGE_TABLE}(cursor DESC);
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_updated
            ON {DISCOVERY_PACKAGE_TABLE}(updated_at, resource_did);
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_type_state
            ON {DISCOVERY_PACKAGE_TABLE}(resource_type, lifecycle_state);
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_capability_tags
            ON {DISCOVERY_PACKAGE_TABLE} USING GIN(capability_tags);
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_protocols
            ON {DISCOVERY_PACKAGE_TABLE} USING GIN(protocols);
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_tag_text
            ON {DISCOVERY_PACKAGE_TABLE} USING GIN(to_tsvector('simple', tag_text));
            CREATE INDEX IF NOT EXISTS idx_discovery_packages_search_text
            ON {DISCOVERY_PACKAGE_TABLE} USING GIN(to_tsvector('simple', search_text));
            CREATE INDEX IF NOT EXISTS idx_discovery_rejected_updated
            ON {DISCOVERY_REJECTED_TABLE}(updated_at, reject_key);
            "#
        ))
        .await?;
    postgres
        .execute_batch(&format!(
            r#"
            ALTER TABLE {DISCOVERY_SYNC_STATE_TABLE} ADD COLUMN IF NOT EXISTS state_key TEXT;
            ALTER TABLE {DISCOVERY_SYNC_STATE_TABLE} ADD COLUMN IF NOT EXISTS state_value JSONB;
            ALTER TABLE {DISCOVERY_SYNC_STATE_TABLE} ADD COLUMN IF NOT EXISTS sync_key TEXT;
            ALTER TABLE {DISCOVERY_SYNC_STATE_TABLE} ADD COLUMN IF NOT EXISTS sync_value JSONB;
            ALTER TABLE {DISCOVERY_SYNC_STATE_TABLE}
                ALTER COLUMN state_value TYPE JSONB
                USING state_value::jsonb;
            ALTER TABLE {DISCOVERY_SYNC_STATE_TABLE}
                ALTER COLUMN sync_value TYPE JSONB
                USING sync_value::jsonb;
            UPDATE {DISCOVERY_SYNC_STATE_TABLE}
            SET state_key = COALESCE(state_key, sync_key),
                state_value = COALESCE(state_value, sync_value),
                sync_key = COALESCE(sync_key, state_key),
                sync_value = COALESCE(sync_value, state_value)
            WHERE state_key IS NULL
               OR state_value IS NULL
               OR sync_key IS NULL
               OR sync_value IS NULL;
            "#
        ))
        .await?;
    Ok(())
}

pub(super) async fn initialize_semantic_runtime(
    config: &Config,
    postgres: Option<&PostgresJsonStore>,
) -> SemanticRuntimeState {
    if !config.semantic_search.enabled {
        return SemanticRuntimeState::disabled("semantic_disabled", &config.semantic_search);
    }
    let engine = match DiscoverySearchEngine::from_config(&config.semantic_search) {
        Ok(engine) => engine,
        Err(err) => {
            return SemanticRuntimeState::disabled(err.to_string(), &config.semantic_search);
        }
    };
    if let Err(err) =
        validate_embedding_provider(&config.semantic_search, &reqwest::Client::new()).await
    {
        return SemanticRuntimeState::disabled(err.to_string(), &config.semantic_search);
    }
    let Some(postgres) = postgres else {
        return SemanticRuntimeState::disabled(
            "semantic_search_requires_postgres",
            &config.semantic_search,
        );
    };
    match engine.initialize(postgres, &config.semantic_search).await {
        Ok(()) => SemanticRuntimeState {
            enabled: true,
            healthy: true,
            backend: config.semantic_search.engine.clone(),
            fallback_reason: None,
            embedding_model: config.semantic_search.embedding.model_name.clone(),
            embedding_version: semantic_embedding_version(&config.semantic_search),
            embedding_dtype: config.semantic_search.embedding.dtype.clone(),
            dimension: config.semantic_search.embedding.dimension,
        },
        Err(err) => {
            eprintln!("semantic search disabled: {err}");
            SemanticRuntimeState::disabled(
                format!("semantic_initialization_failed:{err}"),
                &config.semantic_search,
            )
        }
    }
}

pub(super) async fn initialize_semantic_postgres(
    postgres: &PostgresJsonStore,
    config: &SemanticSearchConfig,
) -> Result<()> {
    let dimension = config.embedding.dimension;
    if dimension == 0 || dimension > 4096 {
        return Err(anyhow!("invalid_semantic_embedding_dimension"));
    }
    postgres
        .execute_batch("CREATE EXTENSION IF NOT EXISTS vector;")
        .await?;
    postgres
        .execute_batch(&format!(
            r#"
            CREATE TABLE IF NOT EXISTS {DISCOVERY_SEMANTIC_INDEX_TABLE} (
                resource_did TEXT PRIMARY KEY,
                cursor BIGINT NOT NULL,
                package_version TEXT NOT NULL,
                did_document_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                package_hash TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                capability_tags TEXT[] NOT NULL DEFAULT '{{}}',
                protocols TEXT[] NOT NULL DEFAULT '{{}}',
                service_endpoints TEXT[] NOT NULL DEFAULT '{{}}',
                name TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                examples JSONB NOT NULL DEFAULT '[]'::jsonb,
                use_cases JSONB NOT NULL DEFAULT '[]'::jsonb,
                tag_text TEXT NOT NULL DEFAULT '',
                search_text TEXT NOT NULL DEFAULT '',
                semantic_source_hash TEXT NOT NULL,
                embedding VECTOR({dimension}),
                embedding_model TEXT NOT NULL,
                embedding_version TEXT NOT NULL DEFAULT '1',
                updated_at TIMESTAMPTZ NOT NULL
            );
            ALTER TABLE {DISCOVERY_SEMANTIC_INDEX_TABLE}
                ADD COLUMN IF NOT EXISTS tag_text TEXT NOT NULL DEFAULT '';
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_cursor
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE}(cursor DESC);
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_type_state
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE}(resource_type, lifecycle_state);
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_tags
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE} USING GIN(capability_tags);
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_protocols
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE} USING GIN(protocols);
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_tag_text
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE} USING GIN(to_tsvector('simple', tag_text));
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_search_text
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE} USING GIN(to_tsvector('simple', search_text));
            CREATE INDEX IF NOT EXISTS idx_discovery_semantic_embedding
            ON {DISCOVERY_SEMANTIC_INDEX_TABLE}
            USING ivfflat (embedding vector_cosine_ops)
            WITH (lists = 100);

            CREATE TABLE IF NOT EXISTS {DISCOVERY_INTENT_INDEX_TABLE} (
                resource_did TEXT NOT NULL,
                intent_id TEXT NOT NULL,
                intent_kind TEXT NOT NULL,
                intent_text TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                semantic_source_hash TEXT NOT NULL,
                embedding VECTOR({dimension}),
                embedding_model TEXT NOT NULL,
                embedding_version TEXT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY(resource_did, intent_id, embedding_model, embedding_version)
            );
            CREATE INDEX IF NOT EXISTS idx_discovery_intent_resource
            ON {DISCOVERY_INTENT_INDEX_TABLE}(resource_did);
            CREATE INDEX IF NOT EXISTS idx_discovery_intent_type_state
            ON {DISCOVERY_INTENT_INDEX_TABLE}(resource_type, lifecycle_state);
            CREATE INDEX IF NOT EXISTS idx_discovery_intent_embedding
            ON {DISCOVERY_INTENT_INDEX_TABLE}
            USING ivfflat (embedding vector_cosine_ops)
            WITH (lists = 100);
            "#,
        ))
        .await?;
    Ok(())
}
