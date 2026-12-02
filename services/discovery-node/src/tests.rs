// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;
use axum::{
    routing::{get, post},
    Router,
};
use chrono::Utc;
use oan_core::{
    CryptoSuite, DidController, OanMetadata, ProtocolBinding, ResourceDescription, ServiceEndpoint,
    VerificationMethod,
};
use oan_crypto::{generate_ed25519_keypair, public_key_jwk, public_key_multibase, VerifyingKey};
use oan_package::RootProof;
use serde_json::json;
use tempfile::tempdir;

fn resource_did() -> String {
    "did:oan:K7mQ9:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned()
}

fn discovery_did() -> String {
    "did:oan:P9aBc:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned()
}

fn sample_resource_package() -> ResourcePackage {
    let did = resource_did();
    let key = generate_ed25519_keypair();
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let mut did_document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.clone(),
        controller: Some(DidController::Did(did.clone())),
        verification_method: vec![VerificationMethod {
            id: format!("{did}#key-1"),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: did.clone(),
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            public_key_format: None,
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![format!("{did}#key-1")],
        assertion_method: vec![format!("{did}#key-1")],
        capability_invocation: vec![format!("{did}#key-1")],
        service: vec![ServiceEndpoint {
            id: format!("{did}#download"),
            service_type: "SkillPackageDownload".to_owned(),
            service_endpoint: "https://example.org/skills/contract-review.json".to_owned(),
            version: Some("1.0.0".to_owned()),
            protocol: Some("https".to_owned()),
            server_type: None,
            port: None,
        }],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: SubjectType::Skill,
            resource_type: ResourceType::Skill,
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: Some("did:oan:R4tYu:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned()),
            issuer_did: None,
            ttl: None,
            resource_description: Some(ResourceDescription {
                name: Some("Contract Review Skill".to_owned()),
                description: Some("Review contracts and highlight risky clauses".to_owned()),
                capability_description: Some(
                    "Detect payment, termination, liability, and compliance risks.".to_owned(),
                ),
                capability_tags: vec!["legal.contract.review".to_owned()],
                use_case_examples: vec!["Find payment and termination risks".to_owned()],
                examples: vec![json!({
                    "task": "Review a commercial contract",
                    "output": "Risk checklist"
                })],
                ..Default::default()
            }),
            agent_description: None,
            capability_tags: vec!["legal.contract.review".to_owned()],
            authorized_domains: vec!["legal".to_owned()],
            protocol_bindings: vec![ProtocolBinding {
                id: format!("{did}#binding-https"),
                protocol: "https".to_owned(),
                version: None,
                transport: Some("http".to_owned()),
                service_ref: Some(format!("{did}#download")),
                schema_ref: None,
                extra: Default::default(),
            }],
            implementation_links: vec![ImplementationLink {
                relation: "download".to_owned(),
                target_did: did.clone(),
                target_type: Some(ResourceType::Skill),
                target_service: Some(format!("{did}#download")),
                version_constraint: Some("1".to_owned()),
            }],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: None,
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    did_document = sign_did_document_with_key(&did_document, key).unwrap();
    let mut package = ResourcePackage {
        package_version: "1".to_owned(),
        resource_did: did.clone(),
        resource_type: ResourceType::Skill,
        did_document,
        did_document_raw: None,
        did_document_hash: String::new(),
        metadata_hash: String::new(),
        package_hash: String::new(),
        hash_algorithm: "sha256".to_owned(),
        metadata: ResourceMetadata {
            resource_did: did.clone(),
            resource_type: ResourceType::Skill,
            subject_type: SubjectType::Skill,
            publisher_did: Some("did:oan:R4tYu:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned()),
            subject_did: Some(did),
            name: "Contract Review Skill".to_owned(),
            description: "Review contracts and highlight risky clauses".to_owned(),
            capability_tags: vec!["legal.contract.review".to_owned()],
            authorized_domains: vec!["legal".to_owned()],
            protocol_bindings: vec![json!({"protocol": "https", "role": "download"})],
            services: vec![ServiceEndpoint {
                id: format!("{}#download", resource_did()),
                service_type: "SkillPackageDownload".to_owned(),
                service_endpoint: "https://example.org/skills/contract-review.json".to_owned(),
                version: Some("1.0.0".to_owned()),
                protocol: Some("https".to_owned()),
                server_type: None,
                port: None,
            }],
            lifecycle_state: "active".to_owned(),
            package_version: "1".to_owned(),
            package_hash: String::new(),
            metadata_hash: String::new(),
            hash_algorithm: "sha256".to_owned(),
            updated_at: Utc::now(),
        },
        root_proof: RootProof {
            root_did: "did:oan:QwErT:5HkPq7Vm3RdT9Ya2WcX8Ns4Bf6GjLeZu".to_owned(),
            bulletin_event_hash: None,
            signature: None,
            package_claims: None,
            proof: None,
            crypto_suite: Some(CryptoSuite::Ed25519Sha256),
            hash_algorithm: Some("sha256".to_owned()),
        },
        created_at: Utc::now(),
    };
    refresh_hashes(&mut package);
    package
}

fn refresh_hashes(package: &mut ResourcePackage) {
    refresh_resource_package_hashes(package).unwrap();
}

fn resign_did_document(document: &mut DidDocument) {
    let did = document.id.clone();
    let method_controller = match document.controller.as_ref() {
        Some(oan_core::DidController::Did(value)) => value.clone(),
        _ => did.clone(),
    };
    let key = generate_ed25519_keypair();
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let key_id = format!("{did}#key-1");
    document.verification_method = vec![VerificationMethod {
        id: key_id.clone(),
        method_type: "Ed25519VerificationKey2020".to_owned(),
        controller: method_controller,
        crypto_suite: Some(CryptoSuite::Ed25519Sha256),
        public_key_format: Some("multibase".to_owned()),
        public_key_multibase: Some(public_key_multibase(&verifying_key)),
        public_key_jwk: Some(public_key_jwk(&verifying_key)),
    }];
    document.authentication = vec![key_id.clone()];
    document.assertion_method = vec![key_id.clone()];
    document.capability_invocation = vec![key_id.clone()];
    *document = sign_did_document_with_key(document, key).unwrap();
}

fn sample_resource_package_with_did(resource_did: &str) -> ResourcePackage {
    let mut package = sample_resource_package();
    let normalized_did = if resource_did.len() == 46
        && resource_did.starts_with("did:oan:")
        && resource_did.as_bytes().get(13) == Some(&b':')
    {
        resource_did.to_owned()
    } else {
        const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let digest = sha256_hex(resource_did.as_bytes());
        let suffix = digest
            .as_bytes()
            .iter()
            .cycle()
            .take(32)
            .enumerate()
            .map(|(index, byte)| BASE58[(*byte as usize + index) % BASE58.len()] as char)
            .collect::<String>();
        format!("did:oan:K7mQ9:{suffix}")
    };
    package.resource_did = normalized_did.clone();
    package.did_document.id = normalized_did.clone();
    package.did_document.controller = Some(oan_core::DidController::Did(normalized_did.clone()));
    package.did_document.verification_method[0].id = format!("{normalized_did}#key-1");
    package.did_document.verification_method[0].controller = normalized_did.clone();
    package.did_document.authentication = vec![format!("{normalized_did}#key-1")];
    package.did_document.assertion_method = vec![format!("{normalized_did}#key-1")];
    package.did_document.capability_invocation = vec![format!("{normalized_did}#key-1")];
    resign_did_document(&mut package.did_document);
    package.metadata.resource_did = normalized_did.clone();
    package.metadata.subject_did = Some(normalized_did);
    refresh_hashes(&mut package);
    package
}

fn notification_item_for_package(
    package: &ResourcePackage,
    publication_cursor: i64,
) -> DiscoveryNotificationItem {
    DiscoveryNotificationItem {
        resource_did: package.resource_did.clone(),
        package_version: package.package_version.clone(),
        publication_cursor,
        package_hash: package.package_hash.clone(),
        metadata_hash: package.metadata_hash.clone(),
        did_document_hash: package.did_document_hash.clone(),
        resource_type: Some("skill".to_owned()),
        capability_tags: package.metadata.capability_tags.clone(),
        authorized_domains: package.metadata.authorized_domains.clone(),
    }
}

fn app_state(dir: &std::path::Path) -> AppState {
    let state = AppState {
        data: JsonStore::new(dir.join("data")),
        index: JsonStore::new(dir.join("index")),
        config: Config {
            runtime: Default::default(),
            database: Default::default(),
            server: ServerConfig {
                host: "127.0.0.1".to_owned(),
                port: 8004,
                endpoint: Some("https://discovery.example.com/".to_owned()),
            },
            cors: CorsConfig::default(),
            debug: DebugConfig::default(),
            stats_report: StatsReportConfig::default(),
            security: SecurityConfig::default(),
            semantic_search: SemanticSearchConfig::default(),
            upstream: UpstreamConfig {
                root_endpoint: "http://127.0.0.1:8001".to_owned(),
                cdn_endpoint: Some("http://127.0.0.1:8003".to_owned()),
            },
            paths: PathConfig {
                data_dir: dir.join("data"),
                index_dir: dir.join("index"),
                identity_file: dir.join("identity.json"),
                database_url: None,
            },
        },
        did: discovery_did(),
        signing_key: SigningKey::Ed25519 {
            suite: CryptoSuite::Ed25519Sha256,
            key: generate_ed25519_keypair(),
        },
        sqlite: None,
        postgres: None,
        semantic: SemanticRuntimeState::disabled(
            "semantic_disabled",
            &SemanticSearchConfig::default(),
        ),
        recommender: Arc::new(SemanticRecommender::new().unwrap()),
        client: reqwest::Client::new(),
        resource_sync_lock: Arc::new(Mutex::new(())),
        semantic_index_running: Arc::new(AtomicBool::new(false)),
        semantic_index_notify: Arc::new(Notify::new()),
        #[cfg(not(test))]
        late_package_retry_running: Arc::new(AtomicBool::new(false)),
        index_stats_cache: Arc::new(Mutex::new(None)),
        infrastructure_admission: AdmissionState::default(),
        stats_computations: Arc::new(AtomicUsize::new(0)),
    };
    write_discovery_document(&state, vec!["*".to_owned()]);
    state
}

fn write_discovery_document(state: &AppState, domains: Vec<String>) {
    let did = discovery_did();
    let key = generate_ed25519_keypair();
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: key.verifying_key(),
    };
    let key_id = format!("{did}#key-1");
    let document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.clone(),
        controller: Some(DidController::Did(did.clone())),
        verification_method: vec![VerificationMethod {
            id: key_id.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: did.clone(),
            crypto_suite: None,
            public_key_format: None,
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![key_id.clone()],
        assertion_method: vec![key_id.clone()],
        capability_invocation: vec![key_id.clone()],
        service: vec![],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: SubjectType::InfrastructureNode,
            resource_type: ResourceType::DiscoveryNode,
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: None,
            issuer_did: None,
            ttl: None,
            resource_description: None,
            agent_description: None,
            capability_tags: vec![],
            authorized_domains: domains,
            protocol_bindings: vec![],
            implementation_links: vec![],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: Some("oan-local".to_owned()),
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    let document = sign_did_document_with_key(&document, key).unwrap();
    state.data.write("did-document.json", &document).unwrap();
}

fn set_package_authorized_domains(package: &mut ResourcePackage, domains: Vec<String>) {
    package.metadata.authorized_domains = domains.clone();
    package
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap()
        .authorized_domains = domains;
    resign_did_document(&mut package.did_document);
    refresh_hashes(package);
}

fn set_package_type(package: &mut ResourcePackage, resource_type: ResourceType) {
    package.resource_type = resource_type.clone();
    package.metadata.resource_type = resource_type.clone();
    package.metadata.subject_type = match resource_type {
        ResourceType::Skill => SubjectType::Skill,
        ResourceType::AgentService => SubjectType::AgentService,
        ResourceType::AgentInstance => SubjectType::AgentInstance,
        ResourceType::AgentProduct => SubjectType::AgentProduct,
        ResourceType::Organization => SubjectType::Organization,
        ResourceType::Developer => SubjectType::Developer,
        ResourceType::McpServer => SubjectType::McpServer,
        ResourceType::ToolApi => SubjectType::ToolApi,
        _ => SubjectType::InfrastructureNode,
    };
    let metadata = package.did_document.oan_metadata.as_mut().unwrap();
    metadata.resource_type = resource_type.clone();
    metadata.subject_type = match resource_type {
        ResourceType::Skill => SubjectType::Skill,
        ResourceType::AgentService => SubjectType::AgentService,
        ResourceType::AgentInstance => SubjectType::AgentInstance,
        ResourceType::AgentProduct => SubjectType::AgentProduct,
        ResourceType::Organization => SubjectType::Organization,
        ResourceType::Developer => SubjectType::Developer,
        ResourceType::McpServer => SubjectType::McpServer,
        ResourceType::ToolApi => SubjectType::ToolApi,
        _ => SubjectType::InfrastructureNode,
    };
    resign_did_document(&mut package.did_document);
    refresh_hashes(package);
}

fn set_package_tags(package: &mut ResourcePackage, tags: Vec<String>) {
    package.metadata.capability_tags = tags.clone();
    package
        .did_document
        .oan_metadata
        .as_mut()
        .unwrap()
        .capability_tags = tags;
    refresh_hashes(package);
}

fn set_package_description(package: &mut ResourcePackage, name: &str, description: &str) {
    package.metadata.name = name.to_owned();
    package.metadata.description = description.to_owned();
    if let Some(metadata) = package.did_document.oan_metadata.as_mut() {
        if let Some(resource_description) = metadata.resource_description.as_mut() {
            resource_description.name = Some(name.to_owned());
            resource_description.description = Some(description.to_owned());
        }
    }
    refresh_hashes(package);
}

async fn app_state_with_sqlite(dir: &std::path::Path) -> AppState {
    let sqlite =
        SqliteJsonStore::connect(&format!("sqlite:{}", dir.join("discovery.db").display()))
            .await
            .unwrap();
    initialize_discovery_sqlite(&sqlite).await.unwrap();
    let mut state = app_state(dir);
    state.sqlite = Some(sqlite);
    state
}

async fn app_state_with_semantic_postgres(dir: &std::path::Path) -> Option<AppState> {
    let url = std::env::var("OAN_DISCOVERY_SEMANTIC_TEST_DATABASE_URL").ok()?;
    let postgres = PostgresJsonStore::connect(&url).await.ok()?;
    if initialize_discovery_postgres(&postgres).await.is_err() {
        return None;
    }
    let mut state = app_state(dir);
    state.config.semantic_search.enabled = true;
    state.config.semantic_search.embedding.dimension = 16;
    if initialize_semantic_postgres(&postgres, &state.config.semantic_search)
        .await
        .is_err()
    {
        return None;
    }
    sqlx::query(&format!("DELETE FROM {DISCOVERY_SEMANTIC_INDEX_TABLE}"))
        .execute(postgres.pool())
        .await
        .ok()?;
    sqlx::query(&format!("DELETE FROM {DISCOVERY_INTENT_INDEX_TABLE}"))
        .execute(postgres.pool())
        .await
        .ok()?;
    sqlx::query(&format!("DELETE FROM {DISCOVERY_PACKAGE_TABLE}"))
        .execute(postgres.pool())
        .await
        .ok()?;
    state.semantic = SemanticRuntimeState {
        enabled: true,
        healthy: true,
        backend: "pgvector".to_owned(),
        fallback_reason: None,
        embedding_model: state.config.semantic_search.embedding.model_name.clone(),
        embedding_version: semantic_embedding_version(&state.config.semantic_search),
        embedding_dtype: state.config.semantic_search.embedding.dtype.clone(),
        dimension: state.config.semantic_search.embedding.dimension,
    };
    state.postgres = Some(postgres);
    Some(state)
}

fn root_document_with_key(did: &str, signing_key: &ed25519_dalek::SigningKey) -> DidDocument {
    let key_id = format!("{did}#key-1");
    let verifying_key = VerifyingKey::Ed25519 {
        suite: CryptoSuite::Ed25519Sha256,
        key: signing_key.verifying_key(),
    };
    let document = DidDocument {
        context: vec![
            "https://www.w3.org/ns/did/v1".to_owned(),
            "https://openagenet.xyz/did-oan-specs/v1".to_owned(),
            "https://w3id.org/security/suites/ed25519-2020/v1".to_owned(),
        ],
        id: did.to_owned(),
        controller: Some(DidController::Did(did.to_owned())),
        verification_method: vec![VerificationMethod {
            id: key_id.clone(),
            method_type: "Ed25519VerificationKey2020".to_owned(),
            controller: did.to_owned(),
            crypto_suite: None,
            public_key_format: None,
            public_key_multibase: Some(public_key_multibase(&verifying_key)),
            public_key_jwk: Some(public_key_jwk(&verifying_key)),
        }],
        authentication: vec![key_id.clone()],
        assertion_method: vec![key_id.clone()],
        capability_invocation: vec![key_id.clone()],
        service: vec![],
        proof: None,
        oan_metadata: Some(OanMetadata {
            subject_type: SubjectType::InfrastructureNode,
            resource_type: ResourceType::RootNode,
            external_identifiers: vec![],
            identity_type: None,
            controller_did: None,
            publisher_did: None,
            issuer_did: None,
            ttl: None,
            resource_description: None,
            agent_description: None,
            capability_tags: vec![],
            authorized_domains: vec!["*".to_owned()],
            protocol_bindings: vec![],
            implementation_links: vec![],
            credential_requirements: vec![],
            package_info: None,
            service_policy: None,
            network_scope: Some("oan-local".to_owned()),
            lifecycle_state: Some("active".to_owned()),
            extra: Default::default(),
        }),
    };
    sign_did_document_with_key(&document, signing_key.clone()).unwrap()
}











































































































