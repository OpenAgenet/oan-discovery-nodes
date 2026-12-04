// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::AdmissionState;
use crate::config::InfrastructureAdmissionConfig;
use oan_core::{CryptoSuite, DidDocument};
use oan_crypto::{
    canonical_json_value, hash_json_with_suite, sign_bytes_multibase, verify_bytes_multibase,
    verifying_key_from_method, SigningKey,
};
use oan_protocol::identity_runtime::OanVpOperation;
use oan_protocol::infrastructure_admission::{
    InfrastructureAdmissionChallengeRequest, InfrastructureAdmissionGrant,
    InfrastructureAdmissionProof, InfrastructureNodeRole,
    INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE,
};
use oan_runtime_client::{local_runtime_transport, validate_capabilities, RuntimeClient};
use oan_service_security::{
    find_relationship_method, request_id, request_nonce, VerificationRelationship,
};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::time::{sleep, Duration};

pub(crate) struct WorkerInput {
    pub config: InfrastructureAdmissionConfig,
    pub root_endpoint: String,
    pub root_did: String,
    pub subject_did: String,
    pub endpoint: String,
    pub did_document_hash: String,
    pub signing_key: SigningKey,
    pub client: reqwest::Client,
    pub state: AdmissionState,
}

pub(crate) fn spawn(input: WorkerInput) {
    tokio::spawn(async move {
        let boot_id = request_nonce("discovery-boot");
        loop {
            let delay = input.config.retry_seconds.max(1);
            let next_delay = match establish(&input, &boot_id).await {
                Ok(next_delay) => next_delay,
                Err(error) => {
                    eprintln!("infrastructure admission attempt failed: {error}");
                    delay
                }
            };
            sleep(Duration::from_secs(next_delay.max(1))).await;
        }
    });
}

async fn establish(input: &WorkerInput, boot_id: &str) -> Result<u64, String> {
    let transport = local_runtime_transport(
        input
            .config
            .runtime_endpoint
            .as_deref()
            .ok_or("admission_runtime_unavailable")?,
        input.config.runtime_owner_uid,
        input.config.runtime_owner_pid,
    )?;
    let runtime = RuntimeClient::new(
        transport,
        input
            .config
            .runtime_bearer
            .clone()
            .ok_or("admission_runtime_unavailable")?,
        "discovery-admission".to_owned(),
        Some("infrastructure".to_owned()),
    )?;
    let runtime_capabilities = validate_capabilities(
        runtime
            .capabilities(&request_id("admission-capabilities"))
            .await?,
        &[
            OanVpOperation::RequestVerify,
            OanVpOperation::PresentationCreate,
        ],
    )?;
    let supported_cryptosuites = select_runtime_cryptosuites(
        &input.config.vp_cryptosuites,
        &runtime_capabilities.cryptosuites,
    );
    if supported_cryptosuites.is_empty() {
        return Err("admission_protocol_unsupported".to_owned());
    }
    let request_id_value = request_id("infrastructure-admission");
    let challenge_cryptosuite = match input.signing_key.crypto_suite() {
        CryptoSuite::Sm2Sm3 => "oan-sm2-sm3-jcs-2026",
        _ => "eddsa-jcs-2022",
    };
    let mut challenge_value = json!({
        "profile": INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE,
        "requestId": request_id_value,
        "idempotencyKey": request_nonce("infrastructure-admission-idempotency"),
        "subjectDid": input.subject_did,
        "role": InfrastructureNodeRole::Discovery,
        "instanceId": format!("discovery:{}", std::process::id()),
        "bootId": boot_id,
        "verificationMethodId": format!("{}#key-1", input.subject_did),
        "endpoint": input.endpoint,
        "didDocumentStableHash": input.did_document_hash,
        "clientNonce": request_nonce("infrastructure-admission"),
        "supportedVpProfiles": ["oan-vp"],
        "supportedCryptosuites": supported_cryptosuites,
        "supportedProtocolVersions": ["1.0"]
    });
    let signature_input = canonical_json_value(&json!({
        "profile": "oan-infrastructure-admission-signature-v1",
        "document": challenge_value,
    }));
    challenge_value["proof"] = serde_json::to_value(InfrastructureAdmissionProof {
        proof_type: "DataIntegrityProof".to_owned(),
        cryptosuite: challenge_cryptosuite.to_owned(),
        verification_method: format!("{}#key-1", input.subject_did),
        proof_purpose: "authentication".to_owned(),
        proof_value: sign_bytes_multibase(&input.signing_key, signature_input.as_bytes())
            .map_err(|error| error.to_string())?,
    })
    .map_err(|_| "admission_request_malformed".to_owned())?;
    let challenge: InfrastructureAdmissionChallengeRequest =
        serde_json::from_value(challenge_value)
            .map_err(|_| "admission_request_malformed".to_owned())?;
    challenge.validate_shape()?;
    let body = post_json_with_exact_retry(
        input,
        &format!(
            "{}/root/infrastructure/admission/challenges",
            input.root_endpoint.trim_end_matches('/')
        ),
        &challenge,
        "admission_challenge_rejected",
    )
    .await?;
    let signed_request = body
        .get("signedPresentationRequest")
        .cloned()
        .ok_or("admission_request_malformed")?;
    let presentation_request_id = signed_request
        .pointer("/request/requestId")
        .and_then(Value::as_str)
        .ok_or("admission_request_malformed")?
        .to_owned();
    let negotiated_cryptosuite =
        negotiated_presentation_cryptosuite(&signed_request, &supported_cryptosuites)?;
    let context = json!({"identityRef":"discovery","peerDid":input.root_did,"purpose":"infrastructure-node-admission","protocol":"oan-infrastructure-admission","protocolVersion":"1.0","operation":"infrastructure.admission.establish","sessionId":challenge.request_id});
    let verified = runtime.presentation_frame(json!({"schemaVersion":"1","requestId":request_id("admission-request-verify"),"operation":"presentation.request.verify","input":{"context":context,"signedRequest":signed_request}})).await?;
    if verified.get("decision").and_then(Value::as_str) != Some("allow") {
        return Err("admission_node_signature_invalid".to_owned());
    }
    let created = runtime.presentation_frame(json!({"schemaVersion":"1","requestId":request_id("admission-presentation-create"),"operation":"presentation.create","input":{"context":context,"signedRequest":signed_request,"cryptosuite":negotiated_cryptosuite}})).await?;
    if created.get("decision").and_then(Value::as_str) != Some("allow") {
        return Err("admission_vp_invalid".to_owned());
    }
    let presentation = created
        .pointer("/result/presentation")
        .cloned()
        .ok_or("admission_vp_invalid")?;
    let submission = json!({"requestId":challenge.request_id,"presentation":presentation,"presentationRequestId":presentation_request_id});
    let grant: InfrastructureAdmissionGrant = serde_json::from_value(
        post_json_with_exact_retry(
            input,
            &format!(
                "{}/root/infrastructure/admission/presentations",
                input.root_endpoint.trim_end_matches('/')
            ),
            &submission,
            "admission_vp_invalid",
        )
        .await?,
    )
    .map_err(|_| "admission_request_malformed".to_owned())?;
    grant.validate_shape()?;
    if grant.root_did != input.root_did
        || grant.subject_did != input.subject_did
        || grant.role != InfrastructureNodeRole::Discovery
        || grant.instance_id != challenge.instance_id
        || grant.boot_id != challenge.boot_id
        || grant.verification_method_id != challenge.verification_method_id
        || grant.endpoint != challenge.endpoint
        || !grant.allowed_operations.contains(
            &oan_protocol::infrastructure_admission::InfrastructureOperation::DiscoveryResourcesSyncAuthorized,
        )
        || !grant.allowed_operations.contains(
            &oan_protocol::infrastructure_admission::InfrastructureOperation::DiscoveryResourcesSyncConfirm,
        )
    {
        return Err("admission_role_scope_mismatch".to_owned());
    }
    verify_grant(input, &grant).await?;
    let refresh_after = chrono::DateTime::parse_from_rfc3339(&grant.reauthenticate_after)
        .map_err(|_| "admission_request_malformed".to_owned())?
        .with_timezone(&chrono::Utc)
        .signed_duration_since(chrono::Utc::now())
        .num_seconds()
        .max(1) as u64;
    input.state.install(grant);
    Ok(refresh_after)
}

fn select_runtime_cryptosuites(configured: &[String], runtime: &[String]) -> Vec<String> {
    configured
        .iter()
        .filter(|suite| runtime.contains(suite))
        .cloned()
        .collect()
}

fn negotiated_presentation_cryptosuite<'a>(
    signed_request: &'a Value,
    advertised: &[String],
) -> Result<&'a str, String> {
    signed_request
        .pointer("/request/requestBinding/infrastructureAdmission/vpCryptosuite")
        .and_then(Value::as_str)
        .filter(|suite| advertised.iter().any(|value| value == suite))
        .ok_or_else(|| "admission_protocol_unsupported".to_owned())
}

async fn post_json_with_exact_retry<T: Serialize + ?Sized>(
    input: &WorkerInput,
    url: &str,
    payload: &T,
    rejection_code: &str,
) -> Result<Value, String> {
    const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
    for attempt in 0..3 {
        let response = input.client.post(url).json(payload).send().await;
        match response {
            Ok(response) if response.status().is_success() => {
                let bytes = match response.bytes().await {
                    Ok(bytes) => bytes,
                    Err(_) if attempt < 2 => {
                        sleep(Duration::from_secs(input.config.retry_seconds.max(1))).await;
                        continue;
                    }
                    Err(_) => return Err("admission_root_unavailable".to_owned()),
                };
                if bytes.len() > MAX_RESPONSE_BYTES {
                    return Err("admission_request_malformed".to_owned());
                }
                match serde_json::from_slice(&bytes) {
                    Ok(value) => return Ok(value),
                    Err(_) if attempt < 2 => {}
                    Err(_) => return Err("admission_request_malformed".to_owned()),
                }
            }
            Ok(response) if response.status().is_server_error() && attempt < 2 => {}
            Ok(response) => {
                let status = response.status().as_u16();
                let code = response
                    .bytes()
                    .await
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .and_then(|value| {
                        value
                            .get("error")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    });
                return Err(code.unwrap_or_else(|| format!("{rejection_code}_http_{status}")));
            }
            Err(_) if attempt < 2 => {}
            Err(_) => return Err("admission_root_unavailable".to_owned()),
        }
        sleep(Duration::from_secs(input.config.retry_seconds.max(1))).await;
    }
    Err("admission_root_unavailable".to_owned())
}

async fn verify_grant(
    input: &WorkerInput,
    grant: &InfrastructureAdmissionGrant,
) -> Result<(), String> {
    let document: DidDocument = input
        .client
        .get(format!(
            "{}/root/did",
            input.root_endpoint.trim_end_matches('/')
        ))
        .send()
        .await
        .map_err(|_| "admission_root_unavailable".to_owned())?
        .json()
        .await
        .map_err(|_| "admission_node_signature_invalid".to_owned())?;
    if document.id != input.root_did {
        return Err("admission_node_signature_invalid".to_owned());
    }
    let document_hash = format!(
        "sha256:{}",
        hash_json_with_suite(CryptoSuite::Ed25519Sha256, &document)
            .map_err(|_| "admission_node_signature_invalid".to_owned())?
    );
    if input.config.root_did_document_hash.as_deref() != Some(document_hash.as_str()) {
        return Err("admission_node_signature_invalid".to_owned());
    }
    let method = find_relationship_method(
        &document,
        VerificationRelationship::AssertionMethod,
        Some(&grant.proof.verification_method),
    )
    .map_err(|_| "admission_node_signature_invalid".to_owned())?;
    let key = verifying_key_from_method(method)
        .map_err(|_| "admission_node_signature_invalid".to_owned())?;
    let mut unsigned =
        serde_json::to_value(grant).map_err(|_| "admission_node_signature_invalid".to_owned())?;
    unsigned
        .as_object_mut()
        .ok_or("admission_node_signature_invalid")?
        .remove("proof");
    let bytes = canonical_json_value(
        &json!({"profile":"oan-infrastructure-admission-signature-v1","document":unsigned}),
    );
    verify_bytes_multibase(&key, bytes.as_bytes(), &grant.proof.proof_value)
        .map_err(|_| "admission_node_signature_invalid".to_owned())
}

