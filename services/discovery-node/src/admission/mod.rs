// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use chrono::Utc;
use oan_core::CryptoSuite;
use oan_crypto::hash_json_with_suite;
use oan_protocol::infrastructure_admission::{
    InfrastructureAdmissionBinding, InfrastructureAdmissionGrant, InfrastructureNodeRole,
    InfrastructureOperation,
};
use std::{
    str::FromStr,
    sync::{Arc, RwLock},
};

mod worker;
pub(crate) use worker::{spawn as spawn_worker, WorkerInput};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum AdmissionMode {
    #[default]
    Disabled,
    Observe,
    Optional,
    Required,
}

impl FromStr for AdmissionMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "disabled" => Ok(Self::Disabled),
            "observe" => Ok(Self::Observe),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            _ => Err("invalid_infrastructure_admission_mode".to_owned()),
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct AdmissionState {
    session: Arc<RwLock<Option<InfrastructureAdmissionGrant>>>,
}

impl AdmissionState {
    pub fn install(&self, grant: InfrastructureAdmissionGrant) {
        *self.session.write().expect("admission state poisoned") = Some(grant);
    }

    pub fn verify_root_request(
        &self,
        mode: AdmissionMode,
        root_did: &str,
        admission_epoch: Option<u64>,
        binding: Option<&InfrastructureAdmissionBinding>,
        optional_legacy_allowed: bool,
    ) -> Result<(), String> {
        if mode == AdmissionMode::Disabled {
            return Ok(());
        }
        let (Some(admission_epoch), Some(binding)) = (admission_epoch, binding) else {
            return if mode == AdmissionMode::Required
                || (mode == AdmissionMode::Optional && !optional_legacy_allowed)
            {
                Err("admission_required".to_owned())
            } else {
                Ok(())
            };
        };
        let result = (|| {
            binding.validate_shape(root_did)?;
            let session = self
                .session
                .read()
                .map_err(|_| "admission_state_unavailable".to_owned())?
                .clone()
                .ok_or_else(|| "admission_session_expired".to_owned())?;
            let active = session.role == InfrastructureNodeRole::Discovery
                && session.admission_epoch == admission_epoch
                && session.session_id == binding.session_id
                && hash_json_with_suite(CryptoSuite::Ed25519Sha256, &session)
                    .map(|digest| format!("sha256:{digest}") == binding.grant_digest)
                    .unwrap_or(false)
                && session
                    .allowed_operations
                    .contains(&InfrastructureOperation::DiscoveryResourcesSyncAuthorized)
                && chrono::DateTime::parse_from_rfc3339(&session.expires_at)
                    .map(|value| value.with_timezone(&Utc) > Utc::now())
                    .unwrap_or(false);
            if !active {
                return Err("admission_session_expired".to_owned());
            }
            Ok(())
        })();
        if mode == AdmissionMode::Observe {
            Ok(())
        } else {
            result
        }
    }

    pub fn ready(&self, mode: AdmissionMode) -> bool {
        mode != AdmissionMode::Required
            || self
                .session
                .read()
                .map(|value| {
                    value.as_ref().is_some_and(|grant| {
                        chrono::DateTime::parse_from_rfc3339(&grant.expires_at)
                            .map(|expires| expires.with_timezone(&Utc) > Utc::now())
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
    }

    pub fn active_grant(&self) -> Option<InfrastructureAdmissionGrant> {
        self.session.read().ok()?.as_ref().and_then(|grant| {
            chrono::DateTime::parse_from_rfc3339(&grant.expires_at)
                .ok()
                .filter(|expires| expires.with_timezone(&Utc) > Utc::now())
                .map(|_| grant.clone())
        })
    }
}

