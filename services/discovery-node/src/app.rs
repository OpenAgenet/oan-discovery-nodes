// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use super::*;

pub(crate) fn build_router(state: &AppState) -> Result<Router> {
    Ok(Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/discovery/did", get(discovery_did_document))
        .route("/routes/{did}", get(route_lookup))
        .route("/discovery/status", get(api_status))
        .route("/discovery/root-authorization", get(api_root_authorization))
        .route("/discovery/authorized-domains", get(api_authorized_domains))
        .route(
            "/discovery/resources/sync-authorized",
            post(sync_resources_from_authorized_summary),
        )
        .route("/discovery/sync/history", get(api_sync_history))
        .route("/discovery/index/stats", get(api_index_stats))
        .route("/discovery/query/stats", get(api_query_stats))
        .route("/discovery/index/resources", get(api_index_resources))
        .route(
            "/discovery/index/resources/visibility",
            post(api_index_resource_visibility),
        )
        .route(
            "/discovery/index/resources/{did}",
            get(api_index_resource_detail),
        )
        .route("/discovery/resources/query", post(resource_query))
        .route("/discovery/query/suggestions", post(api_query_suggestions))
        .route("/discovery/query/explain", post(api_query_explain))
        .route("/discovery/rejected-packages", get(api_rejected_packages))
        .route(
            "/discovery/rejected-packages/backfill",
            post(api_backfill_rejected_packages),
        )
        .route(
            "/discovery/rejected-packages/resolved/audit",
            post(api_audit_resolved_rejected_packages),
        )
        .route("/discovery/capability-tree", get(api_capability_tree))
        .layer(build_cors_layer(&state.config.cors)?)
        .with_state(state.clone()))
}
