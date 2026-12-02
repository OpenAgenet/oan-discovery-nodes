# OAN Discovery Node

Discovery service workspace for OpenAgenet (OAN), an open infrastructure
project for the Internet of Agents (IoA). A Discovery node indexes Root-approved
resource packages and serves trust-aware discovery results for Agent Service,
Skill, MCP Server, and Tool/API resources before users or applications invoke
them.

This repository owns:

- `discovery-node`
- `embedding-service`, an optional HTTP embedding service for multilingual
  semantic discovery

Shared protocol, bulletin, package, storage, and crypto crates live in the
sibling `oan-protocol-common` repository.

## Service Role

Discovery nodes pull authorized resource summaries from Root/CDN, enforce their
own authorized-domain scope, index current resource packages, and answer
resource queries. The Rust node supports exact DID lookup, structured filters,
semantic discovery, query explanations, rejected-package inspection, and index
statistics. PostgreSQL plus pgvector enables the semantic index; SQLite remains
useful for local validation and lightweight runs.

Key routes implemented by `services/discovery-node` include:

- `GET /health`
- `GET /discovery/did`
- `GET /discovery/status`
- `GET /discovery/root-authorization`
- `GET /discovery/authorized-domains`
- `POST /discovery/resources/sync-authorized`
- `GET /discovery/index/stats`
- `GET /discovery/query/stats`
- `GET /discovery/index/resources`
- `GET /discovery/index/resources/visibility`
- `GET /discovery/index/resources/{did}`
- `POST /discovery/resources/query`
- `POST /discovery/query/suggestions`
- `POST /discovery/query/explain`
- `GET /discovery/rejected-packages`
- `GET /discovery/capability-tree`

For public browser workflows, the official website gateway exposes the current
query route at `https://www.openagenet.xyz/discovery/resources/query`.

The optional `services/embedding-service` provides an HTTP embedding provider
for multilingual semantic discovery experiments and production configurations
that use an external embedding model behind a small local API.

## Internal Module Map

`services/discovery-node/src/main.rs` retains CLI parsing, runtime construction,
listener startup, and shutdown control. `bootstrap` and `app` assemble the
service; `sync`, `index`, and `rejected_packages` own ingestion, projection, and
recovery boundaries; `query` and `capability` own structured read paths; the
`semantic_*` modules retain semantic indexing, rebuilding, text preparation,
and query behavior; `status`, configuration, and error modules remain supporting
modules. The private `tests` module preserves the original in-process test
inventory. The layout does not change the embedding-service contract, public
routes, storage schema, or cross-repository dependencies.

## Local Checks

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace -j 1
```

Embedding service checks:

```powershell
cd services/embedding-service
npm install
npm test
npm run build
```

Full-network integration tests, deployment gates, and benchmarks are maintained
separately by official operators. Service-node identity material should be
provided by the operator for each deployment; this repository does not own
private node identity material.

## License

This core service repository is licensed under `Apache-2.0`. Brand and
official-node identity rights are reserved separately.


## Typed configuration and offline checks

The service loads one UTF-8 TOML file. Precedence is code defaults, TOML,
legacy database-pool environment variables (where applicable), then `OAN_DISCOVERY__...`
scalar environment overrides. `--config` selects the file; it does not silently
create one when missing. Unknown fields, duplicate aliases, invalid types and
invalid runtime capacities are rejected. Configuration changes require restart.

```text
discovery-node --config services/discovery-node/config.example.toml check-config
discovery-node --config services/discovery-node/config.example.toml print-effective-config
discovery-node --config node.toml semantic-evaluate --suite suite.json
discovery-node semantic-evaluate node.toml suite.json
```

These commands run without starting Tokio, opening a database, reading identity
material, connecting upstream, creating directories or writing runtime state.
The effective-config command prints redacted JSON plus per-field sources;
it is for inspection, not a round-trippable deployment file. URLs/endpoints and
tokens are hidden. Preserve the original protected configuration for deployment.

The old positional config path remains accepted. Relative paths remain based on
the configuration directory. `OAN_DISCOVERY__RUNTIME__DID_VERIFICATION__WORKER_COUNT=4`
is an example override, not the default. Omitted verification settings retain
6 workers, a bounded queue of 12, and 16 MiB worker stacks. Tokio retains an
8 MiB stack; omitted Tokio worker/blocking counts retain runtime defaults.

`[database.pool]` supports `max_connections` and `acquire_timeout_seconds`.
PostgreSQL additionally supports `idle_timeout_seconds` and
`max_lifetime_seconds`. Defaults remain PostgreSQL 8 / SQLite 32 connections,
30 seconds acquisition timeout, and PostgreSQL idle/lifetime 30/300 seconds.
Existing `OAN_POSTGRES_*` / `OAN_SQLITE_*` pool variables remain compatible;
module-prefixed overrides take precedence. The backend still comes exclusively
from `paths.database_url`; an absent/empty URL retains file storage.

Remove previously unused `[node]` sections before enabling strict checks.
Arrays remain TOML-only; environment list splitting is not supported.
No identities, credentials, business records, nonce state or indexes are migrated.

Remove unused `server.endpoint`. Existing `semanticSearch` keys and semantic management commands remain supported; underscore/camelCase environment names map to the same fields. Semantic unavailability retains existing fallback behavior; configuration inspection never builds or resets an index.
