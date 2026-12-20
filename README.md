# bastion-vault

**Module B of the Bastion-RAG Security Governance Framework**

bastion-vault is a privacy-preserving data anonymization service written in Go. It implements a two-phase pipeline:

- **Vault-IN (Phase 1):** PII detection and multi-strategy anonymization at write time — tokenization, HMAC-SHA256, partial masking, AES-256-GCM encryption, generalization, suppression.
- **Vault-OUT (Phase 2):** Permission-based view generation at read time — selective token resolution, inference attack detection, k-anonymity enforcement, per-field disclosure auditing.

Operations are checked against RBAC rules, use KMS-managed keys and are written to an audit log, with PIPA (Korea Personal Information Protection Act) and similar frameworks in mind.

> **Tokens are per field.** Vault works on records. It replaces each field it classifies as personal data; a free-text field that contains personal data is replaced as a whole, not rewritten around the match.

---

## Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                            Bastion-RAG Vault                               │
│                                                                        │
│  ┌─────────┐   ┌──────────────┐   ┌────────────────────────────────┐   │
│  │  CLI    │   │  REST :8080  │   │        gRPC :9090              │   │
│  │ (cobra) │   │  (chi/http)  │   │        (JSON-over-gRPC)        │   │
│  └────┬────┘   └──────┬───────┘   └──────────────┬─────────────────┘   │
│       └───────────────┴──────────────────────────┘                     │
│                        │                                               │
│          ┌─────────────┴──────────────┐                                │
│          │                            │                                │
│  ┌───────▼──────────────┐   ┌─────────▼────────────────────────────┐   │
│  │  VAULT-IN (Phase 1)  │   │       VAULT-OUT (Phase 2)            │   │
│  │  Write-time pipeline │   │       Read-time pipeline             │   │
│  │                      │   │                                      │   │
│  │  Classifier (PII)    │   │  PermissionResolver  (RBAC+OPA+cache)│   │
│  │  Anonymizer Engine   │   │  CrossTenantVerifier                 │   │
│  │  · tokenization      │   │  InferenceDetector   (risk 0.0→1.0)  │   │
│  │  · HMAC-SHA256       │   │  ViewGenerator       (per level)     │   │
│  │  · partial masking   │   │  TokenResolver       (selective)     │   │
│  │  · AES-256-GCM       │   │  K-Anon enforcer (DC-01=5,02=3,03=10)│   │
│  │  · generalization    │   │  Aggregator          (stats-only)    │   │
│  │  · suppression       │   │                                      │   │
│  └──────────┬───────────┘   └──────────────┬───────────────────────┘   │
│             └────────────────┬─────────────┘                           │
│                              │                                         │
│  ┌────────────┐  ┌───────────┴────────────┐  ┌───────────────────────┐ │
│  │ K-Anon     │  │   Access Control       │  │  Break-Glass Mgr      │ │
│  │ Validator  │  │   (RBAC + OPA)         │  │  (dual-approval, 4 h) │ │
│  └────────────┘  └────────────────────────┘  └───────────────────────┘ │
│                                                                        │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │  KMS Manager — Local (AES-256-GCM) / AWS KMS / HashiCorp Vault  │   │
│  └─────────────────────────────────────────────────────────────────┘   │
│                                                                        │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │  Audit Logger — append-only JSONL, HMAC-SHA256 per entry        │   │
│  └─────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────┘
         │                     │                    │
    PostgreSQL 15          Redis 7              OPA 0.60
    (token store,         (session cache)      (Rego policies)
     RLS per tenant)
```

### KMS Key Hierarchy

```
Master Key (KEK) — stored in KMS provider
├── Tenant Key (TK) — derived per tenant
│   ├── DEK (reused for 5 min; stored wrapped inside each encrypted value) — encrypts PII data
│   └── HMAC Key — deterministic tokenization (same input → same token)
└── Audit Key — audit log entry signing
```

---

## Features

**Vault-IN (write-time)**
- **PII Detection** — regex + field-name heuristics for Korean RRN, name, mobile, email, address, credit card, date of birth, salary, and more (L1–L5 sensitivity classification)
- **Multi-strategy anonymization** — deterministic tokenization, HMAC-SHA256, partial masking, generalization, range generalization, suppression, AES-256-GCM encryption
- **K-anonymity validation** — quasi-identifier grouping with automatic generalization up the SRS-defined hierarchy
- **Batch anonymization** — up to 1,000 records per request

**Vault-OUT (read-time)**
- **Permission-based views** — 7-tier access level matrix (full → read → anonymized → k_anonymized → slice → aggregated → audit_log) applied per field at read time
- **Inference attack detection** — per-user query history (50 queries, 1 h window), risk scoring 0–1 with thresholds: 0.3 warn / 0.6 generalize / 0.8 block
- **Selective token resolution** — deanonymization gated by RBAC deanonymize rights and tenant-ID verification
- **Slice access** — manufacturing role gets field-level allow/block list (product_id, region/month only; no name/contact/payment)
- **Aggregation** — statistics-only view (count, min/max/mean, top-5 distributions) for executive/aggregated access
- **Cross-tenant verification** — records filtered by tenant; >10% cross-tenant records abort the batch
- **Per-field disclosure audit** — every field-level access decision logged in `FieldDisclosure` trail

**Platform**
- **RBAC + OPA** — built-in matrix with optional Rego policy delegation; fail-open fallback
- **KMS abstraction** — local (AES-256-GCM), AWS KMS, HashiCorp Vault transit; 5-min DEK cache
- **Break-glass workflow** — dual-approval emergency access (max 4 h, 15-min approval window, auto-revoke)
- **Multi-tenancy** — per-tenant key isolation, config registry, context propagation
- **Audit trail** — append-only JSONL, HMAC-SHA256 per entry, 365-day retention worker
- **Prometheus metrics** — anonymize/deanonymize ops, field counts, break-glass sessions at `/v1/metrics`
- **CLI** — `server`, `anonymize`, `detect-pii`, `classify`, `k-anon-check`, `access`, `interactive`, `apply-permissions`, `resolve-tokens`, `verify-access`

---

## Data Categories & K-Anonymity Thresholds

| Code  | Category           | K  | Quasi-Identifiers                                |
|-------|--------------------|----|--------------------------------------------------|
| DC-01 | Customer Data      | 5  | age_group, gender, region, membership_grade      |
| DC-02 | Manufacturing Data | 3  | product_category, factory_id, shift              |
| DC-03 | HR / Finance Data  | 10 | department, position_level, age_group, gender, tenure_years |

---

## PII Types & Anonymization Strategies

| PII Type           | Strategy                                       | Reversible   |
|--------------------|------------------------------------------------|--------------|
| korean_name        | deterministic_tokenization                     | via registry |
| korean_rrn         | hmac_sha256                                    | no           |
| korean_mobile      | partial_masking `010-****-5678` + search token | no           |
| email              | deterministic_tokenization                     | via registry |
| address_detail     | suppression `[REMOVED]`                        | no           |
| address_city       | generalization (gu→si→province)                | no           |
| credit_card        | partial_masking `1234-****-****-3456`          | no           |
| date_of_birth      | range_generalization (decade)                  | no           |
| salary             | encryption (AES-256-GCM)                       | yes          |

---

## RBAC Access Matrix

| Department / Role        | DC-01 Customer     | DC-02 Manufacturing | DC-03 HR/Finance    |
|--------------------------|--------------------|---------------------|---------------------|
| marketing / manager      | full + deanonymize | read                | aggregated          |
| marketing / analyst      | k_anonymized (K=5) | k_anonymized        | aggregated          |
| manufacturing / manager  | slice (K=5)        | full                | none                |
| manufacturing / staff    | slice (K=5)        | full                | none                |
| hr / manager             | none               | none                | full + deanonymize  |
| hr / staff               | none               | none                | anonymized          |
| executive / executive    | aggregated         | aggregated          | aggregated          |
| audit / auditor          | audit_log          | audit_log           | audit_log           |

---

## Quick Start

### Prerequisites

- Go 1.26+
- Docker & Docker Compose (for the full stack)
- `openssl` (for key generation)

### 1. Generate a master key

```bash
export VAULT_KMS_LOCAL_MASTER_KEY=$(openssl rand -hex 32)
```

### 2. Set a JWT secret

Vault refuses to start with an empty, placeholder (`change-me-in-production`) or short (< 32 bytes) `auth.jwt_secret`:

```bash
export VAULT_AUTH_JWT_SECRET=$(openssl rand -hex 32)
```

For local development only, `auth.skip_auth: true` disables token checks entirely.

The gRPC API is authenticated the same way as REST: send the JWT as `authorization: Bearer <token>` call metadata (only `Health` is public). The tenant and caller identity come from the token (`tenant` and `sub` claims), not from the request body. A request that names a different `tenant_id` fails with `PermissionDenied`, and the same RBAC/OPA decision applies as for REST. Revoked tokens fail with `Unauthenticated`, and, as for REST, a revocation-list outage fails closed (`Unavailable`).

**gRPC TLS.** The gRPC port is plaintext until you set `server.grpc_tls_cert` and `server.grpc_tls_key` (PEM files). Add `server.grpc_tls_client_ca` to require client certificates (mutual TLS). A half-set, unreadable or mismatched configuration makes Vault refuse to start. The files are re-read when they change, so rotation needs no restart, and a bad replacement keeps the working certificate. With JWT auth on and no TLS, Vault logs a warning that the token travels unencrypted. (`server.tls_cert` / `server.tls_key` are not used by the gRPC server; these settings do not cover the REST port.)

### 3. Run the server locally

```bash
go run ./cmd/vault server
# Listening on http://0.0.0.0:8080 and gRPC :9090
```

Sentinel uses the same default ports. To run both on one machine, set `VAULT_SERVER_HTTP_PORT=8081` and
`VAULT_SERVER_GRPC_PORT=9095` (9091 is Tracker's metrics port).

**Who the caller is.** Role and department come from the signed token on every endpoint. A `user` object in a Phase 2 request body (`apply-permissions`, `resolve-tokens`, `process`) cannot change them; Vault logs the attempt and uses the token. A service that acts for end users lists its own token role in `auth.delegating_roles`; it may then name the user's department and roles, but never the user ID or tenant.

Token revocation fails closed: if the Redis revocation list can't be queried, requests get `503`. Set `auth.revocation_fail_open: true` to accept tokens in that case (not recommended).

### 4. Run with Docker Compose

```bash
VAULT_MASTER_KEY=$(openssl rand -hex 32) VAULT_AUTH_JWT_SECRET=$(openssl rand -hex 32) docker compose -f deployments/docker-compose.yml up -d
```

Compose stores token mappings in Postgres. Keep `VAULT_MASTER_KEY`: with a different key the stored values cannot be read.

---

## CLI Usage

```
vault [command] [flags]

Commands:
  server              Start the REST API server
  anonymize           Anonymize records from a JSONL file        [Vault-IN]
  detect-pii          Detect PII fields in a JSONL file          [Vault-IN]
  classify            Classify a JSONL dataset into a data category
  k-anon-check        Validate k-anonymity of a JSONL dataset
  access              Check access level for a role against a data category
  interactive         Start an interactive REPL session
  apply-permissions   Apply permission-based view to records     [Vault-OUT]
  resolve-tokens      Selectively resolve tokens (deanonymize)   [Vault-OUT]
  verify-access       Check effective access level for a category[Vault-OUT]
```

### detect-pii

```bash
vault detect-pii -i tests/fixtures/customer_data_samples.jsonl
```

Output:
```
╔═══════════════════════════════════════════════════════════════╗
║  Record 1 PII Detections                                      ║
╠═══════════════════════════════════════════════════════════════╣
║  name                 korean_name                    L2  95%  ║
║  rrn                  korean_rrn                     L1  95%  ║
║  mobile               korean_mobile                  L2  95%  ║
║  email                email                          L1  95%  ║
║  credit_card          credit_card                    L1  95%  ║
╚═══════════════════════════════════════════════════════════════╝
```

### classify

```bash
vault classify -i tests/fixtures/customer_data_samples.jsonl
```

### anonymize

```bash
vault anonymize -i tests/fixtures/customer_data_samples.jsonl \
  --category DC-01 \
  --requester user-123 \
  --purpose "marketing-analysis"
```

### k-anon-check

```bash
# Check only
vault k-anon-check -i tests/fixtures/customer_data_samples.jsonl -t DC-01 -k 5

# Auto-generalize until K-anonymous
vault k-anon-check -i tests/fixtures/customer_data_samples.jsonl -t DC-01 -k 5 --generalize
```

### access

```bash
vault access --department marketing --role analyst --category DC-01
```

```
╔═════════════════════════════════════════╗
║  Access Decision                        ║
╠═════════════════════════════════════════╣
║  Status       : ALLOWED                 ║
║  Access Level : k_anonymized            ║
║  Reason       : allowed by RBAC policy  ║
╚═════════════════════════════════════════╝
```

---

## REST API

Base URL: `http://localhost:8080`

All endpoints (except health/metrics) require `Authorization: Bearer <token>`.

**Tenant.** The tenant is the one the token was issued for (its `tenant` claim; `default` if the claim is absent). `X-Tenant-ID` is optional and can only restate it: a header naming a different tenant is rejected with `403 cross-tenant access denied` and reported as a `cross_tenant_attempt` event. A `tenant_id` in the request body is checked the same way. With `auth.skip_auth` (development only) no token is verified, so the header selects the tenant.

### Anonymize

```http
POST /v1/vault/anonymize
Content-Type: application/json

{
  "category": "DC-01",
  "records": [
    {"name": "김철수", "rrn": "850101-1234567", "mobile": "010-1234-5678"}
  ],
  "purpose": "analytics",
  "requester_id": "user-abc",
  "access_level": "anonymized"
}
```

Response:

```json
{
  "tenant_id": "default",
  "category": "DC-01",
  "records": [
    {
      "name": "TOK:abc123...",
      "rrn": "HMAC:def456...",
      "mobile": "010-****-5678",
      "mobile_search_token": "TOK:ghi789..."
    }
  ],
  "audit_id": "a1b2c3d4...",
  "metadata": {
    "record_count": 1,
    "fields_anonymized": 3,
    "strategies_applied": {
      "deterministic_tokenization": 1,
      "hmac_sha256": 1,
      "partial_masking": 1
    },
    "processed_at": "2026-05-19T10:00:00Z"
  }
}
```

### Deanonymize

Decrypts `ENC:v1:` values. It leaves `TOK:` tokens unchanged: resolve those with
[`/v1/vault/resolve-tokens`](#vault-out--resolve-tokens).

```http
POST /v1/vault/deanonymize
Content-Type: application/json

{
  "category": "DC-03",
  "records": [{"salary": "ENC:v1:..."}],
  "requester_id": "hr-manager-1",
  "justification": "payroll audit Q2"
}
```

`ENC:v1:` values carry their wrapped data key and open only for the tenant and category they were encrypted for. Values without `v1:` come from earlier versions, which did not keep the key: they cannot be decrypted and must be anonymized again from the source.

### Classify

```http
POST /v1/vault/classify
Content-Type: application/json

{"records": [{"name": "홍길동", "salary": "72000000", "employee_id": "E001"}]}
```

### Detect PII

```http
POST /v1/vault/detect-pii
Content-Type: application/json

{"record": {"name": "김철수", "email": "kim@example.com"}}
```

### Validate K-Anonymity

```http
POST /v1/vault/k-anonymity/validate
Content-Type: application/json

{
  "records": [...],
  "category": "DC-01",
  "required_k": 5,
  "generalize": true
}
```

### Break-Glass Request

```http
POST /v1/vault/break-glass/request
Content-Type: application/json

{
  "requester_id": "on-call-engineer-1",
  "incident_id": "INC-20260519-001",
  "reason": "Production data integrity incident — customer records corrupted",
  "duration_seconds": 7200,
  "category": "DC-01"
}
```

### Break-Glass Approve

```http
POST /v1/vault/break-glass/approve
Content-Type: application/json

{"request_id": "BG-a1b2c3d4", "approver_id": "security-lead-1"}
```

Two approvals are required within 15 minutes. After the second approval, the response includes a `token` for use in subsequent anonymize/deanonymize calls via `break_glass_token`.

### Vault-OUT — Apply Permissions

Applies a permission-based view to a set of records based on the caller's RBAC level.

```http
POST /v1/vault/apply-permissions
Content-Type: application/json

{
  "user": {
    "user_id": "u-001",
    "tenant_id": "tenant-a",
    "department": "marketing",
    "roles": ["analyst"],
    "access_level": "k_anonymized"
  },
  "category": "DC-01",
  "records": [
    {
      "record_id": "r-1",
      "category": "DC-01",
      "tenant_id": "tenant-a",
      "fields": {
        "name":   {"value": "TOK:abc123", "type": "token"},
        "region": {"value": "서울시 강남구", "type": "original"}
      }
    }
  ]
}
```

Response: `PermissionResponse` with `filtered_records`, `decisions`, `audit` (per-field disclosures), and `processing_time_ms`.

### Vault-OUT — Resolve Tokens

Selectively deanonymizes tokens for roles with explicit deanonymize rights.

```http
POST /v1/vault/resolve-tokens
Content-Type: application/json

{
  "records": [
    {"record_id": "r1", "category": "DC-01", "tenant_id": "acme",
     "fields": {"name": {"value": "TOK:...", "type": "token"}}}
  ]
}
```

Only fields whose `type` is `token` are resolved, and the record's tenant must be the caller's.

A token may be sent as anonymize returned it (`TOK:...`) or without the prefix.

### Vault-OUT — Verify Access

Returns the effective access level for the authenticated user against a category.

```http
POST /v1/vault/verify-access
Content-Type: application/json

{"category": "DC-01"}
```

Response: `{"allowed": true, "access_level": "k_anonymized", "reason": "allowed by RBAC policy"}`

### Vault-OUT — Detect Inference

Scores inference attack risk for a query pattern.

```http
POST /v1/vault/detect-inference
Content-Type: application/json

{
  "category": "DC-01",
  "filters": {"region": "강남구", "gender": "F", "age_group": "30s"},
  "expected_result_count": 3
}
```

Response: `{"score": 0.75, "action": "generalize", "factors": ["high_specificity", "small_result_set"]}`

### Vault-OUT — Full Process Pipeline

Runs the complete Vault-OUT pipeline: cross-tenant verify → permission resolve → inference detect → view generate → k-anon enforce → audit.

```http
POST /v1/vault/process
Content-Type: application/json

{
  "request_id": "req-001",
  "user": {...},
  "category": "DC-01",
  "records": [...],
  "query": {"filters": {}, "expected_result_count": 10}
}
```

### Health

```http
GET /v1/health/live    # liveness probe
GET /v1/health/ready   # readiness probe
GET /v1/metrics        # Prometheus metrics
```

---

## Configuration

Configuration is loaded from `configs/vault.yaml` then overlaid with environment variables prefixed `VAULT_` (dots → underscores, e.g. `VAULT_SERVER_HTTP_PORT=9000`).

Key settings:

| YAML key | Env var | Default | Description |
|---|---|---|---|
| `server.http_port` | `VAULT_SERVER_HTTP_PORT` | `8080` | REST listen port |
| `server.grpc_port` | `VAULT_SERVER_GRPC_PORT` | `9090` | gRPC listen port |
| `server.grpc_tls_cert` | `VAULT_SERVER_GRPC_TLS_CERT` | — | PEM certificate: serve gRPC over TLS (with `grpc_tls_key`) |
| `server.grpc_tls_key` | `VAULT_SERVER_GRPC_TLS_KEY` | — | PEM private key for the certificate above |
| `server.grpc_tls_client_ca` | `VAULT_SERVER_GRPC_TLS_CLIENT_CA` | — | PEM CA bundle: require client certificates (mutual TLS) |
| `kms.provider` | `VAULT_KMS_PROVIDER` | `local` | `local` / `aws` / `vault` |
| `kms.local.master_key` | `VAULT_KMS_LOCAL_MASTER_KEY` | — | 32-byte hex AES-256 key (required) |
| `kms.dek_cache_ttl` | `VAULT_KMS_DEK_CACHE_TTL` | `5m` | DEK cache TTL |
| `token_store.driver` | `VAULT_TOKEN_STORE_DRIVER` | `memory` | `memory` / `postgres` / `sqlite` (see [Token store](#token-store)) |
| `token_store.dsn` | `VAULT_TOKEN_STORE_DSN` | — | Postgres DSN, or SQLite file path (`vault-tokens.db`) |
| `token_store.allow_legacy_plaintext` | `VAULT_TOKEN_STORE_ALLOW_LEGACY_PLAINTEXT` | `false` | Read rows stored unencrypted by older versions and re-encrypt them |
| `auth.delegating_roles` | `VAULT_AUTH_DELEGATING_ROLES` | none | Token roles of trusted services (for example an orchestrator) that may name the department and roles of the user they act for on the Phase 2 endpoints. For every other caller these come from the token and a `user` object in the body is ignored |
| `opa.policy_dir` | `VAULT_OPA_POLICY_DIR` | `./policies` | Rego policy directory |
| `audit.output_dir` | `VAULT_AUDIT_OUTPUT_DIR` | `./audit-logs` | Audit log output dir |
| `audit.signing_enabled` | `VAULT_AUDIT_SIGNING_ENABLED` | `true` | Sign audit entries |
| `tenant.default_k_threshold` | `VAULT_TENANT_DEFAULT_K_THRESHOLD` | `5` | Default K |
| `log.level` | `VAULT_LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |
| `log.format` | `VAULT_LOG_FORMAT` | `json` | `json` or `text` |

See `configs/vault.yaml` for the full annotated configuration reference. The `database` section is not used for token mappings.

### Token store

The token store maps each token back to its original value.

| Driver | Survives a restart | Shared between replicas | Use for |
|---|---|---|---|
| `memory` | no | no | local development only |
| `sqlite` | yes | no | a single instance with a writable volume |
| `postgres` | yes | yes | production, and anything with more than one replica |

A driver that cannot be used (unknown name, missing DSN, unreachable database, missing table) stops startup. If a mapping cannot be saved, the anonymize request fails, so no token is handed out that could never be reversed.

**Postgres setup.** Apply [`deployments/sql/001_token_mappings.sql`](deployments/sql/001_token_mappings.sql) before starting Vault. Docker Compose applies it when it first creates the database volume.

**Encryption at rest.** With `sqlite` and `postgres`, originals are encrypted with AES-256-GCM before they are written. A data key from the KMS encrypts the value, and the wrapped data key is stored in the same column, so a row can be read with the same KMS master key after a restart or on another replica. The tenant and token are authenticated: a ciphertext copied to another row does not decrypt. Data keys are cached for `kms.dek_cache_ttl`. Losing the KMS master key makes every stored original unrecoverable, so back it up separately from the database.

With the HashiCorp provider, each tenant needs a transit key named `tenant-<tenant id>-tokens`, and the Vault token needs `datakey/plaintext` and `decrypt` on it.

**Upgrading from a version that stored plaintext.** Old rows are refused by default. Set `token_store.allow_legacy_plaintext: true` to read them; each one is re-encrypted the first time it is read. Rows that are never read stay in plaintext, so re-run anonymization over the source data to rewrite them, then check that none remain and turn the setting off:

```sql
SELECT count(*) FROM token_mappings WHERE substring(original FROM 1 FOR 5) <> '\x0062767431'::bytea;
```

While the setting is on, anyone who can write to the database can plant values.

---

## Development

### Build

```bash
# Install dependencies
go mod tidy

# Build binary
make build          # → ./bin/vault

# Run tests
make test

# Run tests with coverage
make test-coverage  # → coverage.html

# Generate a master key for local dev
make gen-master-key
```

### Project Layout

```
bastion-vault/
├── cmd/vault/main.go               # CLI entrypoint (cobra)
├── internal/
│   ├── model/types.go              # Shared types (DataCategory, PIIType, DataRecord, etc.)
│   ├── config/config.go            # YAML + env config loading
│   ├── kms/
│   │   ├── interface.go            # KMSProvider interface
│   │   ├── local.go                # Local AES-256-GCM file-based provider
│   │   ├── aws.go                  # AWS KMS provider
│   │   ├── hashicorp.go            # HashiCorp Vault transit provider
│   │   └── manager.go              # Failover + DEK cache manager
│   ├── classification/classifier.go # PII detection + category inference
│   ├── anonymizer/
│   │   ├── engine.go               # Vault-IN anonymization pipeline
│   │   └── strategies/             # One file per anonymization strategy
│   ├── output/                     # Vault-OUT read-time pipeline
│   │   ├── processor.go            # Orchestrates the full Phase 2 pipeline
│   │   ├── permission_resolver.go  # RBAC/OPA resolution with 5-min TTL cache
│   │   ├── view_generator.go       # Per-access-level field transforms
│   │   ├── token_resolver.go       # Selective token deanonymization
│   │   ├── inference_detector.go   # Query history + risk scoring
│   │   ├── aggregator.go           # Statistics-only view for aggregated access
│   │   └── cross_tenant.go         # Cross-tenant record filtering + alerting
│   ├── access/controller.go        # RBAC matrix + OPA delegation
│   ├── kanon/validator.go          # K-anonymity validation + auto-generalization
│   ├── breakglass/manager.go       # Dual-approval break-glass workflow
│   ├── tenant/isolation.go         # Per-tenant config registry + context helpers
│   ├── tokendb/                    # Token store (memory, SQLite, Postgres; encrypted at rest)
│   ├── audit/
│   │   ├── event.go                # Append-only JSONL logger, HMAC-SHA256 signing
│   │   └── retention.go            # 24 h retention worker
│   └── server/
│       ├── rest.go                 # chi router + all HTTP handlers
│       ├── grpc.go                 # JSON-over-gRPC server
│       ├── middleware.go           # Auth, logging, metrics, rate limiting
│       └── metrics.go              # Prometheus business metrics
├── policies/vault.rego             # OPA Rego policy bundle
├── configs/vault.yaml              # Reference configuration
├── api/proto/vault.proto           # gRPC service definition
├── deployments/
│   ├── Dockerfile                  # Multi-stage scratch image
│   ├── docker-compose.yml          # Full dev stack (Postgres, Redis, OPA, Prometheus)
│   └── k8s/deployment.yaml         # Kubernetes Deployment + HPA
└── tests/fixtures/                 # Sample JSONL datasets
```

### Adding a New Strategy

1. Create `internal/anonymizer/strategies/your_strategy.go` implementing `strategies.Strategy`.
2. Add the strategy constant to `internal/model/types.go`.
3. Register it in `engine.go`'s `strategyMap`.
4. Add field policy entries in `categoryPolicies`.

### Adding a New KMS Provider

1. Implement `kms.Provider` (see `kms/interface.go`).
2. Wire it in `cmd/vault/main.go`'s `loadDeps` based on `cfg.KMS.Provider`.

---

## Testing

```bash
# Unit tests
make test

# PII detection smoke test
make detect-pii

# Classification smoke test
make classify

# K-anonymity check
make k-anon
```

Sample fixture files are in `tests/fixtures/`:
- `customer_data_samples.jsonl` — 5 DC-01 records (name, RRN, mobile, email, address, credit card, DOB)
- `hr_data_samples.jsonl` — 3 DC-03 records (employee ID, salary, evaluation grade)

---

## Deployment

### Docker

```bash
# Build image
make docker-build

# Full stack (requires VAULT_MASTER_KEY env var)
VAULT_MASTER_KEY=$(openssl rand -hex 32) make docker-up
```

Services started:
- `vault` — REST :8080, gRPC :9090
- `postgres` — PostgreSQL 15 :5432
- `redis` — Redis 7 :6379
- `opa` — OPA 0.60 :8181
- `prometheus` — Prometheus :9090

### Kubernetes

```bash
# Apply namespace and secrets
kubectl create namespace bastion-rag
kubectl create secret generic bastion-vault-secrets \
  --namespace bastion-rag \
  --from-literal=master-key=$(openssl rand -hex 32) \
  --from-literal=database-dsn="postgres://vault:..."

# Deploy
kubectl apply -f deployments/k8s/deployment.yaml
```

The deployment includes:
- `Deployment` with 2 replicas, liveness/readiness probes, resource limits
- `HorizontalPodAutoscaler` scaling 2–10 pods on CPU/memory
- `Service` (ClusterIP) on port 80 (HTTP) and 9090 (gRPC)
- Read-only root filesystem, non-root user, dropped capabilities

---

## Compliance

| Requirement | Implementation |
|---|---|
| PIPA §24 (pseudonymization) | Deterministic tokenization, HMAC-SHA256 |
| PIPA §28-2 (anonymization) | Suppression, generalization, masking |
| K-anonymity (SRS §3.4) | `kanon.Validator` with auto-generalization |
| Purpose limitation | `purpose` field logged in every audit event |
| Data minimization | Access levels cap field visibility by role |
| Audit trail | Append-only JSONL, per-entry timestamp + actor |
| Break-glass controls | Dual approval, 15-min window, max 4 h, auto-revoke |
| Key isolation | Per-tenant DEK / HMAC / audit key derivation |
| DEK lifecycle | 5-min cache TTL, zeroization on eviction |

### Sensitivity Levels

| Level | Classification       | Examples                  |
|-------|----------------------|---------------------------|
| L1    | Direct identifier    | RRN, SSN, email, credit card |
| L2    | Indirect identifier  | Name, phone, address      |
| L3    | Sensitive personal   | Medical records, religion |
| L4    | Quasi-identifier     | Age, gender, region       |
| L5    | Public               | Employee ID, department   |

---

## Performance Targets

| Operation              | p95 Target |
|------------------------|-----------|
| Anonymization          | < 5 ms    |
| Access control decision | < 2 ms   |
| K-anonymity validation | < 50 ms   |

---
## Documentation
- [Design Document](DESIGN.md)
- [SRS Document](bastion_vault_srs_v1.0_en.md)
- [Output SRS Document](bastion_vault_output_srs_v1.0_en.md)

**Technical deep-dives (code-based):**
- [Multi-Tenancy](docs/multi-tenancy.md)
- [Deterministic De-identification](docs/deterministic-deidentification.md)
- [Data Steward Role](docs/data-steward.md)

## Other Module
  * [Sentinel](https://github.com/zafrem/bastion-sentinel)
  * [Navigator](https://github.com/zafrem/bastion-navigator)
  * [Anchor](https://github.com/zafrem/bastion-anchor)
  * [Tracker](https://github.com/zafrem/bastion-tracker)

---

## License

See [LICENSE](LICENSE).

---

References: [Multi-Tenancy](https://codeforlife.dev/bastion-rag-2-vault-multi-tenancy/) ([KO](https://codeforlife.dev/bastion-rag-2-vault-%eb%a9%80%ed%8b%b0%ed%85%8c%eb%84%8c%ec%8b%9c/)) · [Deterministic De-identification](https://codeforlife.dev/bastion-rag-2-vault-de-identification/) ([KO](https://codeforlife.dev/bastion-rag-2-vault-%ea%b2%b0%ec%a0%95%ec%a0%81-%eb%b9%84%ec%8b%9d%eb%b3%84%ed%99%94/)) · [Bastion-RAG](https://codeforlife.dev/bastion-project-security-rag/) · [codeforlife.dev](https://codeforlife.dev/)
