# GP-neuro Knowledge API v1

**Status:** implemented in the Draft Go Control API PR; not deployed. The API is hard-pinned to the isolated Supabase Test project. A live database login has not been provisioned.

## Authentication and trust boundary

All routes require the Go API authentication middleware. The API validates the bearer identity and resolves a server-side principal. Tenant ID, principal ID and capability scopes are never accepted from request JSON. The API binds the resolved principal and scopes to a transaction using transaction-local PostgreSQL settings.

- Human access uses a valid Supabase Auth session mapped to an active human principal.
- Machine access uses a separate revocable gpn_ credential resolved by SHA-256 hash.
- Knowledge scopes are issued only to eligible machine credentials: **knowledge:read** and **knowledge:write**.
- Android node credentials cannot receive knowledge scopes.
- Database RLS and SECURITY DEFINER functions remain the final authorization boundary.

## Endpoints

### Search knowledge

GET /v1/knowledge/search?q=<query>&collection_id=<uuid>&project_id=<uuid>&limit=10

- q: required, 1–512 characters.
- collection_id, project_id: optional UUID filters.
- limit: optional, 1–50; default 10.
- Human tenant/project viewers may search within their ACL. Machine principals require knowledge:read scope and document-level access through collection visibility, capability grants or explicit document grants.

Response example:

    {
      "results": [{
        "retrieval_run_id": "uuid",
        "document_id": "uuid",
        "document_version_id": "uuid",
        "chunk_id": "uuid",
        "chunk_index": 0,
        "title": "Document title",
        "source_uri": "manual://source",
        "content": "Authorized chunk text",
        "score": 0.42,
        "citation": {
          "document_id": "uuid",
          "document_version_id": "uuid",
          "source_id": "uuid",
          "source_version_id": "uuid",
          "chunk_index": 0,
          "content_hash": "sha256"
        }
      }]
    }

Search uses PostgreSQL full-text search with Russian, English or simple-language dictionaries. Retrieval stores query hash, result ranks and provenance; raw query text is not persisted in the retrieval ledger. Only current document versions are searchable. ACL is checked before chunk text is returned.

### Create a collection

POST /v1/knowledge/collections

    {
      "collection_key": "product-docs",
      "name": "Product documentation",
      "visibility": "tenant",
      "default_sensitivity": "internal",
      "project_id": null
    }

- visibility: tenant, project or private.
- default_sensitivity: internal, confidential or restricted; defaults to internal.
- project_id is required for project visibility and forbidden for tenant visibility.
- Requires tenant owner/admin or project admin.

Response: collection_id UUID.

### Ingest a document

POST /v1/knowledge/documents

    {
      "collection_id": "uuid",
      "source_type": "manual",
      "source_uri": "manual://runbook/network",
      "title": "Network runbook",
      "language": "en",
      "sensitivity": "internal",
      "chunks": [
        {"content": "First indexed chunk", "token_count": 4},
        {"content": "Second indexed chunk"}
      ],
      "metadata": {"source": "approved-runbook"},
      "idempotency_key": "network-runbook-v1"
    }

- source_type: url, file, manual or api.
- language: ru, en or simple.
- 1–1000 chunks; each chunk 1–12,000 characters; total document content <=2 MiB.
- Optional token_count: 1–5000. If omitted, the database stores a rough character-based estimate; it is not a tokenizer count.
- Metadata must be a JSON object <=16 KiB and cannot contain common secret keys.
- Source URIs containing userinfo or token/password/API-key query parameters are rejected.
- The idempotency key is mandatory. Repeated successful requests return the original ingestion result.
- Machine principals require knowledge:write scope and a database capability for the target collection. A tenant-wide write capability does not authorize writes into private collections.
- Document sensitivity cannot be lower than the collection default.

Response includes ingestion job ID, document ID, document/source version IDs, chunk count and SHA-256 content hash.

### Grant document access

POST /v1/knowledge/documents/{id}/grants

    {
      "principal_id": "uuid",
      "permission": "read",
      "expires_at": null
    }

Permission is read, write or admin. Requires tenant owner/admin or project admin. Restricted documents require an explicit document grant even for the collection owner. Grant expiry is checked at retrieval time.

### Revoke document grant

DELETE /v1/knowledge/grants/{id}

Requires tenant owner/admin or project admin. Revocation is immediate for subsequent retrieval transactions.

## Security and operational behavior

- No direct table writes are exposed through the API. Database writes go through narrow functions.
- New knowledge schema is private and is not added to Supabase Data API exposed schemas.
- All knowledge tables have RLS enabled and FORCE RLS; runtime has SELECT-only table grants.
- Source versions, document versions, chunks, retrieval runs and retrieval hits reject UPDATE/DELETE. Runtime has no TRUNCATE privileges.
- Search results include citations to exact document version and chunk.
- Old document versions remain preserved but are excluded from search after a newer version becomes current.
- Embeddings and pgvector are not installed. This v1 endpoint is FTS-only until an approved Russian/English embedding benchmark supports hybrid retrieval.

## Error mapping

- 400: invalid JSON, query, UUID, limit or payload.
- 401: missing/invalid principal context.
- 403: authorization or capability denied.
- 404: resource not found.
- 409: idempotency or resource-state conflict.
- 500: generic database error; SQL details are not returned to clients.

## Not yet accepted

- No live API-to-Test database connection; runtime login role remains NOLOGIN.
- No machine credential has been issued.
- No real browser/Android WebView acceptance or Node Agent integration.
- No Production configuration or deployment.
