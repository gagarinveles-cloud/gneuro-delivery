package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/gagarinveles-cloud/gneuro-delivery/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const maxKnowledgeBodyBytes = 2_400_000

type knowledgeChunkInput struct {
	Content    string `json:"content"`
	TokenCount *int   `json:"token_count,omitempty"`
}

type createKnowledgeCollectionInput struct {
	CollectionKey       string `json:"collection_key"`
	Name                string `json:"name"`
	Visibility          string `json:"visibility"`
	DefaultSensitivity  string `json:"default_sensitivity,omitempty"`
	ProjectID           string `json:"project_id,omitempty"`
}

type ingestKnowledgeDocumentInput struct {
	CollectionID   string                 `json:"collection_id"`
	SourceType     string                 `json:"source_type"`
	SourceURI      string                 `json:"source_uri"`
	Title          string                 `json:"title"`
	Language       string                 `json:"language"`
	Sensitivity    string                 `json:"sensitivity,omitempty"`
	Chunks         []knowledgeChunkInput `json:"chunks"`
	Metadata       map[string]any         `json:"metadata,omitempty"`
	IdempotencyKey string                 `json:"idempotency_key"`
}

type grantKnowledgeDocumentInput struct {
	PrincipalID string     `json:"principal_id"`
	Permission  string     `json:"permission"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

type knowledgeSearchHit struct {
	RetrievalRunID    string          `json:"retrieval_run_id"`
	DocumentID        string          `json:"document_id"`
	DocumentVersionID string          `json:"document_version_id"`
	ChunkID           string          `json:"chunk_id"`
	ChunkIndex        int             `json:"chunk_index"`
	Title             string          `json:"title"`
	SourceURI         string          `json:"source_uri"`
	Content           string          `json:"content"`
	Score             float32         `json:"score"`
	Citation          json.RawMessage `json:"citation"`
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body is too large")
			return false
		}
		writeAPIError(w, http.StatusBadRequest, "invalid JSON request")
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeAPIError(w, http.StatusBadRequest, "request must contain exactly one JSON value")
		return false
	}
	return true
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeDatabaseError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501":
			writeAPIError(w, http.StatusForbidden, "permission denied")
		case "28000":
			writeAPIError(w, http.StatusUnauthorized, "authentication context rejected")
		case "22023":
			writeAPIError(w, http.StatusBadRequest, "invalid request")
		case "P0002":
			writeAPIError(w, http.StatusNotFound, "resource not found")
		case "23505", "23503", "55000":
			writeAPIError(w, http.StatusConflict, "resource state conflict")
		default:
			logger.Error("database request failed", "request_id", RequestID(r.Context()), "sqlstate", pgErr.Code)
			writeAPIError(w, http.StatusInternalServerError, "internal database error")
		}
		return
	}
	logger.Error("database request failed", "request_id", RequestID(r.Context()), "error_type", "database")
	writeAPIError(w, http.StatusInternalServerError, "internal database error")
}

func principalFromRequest(r *http.Request) (auth.Principal, bool) {
	p, ok := auth.PrincipalFromContext(r.Context())
	return p, ok && p.Status == "active"
}

func (s *Server) knowledgeSearch(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromRequest(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) == 0 || len(query) > 512 {
		writeAPIError(w, http.StatusBadRequest, "q must contain 1 to 512 characters")
		return
	}
	collectionID := strings.TrimSpace(r.URL.Query().Get("collection_id"))
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if collectionID != "" && !isUUID(collectionID) || projectID != "" && !isUUID(projectID) {
		writeAPIError(w, http.StatusBadRequest, "collection_id and project_id must be UUIDs")
		return
	}
	limit := 10
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 50 {
			writeAPIError(w, http.StatusBadRequest, "limit must be between 1 and 50")
			return
		}
		limit = n
	}
	var hits []knowledgeSearchHit
	err := db.WithPrincipalTx(r.Context(), s.pool, principal, projectID, RequestID(r.Context()), func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `
			select retrieval_run_id::text, document_id::text, document_version_id::text,
			       chunk_id::text, chunk_index, title, source_uri, content, score, citation::text
			from knowledge.search_chunks($1, $2::uuid, $3::uuid, $4)
		`, query, nullableString(collectionID), nullableString(projectID), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var hit knowledgeSearchHit
			var citation string
			if err := rows.Scan(&hit.RetrievalRunID, &hit.DocumentID, &hit.DocumentVersionID,
				&hit.ChunkID, &hit.ChunkIndex, &hit.Title, &hit.SourceURI, &hit.Content, &hit.Score, &citation); err != nil {
				return err
			}
			hit.Citation = json.RawMessage(citation)
			hits = append(hits, hit)
		}
		return rows.Err()
	})
	if err != nil {
		writeDatabaseError(w, r, s.logger, err)
		return
	}
	if hits == nil {
		hits = []knowledgeSearchHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": hits})
}

func (s *Server) knowledgeCreateCollection(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromRequest(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var input createKnowledgeCollectionInput
	if !decodeJSONBody(w, r, 16<<10, &input) {
		return
	}
	input.CollectionKey = strings.TrimSpace(input.CollectionKey)
	input.Name = strings.TrimSpace(input.Name)
	if input.DefaultSensitivity == "" {
		input.DefaultSensitivity = "internal"
	}
	if input.CollectionKey == "" || len(input.CollectionKey) > 96 || input.Name == "" || len(input.Name) > 200 {
		writeAPIError(w, http.StatusBadRequest, "collection_key and name are required")
		return
	}
	if input.ProjectID != "" && !isUUID(input.ProjectID) {
		writeAPIError(w, http.StatusBadRequest, "project_id must be a UUID")
		return
	}
	var collectionID string
	err := db.WithPrincipalTx(r.Context(), s.pool, principal, input.ProjectID, RequestID(r.Context()), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			select knowledge.create_collection($1,$2,$3,$4,$5::uuid)::text
		`, input.CollectionKey, input.Name, input.Visibility, input.DefaultSensitivity, nullableString(input.ProjectID)).Scan(&collectionID)
	})
	if err != nil {
		writeDatabaseError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"collection_id": collectionID})
}

func (s *Server) knowledgeIngestDocument(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromRequest(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var input ingestKnowledgeDocumentInput
	if !decodeJSONBody(w, r, maxKnowledgeBodyBytes, &input) {
		return
	}
	if !isUUID(input.CollectionID) || len(input.Chunks) == 0 || len(input.Chunks) > 1000 ||
		strings.TrimSpace(input.IdempotencyKey) == "" || len(input.IdempotencyKey) > 128 {
		writeAPIError(w, http.StatusBadRequest, "collection_id, chunks and idempotency_key are required")
		return
	}
	totalBytes := 0
	for _, chunk := range input.Chunks {
		if strings.TrimSpace(chunk.Content) == "" || len(chunk.Content) > 12000 {
			writeAPIError(w, http.StatusBadRequest, "each chunk must contain 1 to 12000 characters")
			return
		}
		totalBytes += len(chunk.Content)
		if chunk.TokenCount != nil && (*chunk.TokenCount < 1 || *chunk.TokenCount > 5000) {
			writeAPIError(w, http.StatusBadRequest, "chunk token_count must be between 1 and 5000")
			return
		}
	}
	if totalBytes > 2<<20 {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "document exceeds 2 MiB")
		return
	}
	if input.Metadata == nil {
		input.Metadata = map[string]any{}
	}
	chunksJSON, err := json.Marshal(input.Chunks)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid chunk payload")
		return
	}
	metadataJSON, err := json.Marshal(input.Metadata)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid metadata")
		return
	}
	var result struct {
		JobID             string `json:"ingestion_job_id"`
		DocumentID        string `json:"document_id"`
		DocumentVersionID string `json:"document_version_id"`
		SourceVersionID   string `json:"source_version_id"`
		ChunkCount        int    `json:"chunk_count"`
		ContentHash       string `json:"content_hash"`
	}
	err = db.WithPrincipalTx(r.Context(), s.pool, principal, "", RequestID(r.Context()), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			select ingestion_job_id::text, document_id::text, document_version_id::text,
			       source_version_id::text, chunk_count, content_hash
			from knowledge.ingest_document($1::uuid,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9)
		`, input.CollectionID, input.SourceType, input.SourceURI, input.Title, input.Language,
			nullableString(input.Sensitivity), string(chunksJSON), string(metadataJSON), input.IdempotencyKey).Scan(
			&result.JobID, &result.DocumentID, &result.DocumentVersionID, &result.SourceVersionID,
			&result.ChunkCount, &result.ContentHash)
	})
	if err != nil {
		writeDatabaseError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

func (s *Server) knowledgeGrantDocument(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromRequest(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	documentID := r.PathValue("id")
	if !isUUID(documentID) {
		writeAPIError(w, http.StatusBadRequest, "document ID must be a UUID")
		return
	}
	var input grantKnowledgeDocumentInput
	if !decodeJSONBody(w, r, 16<<10, &input) {
		return
	}
	if !isUUID(input.PrincipalID) || (input.Permission != "read" && input.Permission != "write" && input.Permission != "admin") {
		writeAPIError(w, http.StatusBadRequest, "principal_id and valid permission are required")
		return
	}
	var grantID string
	err := db.WithPrincipalTx(r.Context(), s.pool, principal, "", RequestID(r.Context()), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			select knowledge.grant_document_access($1::uuid,$2::uuid,$3,$4)::text
		`, documentID, input.PrincipalID, input.Permission, input.ExpiresAt).Scan(&grantID)
	})
	if err != nil {
		writeDatabaseError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"grant_id": grantID})
}

func (s *Server) knowledgeRevokeGrant(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromRequest(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	grantID := r.PathValue("id")
	if !isUUID(grantID) {
		writeAPIError(w, http.StatusBadRequest, "grant ID must be a UUID")
		return
	}
	err := db.WithPrincipalTx(r.Context(), s.pool, principal, "", RequestID(r.Context()), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `select knowledge.revoke_document_access($1::uuid)`, grantID)
		return err
	})
	if err != nil {
		writeDatabaseError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func nullableString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func isUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, r := range value {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}
