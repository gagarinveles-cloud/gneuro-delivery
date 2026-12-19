package httpapi

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/jackc/pgx/v5/pgconn"
)

func testServer() *Server {
	return &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func testPrincipalContext(r *http.Request) *http.Request {
	p := auth.Principal{
		ID: "123e4567-e89b-42d3-a456-426614174001",
		TenantID: "123e4567-e89b-42d3-a456-426614174002",
		Kind: "human",
		Status: "active",
	}
	return r.WithContext(auth.WithPrincipal(r.Context(), p))
}

func TestIsUUID(t *testing.T) {
	if !isUUID("123e4567-e89b-42d3-a456-426614174000") {
		t.Fatal("expected valid UUID")
	}
	for _, value := range []string{"", "not-a-uuid", "123e4567-e89b-42d3-a456-42661417400Z", "123e4567-e89b-42d3-a456-4266141740000"} {
		if isUUID(value) {
			t.Fatalf("expected invalid UUID %q", value)
		}
	}
}

func TestKnowledgeSearchRejectsMissingQueryBeforeDatabase(t *testing.T) {
	s := testServer()
	r := testPrincipalContext(httptest.NewRequest(http.MethodGet, "/v1/knowledge/search", nil))
	w := httptest.NewRecorder()
	s.knowledgeSearch(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestKnowledgeIngestRejectsMissingCollectionBeforeDatabase(t *testing.T) {
	s := testServer()
	body := `{"source_type":"manual","source_uri":"manual://test","title":"Test","language":"en","chunks":[{"content":"text"}],"idempotency_key":"test-1"}`
	r := testPrincipalContext(httptest.NewRequest(http.MethodPost, "/v1/knowledge/documents", strings.NewReader(body)))
	w := httptest.NewRecorder()
	s.knowledgeIngestDocument(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestKnowledgeCreateCollectionRejectsUnknownFields(t *testing.T) {
	s := testServer()
	body := `{"collection_key":"x","name":"X","visibility":"tenant","tenant_id":"attacker-controlled"}`
	r := testPrincipalContext(httptest.NewRequest(http.MethodPost, "/v1/knowledge/collections", strings.NewReader(body)))
	w := httptest.NewRecorder()
	s.knowledgeCreateCollection(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestKnowledgeGrantRejectsInvalidDocumentIDBeforeDatabase(t *testing.T) {
	s := testServer()
	r := testPrincipalContext(httptest.NewRequest(http.MethodPost, "/v1/knowledge/documents/not-a-uuid/grants", bytes.NewBufferString("{}")))
	r.SetPathValue("id", "not-a-uuid")
	w := httptest.NewRecorder()
	s.knowledgeGrantDocument(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestWriteDatabaseErrorHidesDatabaseDetails(t *testing.T) {
	s := testServer()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	writeDatabaseError(w, r, s.logger, &pgconn.PgError{Code: "42501", Message: "private schema detail"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "private schema detail") {
		t.Fatal("database error detail leaked to client")
	}
}

func TestDecodeJSONBodyRejectsUnknownFields(t *testing.T) {
	s := testServer()
	_ = s
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"known":"x","unknown":"y"}`))
	w := httptest.NewRecorder()
	var dst struct { Known string `json:"known"` }
	if decodeJSONBody(w, r, 1024, &dst) {
		t.Fatal("expected unknown field rejection")
	}
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}
