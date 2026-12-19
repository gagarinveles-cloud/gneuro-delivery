package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Server struct {
	logger *slog.Logger
	pool   *pgxpool.Pool
	auth   auth.Middleware
}

func New(logger *slog.Logger, pool *pgxpool.Pool, verifier *auth.JWTVerifier, resolver auth.Resolver) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{logger: logger, pool: pool, auth: auth.Middleware{Verifier: verifier, Resolver: resolver}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.Handle("GET /v1/me", s.auth.Require(http.HandlerFunc(s.me)))
	mux.Handle("GET /v1/knowledge/search", s.auth.Require(http.HandlerFunc(s.knowledgeSearch)))
	mux.Handle("POST /v1/knowledge/collections", s.auth.Require(http.HandlerFunc(s.knowledgeCreateCollection)))
	mux.Handle("POST /v1/knowledge/documents", s.auth.Require(http.HandlerFunc(s.knowledgeIngestDocument)))
	mux.Handle("POST /v1/knowledge/documents/{id}/grants", s.auth.Require(http.HandlerFunc(s.knowledgeGrantDocument)))
	mux.Handle("DELETE /v1/knowledge/grants/{id}", s.auth.Require(http.HandlerFunc(s.knowledgeRevokeGrant)))
	return s.recover(s.requestID(mux))
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if s.pool == nil {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.pool.Ping(ctx); err != nil {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, principal)
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := randomID()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

type requestIDKey struct{}

func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func (s *Server) recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.logger.Error("HTTP panic recovered", "request_id", RequestID(r.Context()), "panic_type", fmt.Sprintf("%T", v))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
