package db

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type TxFunc func(pgx.Tx) error

// WithPrincipalTx always uses transaction-local context. Never call set_config
// outside the transaction: pooled connections must not retain another request's identity.
// Scopes are copied from the server-validated credential resolver, never from request input.
func WithPrincipalTx(ctx context.Context, pool *pgxpool.Pool, principal auth.Principal, projectID, requestID string, fn TxFunc) error {
	if pool == nil || fn == nil || principal.ID == "" || principal.TenantID == "" || requestID == "" {
		return errors.New("pool, callback, principal and request ID are required")
	}
	scopes := principal.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	scopeJSON, err := json.Marshal(scopes)
	if err != nil {
		return errors.New("cannot encode principal scopes")
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err = tx.Exec(ctx, `select set_config('app.tenant_id', $1, true),
		set_config('app.principal_id', $2, true),
		set_config('app.project_id', $3, true),
		set_config('app.request_id', $4, true),
		set_config('app.scopes', $5, true)`,
		principal.TenantID, principal.ID, projectID, requestID, string(scopeJSON)); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
