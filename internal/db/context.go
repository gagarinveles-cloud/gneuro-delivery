package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var contextUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

// WithPrincipalTx binds all authorization context to a single transaction.
// set_config(..., true) is transaction-local, so pooled connections cannot
// retain one request's tenant, principal, project or scopes for the next one.
func WithPrincipalTx(
	ctx context.Context,
	pool *pgxpool.Pool,
	principal auth.Principal,
	projectID string,
	requestID string,
	fn func(pgx.Tx) error,
) error {
	if pool == nil || fn == nil {
		return errors.New("database pool and transaction callback are required")
	}
	if !contextUUID.MatchString(principal.TenantID) || !contextUUID.MatchString(principal.ID) {
		return errors.New("principal tenant and ID must be UUIDs")
	}
	if projectID != "" && !contextUUID.MatchString(projectID) {
		return errors.New("project ID must be a UUID")
	}
	if principal.Status != "active" {
		return errors.New("inactive principal cannot start a transaction")
	}
	scopes := principal.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	scopeJSON, err := json.Marshal(scopes)
	if err != nil {
		return fmt.Errorf("encode principal scopes: %w", err)
	}

	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("begin principal transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, `
		select
			set_config('app.tenant_id', $1, true),
			set_config('app.principal_id', $2, true),
			set_config('app.project_id', $3, true),
			set_config('app.request_id', $4, true),
			set_config('app.scopes', $5, true)
	`, principal.TenantID, principal.ID, projectID, requestID, string(scopeJSON))
	if err != nil {
		return fmt.Errorf("bind transaction principal context: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit principal transaction: %w", err)
	}
	return nil
}
