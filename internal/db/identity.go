package db

import (
	"context"
	"fmt"

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

type IdentityResolver struct {
	pool *pgxpool.Pool
}

func NewIdentityResolver(pool *pgxpool.Pool) *IdentityResolver {
	return &IdentityResolver{pool: pool}
}

// These narrow private functions are implemented by the Test-only identity
// resolver migration. They intentionally avoid legacy public tables and never
// expose raw credential hashes or Auth session records to the API role.
func (r *IdentityResolver) ResolveHuman(ctx context.Context, authUserID, sessionID string) (auth.Principal, error) {
	var p auth.Principal
	err := r.pool.QueryRow(ctx, `
		select principal_id::text, tenant_id::text, principal_type, status
		from gneuro_private.resolve_human_principal($1::uuid, $2::uuid)
	`, authUserID, sessionID).Scan(&p.ID, &p.TenantID, &p.Kind, &p.Status)
	if err != nil {
		return auth.Principal{}, fmt.Errorf("resolve human principal/session: %w", err)
	}
	return p, nil
}

func (r *IdentityResolver) ResolveAgent(ctx context.Context, tokenHash [32]byte) (auth.Principal, error) {
	var p auth.Principal
	err := r.pool.QueryRow(ctx, `
		select principal_id::text, tenant_id::text, principal_type, status, credential_kind, scopes
		from gneuro_private.resolve_agent_credential($1::bytea)
	`, tokenHash[:]).Scan(&p.ID, &p.TenantID, &p.Kind, &p.Status, &p.CredentialKind, &p.Scopes)
	if err != nil {
		return auth.Principal{}, fmt.Errorf("resolve agent credential: %w", err)
	}
	return p, nil
}
