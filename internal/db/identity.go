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

// These narrow private functions are part of the target schema contract.
// They are intentionally not implemented against the legacy public tables.
// Until the v1.2 schema migration exists, resolution fails closed.
func (r *IdentityResolver) ResolveHuman(ctx context.Context, authUserID string) (auth.Principal, error) {
	var p auth.Principal
	err := r.pool.QueryRow(ctx, `
		select principal_id::text, tenant_id::text, principal_type, status
		from gneuro_private.resolve_human_principal($1::uuid)
	`, authUserID).Scan(&p.ID, &p.TenantID, &p.Kind, &p.Status)
	if err != nil {
		return auth.Principal{}, fmt.Errorf("resolve human principal: %w", err)
	}
	return p, nil
}

func (r *IdentityResolver) ResolveAgent(ctx context.Context, tokenHash [32]byte) (auth.Principal, error) {
	var p auth.Principal
	err := r.pool.QueryRow(ctx, `
		select principal_id::text, tenant_id::text, principal_type, status
		from gneuro_private.resolve_agent_credential($1::bytea)
	`, tokenHash[:]).Scan(&p.ID, &p.TenantID, &p.Kind, &p.Status)
	if err != nil {
		return auth.Principal{}, fmt.Errorf("resolve agent credential: %w", err)
	}
	return p, nil
}
