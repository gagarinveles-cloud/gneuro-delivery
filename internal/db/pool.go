package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func Open(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	cfg.MaxConns = 8
	cfg.MinConns = 1
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create database pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

func VerifyRuntimeRole(ctx context.Context, pool *pgxpool.Pool, expected string) error {
	if pool == nil || expected == "" {
		return errors.New("database pool and expected role are required")
	}
	var current string
	var superuser, bypassRLS, apiMember, serviceMember, postgresMember bool
	var authUsage, storageUsage bool
	err := pool.QueryRow(ctx, `
		select r.rolname, r.rolsuper, r.rolbypassrls,
		       pg_has_role(current_user, 'gpneuro_api', 'member'),
		       pg_has_role(current_user, 'service_role', 'member'),
		       pg_has_role(current_user, 'postgres', 'member'),
		       has_schema_privilege(current_user, 'auth', 'USAGE'),
		       has_schema_privilege(current_user, 'storage', 'USAGE')
		from pg_roles r
		where r.rolname = current_user
	`).Scan(&current, &superuser, &bypassRLS, &apiMember, &serviceMember, &postgresMember, &authUsage, &storageUsage)
	if err != nil {
		return fmt.Errorf("inspect database role: %w", err)
	}
	if current != expected {
		return fmt.Errorf("unexpected database role %q (expected %q)", current, expected)
	}
	if superuser || bypassRLS || !apiMember || serviceMember || postgresMember || authUsage || storageUsage {
		return errors.New("database runtime role has privileged membership, bypass capability, or forbidden schema access")
	}
	return nil
}
