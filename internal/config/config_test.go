package config

import "testing"

func TestLoadRejectsPrivilegedDatabaseUsers(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgresql://postgres:secret@localhost:5432/postgres?sslmode=require")
	t.Setenv("SUPABASE_JWKS_URL", "https://example.supabase.co/auth/v1/.well-known/jwks.json")
	t.Setenv("SUPABASE_JWT_ISSUER", "https://example.supabase.co/auth/v1")
	if _, err := Load(); err == nil {
		t.Fatal("expected privileged postgres user to be rejected")
	}
}

func TestLoadRequiresTargetRuntimeRole(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgresql://gpneuro_api_login:secret@localhost:5432/postgres?sslmode=require")
	t.Setenv("EXPECTED_DB_ROLE", "service_role")
	t.Setenv("SUPABASE_JWKS_URL", "https://example.supabase.co/auth/v1/.well-known/jwks.json")
	t.Setenv("SUPABASE_JWT_ISSUER", "https://example.supabase.co/auth/v1")
	if _, err := Load(); err == nil {
		t.Fatal("expected unexpected runtime role to be rejected")
	}
}

func TestLoadRequiresHTTPSJWKS(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgresql://gpneuro_api_login:secret@localhost:5432/postgres?sslmode=require")
	t.Setenv("EXPECTED_DB_ROLE", "gpneuro_api_login")
	t.Setenv("SUPABASE_JWKS_URL", "http://example.supabase.co/jwks.json")
	t.Setenv("SUPABASE_JWT_ISSUER", "https://example.supabase.co/auth/v1")
	if _, err := Load(); err == nil {
		t.Fatal("expected HTTP JWKS URL to be rejected")
	}
}
