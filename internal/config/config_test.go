package config

import "testing"

const testProjectRef = "qwommrrrgtxfkduzhwde"

func setValidTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("HTTP_ADDR", "127.0.0.1:8088")
	t.Setenv("DATABASE_URL", "postgresql://gpneuro_api_login:placeholder@db."+testProjectRef+".supabase.co:5432/postgres?sslmode=require")
	t.Setenv("EXPECTED_DB_ROLE", "gpneuro_api_login")
	t.Setenv("SUPABASE_PROJECT_REF", testProjectRef)
	t.Setenv("SUPABASE_JWKS_URL", "https://"+testProjectRef+".supabase.co/auth/v1/.well-known/jwks.json")
	t.Setenv("SUPABASE_JWT_ISSUER", "https://"+testProjectRef+".supabase.co/auth/v1")
}

func TestLoadAcceptsPinnedTestConfiguration(t *testing.T) {
	setValidTestEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProjectRef != testProjectRef || cfg.ExpectedDBRole != "gpneuro_api_login" {
		t.Fatalf("unexpected target config: %#v", cfg)
	}
}

func TestLoadRejectsPrivilegedDatabaseUsers(t *testing.T) {
	setValidTestEnv(t)
	t.Setenv("DATABASE_URL", "postgresql://postgres:placeholder@db."+testProjectRef+".supabase.co:5432/postgres?sslmode=require")
	if _, err := Load(); err == nil {
		t.Fatal("expected privileged postgres user to be rejected")
	}
}

func TestLoadRequiresTargetRuntimeRole(t *testing.T) {
	setValidTestEnv(t)
	t.Setenv("EXPECTED_DB_ROLE", "service_role")
	if _, err := Load(); err == nil {
		t.Fatal("expected unexpected runtime role to be rejected")
	}
}

func TestLoadRequiresHTTPSJWKS(t *testing.T) {
	setValidTestEnv(t)
	t.Setenv("SUPABASE_JWKS_URL", "http://"+testProjectRef+".supabase.co/auth/v1/.well-known/jwks.json")
	if _, err := Load(); err == nil {
		t.Fatal("expected HTTP JWKS URL to be rejected")
	}
}

func TestLoadRejectsProductionProject(t *testing.T) {
	setValidTestEnv(t)
	t.Setenv("SUPABASE_PROJECT_REF", "ngqrbtmlqjoffnvgstcq")
	t.Setenv("DATABASE_URL", "postgresql://gpneuro_api_login:placeholder@db.ngqrbtmlqjoffnvgstcq.supabase.co:5432/postgres?sslmode=require")
	t.Setenv("SUPABASE_JWKS_URL", "https://ngqrbtmlqjoffnvgstcq.supabase.co/auth/v1/.well-known/jwks.json")
	t.Setenv("SUPABASE_JWT_ISSUER", "https://ngqrbtmlqjoffnvgstcq.supabase.co/auth/v1")
	if _, err := Load(); err == nil {
		t.Fatal("Test Control API build must refuse Production project")
	}
}

func TestLoadRejectsDatabaseAndAuthProjectMismatch(t *testing.T) {
	setValidTestEnv(t)
	t.Setenv("DATABASE_URL", "postgresql://gpneuro_api_login:placeholder@db.ngqrbtmlqjoffnvgstcq.supabase.co:5432/postgres?sslmode=require")
	if _, err := Load(); err == nil {
		t.Fatal("expected database project mismatch to be rejected")
	}
}

func TestLoadRejectsProductionIssuer(t *testing.T) {
	setValidTestEnv(t)
	t.Setenv("SUPABASE_JWT_ISSUER", "https://ngqrbtmlqjoffnvgstcq.supabase.co/auth/v1")
	if _, err := Load(); err == nil {
		t.Fatal("expected Production issuer to be rejected")
	}
}
