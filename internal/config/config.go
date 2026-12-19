package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

const expectedTestProjectRef = "qwommrrrgtxfkduzhwde"

type Config struct {
	HTTPAddr       string
	DatabaseURL    string
	ExpectedDBRole string
	ProjectRef     string
	JWKSURL        string
	JWTIssuer      string
}

func Load() (Config, error) {
	cfg := Config{
		HTTPAddr:       env("HTTP_ADDR", "127.0.0.1:8088"),
		DatabaseURL:    strings.TrimSpace(os.Getenv("DATABASE_URL")),
		ExpectedDBRole: env("EXPECTED_DB_ROLE", "gpneuro_api_login"),
		ProjectRef:     strings.TrimSpace(os.Getenv("SUPABASE_PROJECT_REF")),
		JWKSURL:        strings.TrimSpace(os.Getenv("SUPABASE_JWKS_URL")),
		JWTIssuer:      strings.TrimSpace(os.Getenv("SUPABASE_JWT_ISSUER")),
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	u, err := url.Parse(cfg.DatabaseURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" || u.User == nil || u.User.Username() == "" {
		return Config{}, errors.New("DATABASE_URL must be a valid PostgreSQL URL with an explicit user")
	}
	sslMode := strings.ToLower(u.Query().Get("sslmode"))
	if sslMode != "require" && sslMode != "verify-ca" && sslMode != "verify-full" {
		return Config{}, errors.New("DATABASE_URL must require TLS (sslmode=require or stricter)")
	}
	if cfg.ExpectedDBRole != "gpneuro_api_login" {
		return Config{}, fmt.Errorf("EXPECTED_DB_ROLE must be gpneuro_api_login; refusing privileged or unreviewed runtime role")
	}
	if cfg.ProjectRef != expectedTestProjectRef {
		return Config{}, fmt.Errorf("SUPABASE_PROJECT_REF must be the isolated Test project %s; this build refuses Production", expectedTestProjectRef)
	}
	databaseTarget := strings.ToLower(u.Host + " " + u.User.Username())
	if !strings.Contains(databaseTarget, cfg.ProjectRef) {
		return Config{}, errors.New("DATABASE_URL does not identify the approved Test project")
	}
	if strings.EqualFold(u.User.Username(), "postgres") || strings.EqualFold(u.User.Username(), "service_role") {
		return Config{}, errors.New("DATABASE_URL must not use postgres or service_role")
	}
	if cfg.JWKSURL == "" || cfg.JWTIssuer == "" {
		return Config{}, errors.New("SUPABASE_JWKS_URL and SUPABASE_JWT_ISSUER are required")
	}
	jwks, err := url.Parse(cfg.JWKSURL)
	if err != nil || jwks.Scheme != "https" || jwks.Host != cfg.ProjectRef+".supabase.co" ||
		jwks.Path != "/auth/v1/.well-known/jwks.json" || jwks.RawQuery != "" || jwks.Fragment != "" {
		return Config{}, errors.New("SUPABASE_JWKS_URL must be the approved Test project's HTTPS JWKS endpoint")
	}
	issuer, err := url.Parse(cfg.JWTIssuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host != cfg.ProjectRef+".supabase.co" ||
		issuer.Path != "/auth/v1" || issuer.RawQuery != "" || issuer.Fragment != "" {
		return Config{}, errors.New("SUPABASE_JWT_ISSUER must be the approved Test project's HTTPS Auth issuer")
	}
	if cfg.HTTPAddr == "" {
		return Config{}, errors.New("HTTP_ADDR cannot be empty")
	}
	return cfg, nil
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
