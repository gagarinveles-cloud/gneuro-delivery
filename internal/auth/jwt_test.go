package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWTVerifierAcceptsValidSupabaseSession(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]string{
		"kty": "EC", "kid": "unit-test-key", "alg": "ES256", "use": "sig", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(privateKey.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(privateKey.Y.FillBytes(make([]byte, 32))),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}))
	defer server.Close()

	cache, err := NewJWKS(server.URL, server.Client(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewJWTVerifier(cache, "https://example.supabase.co/auth/v1")
	claims := SupabaseClaims{
		Role: "authenticated",
		SessionID: "123e4567-e89b-42d3-a456-426614174000",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "https://example.supabase.co/auth/v1",
			Subject: "123e4567-e89b-42d3-a456-426614174001",
			Audience: jwt.ClaimStrings{"authenticated"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = "unit-test-key"
	raw, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != claims.Subject {
		t.Fatalf("subject mismatch: got %q", got.Subject)
	}
}

func TestJWTVerifierRejectsWrongPostgresRoleClaim(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]string{
		"kty": "EC", "kid": "unit-test-key", "alg": "ES256", "use": "sig", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(privateKey.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(privateKey.Y.FillBytes(make([]byte, 32))),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}))
	defer server.Close()
	cache, _ := NewJWKS(server.URL, server.Client(), time.Minute)
	verifier := NewJWTVerifier(cache, "https://example.supabase.co/auth/v1")
	claims := SupabaseClaims{
		Role: "service_role",
		SessionID: "123e4567-e89b-42d3-a456-426614174000",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "https://example.supabase.co/auth/v1",
			Subject: "123e4567-e89b-42d3-a456-426614174001",
			Audience: jwt.ClaimStrings{"authenticated"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = "unit-test-key"
	raw, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(context.Background(), raw); err == nil {
		t.Fatal("expected service_role JWT to be rejected")
	}
}
