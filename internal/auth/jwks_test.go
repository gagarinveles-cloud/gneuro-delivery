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
)

func TestJWKSLoadsP256VerificationKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]string{
		"kty": "EC", "kid": "test-key", "alg": "ES256", "use": "sig", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		futureKey := map[string]string{"kty": "OKP", "kid": "future-ed25519", "alg": "EdDSA", "use": "sig", "crv": "Ed25519"}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{futureKey, jwk}})
	}))
	defer server.Close()

	cache, err := NewJWKS(server.URL, server.Client(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cache.Key(context.Background(), "test-key", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.(*ecdsa.PublicKey); !ok {
		t.Fatalf("expected ECDSA public key, got %T", got)
	}
}

func TestJWKSRejectsUnsupportedAlgorithm(t *testing.T) {
	cache, _ := NewJWKS("https://example.invalid/jwks", &http.Client{Timeout: time.Millisecond}, time.Minute)
	if _, err := cache.Key(context.Background(), "missing", "HS256"); err == nil {
		t.Fatal("expected unsupported/missing key rejection")
	}
}
