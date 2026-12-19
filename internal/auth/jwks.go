package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

var (
	ErrUnknownKey = errors.New("JWT signing key is not trusted")
	ErrUnsupportedKey = errors.New("unsupported JWKS key type or algorithm")
)

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	KeyOps []string `json:"key_ops"`
}

type JWKS struct {
	url          string
	client       *http.Client
	interval     time.Duration
	mu           sync.RWMutex
	refreshMu    sync.Mutex
	keys         map[string]any
	fetched      time.Time
	lastAttempt  time.Time
}

func NewJWKS(endpoint string, client *http.Client, refreshInterval time.Duration) (*JWKS, error) {
	if endpoint == "" {
		return nil, errors.New("JWKS endpoint is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	if refreshInterval <= 0 {
		refreshInterval = 10 * time.Minute
	}
	return &JWKS{url: endpoint, client: client, interval: refreshInterval, keys: make(map[string]any)}, nil
}

func (j *JWKS) Key(ctx context.Context, kid, alg string) (any, error) {
	if kid == "" {
		return nil, ErrUnknownKey
	}
	j.mu.RLock()
	key, ok := j.keys[kid]
	stale := time.Since(j.fetched) >= j.interval
	j.mu.RUnlock()
	if ok && !stale {
		return validateKeyAlgorithm(key, alg)
	}

	// Unknown kid refreshes are throttled so random attacker-controlled kid
	// values cannot turn every rejected request into an outbound HTTP call.
	if !ok && !stale {
		j.mu.RLock()
		recentAttempt := time.Since(j.lastAttempt) < time.Minute
		j.mu.RUnlock()
		if recentAttempt {
			return nil, ErrUnknownKey
		}
	}
	if err := j.refresh(ctx); err != nil {
		return nil, fmt.Errorf("refresh JWKS: %w", err)
	}
	j.mu.RLock()
	key, ok = j.keys[kid]
	j.mu.RUnlock()
	if !ok {
		return nil, ErrUnknownKey
	}
	return validateKeyAlgorithm(key, alg)
}

func validateKeyAlgorithm(key any, alg string) (any, error) {
	switch alg {
	case "ES256":
		if _, ok := key.(*ecdsa.PublicKey); !ok {
			return nil, ErrUnsupportedKey
		}
	case "RS256":
		if _, ok := key.(*rsa.PublicKey); !ok {
			return nil, ErrUnsupportedKey
		}
	default:
		return nil, ErrUnsupportedKey
	}
	return key, nil
}

func (j *JWKS) refresh(ctx context.Context) error {
	j.refreshMu.Lock()
	defer j.refreshMu.Unlock()

	j.mu.RLock()
	stale := time.Since(j.fetched) >= j.interval
	recentAttempt := time.Since(j.lastAttempt) < time.Minute
	j.mu.RUnlock()
	if !stale && recentAttempt {
		return nil
	}

	j.mu.Lock()
	j.lastAttempt = time.Now()
	j.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return err
	}
	if len(set.Keys) == 0 {
		return errors.New("JWKS contains no signing keys")
	}
	next := make(map[string]any, len(set.Keys))
	for _, item := range set.Keys {
		if item.Kid == "" || item.Use != "" && item.Use != "sig" {
			continue
		}
		if len(item.KeyOps) > 0 && !contains(item.KeyOps, "verify") {
			continue
		}
		key, err := parseJWK(item)
		if err != nil {
			if errors.Is(err, ErrUnsupportedKey) {
				continue
			}
			return fmt.Errorf("invalid JWK kid=%q: %w", item.Kid, err)
		}
		if _, exists := next[item.Kid]; exists {
			return fmt.Errorf("duplicate JWK kid %q", item.Kid)
		}
		next[item.Kid] = key
	}
	if len(next) == 0 {
		return errors.New("JWKS has no supported verification keys")
	}
	j.mu.Lock()
	j.keys = next
	j.fetched = time.Now()
	j.mu.Unlock()
	return nil
}

func parseJWK(item jwk) (any, error) {
	switch item.Kty {
	case "EC":
		if item.Crv != "P-256" || item.Alg != "" && item.Alg != "ES256" {
			return nil, ErrUnsupportedKey
		}
		x, err := decodeBigInt(item.X)
		if err != nil {
			return nil, err
		}
		y, err := decodeBigInt(item.Y)
		if err != nil {
			return nil, err
		}
		curve := elliptic.P256()
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("EC point is not on P-256")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "RSA":
		if item.Alg != "" && item.Alg != "RS256" {
			return nil, ErrUnsupportedKey
		}
		n, err := decodeBigInt(item.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(item.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, errors.New("invalid RSA exponent")
		}
		var exponent int
		for _, b := range eBytes {
			exponent = exponent<<8 | int(b)
		}
		if n.BitLen() < 2048 || exponent < 3 || exponent%2 == 0 {
			return nil, errors.New("RSA key is below minimum strength")
		}
		return &rsa.PublicKey{N: n, E: exponent}, nil
	default:
		return nil, ErrUnsupportedKey
	}
}

func decodeBigInt(value string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(b) == 0 {
		return nil, errors.New("invalid base64url JWK integer")
	}
	return new(big.Int).SetBytes(b), nil
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
