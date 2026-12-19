package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
)

var machineTokenPattern = regexp.MustCompile(`^gpn_[A-Za-z0-9_-]{43}$`)

type Principal struct {
	ID             string   `json:"id"`
	TenantID       string   `json:"tenant_id"`
	Kind           string   `json:"kind"`
	Status         string   `json:"status"`
	Scopes         []string `json:"-"`
	CredentialKind string   `json:"-"`
	AuthUser       string   `json:"-"`
}

type Resolver interface {
	ResolveHuman(context.Context, string, string) (Principal, error)
	ResolveAgent(context.Context, [32]byte) (Principal, error)
}

type principalContextKey struct{}

func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principal)
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

func ResolveBearer(ctx context.Context, raw string, verifier *JWTVerifier, resolver Resolver) (Principal, error) {
	if raw == "" {
		return Principal{}, errors.New("missing bearer token")
	}
	if resolver == nil {
		return Principal{}, errors.New("principal resolver is not configured")
	}
	if len(raw) > 8192 {
		return Principal{}, errors.New("bearer token is too large")
	}
	if len(raw) >= 4 && raw[:4] == "gpn_" {
		if !machineTokenPattern.MatchString(raw) {
			return Principal{}, errors.New("machine credential format is invalid")
		}
		hash := sha256.Sum256([]byte(raw))
		principal, err := resolver.ResolveAgent(ctx, hash)
		if err != nil {
			return Principal{}, err
		}
		if principal.Status != "active" || len(principal.Scopes) == 0 {
			return Principal{}, errors.New("machine principal is inactive or has no scopes")
		}
		expectedCredentialKind := map[string]string{
			"agent": "agent_bearer",
			"node": "node_bearer",
			"service": "service_bearer",
		}[principal.Kind]
		if expectedCredentialKind == "" || principal.CredentialKind != expectedCredentialKind {
			return Principal{}, errors.New("credential kind does not match machine principal type")
		}
		return principal, nil
	}
	claims, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Principal{}, err
	}
	principal, err := resolver.ResolveHuman(ctx, claims.Subject, claims.SessionID)
	if err != nil {
		return Principal{}, err
	}
	if principal.Kind != "human" || principal.Status != "active" {
		return Principal{}, errors.New("human principal is not active")
	}
	principal.AuthUser = claims.Subject
	return principal, nil
}
