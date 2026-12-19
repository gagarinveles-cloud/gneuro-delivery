package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

type SupabaseClaims struct {
	Role      string `json:"role"`
	Email     string `json:"email"`
	SessionID string `json:"session_id"`
	AAL       string `json:"aal"`
	jwt.RegisteredClaims
}

type JWTVerifier struct {
	jwks   *JWKS
	issuer string
}

func NewJWTVerifier(jwks *JWKS, issuer string) *JWTVerifier {
	return &JWTVerifier{jwks: jwks, issuer: issuer}
}

func (v *JWTVerifier) Verify(ctx context.Context, raw string) (*SupabaseClaims, error) {
	if v == nil || v.jwks == nil || v.issuer == "" {
		return nil, errors.New("JWT verifier is not configured")
	}
	claims := &SupabaseClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		alg, _ := token.Header["alg"].(string)
		return v.jwks.Key(ctx, kid, alg)
	},
		jwt.WithValidMethods([]string{"ES256", "RS256"}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience("authenticated"),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid access token: %w", err)
	}
	if token == nil || !token.Valid {
		return nil, errors.New("invalid access token")
	}
	if claims.Role != "authenticated" {
		return nil, errors.New("JWT role is not authenticated")
	}
	if !uuidPattern.MatchString(claims.Subject) {
		return nil, errors.New("JWT subject is not a valid user UUID")
	}
	// Supabase session_id is checked against auth.sessions by the private
	// resolver so a signed-out/deleted session is not trusted only because
	// its access token has not expired yet.
	if !uuidPattern.MatchString(claims.SessionID) {
		return nil, errors.New("JWT session_id is missing or invalid")
	}
	return claims, nil
}
