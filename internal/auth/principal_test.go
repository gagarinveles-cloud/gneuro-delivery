package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type testResolver struct {
	principal Principal
	err error
}

func (r testResolver) ResolveHuman(context.Context, string, string) (Principal, error) {
	return Principal{}, errors.New("human path not expected")
}

func (r testResolver) ResolveAgent(context.Context, [32]byte) (Principal, error) {
	return r.principal, r.err
}

func TestResolveBearerAcceptsScopedMatchingAgentCredential(t *testing.T) {
	resolver := testResolver{principal: Principal{
		ID: "agent-id", TenantID: "tenant-id", Kind: "agent", Status: "active",
		CredentialKind: "agent_bearer", Scopes: []string{"tasks:read"},
	}}
	raw := "gpn_" + strings.Repeat("a", 43)
	got, err := ResolveBearer(context.Background(), raw, nil, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "agent-id" {
		t.Fatalf("unexpected principal: %q", got.ID)
	}
}

func TestResolveBearerRejectsCredentialKindMismatch(t *testing.T) {
	resolver := testResolver{principal: Principal{
		ID: "node-id", TenantID: "tenant-id", Kind: "node", Status: "active",
		CredentialKind: "agent_bearer", Scopes: []string{"nodes:heartbeat"},
	}}
	raw := "gpn_" + strings.Repeat("b", 43)
	if _, err := ResolveBearer(context.Background(), raw, nil, resolver); err == nil {
		t.Fatal("expected node/agent credential mismatch to be rejected")
	}
}

func TestResolveBearerRejectsUnscopedMachineCredential(t *testing.T) {
	resolver := testResolver{principal: Principal{
		ID: "agent-id", TenantID: "tenant-id", Kind: "agent", Status: "active",
		CredentialKind: "agent_bearer",
	}}
	raw := "gpn_" + strings.Repeat("c", 43)
	if _, err := ResolveBearer(context.Background(), raw, nil, resolver); err == nil {
		t.Fatal("expected empty machine scopes to be rejected")
	}
}

func TestResolveBearerRejectsMalformedMachineCredential(t *testing.T) {
	resolver := testResolver{principal: Principal{
		ID: "agent-id", TenantID: "tenant-id", Kind: "agent", Status: "active",
		CredentialKind: "agent_bearer", Scopes: []string{"tasks:read"},
	}}
	if _, err := ResolveBearer(context.Background(), "gpn_short", nil, resolver); err == nil {
		t.Fatal("expected malformed machine token to be rejected")
	}
}
