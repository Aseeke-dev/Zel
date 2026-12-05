package controlplane_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"zel/internal/middleware"
)

func TestAgentManagementAndDatabaseBackedDelegation(t *testing.T) {
	server, pool := setupTestServer(t)
	apiKey, workspaceID, developerID := onboardTenant(t, server, "agent-owner@zel.dev", "Agent Owner", "agent-owner")

	createResp, created := doJSON(t, server.Client(), http.MethodPost, server.URL+"/v1/agents", apiKey, nil, map[string]any{
		"name":                    "Travel Assistant",
		"allowed_application_ids": []string{"app_hotels"},
		"scopes":                  []string{"hotels:*"},
		"initial_credential":      true,
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create agent returned %d: %v", createResp.StatusCode, created)
	}
	agent := created["agent"].(map[string]any)
	agentID := agent["id"].(string)
	if len(agentID) < 4 || agentID[:4] != "agt_" {
		t.Fatalf("agent ID lacks agt_ prefix: %q", agentID)
	}
	credential := created["credential"].(map[string]any)
	agentToken := credential["token"].(string)
	if len(agentToken) < len(middleware.AgentTokenPrefix) ||
		agentToken[:len(middleware.AgentTokenPrefix)] != middleware.AgentTokenPrefix {
		t.Fatalf("agent credential lacks required prefix")
	}

	grantResp, grant := doJSON(t, server.Client(), http.MethodPost,
		server.URL+"/v1/agents/"+agentID+"/delegations", apiKey, nil, map[string]any{
			"principal_id": developerID,
			"scopes":       []string{"hotels:read", "billing:refund"},
		})
	if grantResp.StatusCode != http.StatusCreated {
		t.Fatalf("create delegation returned %d: %v", grantResp.StatusCode, grant)
	}

	request := httptest.NewRequest(http.MethodPost, server.URL+"/v1/mcp", nil)
	request.Header.Set("Authorization", "Bearer "+agentToken)
	request.Header.Set("X-Zel-Principal-Id", developerID)
	request.Header.Set("X-Zel-Delegated-Scopes", "*")
	agentContext, status, _, err := middleware.AuthenticateAgentRequest(
		context.Background(), middleware.NewPGAgentAuthenticator(pool), request,
	)
	if err != nil || status != http.StatusOK {
		t.Fatalf("authenticate delegated agent: status=%d err=%v", status, err)
	}
	if agentContext.WorkspaceID != workspaceID || agentContext.AgentID != agentID {
		t.Fatalf("unexpected authenticated agent context: %+v", agentContext)
	}
	if !reflect.DeepEqual(agentContext.DelegatedScopes, []string{"hotels:read", "billing:refund"}) ||
		!reflect.DeepEqual(agentContext.EffectiveScopes, []string{"hotels:read"}) {
		t.Fatalf("caller-supplied wildcard expanded persisted delegation: %+v", agentContext)
	}

	revokeResp, _ := doJSON(t, server.Client(), http.MethodDelete,
		server.URL+"/v1/agents/"+agentID+"/delegations/"+developerID, apiKey, nil, nil)
	if revokeResp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke delegation returned %d", revokeResp.StatusCode)
	}
	_, status, _, err = middleware.AuthenticateAgentRequest(
		context.Background(), middleware.NewPGAgentAuthenticator(pool), request,
	)
	if err == nil || status != http.StatusForbidden {
		t.Fatalf("expected revoked grant to fail closed, status=%d err=%v", status, err)
	}
}
