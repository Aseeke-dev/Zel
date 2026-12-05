package gateway_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/gateway"
	"zel/internal/middleware"
)

type agentHistoryStore struct {
	record gateway.ExecutionRecord
	filter gateway.ListExecutionsFilter
}

func (*agentHistoryStore) Create(context.Context, gateway.ExecutionRecord) error { return nil }
func (*agentHistoryStore) Complete(context.Context, string, string, gateway.ExecutionStatus, *int, int64, *string, *string) error {
	return nil
}
func (s *agentHistoryStore) GetByID(context.Context, string, string) (gateway.ExecutionRecord, error) {
	return s.record, nil
}
func (s *agentHistoryStore) List(_ context.Context, _ string, filter gateway.ListExecutionsFilter) ([]gateway.ExecutionRecord, error) {
	s.filter = filter
	return []gateway.ExecutionRecord{}, nil
}

func agentHandlerServer(t *testing.T, handler *gateway.Handler, storeAgentID string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := controlplane.WithTenant(r.Context(), controlplane.TenantContext{
			WorkspaceID: "ws_test",
			Workspace:   controlplane.Workspace{ID: "ws_test"},
		})
		ctx = middleware.WithAgent(ctx, middleware.AgentContext{
			WorkspaceID: "ws_test",
			AgentID:     storeAgentID,
		})
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
	server := httptest.NewServer(wrapped)
	t.Cleanup(server.Close)
	return server
}

func TestAgentExecutionHistoryIsScopedToAgent(t *testing.T) {
	store := &agentHistoryStore{
		record: gateway.ExecutionRecord{
			ID: "exec_test", WorkspaceID: "ws_test", ActorType: "agent", ActorID: "agt_other",
		},
	}
	engine := gateway.NewEngineWithDeps(nil, store, nil, nil)
	server := agentHandlerServer(t, gateway.NewHandler(engine), "agt_current")

	listResponse, err := http.Get(server.URL + "/v1/executions")
	if err != nil {
		t.Fatal(err)
	}
	_ = listResponse.Body.Close()
	if listResponse.StatusCode != http.StatusOK {
		t.Fatalf("list returned %d, want %d", listResponse.StatusCode, http.StatusOK)
	}
	if store.filter.ActorType != "agent" || store.filter.ActorID != "agt_current" {
		t.Fatalf("agent history query was not scoped: %+v", store.filter)
	}

	getResponse, err := http.Get(server.URL + "/v1/executions/exec_test")
	if err != nil {
		t.Fatal(err)
	}
	_ = getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("inspect returned %d for another agent's execution, want 404", getResponse.StatusCode)
	}
}

func TestAgentCannotRunCapabilityTestMode(t *testing.T) {
	server := agentHandlerServer(t, gateway.NewHandler(nil), "agt_test")
	response, err := http.Post(server.URL+"/v1/applications/app_test/capabilities/cap_test/test", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("agent test-mode request returned %d, want %d", response.StatusCode, http.StatusForbidden)
	}
}
