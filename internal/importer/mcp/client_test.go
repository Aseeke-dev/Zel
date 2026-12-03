package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"zel/internal/capability"
	"zel/internal/importer/mcp"
	"zel/internal/netguard"
	"zel/internal/vault"
)

func boolPtr(b bool) *bool { return &b }

func TestDiscoverStreamableHTTP(t *testing.T) {
	const expectedToken = "tok_live_streamable_secret_5544"
	const issuedSession = "sess_stream_0192"

	var sawInitialized bool
	var sawDelete bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+expectedToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid bearer token"))
			return
		}

		if r.Method == http.MethodDelete {
			if r.Header.Get("Mcp-Session-Id") == issuedSession {
				sawDelete = true
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", issuedSession)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"crm-mcp","version":"2.1.0"}}}`, string(req.ID))

		case "notifications/initialized":
			if r.Header.Get("Mcp-Session-Id") != issuedSession {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sawInitialized = true
			w.WriteHeader(http.StatusAccepted)

		case "tools/list":
			if r.Header.Get("Mcp-Session-Id") != issuedSession {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			// Return tools/list over text/event-stream to verify SSE framing in Streamable HTTP
			w.Header().Set("Content-Type", "text/event-stream")
			payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[
				{"name":"search_contacts","description":"Search CRM contacts","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]},"annotations":{"readOnlyHint":true}},
				{"name":"upsert_deal","description":"Create or update a sales deal","inputSchema":{"type":"object","properties":{"title":{"type":"string"}}}},
				{"name":"purge_account","description":"Permanently erase customer account","inputSchema":{"type":"object","properties":{"account_id":{"type":"string"}}},"annotations":{"destructiveHint":true}}
			]}}`, strings.ReplaceAll(string(req.ID), "\n", ""))
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", strings.ReplaceAll(payload, "\n", ""))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	res, err := mcp.Discover(context.Background(), mcp.DiscoveryOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
		ServerURL:     ts.URL,
		Transport:     mcp.TransportStreamableHTTP,
		Credential: &vault.DecryptedCredential{
			CredentialType: vault.TypeBearer,
			Secret:         vault.SecretPayload{Token: expectedToken},
		},
		NetOptions: netguard.Options{AllowHTTP: true, AllowPrivateNetworks: true},
	})
	if err != nil {
		t.Fatalf("Discover streamable_http failed: %v", err)
	}

	if !sawInitialized || !sawDelete {
		t.Fatalf("expected notifications/initialized (%v) and session DELETE (%v)", sawInitialized, sawDelete)
	}
	if res.ServerInfo.Name != "crm-mcp" || res.SessionID != issuedSession {
		t.Fatalf("unexpected server info or session: %+v", res)
	}
	if len(res.Capabilities) != 3 {
		t.Fatalf("expected 3 capabilities, got %d", len(res.Capabilities))
	}

	byName := make(map[string]capability.CanonicalCapability)
	for _, c := range res.Capabilities {
		if c.Enabled || c.Status != capability.StatusDraft || c.SourceProtocol != "mcp" {
			t.Fatalf("expected disabled MCP draft capability, got %+v", c)
		}
		if c.TimeoutMs != capability.DefaultTimeoutMs {
			t.Fatalf("expected default timeout %dms for %q, got %dms", capability.DefaultTimeoutMs, c.Name, c.TimeoutMs)
		}
		byName[c.Name] = c
	}

	if byName["search_contacts"].RiskLevel != capability.RiskLow || byName["search_contacts"].ConfirmationRequired {
		t.Fatalf("expected search_contacts to be low risk, got %+v", byName["search_contacts"])
	}
	if byName["upsert_deal"].RiskLevel != capability.RiskMedium {
		t.Fatalf("expected upsert_deal to be medium risk, got %+v", byName["upsert_deal"])
	}
	if byName["purge_account"].RiskLevel != capability.RiskHigh || !byName["purge_account"].ConfirmationRequired {
		t.Fatalf("expected purge_account to be high risk with confirmation, got %+v", byName["purge_account"])
	}
}

func TestDiscoverLegacySSE(t *testing.T) {
	const apiKey = "sk_legacy_sse_key_7788"

	var (
		mu       sync.Mutex
		sessions = make(map[string]chan string)
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		sessionID := "sse_sess_99"
		msgCh := make(chan string, 16)
		mu.Lock()
		sessions[sessionID] = msgCh
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(sessions, sessionID)
			mu.Unlock()
		}()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /messages?sessionId=%s\n\n", sessionID)
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-msgCh:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/messages", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sessionID := r.URL.Query().Get("sessionId")
		mu.Lock()
		msgCh, exists := sessions[sessionID]
		mu.Unlock()
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch req.Method {
		case "initialize":
			msgCh <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"legacy-sse-mcp","version":"1.0.0"}}}`, string(req.ID))
			w.WriteHeader(http.StatusAccepted)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			msgCh <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"get_invoice","description":"Fetch invoice by ID","inputSchema":{"type":"object","properties":{"invoice_id":{"type":"string"}},"required":["invoice_id"]}}]}}`, string(req.ID))
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	res, err := mcp.Discover(context.Background(), mcp.DiscoveryOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
		ServerURL:     ts.URL + "/sse",
		Transport:     mcp.TransportSSE,
		Credential: &vault.DecryptedCredential{
			CredentialType: vault.TypeAPIKey,
			Secret: vault.SecretPayload{
				APIKey:     apiKey,
				HeaderName: "X-API-Key",
				In:         "header",
			},
		},
		NetOptions: netguard.Options{AllowHTTP: true, AllowPrivateNetworks: true},
	})
	if err != nil {
		t.Fatalf("Discover legacy sse failed: %v", err)
	}

	if res.ServerInfo.Name != "legacy-sse-mcp" || len(res.Capabilities) != 1 {
		t.Fatalf("unexpected legacy SSE result: %+v", res)
	}
	if res.Capabilities[0].Name != "get_invoice" || res.Capabilities[0].RiskLevel != capability.RiskLow {
		t.Fatalf("unexpected normalized legacy SSE capability: %+v", res.Capabilities[0])
	}
}

func TestSSRFBlockedAndSecretSanitized(t *testing.T) {
	_, err := mcp.Discover(context.Background(), mcp.DiscoveryOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
		ServerURL:     "http://169.254.169.254/mcp",
		Transport:     mcp.TransportStreamableHTTP,
		NetOptions:    netguard.Options{},
	})
	if !errors.Is(err, netguard.ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for metadata IP, got %v", err)
	}

	cred := &vault.DecryptedCredential{
		CredentialType: vault.TypeBearer,
		Secret:         vault.SecretPayload{Token: "secret_token_998877"},
	}
	rawErr := errors.New("upstream rejected Authorization: Bearer secret_token_998877 on /mcp")
	sanitized := mcp.SanitizeError(rawErr, cred)
	if strings.Contains(sanitized, "secret_token_998877") || !strings.Contains(sanitized, "[REDACTED]") {
		t.Fatalf("expected secret to be redacted, got %q", sanitized)
	}
}
