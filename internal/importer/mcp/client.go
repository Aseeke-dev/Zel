package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zel/internal/netguard"
)

const (
	mcpProtocolVersion = "2025-03-26"
	maxResponseBytes   = 5 << 20 // 5 MiB
	maxToolListPages   = 20
)

// Discover connects to an upstream MCP server over Streamable HTTP or Legacy HTTP+SSE,
// runs initialize -> notifications/initialized -> tools/list, and returns normalized draft capabilities.
func Discover(ctx context.Context, opts DiscoveryOptions) (DiscoveryResult, error) {
	if strings.TrimSpace(opts.WorkspaceID) == "" || strings.TrimSpace(opts.ApplicationID) == "" {
		return DiscoveryResult{}, fmt.Errorf("%w: workspace_id and application_id are required", ErrInvalidMCPServer)
	}

	transport, err := NormalizeTransport(string(opts.Transport))
	if err != nil {
		return DiscoveryResult{}, err
	}

	validatedURL, err := netguard.ValidateOutboundURL(ctx, opts.ServerURL, opts.NetOptions)
	if err != nil {
		return DiscoveryResult{}, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	var (
		initRes   initializeResult
		sessionID string
		tools     []DiscoveredTool
	)

	switch transport {
	case TransportStreamableHTTP:
		initRes, sessionID, tools, err = discoverStreamableHTTP(ctx, validatedURL, opts)
	case TransportSSE:
		initRes, tools, err = discoverLegacySSE(ctx, validatedURL, opts)
	}
	if err != nil {
		return DiscoveryResult{}, err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	caps, warnings, err := normalizeMCPTools(opts.WorkspaceID, opts.ApplicationID, tools, now)
	if err != nil {
		return DiscoveryResult{}, err
	}

	return DiscoveryResult{
		ServerInfo:      initRes.ServerInfo,
		ProtocolVersion: initRes.ProtocolVersion,
		Transport:       transport,
		SessionID:       sessionID,
		Tools:           tools,
		Capabilities:    caps,
		LatencyMs:       time.Since(start).Milliseconds(),
		Warnings:        warnings,
	}, nil
}

// --- Streamable HTTP Transport (MCP 2025-03-26) ---

func discoverStreamableHTTP(ctx context.Context, targetURL *url.URL, opts DiscoveryOptions) (initializeResult, string, []DiscoveredTool, error) {
	client := netguard.NewSafeHTTPClient(opts.NetOptions, 15*time.Second)
	var nextID atomic.Int64

	// 1. initialize
	initID := nextID.Add(1)
	initPayload := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      &initID,
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    "zel-control-plane",
				"version": "0.1.0",
			},
		},
	}

	initRPCResp, sessionID, err := postStreamableRPC(ctx, client, targetURL, "", opts, initPayload, true)
	if err != nil {
		return initializeResult{}, "", nil, fmt.Errorf("%w: %v", ErrMCPHandshakeFailed, err)
	}
	if initRPCResp.Error != nil {
		return initializeResult{}, "", nil, fmt.Errorf("%w: upstream error (%d): %s", ErrMCPHandshakeFailed, initRPCResp.Error.Code, initRPCResp.Error.Message)
	}

	var initRes initializeResult
	if len(initRPCResp.Result) > 0 {
		if err := json.Unmarshal(initRPCResp.Result, &initRes); err != nil {
			return initializeResult{}, "", nil, fmt.Errorf("%w: decode initialize result: %v", ErrMCPHandshakeFailed, err)
		}
	}

	// Best-effort DELETE session teardown on exit if server issued an Mcp-Session-Id.
	if sessionID != "" {
		defer closeStreamableSession(client, targetURL, sessionID, opts)
	}

	// 2. notifications/initialized
	notifPayload := jsonRPCRequest{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	}
	if _, _, err := postStreamableRPC(ctx, client, targetURL, sessionID, opts, notifPayload, false); err != nil {
		return initializeResult{}, sessionID, nil, fmt.Errorf("%w: notifications/initialized failed: %v", ErrMCPHandshakeFailed, err)
	}

	// 3. tools/list (paginated)
	allTools := make([]DiscoveredTool, 0)
	cursor := ""
	for page := 0; page < maxToolListPages; page++ {
		listID := nextID.Add(1)
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		} else {
			params = map[string]any{}
		}

		listRPCResp, _, err := postStreamableRPC(ctx, client, targetURL, sessionID, opts, jsonRPCRequest{
			JSONRPC: "2.0",
			ID:      &listID,
			Method:  "tools/list",
			Params:  params,
		}, true)
		if err != nil {
			return initRes, sessionID, nil, fmt.Errorf("%w: %v", ErrMCPDiscoveryFailed, err)
		}
		if listRPCResp.Error != nil {
			return initRes, sessionID, nil, fmt.Errorf("%w: upstream error (%d): %s", ErrMCPDiscoveryFailed, listRPCResp.Error.Code, listRPCResp.Error.Message)
		}

		var pageRes toolsListResult
		if err := json.Unmarshal(listRPCResp.Result, &pageRes); err != nil {
			return initRes, sessionID, nil, fmt.Errorf("%w: decode tools/list result: %v", ErrMCPDiscoveryFailed, err)
		}
		allTools = append(allTools, pageRes.Tools...)
		if strings.TrimSpace(pageRes.NextCursor) == "" {
			break
		}
		cursor = pageRes.NextCursor
	}

	return initRes, sessionID, allTools, nil
}

func postStreamableRPC(
	ctx context.Context,
	client *http.Client,
	targetURL *url.URL,
	sessionID string,
	opts DiscoveryOptions,
	payload jsonRPCRequest,
	expectResponse bool,
) (jsonRPCResponse, string, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("marshal json-rpc request: %w", err)
	}

	reqURL := *targetURL
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if err := applyCredential(req, opts.Credential); err != nil {
		return jsonRPCResponse{}, sessionID, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("request to MCP endpoint failed: %w", err)
	}
	defer resp.Body.Close()

	if respSession := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); respSession != "" {
		sessionID = respSession
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("upstream MCP server rejected authentication (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return jsonRPCResponse{}, sessionID, fmt.Errorf("upstream MCP server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errSnippet)))
	}

	if !expectResponse || resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return jsonRPCResponse{}, sessionID, nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		rpcResp, err := readMatchingRPCFromSSE(resp.Body, *payload.ID)
		return rpcResp, sessionID, err
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("read MCP response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("MCP response exceeds 5 MiB limit")
	}

	var rpcResp jsonRPCResponse
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		return jsonRPCResponse{}, sessionID, fmt.Errorf("decode JSON-RPC response: %w", err)
	}
	return rpcResp, sessionID, nil
}

func readMatchingRPCFromSSE(body io.Reader, expectedID int64) (jsonRPCResponse, error) {
	reader := newSSEReader(body)
	for {
		ev, err := reader.Next()
		if err != nil {
			return jsonRPCResponse{}, fmt.Errorf("read SSE response stream: %w", err)
		}
		if ev.Event != "message" && ev.Event != "" {
			continue
		}
		trimmed := strings.TrimSpace(ev.Data)
		if trimmed == "" {
			continue
		}
		var rpcResp jsonRPCResponse
		if err := json.Unmarshal([]byte(trimmed), &rpcResp); err != nil {
			continue
		}
		if rpcIDMatches(rpcResp.ID, expectedID) {
			return rpcResp, nil
		}
	}
}

func closeStreamableSession(client *http.Client, targetURL *url.URL, sessionID string, opts DiscoveryOptions) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	reqURL := *targetURL
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, reqURL.String(), nil)
	if err != nil {
		return
	}
	req.Header.Set("Mcp-Session-Id", sessionID)
	_ = applyCredential(req, opts.Credential)
	resp, err := client.Do(req)
	if err == nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}

// --- Legacy HTTP+SSE Transport (MCP 2024-11-05) ---

func discoverLegacySSE(ctx context.Context, sseURL *url.URL, opts DiscoveryOptions) (initializeResult, []DiscoveredTool, error) {
	// Use a dedicated streaming client without an overall Client.Timeout so the SSE stream stays alive until ctx ends.
	streamClient := netguard.NewSafeHTTPClient(opts.NetOptions, 15*time.Second)
	streamClient.Timeout = 0

	reqURL := *sseURL
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return initializeResult{}, nil, fmt.Errorf("%w: build SSE request: %v", ErrMCPHandshakeFailed, err)
	}
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("Cache-Control", "no-cache")
	if err := applyCredential(sseReq, opts.Credential); err != nil {
		return initializeResult{}, nil, err
	}

	sseResp, err := streamClient.Do(sseReq)
	if err != nil {
		return initializeResult{}, nil, fmt.Errorf("%w: open SSE stream failed: %v", ErrMCPHandshakeFailed, err)
	}
	defer sseResp.Body.Close()

	if sseResp.StatusCode == http.StatusUnauthorized || sseResp.StatusCode == http.StatusForbidden {
		return initializeResult{}, nil, fmt.Errorf("%w: upstream SSE endpoint rejected authentication (HTTP %d)", ErrMCPHandshakeFailed, sseResp.StatusCode)
	}
	if sseResp.StatusCode < 200 || sseResp.StatusCode >= 300 {
		return initializeResult{}, nil, fmt.Errorf("%w: upstream SSE endpoint returned HTTP %d", ErrMCPHandshakeFailed, sseResp.StatusCode)
	}

	reader := newSSEReader(sseResp.Body)

	// 1. Wait for initial `event: endpoint` carrying the session POST URL.
	var postEndpoint *url.URL
	for {
		ev, err := reader.Next()
		if err != nil {
			return initializeResult{}, nil, fmt.Errorf("%w: did not receive 'endpoint' event from SSE stream: %v", ErrMCPHandshakeFailed, err)
		}
		if ev.Event == "endpoint" {
			rawEndpoint := strings.TrimSpace(ev.Data)
			if rawEndpoint == "" {
				return initializeResult{}, nil, fmt.Errorf("%w: SSE server sent empty endpoint event", ErrMCPHandshakeFailed)
			}
			rel, err := url.Parse(rawEndpoint)
			if err != nil {
				return initializeResult{}, nil, fmt.Errorf("%w: malformed SSE endpoint URL %q: %v", ErrMCPHandshakeFailed, rawEndpoint, err)
			}
			resolved := sseURL.ResolveReference(rel)
			if _, err := netguard.ValidateOutboundURL(ctx, resolved.String(), opts.NetOptions); err != nil {
				return initializeResult{}, nil, fmt.Errorf("%w: SSE endpoint failed SSRF validation: %v", ErrMCPHandshakeFailed, err)
			}
			if !strings.EqualFold(resolved.Host, sseURL.Host) {
				return initializeResult{}, nil, fmt.Errorf("%w: SSE endpoint host %q does not match registered server host %q", ErrMCPHandshakeFailed, resolved.Host, sseURL.Host)
			}
			postEndpoint = resolved
			break
		}
	}

	// 2. Background listener correlating JSON-RPC responses delivered over the SSE stream.
	var (
		mu        sync.Mutex
		pending   = make(map[int64]chan jsonRPCResponse)
		streamErr error
		doneCh    = make(chan struct{})
	)

	go func() {
		defer close(doneCh)
		for {
			ev, err := reader.Next()
			if err != nil {
				mu.Lock()
				streamErr = err
				for id, ch := range pending {
					close(ch)
					delete(pending, id)
				}
				mu.Unlock()
				return
			}
			if ev.Event != "message" && ev.Event != "" {
				continue
			}
			var rpcResp jsonRPCResponse
			if err := json.Unmarshal([]byte(strings.TrimSpace(ev.Data)), &rpcResp); err != nil {
				continue
			}
			idVal, ok := parseRPCID(rpcResp.ID)
			if !ok {
				continue
			}
			mu.Lock()
			if ch, exists := pending[idVal]; exists {
				ch <- rpcResp
				delete(pending, idVal)
			}
			mu.Unlock()
		}
	}()

	postClient := netguard.NewSafeHTTPClient(opts.NetOptions, 15*time.Second)
	var nextID atomic.Int64

	callSSE := func(method string, params any) (jsonRPCResponse, error) {
		id := nextID.Add(1)
		respCh := make(chan jsonRPCResponse, 1)

		mu.Lock()
		if streamErr != nil {
			mu.Unlock()
			return jsonRPCResponse{}, fmt.Errorf("SSE stream closed: %w", streamErr)
		}
		pending[id] = respCh
		mu.Unlock()

		payload := jsonRPCRequest{
			JSONRPC: "2.0",
			ID:      &id,
			Method:  method,
			Params:  params,
		}
		inlineResp, hasInline, err := postLegacySSEMessage(ctx, postClient, postEndpoint, opts, payload)
		if err != nil {
			mu.Lock()
			delete(pending, id)
			mu.Unlock()
			return jsonRPCResponse{}, err
		}
		if hasInline {
			mu.Lock()
			delete(pending, id)
			mu.Unlock()
			return inlineResp, nil
		}

		select {
		case rpcResp, ok := <-respCh:
			if !ok {
				return jsonRPCResponse{}, errors.New("SSE stream closed before JSON-RPC response arrived")
			}
			return rpcResp, nil
		case <-ctx.Done():
			mu.Lock()
			delete(pending, id)
			mu.Unlock()
			return jsonRPCResponse{}, ctx.Err()
		}
	}

	// 3. initialize
	initRPCResp, err := callSSE("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "zel-control-plane",
			"version": "0.1.0",
		},
	})
	if err != nil {
		return initializeResult{}, nil, fmt.Errorf("%w: %v", ErrMCPHandshakeFailed, err)
	}
	if initRPCResp.Error != nil {
		return initializeResult{}, nil, fmt.Errorf("%w: upstream error (%d): %s", ErrMCPHandshakeFailed, initRPCResp.Error.Code, initRPCResp.Error.Message)
	}

	var initRes initializeResult
	if len(initRPCResp.Result) > 0 {
		if err := json.Unmarshal(initRPCResp.Result, &initRes); err != nil {
			return initializeResult{}, nil, fmt.Errorf("%w: decode initialize result: %v", ErrMCPHandshakeFailed, err)
		}
	}

	// 4. notifications/initialized
	_, _, err = postLegacySSEMessage(ctx, postClient, postEndpoint, opts, jsonRPCRequest{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	})
	if err != nil {
		return initRes, nil, fmt.Errorf("%w: notifications/initialized failed: %v", ErrMCPHandshakeFailed, err)
	}

	// 5. tools/list (paginated)
	allTools := make([]DiscoveredTool, 0)
	cursor := ""
	for page := 0; page < maxToolListPages; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		} else {
			params = map[string]any{}
		}

		listRPCResp, err := callSSE("tools/list", params)
		if err != nil {
			return initRes, nil, fmt.Errorf("%w: %v", ErrMCPDiscoveryFailed, err)
		}
		if listRPCResp.Error != nil {
			return initRes, nil, fmt.Errorf("%w: upstream error (%d): %s", ErrMCPDiscoveryFailed, listRPCResp.Error.Code, listRPCResp.Error.Message)
		}

		var pageRes toolsListResult
		if err := json.Unmarshal(listRPCResp.Result, &pageRes); err != nil {
			return initRes, nil, fmt.Errorf("%w: decode tools/list result: %v", ErrMCPDiscoveryFailed, err)
		}
		allTools = append(allTools, pageRes.Tools...)
		if strings.TrimSpace(pageRes.NextCursor) == "" {
			break
		}
		cursor = pageRes.NextCursor
	}

	return initRes, allTools, nil
}

func postLegacySSEMessage(
	ctx context.Context,
	client *http.Client,
	endpoint *url.URL,
	opts DiscoveryOptions,
	payload jsonRPCRequest,
) (jsonRPCResponse, bool, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return jsonRPCResponse{}, false, fmt.Errorf("marshal json-rpc message: %w", err)
	}

	reqURL := *endpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return jsonRPCResponse{}, false, fmt.Errorf("build message request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := applyCredential(req, opts.Credential); err != nil {
		return jsonRPCResponse{}, false, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return jsonRPCResponse{}, false, fmt.Errorf("post SSE message failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return jsonRPCResponse{}, false, fmt.Errorf("upstream MCP endpoint rejected authentication (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return jsonRPCResponse{}, false, fmt.Errorf("upstream MCP endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errSnippet)))
	}

	// Standard legacy SSE servers respond with 202 Accepted and deliver JSON-RPC over the SSE stream.
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return jsonRPCResponse{}, false, nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return jsonRPCResponse{}, false, nil
	}
	var inline jsonRPCResponse
	if json.Unmarshal(raw, &inline) == nil && (len(inline.Result) > 0 || inline.Error != nil) {
		return inline, true, nil
	}
	return jsonRPCResponse{}, false, nil
}

func parseRPCID(raw json.RawMessage) (int64, bool) {
	trimmed := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if trimmed == "" || trimmed == "null" {
		return 0, false
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func rpcIDMatches(raw json.RawMessage, expected int64) bool {
	got, ok := parseRPCID(raw)
	return ok && got == expected
}
