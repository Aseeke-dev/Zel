package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/gateway"
	"zel/internal/netguard"
	"zel/internal/redact"
)

const (
	MCPProtocolVersion        = "2025-03-26"
	MaxMCPResponseBytes int64 = 5 << 20
)

func IsIdempotentMCPTool(cap capability.CanonicalCapability) bool {
	return cap.ExecutionMapping.ReadOnlyHint != nil && *cap.ExecutionMapping.ReadOnlyHint
}

type Executor struct {
	httpClient   *http.Client
	authInjector *gateway.AuthInjector
	validateURL  func(context.Context, string) error
}

func NewExecutor(authInjector *gateway.AuthInjector) *Executor {
	if authInjector == nil {
		authInjector = gateway.NewAuthInjector()
	}
	return &Executor{
		httpClient:   netguard.NewSafeHTTPClient(netguard.Options{}, 0),
		authInjector: authInjector,
		validateURL: func(ctx context.Context, rawURL string) error {
			_, err := netguard.ValidateOutboundURL(ctx, rawURL, netguard.Options{})
			return err
		},
	}
}

func NewExecutorWithClient(client *http.Client, authInjector *gateway.AuthInjector, validateFn func(context.Context, string) error) *Executor {
	e := NewExecutor(authInjector)
	if client != nil {
		e.httpClient = client
	}
	if validateFn != nil {
		e.validateURL = validateFn
	}
	return e
}

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type mcpContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	URI      string `json:"uri,omitempty"`
}

type mcpCallToolResult struct {
	Content           []mcpContentBlock `json:"content"`
	StructuredContent any               `json:"structuredContent,omitempty"`
	IsError           bool              `json:"isError,omitempty"`
}

func (e *Executor) Execute(ctx context.Context, inv gateway.Invocation) (gateway.AdapterResult, error) {
	_ = IsIdempotentMCPTool(inv.Capability)
	toolName := strings.TrimSpace(inv.Capability.ExecutionMapping.MCPToolName)
	if toolName == "" {
		toolName = strings.TrimSpace(inv.Capability.Name)
	}
	if toolName == "" {
		return gateway.AdapterResult{}, fmt.Errorf("%w: missing mcp_tool_name in execution_mapping", gateway.ErrInvalidInput)
	}
	baseURL := strings.TrimSpace(inv.Connection.BaseURL)
	if baseURL == "" {
		return gateway.AdapterResult{}, fmt.Errorf("%w: upstream MCP base_url is empty", gateway.ErrConnectionMissing)
	}
	if err := e.validateURL(ctx, baseURL); err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: MCP endpoint rejected by network guard: %v", gateway.ErrInvalidInput, err)
	}
	args := inv.Arguments
	if args == nil {
		args = map[string]any{}
	}
	transport := strings.ToLower(strings.TrimSpace(inv.Connection.Transport))
	if transport == "" || transport == "streamable-http" {
		transport = "streamable_http"
	}
	switch transport {
	case "streamable_http":
		return e.executeStreamableHTTP(ctx, inv, baseURL, toolName, args)
	case "sse":
		return e.executeLegacySSE(ctx, inv, baseURL, toolName, args)
	default:
		return gateway.AdapterResult{}, fmt.Errorf("%w: unsupported MCP transport %q", gateway.ErrInvalidInput, transport)
	}
}

func (e *Executor) executeStreamableHTTP(ctx context.Context, inv gateway.Invocation, endpointURL, toolName string, args map[string]any) (gateway.AdapterResult, error) {
	var sessionID string
	activeSecrets := append([]string(nil), inv.ActiveSecrets...)
	defer func() {
		if sessionID == "" {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		delReq, err := http.NewRequestWithContext(cleanupCtx, http.MethodDelete, endpointURL, nil)
		if err != nil {
			return
		}
		delReq.Header.Set("Mcp-Session-Id", sessionID)
		delReq.Header.Set("MCP-Protocol-Version", MCPProtocolVersion)
		if e.authInjector != nil {
			_, _ = e.authInjector.InjectRequest(cleanupCtx, delReq, inv.Connection, inv.Credential)
		}
		if resp, err := e.httpClient.Do(delReq); err == nil {
			_ = resp.Body.Close()
		}
	}()

	initReq := jsonRPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize", Params: map[string]any{
		"protocolVersion": MCPProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "zel-gateway", "version": "1.0.0"},
	}}
	initResp, newSession, statusCode, err := e.postStreamableRPC(ctx, inv, endpointURL, sessionID, initReq, &activeSecrets)
	if err != nil {
		return gateway.AdapterResult{}, err
	}
	if newSession != "" {
		sessionID = newSession
	}
	if initResp.Error != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{
			Code:               "mcp_initialize_failed",
			Message:            redact.String(fmt.Sprintf("MCP initialize error (%d): %s", initResp.Error.Code, initResp.Error.Message), activeSecrets...),
			UpstreamStatusCode: statusCode,
		}
	}

	notifReq := jsonRPCRequest{JSONRPC: "2.0", Method: "notifications/initialized"}
	if _, _, _, err := e.postStreamableRPC(ctx, inv, endpointURL, sessionID, notifReq, &activeSecrets); err != nil {
		return gateway.AdapterResult{}, err
	}
	callReq := jsonRPCRequest{JSONRPC: "2.0", ID: 2, Method: "tools/call", Params: map[string]any{"name": toolName, "arguments": args}}
	callResp, _, callStatus, err := e.postStreamableRPC(ctx, inv, endpointURL, sessionID, callReq, &activeSecrets)
	if err != nil {
		return gateway.AdapterResult{}, err
	}
	return normalizeMCPToolResponse(callResp, callStatus, "streamable_http", sessionID, activeSecrets...)
}

func (e *Executor) postStreamableRPC(ctx context.Context, inv gateway.Invocation, endpointURL, sessionID string, rpcPayload jsonRPCRequest, activeSecrets *[]string) (jsonRPCResponse, string, *int, error) {
	rawReq, err := json.Marshal(rpcPayload)
	if err != nil {
		return jsonRPCResponse{}, "", nil, fmt.Errorf("%w: marshal json-rpc request: %v", gateway.ErrInvalidInput, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(rawReq))
	if err != nil {
		return jsonRPCResponse{}, "", nil, fmt.Errorf("%w: build mcp request: %v", gateway.ErrInvalidInput, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", MCPProtocolVersion)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if inv.RequestID != "" {
		req.Header.Set("X-Request-Id", inv.RequestID)
	}
	if inv.ExecutionID != "" {
		req.Header.Set("X-Zel-Execution-Id", inv.ExecutionID)
	}
	if e.authInjector != nil {
		injected, injErr := e.authInjector.InjectRequest(ctx, req, inv.Connection, inv.Credential)
		*activeSecrets = append(*activeSecrets, injected...)
		if injErr != nil {
			return jsonRPCResponse{}, "", nil, &gateway.AdapterError{Code: "auth_injection_failed", Message: redact.String(injErr.Error(), *activeSecrets...), Err: injErr}
		}
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
		code := "upstream_request_failed"
		if timedOut {
			code = "upstream_timeout"
		}
		return jsonRPCResponse{}, "", nil, &gateway.AdapterError{Code: code, Message: redact.String(err.Error(), *activeSecrets...), TimedOut: timedOut, Err: err}
	}
	defer resp.Body.Close()
	statusCode := resp.StatusCode
	returnedSession := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id"))
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMCPResponseBytes+1))
	if err != nil {
		return jsonRPCResponse{}, returnedSession, &statusCode, &gateway.AdapterError{Code: "upstream_read_failed", Message: redact.String(err.Error(), *activeSecrets...), UpstreamStatusCode: &statusCode, Err: err}
	}
	if int64(len(body)) > MaxMCPResponseBytes {
		return jsonRPCResponse{}, returnedSession, &statusCode, &gateway.AdapterError{Code: "upstream_response_too_large", Message: fmt.Sprintf("upstream MCP response exceeded %d bytes limit", MaxMCPResponseBytes), UpstreamStatusCode: &statusCode}
	}
	if statusCode >= 400 {
		scrubbed := redact.String(string(redact.JSON(body, *activeSecrets...)), *activeSecrets...)
		return jsonRPCResponse{}, returnedSession, &statusCode, &gateway.AdapterError{Code: "upstream_http_error", Message: fmt.Sprintf("MCP server returned HTTP %d: %s", statusCode, scrubbed), UpstreamStatusCode: &statusCode}
	}
	if rpcPayload.ID == nil || len(bytes.TrimSpace(body)) == 0 {
		return jsonRPCResponse{}, returnedSession, &statusCode, nil
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		rpcResp, err := extractRPCFromSSEBytes(body, fmt.Sprintf("%v", rpcPayload.ID))
		if err != nil {
			return jsonRPCResponse{}, returnedSession, &statusCode, &gateway.AdapterError{Code: "mcp_invalid_sse_response", Message: redact.String(err.Error(), *activeSecrets...), UpstreamStatusCode: &statusCode, Err: err}
		}
		return rpcResp, returnedSession, &statusCode, nil
	}
	var rpcResp jsonRPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return jsonRPCResponse{}, returnedSession, &statusCode, &gateway.AdapterError{Code: "mcp_invalid_json_response", Message: redact.String(fmt.Sprintf("decode MCP JSON-RPC response: %v", err), *activeSecrets...), UpstreamStatusCode: &statusCode, Err: err}
	}
	return rpcResp, returnedSession, &statusCode, nil
}

func (e *Executor) executeLegacySSE(ctx context.Context, inv gateway.Invocation, sseURL, toolName string, args map[string]any) (gateway.AdapterResult, error) {
	activeSecrets := append([]string(nil), inv.ActiveSecrets...)
	baseParsed, err := url.Parse(sseURL)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: invalid SSE base_url: %v", gateway.ErrInvalidInput, err)
	}
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: build SSE request: %v", gateway.ErrInvalidInput, err)
	}
	sseReq.Header.Set("Accept", "text/event-stream")
	if inv.RequestID != "" {
		sseReq.Header.Set("X-Request-Id", inv.RequestID)
	}
	if inv.ExecutionID != "" {
		sseReq.Header.Set("X-Zel-Execution-Id", inv.ExecutionID)
	}
	if e.authInjector != nil {
		injected, injErr := e.authInjector.InjectRequest(ctx, sseReq, inv.Connection, inv.Credential)
		activeSecrets = append(activeSecrets, injected...)
		if injErr != nil {
			return gateway.AdapterResult{}, &gateway.AdapterError{Code: "auth_injection_failed", Message: redact.String(injErr.Error(), activeSecrets...), Err: injErr}
		}
	}
	sseResp, err := e.httpClient.Do(sseReq)
	if err != nil {
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "upstream_request_failed", Message: redact.String(err.Error(), activeSecrets...), TimedOut: timedOut, Err: err}
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode >= 400 {
		statusCode := sseResp.StatusCode
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "upstream_http_error", Message: fmt.Sprintf("MCP SSE handshake returned HTTP %d", statusCode), UpstreamStatusCode: &statusCode}
	}

	type sseFrame struct{ event, data string }
	frames := make(chan sseFrame, 16)
	readErrCh := make(chan error, 1)
	go func() {
		defer close(frames)
		scanner := bufio.NewScanner(io.LimitReader(sseResp.Body, MaxMCPResponseBytes))
		scanner.Buffer(make([]byte, 64*1024), int(MaxMCPResponseBytes))
		var curEvent string
		var dataLines []string
		for scanner.Scan() {
			line := strings.TrimRight(scanner.Text(), "\r")
			if line == "" {
				if len(dataLines) > 0 {
					ev := curEvent
					if ev == "" {
						ev = "message"
					}
					select {
					case frames <- sseFrame{event: ev, data: strings.Join(dataLines, "\n")}:
					case <-ctx.Done():
						return
					}
					curEvent = ""
					dataLines = nil
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		if err := scanner.Err(); err != nil {
			readErrCh <- err
		}
	}()

	var messageEndpoint string
	select {
	case frame, ok := <-frames:
		if !ok {
			return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_sse_closed", Message: "MCP SSE stream closed before sending endpoint event"}
		}
		if frame.event != "endpoint" || strings.TrimSpace(frame.data) == "" {
			return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_invalid_sse_handshake", Message: fmt.Sprintf("expected initial SSE endpoint event, got %q", frame.event)}
		}
		relURL, err := url.Parse(strings.TrimSpace(frame.data))
		if err != nil {
			return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_invalid_sse_endpoint", Message: "invalid SSE endpoint URL"}
		}
		resolved := baseParsed.ResolveReference(relURL)
		if resolved.Host != baseParsed.Host {
			return gateway.AdapterResult{}, fmt.Errorf("%w: SSE endpoint host %q does not match registered host %q", gateway.ErrInvalidInput, resolved.Host, baseParsed.Host)
		}
		if err := e.validateURL(ctx, resolved.String()); err != nil {
			return gateway.AdapterResult{}, fmt.Errorf("%w: SSE endpoint rejected by network guard: %v", gateway.ErrInvalidInput, err)
		}
		messageEndpoint = resolved.String()
	case <-ctx.Done():
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "upstream_timeout", Message: "timed out waiting for MCP SSE endpoint event", TimedOut: true, Err: ctx.Err()}
	}

	postMessage := func(payload jsonRPCRequest) error {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, messageEndpoint, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if e.authInjector != nil {
			injected, injErr := e.authInjector.InjectRequest(ctx, req, inv.Connection, inv.Credential)
			activeSecrets = append(activeSecrets, injected...)
			if injErr != nil {
				return injErr
			}
		}
		resp, err := e.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return fmt.Errorf("POST to SSE message endpoint returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
	waitForRPC := func(targetID string) (jsonRPCResponse, error) {
		for {
			select {
			case frame, ok := <-frames:
				if !ok {
					select {
					case rErr := <-readErrCh:
						return jsonRPCResponse{}, rErr
					default:
						return jsonRPCResponse{}, fmt.Errorf("SSE stream closed before receiving response for id=%s", targetID)
					}
				}
				if frame.event != "message" {
					continue
				}
				var rpcResp jsonRPCResponse
				if err := json.Unmarshal([]byte(frame.data), &rpcResp); err != nil {
					continue
				}
				if strings.Trim(string(rpcResp.ID), `"`) == targetID {
					return rpcResp, nil
				}
			case <-ctx.Done():
				return jsonRPCResponse{}, ctx.Err()
			}
		}
	}

	if err := postMessage(jsonRPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize", Params: map[string]any{
		"protocolVersion": "2024-11-05", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "zel-gateway", "version": "1.0.0"},
	}}); err != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_sse_post_failed", Message: redact.String(err.Error(), activeSecrets...), Err: err}
	}
	initResp, err := waitForRPC("1")
	if err != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_sse_initialize_failed", Message: redact.String(err.Error(), activeSecrets...), TimedOut: errors.Is(err, context.DeadlineExceeded), Err: err}
	}
	if initResp.Error != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_initialize_failed", Message: redact.String(initResp.Error.Message, activeSecrets...)}
	}
	if err := postMessage(jsonRPCRequest{JSONRPC: "2.0", Method: "notifications/initialized"}); err != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_sse_post_failed", Message: redact.String(err.Error(), activeSecrets...), Err: err}
	}
	if err := postMessage(jsonRPCRequest{JSONRPC: "2.0", ID: 2, Method: "tools/call", Params: map[string]any{"name": toolName, "arguments": args}}); err != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_sse_post_failed", Message: redact.String(err.Error(), activeSecrets...), Err: err}
	}
	callResp, err := waitForRPC("2")
	if err != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_sse_call_failed", Message: redact.String(err.Error(), activeSecrets...), TimedOut: errors.Is(err, context.DeadlineExceeded), Err: err}
	}
	status200 := http.StatusOK
	return normalizeMCPToolResponse(callResp, &status200, "sse", "", activeSecrets...)
}

func extractRPCFromSSEBytes(raw []byte, targetID string) (jsonRPCResponse, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), int(MaxMCPResponseBytes))
	var dataLines []string
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if len(dataLines) > 0 {
				joined := strings.Join(dataLines, "\n")
				dataLines = nil
				var candidate jsonRPCResponse
				if err := json.Unmarshal([]byte(joined), &candidate); err == nil {
					if strings.Trim(string(candidate.ID), `"`) == targetID {
						return candidate, nil
					}
				}
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if len(dataLines) > 0 {
		var candidate jsonRPCResponse
		if err := json.Unmarshal([]byte(strings.Join(dataLines, "\n")), &candidate); err == nil {
			if strings.Trim(string(candidate.ID), `"`) == targetID {
				return candidate, nil
			}
		}
	}
	return jsonRPCResponse{}, fmt.Errorf("no matching JSON-RPC SSE message found for id=%s", targetID)
}

func normalizeMCPToolResponse(rpcResp jsonRPCResponse, statusCode *int, transport string, sessionID string, activeSecrets ...string) (gateway.AdapterResult, error) {
	if rpcResp.Error != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{
			Code:               "mcp_rpc_error",
			Message:            redact.String(fmt.Sprintf("MCP RPC error (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message), activeSecrets...),
			UpstreamStatusCode: statusCode,
		}
	}
	var toolResult mcpCallToolResult
	if len(rpcResp.Result) > 0 {
		if err := json.Unmarshal(rpcResp.Result, &toolResult); err != nil {
			var fallback any
			_ = json.Unmarshal(rpcResp.Result, &fallback)
			return gateway.AdapterResult{Output: redact.JSONValue(fallback, activeSecrets...), UpstreamStatusCode: statusCode}, nil
		}
	}
	if toolResult.IsError {
		var errParts []string
		for _, block := range toolResult.Content {
			if strings.TrimSpace(block.Text) != "" {
				errParts = append(errParts, block.Text)
			}
		}
		msg := strings.Join(errParts, "; ")
		if msg == "" {
			msg = "upstream MCP tool returned isError=true"
		}
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "mcp_tool_error", Message: redact.String(msg, activeSecrets...), UpstreamStatusCode: statusCode}
	}
	var output any
	if toolResult.StructuredContent != nil {
		output = redact.JSONValue(toolResult.StructuredContent, activeSecrets...)
	} else {
		blocks := make([]map[string]any, 0, len(toolResult.Content))
		for _, b := range toolResult.Content {
			entry := map[string]any{"type": b.Type}
			if b.Text != "" {
				entry["text"] = redact.String(b.Text, activeSecrets...)
			}
			if b.URI != "" {
				entry["uri"] = redact.String(b.URI, activeSecrets...)
			}
			if b.MimeType != "" {
				entry["mimeType"] = b.MimeType
			}
			if b.Data != "" {
				entry["data"] = b.Data
			}
			blocks = append(blocks, entry)
		}
		output = map[string]any{"content": blocks}
	}
	meta := map[string]any{"transport": transport}
	if sessionID != "" {
		meta["mcp_session_id"] = sessionID
	}
	return gateway.AdapterResult{Output: output, UpstreamStatusCode: statusCode, Metadata: meta}, nil
}
