package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/netguard"
	"zel/internal/vault"
)

var (
	// ErrInvalidMCPServer indicates invalid transport settings, URLs, or protocol violations.
	ErrInvalidMCPServer = errors.New("invalid mcp server")
	// ErrMCPHandshakeFailed indicates the upstream MCP server rejected initialization or auth.
	ErrMCPHandshakeFailed = errors.New("mcp handshake failed")
	// ErrMCPDiscoveryFailed indicates tool enumeration failed after handshake.
	ErrMCPDiscoveryFailed = errors.New("mcp tool discovery failed")
)

// Transport identifies a standardized P0 MCP transport protocol.
type Transport string

const (
	TransportStreamableHTTP Transport = "streamable_http"
	TransportSSE            Transport = "sse"
)

// NormalizeTransport parses user/CLI transport strings into canonical Transport values.
func NormalizeTransport(raw string) (Transport, error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, "-", "_")
	switch cleaned {
	case "", "streamable_http":
		return TransportStreamableHTTP, nil
	case "sse":
		return TransportSSE, nil
	default:
		return "", fmt.Errorf("%w: unsupported MCP transport %q (expected 'streamable_http' or 'sse')", ErrInvalidMCPServer, raw)
	}
}

// ToolAnnotations captures optional MCP tool behavioral hints (MCP 2025-03-26+).
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// DiscoveredTool represents a raw tool definition returned by an upstream MCP server's tools/list.
type DiscoveredTool struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	InputSchema map[string]any   `json:"inputSchema,omitempty"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// ServerInfo captures upstream MCP server identity from initialize.
type ServerInfo struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// DiscoveryOptions configures an upstream MCP handshake and tool discovery run.
type DiscoveryOptions struct {
	WorkspaceID   string
	ApplicationID string
	ServerURL     string
	Transport     Transport
	Credential    *vault.DecryptedCredential
	NetOptions    netguard.Options
	Timeout       time.Duration
	Now           time.Time
}

// DiscoveryResult contains upstream MCP metadata, diagnostics, and normalized draft capabilities.
type DiscoveryResult struct {
	ServerInfo      ServerInfo                       `json:"server_info"`
	ProtocolVersion string                           `json:"protocol_version,omitempty"`
	Transport       Transport                        `json:"transport"`
	SessionID       string                           `json:"session_id,omitempty"`
	Tools           []DiscoveredTool                 `json:"tools"`
	Capabilities    []capability.CanonicalCapability `json:"capabilities"`
	LatencyMs       int64                            `json:"latency_ms"`
	Warnings        []string                         `json:"warnings,omitempty"`
}

// --- JSON-RPC 2.0 Wire Structures ---

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      *int64 `json:"id,omitempty"`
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

type initializeResult struct {
	ProtocolVersion string     `json:"protocolVersion"`
	ServerInfo      ServerInfo `json:"serverInfo"`
}

type toolsListResult struct {
	Tools      []DiscoveredTool `json:"tools"`
	NextCursor string           `json:"nextCursor,omitempty"`
}
