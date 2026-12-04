package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"zel/internal/capability"

	"zel/internal/vault"
)

const (
	NetworkModePublic    = "public"
	NetworkModeConnector = "connector"

	ProtocolREST = "rest"
	ProtocolMCP  = "mcp"
)

var (
	ErrUnsupportedProtocol    = errors.New("gateway: unsupported protocol")
	ErrUnsupportedNetworkMode = errors.New("gateway: unsupported network mode")
	ErrConnectorUnavailable   = errors.New("gateway: private connector is not configured for this workspace")
	ErrUpstreamTimeout        = errors.New("gateway: upstream request timed out")
	ErrUpstreamFailed         = errors.New("gateway: upstream execution failed")
)

// Invocation carries everything a protocol adapter or private connector tunnel needs
// to execute a single normalized capability call.
type Invocation struct {
	ExecutionID   string
	RequestID     string
	WorkspaceID   string
	ApplicationID string
	VersionID     *string
	Mode          ExecutionMode
	Capability    capability.CanonicalCapability
	Connection    ResolvedConnection
	Credential    vault.DecryptedCredential
	ActiveSecrets []string
	Arguments     map[string]any
	ActorType     string
	ActorID       string
	PrincipalID   *string
}

// AdapterResult is the normalized, secret-free response returned by a protocol adapter.
type AdapterResult struct {
	Output             any            `json:"output"`
	UpstreamStatusCode *int           `json:"upstream_status_code,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// AdapterError represents a structured failure returned by an upstream protocol adapter.
type AdapterError struct {
	Code               string
	Message            string
	UpstreamStatusCode *int
	TimedOut           bool
	Err                error
}

func (e *AdapterError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "upstream adapter error"
}

func (e *AdapterError) Unwrap() error {
	return e.Err
}

// Adapter executes a normalized capability against a concrete upstream protocol (REST or MCP).
type Adapter interface {
	Execute(ctx context.Context, inv Invocation) (AdapterResult, error)
}

// ConnectorTunnel abstracts future outbound-initiated customer network tunnels (PRD §8.5)
// so public HTTPS and connector-backed routes share the same execution pipeline.
type ConnectorTunnel interface {
	Execute(ctx context.Context, inv Invocation) (AdapterResult, error)
}

// Router dispatches invocations by connection network_mode and capability source_protocol.
type Router struct {
	mu              sync.RWMutex
	adapters        map[string]Adapter
	connectorTunnel ConnectorTunnel
}

func NewRouter() *Router {
	return &Router{
		adapters: make(map[string]Adapter),
	}
}

// RegisterProtocolAdapter registers a protocol handler (e.g., "rest" or "mcp").
func (r *Router) RegisterProtocolAdapter(protocol string, adapter Adapter) {
	if adapter == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(protocol))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.adapters[key] = adapter
}

// SetConnectorTunnel attaches a private-network tunnel implementation for network_mode="connector".
func (r *Router) SetConnectorTunnel(tunnel ConnectorTunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.connectorTunnel = tunnel
}

// Route selects the transport path and protocol adapter for an invocation.
func (r *Router) Route(ctx context.Context, inv Invocation) (AdapterResult, error) {
	netMode := strings.ToLower(strings.TrimSpace(inv.Connection.NetworkMode))
	if netMode == "" {
		netMode = NetworkModePublic
	}

	r.mu.RLock()
	tunnel := r.connectorTunnel
	proto := strings.ToLower(strings.TrimSpace(string(inv.Capability.SourceProtocol)))
	if proto == "" {
		proto = strings.ToLower(strings.TrimSpace(inv.Connection.Protocol))
	}
	adapter := r.adapters[proto]
	r.mu.RUnlock()

	switch netMode {
	case NetworkModeConnector:
		if tunnel == nil {
			return AdapterResult{}, fmt.Errorf("%w: connection %s requires a private connector", ErrConnectorUnavailable, inv.Connection.ID)
		}
		return tunnel.Execute(ctx, inv)

	case NetworkModePublic:
		if adapter == nil {
			return AdapterResult{}, fmt.Errorf("%w: %q", ErrUnsupportedProtocol, proto)
		}
		return adapter.Execute(ctx, inv)

	default:
		return AdapterResult{}, fmt.Errorf("%w: %q", ErrUnsupportedNetworkMode, netMode)
	}
}
