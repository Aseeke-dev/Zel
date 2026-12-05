package mcpserver

import (
	"bytes"
	"encoding/json"
	"sync"
	"time"
)

const (
	DefaultProtocolVersion = "2025-03-26"
	LatestProtocolVersion  = "2026-07-28"
	DefaultSessionTTL      = 30 * time.Minute
)

var supportedProtocolVersions = map[string]struct{}{
	"2024-11-05": {},
	"2025-03-26": {},
	"2025-06-18": {},
	"2025-11-25": {},
	"2026-07-28": {},
}

// Standard JSON-RPC 2.0 and MCP server error codes.
const (
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeMethodNotFound  = -32601
	CodeInvalidParams   = -32602
	CodeInternalError   = -32603
	CodeUnauthenticated = -32001
	CodeForbidden       = -32003
	CodeUpstreamTimeout = -32004
	CodeUpstreamFailure = -32005
)

type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (r RPCRequest) IsNotification() bool {
	id := bytes.TrimSpace(r.ID)
	return len(id) == 0 || bytes.Equal(id, []byte("null"))
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Tool describes an authorized Zel capability exposed over MCP `tools/list`.
// It intentionally excludes vault references, credentials, and internal upstream URLs (FR-009).
type Tool struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	InputSchema map[string]any   `json:"inputSchema"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

type ListToolsResult struct {
	ResultType string `json:"resultType,omitempty"`
	Tools      []Tool `json:"tools"`
	TTLMs      int64  `json:"ttlMs,omitempty"`
	CacheScope string `json:"cacheScope,omitempty"`
}

type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

type CallToolParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type CallToolResult struct {
	ResultType        string         `json:"resultType,omitempty"`
	Content           []ContentBlock `json:"content"`
	StructuredContent any            `json:"structuredContent,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
}

type mcpSession struct {
	ID              string
	WorkspaceID     string
	ActorID         string
	AppSlug         string
	ProtocolVersion string
	Initialized     bool
	ExpiresAt       time.Time
}

type sessionStore struct {
	mu       sync.RWMutex
	ttl      time.Duration
	sessions map[string]mcpSession
}

func newSessionStore(ttl time.Duration) *sessionStore {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &sessionStore{
		ttl:      ttl,
		sessions: make(map[string]mcpSession),
	}
}

func (s *sessionStore) put(sess mcpSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, existing := range s.sessions {
		if !now.Before(existing.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
	sess.ExpiresAt = now.Add(s.ttl)
	s.sessions[sess.ID] = sess
}

func (s *sessionStore) get(id string) (mcpSession, bool) {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return mcpSession{}, false
	}
	if !time.Now().UTC().Before(sess.ExpiresAt) {
		s.delete(id)
		return mcpSession{}, false
	}
	return sess, true
}

func (s *sessionStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

// InvalidateActorSessions revokes all active MCP sessions belonging to an actor (FR-018).
func (s *sessionStore) InvalidateActorSessions(workspaceID, actorID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.sessions {
		if sess.WorkspaceID == workspaceID && sess.ActorID == actorID {
			delete(s.sessions, id)
		}
	}
}

// InvalidateWorkspaceSessions revokes active sessions in a workspace.
func (s *sessionStore) InvalidateWorkspaceSessions(workspaceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.sessions {
		if sess.WorkspaceID == workspaceID {
			delete(s.sessions, id)
		}
	}
}
