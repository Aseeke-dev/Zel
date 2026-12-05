package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"zel/internal/controlplane"
	"zel/internal/gateway"
	"zel/internal/middleware"
	"zel/internal/policy"
	"zel/internal/redact"

	"github.com/jackc/pgx/v5/pgxpool"
)

const maxMCPRequestBytes = 1 << 20

// Executor abstracts gateway.Engine for MCP tools/call dispatch.
type Executor interface {
	Execute(ctx context.Context, req gateway.ExecuteRequest) (gateway.ExecuteResponse, error)
}

// Handler serves Zel's agent-facing Streamable HTTP MCP endpoints.
type Handler struct {
	catalog  ToolCatalogProvider
	executor Executor
	sessions *sessionStore
}

func NewHandler(pool *pgxpool.Pool, executor Executor) *Handler {
	return &Handler{
		catalog:  NewPGToolCatalog(pool),
		executor: executor,
		sessions: newSessionStore(DefaultSessionTTL),
	}
}

func NewHandlerWithCatalog(catalog ToolCatalogProvider, executor Executor) *Handler {
	return &Handler{
		catalog:  catalog,
		executor: executor,
		sessions: newSessionStore(DefaultSessionTTL),
	}
}

// RegisterRoutes mounts workspace-wide and application-scoped MCP endpoints.
// Each handler also verifies tenant context, so omitting middleware still fails closed.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect ...func(http.Handler) http.Handler) {
	wrap := func(handler http.Handler) http.Handler {
		if len(protect) > 0 && protect[0] != nil {
			return protect[0](handler)
		}
		return handler
	}
	mux.Handle("POST /v1/mcp", wrap(http.HandlerFunc(h.HandleWorkspaceMCP)))
	mux.Handle("DELETE /v1/mcp", wrap(http.HandlerFunc(h.HandleDeleteSession)))
	mux.Handle("POST /v1/apps/{slug}/mcp", wrap(http.HandlerFunc(h.HandleAppMCP)))
	mux.Handle("DELETE /v1/apps/{slug}/mcp", wrap(http.HandlerFunc(h.HandleDeleteSession)))
}

// InvalidateActorSessions evicts active MCP sessions when an actor is revoked.
func (h *Handler) InvalidateActorSessions(workspaceID, actorID string) {
	if h != nil && h.sessions != nil {
		h.sessions.InvalidateActorSessions(workspaceID, actorID)
	}
}

func (h *Handler) InvalidateWorkspaceSessions(workspaceID string) {
	if h != nil && h.sessions != nil {
		h.sessions.InvalidateWorkspaceSessions(workspaceID)
	}
}

func (h *Handler) HandleWorkspaceMCP(w http.ResponseWriter, r *http.Request) {
	h.serveMCP(w, r, "")
}

func (h *Handler) HandleAppMCP(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeRPCError(w, http.StatusBadRequest, json.RawMessage("null"), CodeInvalidParams, "application slug is required")
		return
	}
	h.serveMCP(w, r, slug)
}

func (h *Handler) HandleDeleteSession(w http.ResponseWriter, r *http.Request) {
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeRPCError(w, http.StatusUnauthorized, json.RawMessage("null"), CodeUnauthenticated, "authentication required")
		return
	}

	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if sessionID != "" && h.sessions != nil {
		_, actorID := requestActorIdentity(r.Context(), tenant)
		if sess, exists := h.sessions.get(sessionID); exists &&
			sess.WorkspaceID == tenant.Workspace.ID &&
			sess.ActorID == actorID &&
			sess.AppSlug == strings.TrimSpace(r.PathValue("slug")) {
			h.sessions.delete(sessionID)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) serveMCP(w http.ResponseWriter, r *http.Request, appSlug string) {
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeRPCError(w, http.StatusUnauthorized, json.RawMessage("null"), CodeUnauthenticated, "authentication required")
		return
	}
	if h.sessions == nil {
		writeRPCError(w, http.StatusInternalServerError, json.RawMessage("null"), CodeInternalError, "MCP session service is unavailable")
		return
	}

	actorType, actorID := requestActorIdentity(r.Context(), tenant)
	grantedScopes := append([]string(nil), tenant.GrantedScopes...)
	var agent *middleware.AgentContext
	if ac, isAgent := middleware.AgentFromContext(r.Context()); isAgent {
		agent = &ac
		actorType = "agent"
		actorID = ac.AgentID
		grantedScopes = append([]string(nil), ac.EffectiveScopes...)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxMCPRequestBytes+1))
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, json.RawMessage("null"), CodeParseError, "failed to read MCP request")
		return
	}
	if len(bodyBytes) > maxMCPRequestBytes {
		writeRPCError(w, http.StatusRequestEntityTooLarge, json.RawMessage("null"), CodeInvalidRequest, "MCP request exceeds the 1 MiB limit")
		return
	}

	var req RPCRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, json.RawMessage("null"), CodeParseError, "invalid JSON-RPC request")
		return
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "jsonrpc must be 2.0 and method is required")
		return
	}
	if req.IsNotification() && req.Method != "notifications/initialized" && req.Method != "notifications/cancelled" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if methodHeader := strings.TrimSpace(r.Header.Get("Mcp-Method")); methodHeader != "" && methodHeader != req.Method {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "Mcp-Method header does not match the JSON-RPC method")
		return
	}

	incomingSessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if req.Method == "initialize" && incomingSessionID != "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "initialize must not include an MCP session ID")
		return
	}
	protocolVersion := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	if protocolVersion != "" {
		if _, supported := supportedProtocolVersions[protocolVersion]; !supported {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "unsupported MCP protocol version")
			return
		}
	}
	var session mcpSession
	if incomingSessionID != "" && req.Method != "initialize" {
		var exists bool
		session, exists = h.sessions.get(incomingSessionID)
		if !exists ||
			session.WorkspaceID != tenant.Workspace.ID ||
			session.ActorID != actorID ||
			session.AppSlug != appSlug {
			writeRPCError(w, http.StatusNotFound, req.ID, CodeInvalidRequest, "invalid or expired MCP session")
			return
		}
		if protocolVersion != "" && protocolVersion != session.ProtocolVersion {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "MCP protocol version does not match the session")
			return
		}
		w.Header().Set("Mcp-Session-Id", session.ID)
		w.Header().Set("MCP-Protocol-Version", session.ProtocolVersion)
		if (req.Method == "tools/list" || req.Method == "tools/call") && !session.Initialized {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "MCP session has not completed initialization")
			return
		}
	}

	switch req.Method {
	case "initialize":
		h.handleInitialize(w, req, tenant.Workspace.ID, actorID, appSlug)
	case "notifications/initialized":
		if incomingSessionID != "" {
			session.Initialized = true
			h.sessions.put(session)
		}
		w.WriteHeader(http.StatusAccepted)
	case "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeRPCResult(w, req.ID, map[string]any{})
	case "server/discover":
		writeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": LatestProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{"name": "zel-mcp-gateway", "version": "1.0.0"},
		})
	case "tools/list":
		var allowedApplicationIDs []string
		if agent != nil {
			allowedApplicationIDs = agent.AllowedApplicationIDs
		}
		h.handleToolsList(w, r.Context(), req, tenant.Workspace.ID, appSlug, grantedScopes, allowedApplicationIDs)
	case "tools/call":
		h.handleToolsCall(w, r, req, tenant.Workspace.ID, appSlug, actorType, actorID, tenant.APIKeyID, string(tenant.Role), grantedScopes, agent)
	default:
		if req.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPCError(w, http.StatusOK, req.ID, CodeMethodNotFound, "unsupported MCP method")
	}
}

func (h *Handler) handleInitialize(w http.ResponseWriter, req RPCRequest, workspaceID, actorID, appSlug string) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidParams, "invalid initialize parameters")
			return
		}
	}

	negotiated := DefaultProtocolVersion
	if _, ok := supportedProtocolVersions[strings.TrimSpace(params.ProtocolVersion)]; ok {
		negotiated = strings.TrimSpace(params.ProtocolVersion)
	}
	sessionID, err := newMCPSessionID()
	if err != nil {
		writeRPCError(w, http.StatusInternalServerError, req.ID, CodeInternalError, "failed to initialize MCP session")
		return
	}
	h.sessions.put(mcpSession{
		ID:              sessionID,
		WorkspaceID:     workspaceID,
		ActorID:         actorID,
		AppSlug:         appSlug,
		ProtocolVersion: negotiated,
	})

	w.Header().Set("Mcp-Session-Id", sessionID)
	w.Header().Set("MCP-Protocol-Version", negotiated)
	writeRPCResult(w, req.ID, map[string]any{
		"protocolVersion": negotiated,
		"capabilities": map[string]any{
			"tools": map[string]any{"listChanged": false},
		},
		"serverInfo": map[string]any{"name": "zel-mcp-gateway", "version": "1.0.0"},
	})
}

func (h *Handler) handleToolsList(
	w http.ResponseWriter,
	ctx context.Context,
	req RPCRequest,
	workspaceID, appSlug string,
	grantedScopes []string,
	allowedApplicationIDs []string,
) {
	tools, err := DiscoverToolsForAgent(ctx, h.catalog, workspaceID, appSlug, grantedScopes, allowedApplicationIDs)
	if err != nil {
		if errors.Is(err, ErrAppNotFound) {
			writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, "published application not found")
			return
		}
		writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "failed to list authorized tools")
		return
	}

	w.Header().Set("Cache-Control", "private, max-age=15")
	writeRPCResult(w, req.ID, ListToolsResult{
		ResultType: "complete",
		Tools:      tools,
		TTLMs:      15000,
		CacheScope: "user",
	})
}

func (h *Handler) handleToolsCall(
	w http.ResponseWriter,
	r *http.Request,
	req RPCRequest,
	workspaceID, appSlug, actorType, actorID, apiKeyID, role string,
	grantedScopes []string,
	agent *middleware.AgentContext,
) {
	var params CallToolParams
	if len(req.Params) == 0 || json.Unmarshal(req.Params, &params) != nil || strings.TrimSpace(params.Name) == "" {
		writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, "tools/call requires a tool name")
		return
	}
	if nameHeader := strings.TrimSpace(r.Header.Get("Mcp-Name")); nameHeader != "" && nameHeader != params.Name {
		writeRPCError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "Mcp-Name header does not match the tool name")
		return
	}
	targetAppSlug, capName, err := ResolveToolTarget(appSlug, params.Name)
	if err != nil {
		writeRPCError(w, http.StatusOK, req.ID, CodeInvalidParams, "tool not found")
		return
	}
	if h.executor == nil {
		writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "tool execution is unavailable")
		return
	}

	requestID := middleware.RequestIDFromContext(r.Context())
	if requestID == "" {
		requestID = strings.TrimSpace(r.Header.Get("X-Request-ID"))
	}
	executeReq := gateway.ExecuteRequest{
		RequestID:       requestID,
		WorkspaceID:     workspaceID,
		ApplicationSlug: targetAppSlug,
		CapabilityName:  capName,
		Arguments:       params.Arguments,
		ActorType:       actorType,
		ActorID:         actorID,
		APIKeyID:        apiKeyID,
		Role:            role,
		GrantedScopes:   grantedScopes,
		Mode:            gateway.ModeLive,
	}
	if agent != nil {
		executeReq.GrantedScopes = agent.AgentScopes
		executeReq.AllowedApplicationIDs = agent.AllowedApplicationIDs
		executeReq.DelegatedScopes = agent.DelegatedScopes
		executeReq.PrincipalID = agent.PrincipalID
	}
	execResp, execErr := h.executor.Execute(r.Context(), executeReq)
	if execResp.ExecutionID != "" {
		w.Header().Set("X-Zel-Execution-Id", execResp.ExecutionID)
	}
	if execErr != nil {
		var confirmationErr *gateway.ConfirmationRequiredError
		if errors.As(execErr, &confirmationErr) {
			if confirmationErr.ExecutionID != "" {
				w.Header().Set("X-Zel-Execution-Id", confirmationErr.ExecutionID)
			}
			payload := map[string]any{
				"status":             "pending_confirmation",
				"execution_id":       confirmationErr.ExecutionID,
				"capability_name":    confirmationErr.CapabilityName,
				"risk_level":         confirmationErr.RiskLevel,
				"confirmation_token": confirmationErr.ConfirmationToken,
				"expires_at":         confirmationErr.ExpiresAt,
				"message":            confirmationErr.Message,
			}
			safePayload, err := sanitizeJSONValue(payload)
			if err != nil {
				writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "failed to encode confirmation response")
				return
			}
			encoded, err := json.Marshal(safePayload)
			if err != nil {
				writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "failed to encode confirmation response")
				return
			}
			writeRPCResult(w, req.ID, CallToolResult{
				ResultType: "complete",
				Content: []ContentBlock{
					{Type: "text", Text: string(encoded)},
				},
				StructuredContent: safePayload,
			})
			return
		}

		code, message := mapGatewayErrorToMCPRPC(execErr)
		writeRPCError(w, http.StatusOK, req.ID, code, message)
		return
	}

	safeOutput, err := sanitizeJSONValue(execResp.Output)
	if err != nil {
		writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "failed to encode tool result")
		return
	}
	encoded, err := json.Marshal(safeOutput)
	if err != nil {
		writeRPCError(w, http.StatusOK, req.ID, CodeInternalError, "failed to encode tool result")
		return
	}
	writeRPCResult(w, req.ID, CallToolResult{
		ResultType:        "complete",
		Content:           []ContentBlock{{Type: "text", Text: string(encoded)}},
		StructuredContent: safeOutput,
	})
}

func tenantActor(tenant controlplane.TenantContext) (string, string) {
	if tenant.DeveloperID != "" {
		return "developer", tenant.DeveloperID
	}
	return "workspace", tenant.Workspace.ID
}

func requestActorIdentity(ctx context.Context, tenant controlplane.TenantContext) (string, string) {
	if agent, ok := middleware.AgentFromContext(ctx); ok {
		return "agent", agent.AgentID
	}
	return tenantActor(tenant)
}

func sanitizeJSONValue(value any) (any, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var safe any
	if err := json.Unmarshal(redact.JSON(raw), &safe); err != nil {
		return nil, err
	}
	return safe, nil
}

func mapGatewayErrorToMCPRPC(err error) (int, string) {
	var inputErr *gateway.InputValidationError
	switch {
	case errors.As(err, &inputErr),
		errors.Is(err, gateway.ErrInvalidInput),
		errors.Is(err, gateway.ErrCapabilityNotFound),
		errors.Is(err, gateway.ErrApplicationNotFound):
		return CodeInvalidParams, "invalid tool arguments"
	case errors.Is(err, ErrToolNotFound), errors.Is(err, ErrAppNotFound), errors.Is(err, gateway.ErrNotFound):
		return CodeInvalidParams, "tool not found"
	case errors.Is(err, gateway.ErrInsufficientScope),
		errors.Is(err, gateway.ErrForbidden),
		errors.Is(err, gateway.ErrNotPublished),
		errors.Is(err, gateway.ErrCapabilityDisabled),
		errors.Is(err, gateway.ErrCredentialRevoked),
		errors.Is(err, policy.ErrExplicitPolicyDeny),
		errors.Is(err, policy.ErrNoMatchingAllowPolicy),
		errors.Is(err, policy.ErrApplicationNotAllowedForAgent),
		errors.Is(err, policy.ErrInsufficientScope):
		return CodeForbidden, "tool execution is not permitted"
	case errors.Is(err, middleware.ErrAgentTokenInvalid),
		errors.Is(err, middleware.ErrAgentTokenRevoked),
		errors.Is(err, middleware.ErrAgentTokenExpired),
		errors.Is(err, middleware.ErrAgentSuspended),
		errors.Is(err, policy.ErrActorRevoked):
		return CodeUnauthenticated, "credential is missing or invalid"
	case errors.Is(err, gateway.ErrUpstreamTimeout):
		return CodeUpstreamTimeout, "upstream execution timed out"
	case errors.Is(err, gateway.ErrUpstreamFailed):
		return CodeUpstreamFailure, "upstream execution failed"
	default:
		return CodeUpstreamFailure, "tool execution failed"
	}
}

func newMCPSessionID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return "mcpsess_" + hex.EncodeToString(bytes), nil
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(RPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(RPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: redact.String(message),
		},
	})
}
