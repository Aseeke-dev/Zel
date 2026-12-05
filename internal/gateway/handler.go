package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zel/internal/controlplane"
	"zel/internal/middleware"
)

const MaxExecuteBodyBytes int64 = 1 << 20 // 1 MiB inbound payload limit

// Handler exposes HTTP endpoints for the Data Plane Execution Gateway.
type Handler struct {
	engine *Engine
}

func NewHandler(engine *Engine) *Handler {
	return &Handler{engine: engine}
}

// RegisterRoutes mounts the Data Plane execution and telemetry endpoints on mux.
// Caller must wrap mux with RequestID and TenantAuth middleware.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect ...func(http.Handler) http.Handler) {
	wrap := func(handler http.Handler) http.Handler {
		if len(protect) > 0 && protect[0] != nil {
			return protect[0](handler)
		}
		return handler
	}
	mux.Handle("POST /v1/execute", wrap(http.HandlerFunc(h.HandleExecute)))
	mux.Handle("POST /v1/executions/{exec_id}/confirm", wrap(http.HandlerFunc(h.HandleConfirmExecution)))
	mux.Handle("POST /v1/applications/{id}/capabilities/{cap_id}/test", wrap(http.HandlerFunc(h.HandleTestCapability)))
	mux.Handle("GET /v1/executions", wrap(http.HandlerFunc(h.HandleListExecutions)))
	mux.Handle("GET /v1/executions/{exec_id}", wrap(http.HandlerFunc(h.HandleGetExecution)))
}

type executeHTTPRequest struct {
	CapabilityID    string         `json:"capability_id"`
	Application     string         `json:"application"`
	ApplicationSlug string         `json:"application_slug"`
	Capability      string         `json:"capability"`
	CapabilityName  string         `json:"capability_name"`
	Arguments       map[string]any `json:"arguments"`
}

type apiErrorBody struct {
	Error apiErrorDetail `json:"error"`
}

type apiErrorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func (h *Handler) HandleExecute(w http.ResponseWriter, r *http.Request) {
	reqID := r.Header.Get("X-Request-ID")
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing tenant authentication context", reqID)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxExecuteBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds 1 MiB limit", reqID)
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "failed to read request body", reqID)
		return
	}

	var payload executeHTTPRequest
	if len(strings.TrimSpace(string(rawBody))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(rawBody)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&payload); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_input", fmt.Sprintf("invalid JSON request body: %v", err), reqID)
			return
		}
	}

	appSlug := strings.TrimSpace(payload.ApplicationSlug)
	if appSlug == "" {
		appSlug = strings.TrimSpace(payload.Application)
	}
	capName := strings.TrimSpace(payload.CapabilityName)
	if capName == "" {
		capName = strings.TrimSpace(payload.Capability)
	}
	capID := strings.TrimSpace(payload.CapabilityID)

	if capID == "" && (appSlug == "" || capName == "") {
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "provide capability_id or both application and capability", reqID)
		return
	}

	actorType := "developer"
	actorID := tenant.Developer.ID
	if actorID == "" {
		actorType = "workspace"
		actorID = tenant.Workspace.ID
	}
	var (
		principalID           *string
		allowedApplicationIDs []string
		delegatedScopes       []string
		grantedScopes         = tenant.GrantedScopes
	)
	if agent, isAgent := middleware.AgentFromContext(r.Context()); isAgent {
		actorType = "agent"
		actorID = agent.AgentID
		principalID = agent.PrincipalID
		allowedApplicationIDs = agent.AllowedApplicationIDs
		grantedScopes = agent.AgentScopes
		delegatedScopes = agent.DelegatedScopes
	}

	resp, execErr := h.engine.Execute(r.Context(), ExecuteRequest{
		WorkspaceID:           tenant.Workspace.ID,
		CapabilityID:          capID,
		ApplicationSlug:       appSlug,
		CapabilityName:        capName,
		Mode:                  ModeLive,
		Arguments:             payload.Arguments,
		RequestID:             reqID,
		ActorType:             actorType,
		ActorID:               actorID,
		APIKeyID:              tenant.APIKeyID,
		Role:                  string(tenant.Role),
		GrantedScopes:         grantedScopes,
		AllowedApplicationIDs: allowedApplicationIDs,
		DelegatedScopes:       delegatedScopes,
		PrincipalID:           principalID,
	})

	if resp.ExecutionID != "" {
		w.Header().Set("X-Zel-Execution-Id", resp.ExecutionID)
	}

	if execErr != nil {
		h.writeExecutionError(w, reqID, resp, execErr)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) HandleConfirmExecution(w http.ResponseWriter, r *http.Request) {
	reqID := r.Header.Get("X-Request-ID")
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing tenant authentication context", reqID)
		return
	}
	execID := strings.TrimSpace(r.PathValue("exec_id"))
	token := strings.TrimSpace(r.Header.Get("X-Confirmation-Token"))
	if token == "" {
		var body struct {
			ConfirmationToken string `json:"confirmation_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && token == "" {
			writeJSONError(w, http.StatusBadRequest, "invalid_input", "confirmation_token is required", reqID)
			return
		}
		token = strings.TrimSpace(body.ConfirmationToken)
	}
	if execID == "" || token == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "exec_id and confirmation_token are required", reqID)
		return
	}
	actorID := tenant.Developer.ID
	actorType := "developer"
	var principalID *string
	var allowedApplicationIDs, grantedScopes, delegatedScopes []string
	if actorID == "" {
		actorID = tenant.Workspace.ID
		actorType = "workspace"
	}
	if agent, isAgent := middleware.AgentFromContext(r.Context()); isAgent {
		actorID = agent.AgentID
		actorType = "agent"
		principalID = agent.PrincipalID
		allowedApplicationIDs = agent.AllowedApplicationIDs
		grantedScopes = agent.AgentScopes
		delegatedScopes = agent.DelegatedScopes
	}
	resp, err := h.engine.ConfirmExecution(r.Context(), ConfirmRequest{
		WorkspaceID:           tenant.Workspace.ID,
		ExecutionID:           execID,
		ConfirmationToken:     token,
		ActorType:             actorType,
		ActorID:               actorID,
		APIKeyID:              tenant.APIKeyID,
		Role:                  string(tenant.Role),
		PrincipalID:           principalID,
		AllowedApplicationIDs: allowedApplicationIDs,
		GrantedScopes:         grantedScopes,
		DelegatedScopes:       delegatedScopes,
	})
	if err != nil {
		h.writeExecutionError(w, reqID, resp, err)
		return
	}
	w.Header().Set("X-Zel-Execution-Id", resp.ExecutionID)
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) HandleTestCapability(w http.ResponseWriter, r *http.Request) {
	reqID := r.Header.Get("X-Request-ID")
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing tenant authentication context", reqID)
		return
	}
	if _, isAgent := middleware.AgentFromContext(r.Context()); isAgent {
		writeJSONError(w, http.StatusForbidden, "forbidden", "agent clients cannot run pre-publish test executions", reqID)
		return
	}
	appID := strings.TrimSpace(r.PathValue("id"))
	capID := strings.TrimSpace(r.PathValue("cap_id"))
	if appID == "" || capID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "application id and capability id are required", reqID)
		return
	}
	var payload executeHTTPRequest
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "invalid JSON request body", reqID)
		return
	}
	actorID := tenant.Developer.ID
	if actorID == "" {
		actorID = tenant.Workspace.ID
	}
	resp, err := h.engine.Execute(r.Context(), ExecuteRequest{
		WorkspaceID:   tenant.Workspace.ID,
		ApplicationID: appID,
		CapabilityID:  capID,
		Arguments:     payload.Arguments,
		RequestID:     reqID,
		Mode:          ModeTest,
		ActorType:     "developer",
		ActorID:       actorID,
		APIKeyID:      tenant.APIKeyID,
		Role:          string(tenant.Role),
		GrantedScopes: tenant.GrantedScopes,
	})
	if err != nil {
		h.writeExecutionError(w, reqID, resp, err)
		return
	}
	if resp.ExecutionID != "" {
		w.Header().Set("X-Zel-Execution-Id", resp.ExecutionID)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) HandleListExecutions(w http.ResponseWriter, r *http.Request) {
	reqID := r.Header.Get("X-Request-ID")
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing tenant authentication context", reqID)
		return
	}

	q := r.URL.Query()
	filter := ListExecutionsFilter{
		ApplicationID: strings.TrimSpace(q.Get("application_id")),
		CapabilityID:  strings.TrimSpace(q.Get("capability_id")),
		Status:        ExecutionStatus(strings.TrimSpace(q.Get("status"))),
		Mode:          ExecutionMode(strings.TrimSpace(q.Get("mode"))),
	}

	if limitStr := strings.TrimSpace(q.Get("limit")); limitStr != "" {
		limit, err := strconv.Atoi(limitStr)
		if err != nil || limit <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_input", "limit must be a positive integer", reqID)
			return
		}
		filter.Limit = limit
	}
	if agent, isAgent := middleware.AgentFromContext(r.Context()); isAgent {
		filter.ActorType = "agent"
		filter.ActorID = agent.AgentID
	}
	if offsetStr := strings.TrimSpace(q.Get("offset")); offsetStr != "" {
		offset, err := strconv.Atoi(offsetStr)
		if err != nil || offset < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_input", "offset must be a non-negative integer", reqID)
			return
		}
		filter.Offset = offset
	}

	records, err := h.engine.ListExecutions(r.Context(), tenant.Workspace.ID, filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "failed to list executions", reqID)
		return
	}
	if records == nil {
		records = []ExecutionRecord{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"executions": records,
		"count":      len(records),
	})
}

func (h *Handler) HandleGetExecution(w http.ResponseWriter, r *http.Request) {
	reqID := r.Header.Get("X-Request-ID")
	tenant, ok := controlplane.TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing tenant authentication context", reqID)
		return
	}

	execID := strings.TrimSpace(r.PathValue("exec_id"))
	if execID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "exec_id is required", reqID)
		return
	}

	rec, err := h.engine.GetExecution(r.Context(), tenant.Workspace.ID, execID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "not_found", "execution not found", reqID)
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "failed to load execution", reqID)
		return
	}
	if agent, isAgent := middleware.AgentFromContext(r.Context()); isAgent &&
		(rec.ActorType != "agent" || rec.ActorID != agent.AgentID) {
		writeJSONError(w, http.StatusNotFound, "not_found", "execution not found", reqID)
		return
	}

	writeJSON(w, http.StatusOK, rec)
}

func (h *Handler) writeExecutionError(w http.ResponseWriter, reqID string, resp ExecuteResponse, err error) {
	var confirmationErr *ConfirmationRequiredError
	if errors.As(err, &confirmationErr) {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":             "pending_confirmation",
			"execution_id":       confirmationErr.ExecutionID,
			"confirmation_token": confirmationErr.ConfirmationToken,
			"expires_at":         confirmationErr.ExpiresAt,
			"message":            confirmationErr.Message,
		})
		return
	}
	if errors.Is(err, ErrInvalidConfirmation) {
		writeJSONError(w, http.StatusConflict, "invalid_confirmation", "invalid, expired, or already-used confirmation token", reqID)
		return
	}
	if errors.Is(err, ErrInsufficientScope) || errors.Is(err, ErrForbidden) {
		writeJSONError(w, http.StatusForbidden, "forbidden", err.Error(), reqID)
		return
	}
	var inputValErr *InputValidationError
	if errors.As(err, &inputValErr) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{
				"code":       "invalid_input",
				"message":    inputValErr.Error(),
				"request_id": reqID,
				"details":    inputValErr.Issues,
			},
		})
		return
	}
	var rlErr *RateLimitError
	if errors.As(err, &rlErr) {
		secs := int(math.Ceil(rlErr.RetryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"execution_id": resp.ExecutionID,
			"error": apiErrorDetail{
				Code:      "rate_limit_exceeded",
				Message:   rlErr.Error(),
				RequestID: reqID,
			},
		})
		return
	}

	switch {
	case errors.Is(err, ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "not_found", "capability not found", reqID)
	case errors.Is(err, ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "invalid_input", err.Error(), reqID)
	case errors.Is(err, ErrNotPublished):
		writeJSONError(w, http.StatusForbidden, "application_not_published", "application must be published before executing capabilities", reqID)
	case errors.Is(err, ErrCapabilityDisabled):
		writeJSONError(w, http.StatusForbidden, "capability_disabled", "capability is disabled", reqID)
	case errors.Is(err, ErrConnectionMissing):
		writeJSONError(w, http.StatusUnprocessableEntity, "connection_missing", "upstream connection is not configured", reqID)
	case errors.Is(err, ErrCredentialRevoked):
		writeJSONError(w, http.StatusForbidden, "credential_revoked", "upstream credential has been revoked", reqID)
	case errors.Is(err, ErrConnectorUnavailable):
		writeJSONError(w, http.StatusServiceUnavailable, "connector_unavailable", err.Error(), reqID)
	case errors.Is(err, ErrUpstreamTimeout):
		writeJSON(w, http.StatusGatewayTimeout, map[string]any{
			"execution_id": resp.ExecutionID,
			"latency_ms":   resp.LatencyMs,
			"error": apiErrorDetail{
				Code:      "upstream_timeout",
				Message:   err.Error(),
				RequestID: reqID,
			},
		})
	case errors.Is(err, ErrUpstreamFailed), errors.Is(err, ErrUnsupportedProtocol), errors.Is(err, ErrUnsupportedNetworkMode):
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"execution_id":         resp.ExecutionID,
			"upstream_status_code": resp.UpstreamStatusCode,
			"latency_ms":           resp.LatencyMs,
			"error": apiErrorDetail{
				Code:      "upstream_error",
				Message:   err.Error(),
				RequestID: reqID,
			},
		})
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "execution failed unexpectedly", reqID)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, message, reqID string) {
	writeJSON(w, status, apiErrorBody{
		Error: apiErrorDetail{
			Code:      code,
			Message:   message,
			RequestID: reqID,
		},
	})
}

// FormatDurationMs formats milliseconds cleanly for diagnostics.
func FormatDurationMs(d time.Duration) int64 {
	return d.Milliseconds()
}
