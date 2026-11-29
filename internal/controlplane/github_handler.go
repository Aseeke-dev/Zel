package controlplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"zel/internal/github"
)

const maxWebhookBodyBytes = 1 << 20 // 1 MiB

func (h *Handler) registerGitHubRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	// Protected workspace-scoped GitHub endpoints (require Bearer API key + rate limiter)
	mux.Handle("GET /v1/github/authorize", protect(http.HandlerFunc(h.handleGitHubAuthorize)))
	mux.Handle("GET /v1/github/connection", protect(http.HandlerFunc(h.handleGitHubConnectionStatus)))
	mux.Handle("GET /v1/github/repositories", protect(http.HandlerFunc(h.handleListGitHubRepositories)))
	mux.Handle("GET /v1/github/repositories/{owner}/{repo}/branches", protect(http.HandlerFunc(h.handleListGitHubBranches)))

	// Protected per-application repository & auto-deploy configuration endpoints
	mux.Handle("POST /v1/applications/{id}/repository", protect(http.HandlerFunc(h.handleConnectApplicationRepository)))
	mux.Handle("GET /v1/applications/{id}/repository", protect(http.HandlerFunc(h.handleGetApplicationRepository)))
	mux.Handle("PATCH /v1/applications/{id}/repository", protect(http.HandlerFunc(h.handleUpdateApplicationRepository)))
	mux.Handle("DELETE /v1/applications/{id}/repository", protect(http.HandlerFunc(h.handleDisconnectApplicationRepository)))

	// Public endpoints (authenticated via signed OAuth state or X-Hub-Signature-256 HMAC)
	mux.HandleFunc("GET /v1/github/callback", h.handleGitHubCallback)
	mux.HandleFunc("POST /v1/webhooks/github", h.handleGitHubWebhook)
}

func extractTenantIDs(r *http.Request) (workspaceID, developerID string, ok bool) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		return "", "", false
	}
	return tc.Workspace.ID, tc.Developer.ID, true
}

func writeGitHubJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeGitHubError(w http.ResponseWriter, r *http.Request, err error) {
	reqID := w.Header().Get("X-Request-ID")
	if reqID == "" {
		reqID = r.Header.Get("X-Request-ID")
	}

	status := http.StatusInternalServerError
	code := "internal_error"
	msg := "an internal server error occurred"

	switch {
	case errors.Is(err, github.ErrInvalidInput), errors.Is(err, github.ErrInvalidOAuthState):
		status = http.StatusBadRequest
		code = "invalid_input"
		msg = err.Error()
	case errors.Is(err, github.ErrGitHubNotConnected):
		status = http.StatusBadRequest
		code = "github_not_connected"
		msg = err.Error()
	case errors.Is(err, github.ErrUnauthorized):
		status = http.StatusUnauthorized
		code = "unauthorized"
		msg = err.Error()
	case errors.Is(err, github.ErrForbidden):
		status = http.StatusForbidden
		code = "forbidden"
		msg = err.Error()
	case errors.Is(err, github.ErrNotFound):
		status = http.StatusNotFound
		code = "not_found"
		msg = err.Error()
	case errors.Is(err, github.ErrRepositoryAlreadyLinked):
		status = http.StatusConflict
		code = "conflict"
		msg = err.Error()
	case errors.Is(err, github.ErrGitHubAPI):
		status = http.StatusBadGateway
		code = "github_api_error"
		msg = err.Error()
	}

	writeGitHubJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":       code,
			"message":    msg,
			"request_id": reqID,
		},
	})
}

func decodeStrictGitHubJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes))
	if err != nil {
		return fmt.Errorf("%w: read request body: %v", github.ErrInvalidInput, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("%w: request body cannot be empty", github.ErrInvalidInput)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: invalid json: %v", github.ErrInvalidInput, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing data after json object", github.ErrInvalidInput)
	}
	return nil
}

// GET /v1/github/authorize
func (h *Handler) handleGitHubAuthorize(w http.ResponseWriter, r *http.Request) {
	wsID, devID, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	res, err := h.github.BuildAuthorizeURL(wsID, devID)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}
	writeGitHubJSON(w, http.StatusOK, res)
}

// GET /v1/github/callback?code=...&state=...
func (h *Handler) handleGitHubCallback(w http.ResponseWriter, r *http.Request) {
	if oauthErr := strings.TrimSpace(r.URL.Query().Get("error")); oauthErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		writeGitHubError(w, r, fmt.Errorf("%w: github authorization denied (%s: %s)", github.ErrInvalidInput, oauthErr, desc))
		return
	}

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	conn, err := h.github.CompleteOAuthCallback(r.Context(), code, state)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, map[string]any{
		"connected":  true,
		"connection": conn,
	})
}

// GET /v1/github/connection
func (h *Handler) handleGitHubConnectionStatus(w http.ResponseWriter, r *http.Request) {
	wsID, _, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	conn, err := h.github.GetConnectionStatus(r.Context(), wsID)
	if err != nil {
		if errors.Is(err, github.ErrGitHubNotConnected) {
			writeGitHubJSON(w, http.StatusOK, map[string]any{
				"connected": false,
			})
			return
		}
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, map[string]any{
		"connected":  true,
		"connection": conn,
	})
}

// GET /v1/github/repositories
func (h *Handler) handleListGitHubRepositories(w http.ResponseWriter, r *http.Request) {
	wsID, _, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	repos, err := h.github.ListRepositories(r.Context(), wsID)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, map[string]any{
		"repositories": repos,
		"count":        len(repos),
	})
}

// GET /v1/github/repositories/{owner}/{repo}/branches
func (h *Handler) handleListGitHubBranches(w http.ResponseWriter, r *http.Request) {
	wsID, _, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	owner := r.PathValue("owner")
	repo := r.PathValue("repo")

	branches, err := h.github.ListBranches(r.Context(), wsID, owner, repo)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, map[string]any{
		"branches": branches,
		"count":    len(branches),
	})
}

// POST /v1/applications/{id}/repository
func (h *Handler) handleConnectApplicationRepository(w http.ResponseWriter, r *http.Request) {
	wsID, devID, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	var in github.ConnectRepositoryInput
	if err := decodeStrictGitHubJSON(r, &in); err != nil {
		writeGitHubError(w, r, err)
		return
	}

	appID := r.PathValue("id")
	binding, err := h.github.ConnectRepository(r.Context(), wsID, devID, appID, in)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusCreated, binding)
}

// GET /v1/applications/{id}/repository
func (h *Handler) handleGetApplicationRepository(w http.ResponseWriter, r *http.Request) {
	wsID, devID, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	appID := r.PathValue("id")
	binding, err := h.github.GetApplicationRepository(r.Context(), wsID, devID, appID)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, binding)
}

// PATCH /v1/applications/{id}/repository
func (h *Handler) handleUpdateApplicationRepository(w http.ResponseWriter, r *http.Request) {
	wsID, devID, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	var in github.UpdateRepositoryInput
	if err := decodeStrictGitHubJSON(r, &in); err != nil {
		writeGitHubError(w, r, err)
		return
	}

	appID := r.PathValue("id")
	binding, err := h.github.UpdateApplicationRepository(r.Context(), wsID, devID, appID, in)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, binding)
}

// DELETE /v1/applications/{id}/repository
func (h *Handler) handleDisconnectApplicationRepository(w http.ResponseWriter, r *http.Request) {
	wsID, devID, ok := extractTenantIDs(r)
	if !ok {
		writeGitHubError(w, r, github.ErrUnauthorized)
		return
	}

	appID := r.PathValue("id")
	if err := h.github.DisconnectRepository(r.Context(), wsID, devID, appID); err != nil {
		writeGitHubError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// POST /v1/webhooks/github
func (h *Handler) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes))
	if err != nil {
		writeGitHubError(w, r, fmt.Errorf("%w: read webhook payload: %v", github.ErrInvalidInput, err))
		return
	}

	eventType := r.Header.Get("X-GitHub-Event")
	deliveryID := r.Header.Get("X-GitHub-Delivery")
	signature := r.Header.Get("X-Hub-Signature-256")

	res, err := h.github.HandleWebhook(r.Context(), eventType, deliveryID, signature, rawBody)
	if err != nil {
		writeGitHubError(w, r, err)
		return
	}

	writeGitHubJSON(w, http.StatusOK, res)
}
