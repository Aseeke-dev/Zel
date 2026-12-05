package controlplane

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"zel/internal/capability"
	"zel/internal/importer/mcp"
	"zel/internal/importer/openapi"
	"zel/internal/netguard"
	"zel/internal/vault"
)

const maxOpenAPIUploadBytes = 5 << 20 // 5 MiB

func (h *Handler) registerInteroperabilityRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	// Credential Vault endpoints (never return raw secrets)
	mux.Handle("POST /v1/applications/{id}/credentials", protect(http.HandlerFunc(h.handleStoreCredential)))
	mux.Handle("GET /v1/applications/{id}/credentials", protect(http.HandlerFunc(h.handleListCredentials)))
	mux.Handle("POST /v1/applications/{id}/credentials/{cred_id}/rotate", protect(http.HandlerFunc(h.handleRotateCredential)))
	mux.Handle("DELETE /v1/applications/{id}/credentials/{cred_id}", protect(http.HandlerFunc(h.handleRevokeCredential)))

	// Upstream connection configuration
	mux.Handle("PUT /v1/applications/{id}/connection", protect(http.HandlerFunc(h.handleConfigureConnection)))
	mux.Handle("GET /v1/applications/{id}/connection", protect(http.HandlerFunc(h.handleGetConnection)))

	// OpenAPI 3.x ingestion & capability catalogue
	mux.Handle("POST /v1/applications/{id}/import/openapi", protect(http.HandlerFunc(h.handleImportOpenAPI)))
	mux.Handle("GET /v1/applications/{id}/capabilities", protect(http.HandlerFunc(h.handleListCapabilities)))

	// MCP ingestion and connection health checks
	mux.Handle("POST /v1/applications/{id}/import/mcp", protect(http.HandlerFunc(h.handleImportMCP)))
	mux.Handle("POST /v1/applications/{id}/connection/check", protect(http.HandlerFunc(h.handleCheckConnection)))
}

func writeInteroperabilityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, netguard.ErrUnsafeURL):
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
	case errors.Is(err, openapi.ErrInvalidSpec):
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
	case errors.Is(err, vault.ErrInvalidCredential):
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
	case errors.Is(err, vault.ErrCredentialNotFound):
		writeError(w, r, fmt.Errorf("%w: %v", ErrNotFound, err))
	case errors.Is(err, vault.ErrCredentialRevoked):
		writeError(w, r, fmt.Errorf("%w: %v", ErrConflict, err))
	case errors.Is(err, capability.ErrInvalidCapability), errors.Is(err, capability.ErrInvalidSchema):
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
	case errors.Is(err, mcp.ErrInvalidMCPServer):
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
	case errors.Is(err, ErrUpstreamFailure):
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": map[string]any{
				"code":    "upstream_error",
				"message": err.Error(),
			},
		})
	default:
		writeError(w, r, err)
	}
}

// POST /v1/applications/{id}/credentials
func (h *Handler) handleStoreCredential(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in StoreCredentialRequest
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	summary, err := h.svc.StoreApplicationCredential(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, summary)
}

// GET /v1/applications/{id}/credentials
func (h *Handler) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	creds, err := h.svc.ListApplicationCredentials(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"credentials": creds,
		"count":       len(creds),
	})
}

// POST /v1/applications/{id}/credentials/{cred_id}/rotate
func (h *Handler) handleRotateCredential(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in struct {
		Secret vault.SecretPayload `json:"secret"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	summary, err := h.svc.RotateApplicationCredential(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), r.PathValue("cred_id"), in.Secret)
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	if h.onCredentialRevoked != nil {
		h.onCredentialRevoked(tc.Workspace.ID, r.PathValue("cred_id"))
	}
	writeJSON(w, http.StatusOK, summary)
}

// DELETE /v1/applications/{id}/credentials/{cred_id}
func (h *Handler) handleRevokeCredential(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	if err := h.svc.RevokeApplicationCredential(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), r.PathValue("cred_id")); err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	if h.onCredentialRevoked != nil {
		h.onCredentialRevoked(tc.Workspace.ID, r.PathValue("cred_id"))
	}
	w.WriteHeader(http.StatusNoContent)
}

// PUT /v1/applications/{id}/connection
func (h *Handler) handleConfigureConnection(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in ConfigureConnectionInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	view, err := h.svc.ConfigureConnection(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// GET /v1/applications/{id}/connection
func (h *Handler) handleGetConnection(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	view, err := h.svc.GetConnection(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// POST /v1/applications/{id}/import/openapi
func (h *Handler) handleImportOpenAPI(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxOpenAPIUploadBytes+1))
	if err != nil {
		writeError(w, r, fmt.Errorf("%w: read request body: %v", ErrInvalidInput, err))
		return
	}
	if len(raw) > maxOpenAPIUploadBytes {
		writeError(w, r, fmt.Errorf("%w: OpenAPI payload exceeds 5 MiB limit", ErrInvalidInput))
		return
	}

	res, err := h.svc.ImportOpenAPI(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), raw)
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// GET /v1/applications/{id}/capabilities
func (h *Handler) handleListCapabilities(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	caps, err := h.svc.ListApplicationCapabilities(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": caps,
		"count":        len(caps),
	})
}

// POST /v1/applications/{id}/import/mcp
func (h *Handler) handleImportMCP(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}

	var in ImportMCPRequest
	if r.ContentLength != 0 {
		if err := decodeStrictJSON(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
	}

	res, err := h.svc.ImportMCP(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /v1/applications/{id}/connection/check
func (h *Handler) handleCheckConnection(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}

	res, err := h.svc.CheckConnection(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
