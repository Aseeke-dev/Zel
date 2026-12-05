package controlplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const maxControlPlaneBodyBytes = 1 << 20 // 1 MiB

// Handler exposes Control Plane REST endpoints.
type Handler struct {
	svc                  *Service
	evictor              TenantEvictor
	onAgentRevoked       func(workspaceID, agentID string)
	onCredentialRevoked  func(workspaceID, credentialID string)
	onApplicationRevoked func(workspaceID, applicationID string)
}

type TenantEvictor interface {
	EvictTenant(workspaceID string)
}

// NewHandler constructs a Control Plane HTTP handler.
func NewHandler(svc *Service, evictor TenantEvictor) *Handler {
	return &Handler{
		svc:     svc,
		evictor: evictor,
	}
}

func (h *Handler) SetOnCredentialRevoked(callback func(workspaceID, credentialID string)) {
	h.onCredentialRevoked = callback
}

func (h *Handler) SetOnApplicationRevoked(callback func(workspaceID, applicationID string)) {
	h.onApplicationRevoked = callback
}

// RegisterRoutes mounts all Control Plane endpoints onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	// Public tenant onboarding endpoint
	mux.HandleFunc("POST /v1/developers", h.handleOnboardDeveloper)

	// Authenticated identity & workspace endpoints
	mux.Handle("GET /v1/whoami", protect(http.HandlerFunc(h.handleWhoAmI)))
	mux.Handle("GET /v1/workspaces/current", protect(http.HandlerFunc(h.handleGetCurrentWorkspace)))
	mux.Handle("DELETE /v1/workspaces/current", protect(http.HandlerFunc(h.handleDeleteCurrentWorkspace)))

	// Application registration & interoperability lifecycle
	mux.Handle("POST /v1/applications", protect(http.HandlerFunc(h.handleCreateApplication)))
	mux.Handle("GET /v1/applications", protect(http.HandlerFunc(h.handleListApplications)))
	mux.Handle("GET /v1/applications/{id}", protect(http.HandlerFunc(h.handleGetApplication)))
	mux.Handle("PATCH /v1/applications/{id}", protect(http.HandlerFunc(h.handleUpdateApplication)))
	mux.Handle("DELETE /v1/applications/{id}", protect(http.HandlerFunc(h.handleDeleteApplication)))

	mux.Handle("GET /v1/applications/{id}/lifecycle", protect(http.HandlerFunc(h.handleGetLifecycle)))
	mux.Handle("POST /v1/applications/{id}/lifecycle", protect(http.HandlerFunc(h.handleTransitionLifecycle)))

	// Application membership RBAC
	mux.Handle("POST /v1/applications/{id}/members", protect(http.HandlerFunc(h.handleAddApplicationMember)))
	mux.Handle("GET /v1/applications/{id}/members", protect(http.HandlerFunc(h.handleListApplicationMembers)))
	mux.Handle("DELETE /v1/applications/{id}/members/{developer_id}", protect(http.HandlerFunc(h.handleRemoveApplicationMember)))

	// Immutable configuration & capability version snapshots
	mux.Handle("POST /v1/applications/{id}/versions", protect(http.HandlerFunc(h.handleCreateVersion)))
	mux.Handle("GET /v1/applications/{id}/versions", protect(http.HandlerFunc(h.handleListVersions)))
	mux.Handle("GET /v1/applications/{id}/versions/{version_id}", protect(http.HandlerFunc(h.handleGetVersion)))

	h.registerInteroperabilityRoutes(mux, protect)
	h.registerGovernanceRoutes(mux, protect)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	reqID := w.Header().Get("X-Request-ID")
	if reqID == "" {
		reqID = r.Header.Get("X-Request-ID")
	}

	status := http.StatusInternalServerError
	code := "internal_error"
	msg := "an internal server error occurred"

	switch {
	case errors.Is(err, ErrInvalidInput):
		status = http.StatusBadRequest
		code = "invalid_input"
		msg = err.Error()
	case errors.Is(err, ErrUnauthorized):
		status = http.StatusUnauthorized
		code = "unauthorized"
		msg = err.Error()
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
		code = "forbidden"
		msg = err.Error()
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
		code = "not_found"
		msg = err.Error()
	case errors.Is(err, ErrConflict):
		status = http.StatusConflict
		code = "conflict"
		msg = err.Error()
	case errors.Is(err, ErrQuotaExceeded):
		status = http.StatusTooManyRequests
		code = "quota_exceeded"
		msg = err.Error()
	}

	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":       code,
			"message":    msg,
			"request_id": reqID,
		},
	})
}

func decodeStrictJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxControlPlaneBodyBytes))
	if err != nil {
		return fmt.Errorf("%w: read body: %v", ErrInvalidInput, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return fmt.Errorf("%w: request body cannot be empty", ErrInvalidInput)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: invalid json: %v", ErrInvalidInput, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing data", ErrInvalidInput)
	}
	return nil
}

// POST /v1/developers
func (h *Handler) handleOnboardDeveloper(w http.ResponseWriter, r *http.Request) {
	var in OnboardInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	res, err := h.svc.OnboardDeveloper(r.Context(), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

// GET /v1/whoami
func (h *Handler) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"developer": tc.Developer,
		"workspace": tc.Workspace,
	})
}

// GET /v1/workspaces/current
func (h *Handler) handleGetCurrentWorkspace(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, tc.Workspace)
}

// DELETE /v1/workspaces/current
func (h *Handler) handleDeleteCurrentWorkspace(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	if err := h.svc.DeleteCurrentWorkspace(r.Context(), tc.Workspace.ID, tc.Developer.ID); err != nil {
		writeError(w, r, err)
		return
	}
	if h.evictor != nil {
		h.evictor.EvictTenant(tc.Workspace.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /v1/applications
func (h *Handler) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in CreateApplicationInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	app, err := h.svc.CreateApplication(r.Context(), tc.Workspace.ID, tc.Developer.ID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, app)
}

// GET /v1/applications
func (h *Handler) handleListApplications(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	filter := ApplicationFilter{
		OwnerID:     r.URL.Query().Get("owner"),
		Environment: r.URL.Query().Get("environment"),
		Status:      AppStatus(r.URL.Query().Get("status")),
	}
	apps, err := h.svc.ListApplications(r.Context(), tc.Workspace.ID, tc.Developer.ID, filter)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"applications": apps,
		"count":        len(apps),
	})
}

// GET /v1/applications/{id}
func (h *Handler) handleGetApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	app, err := h.svc.GetApplication(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

// PATCH /v1/applications/{id}
func (h *Handler) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in UpdateApplicationInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	app, err := h.svc.UpdateApplication(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

// DELETE /v1/applications/{id}
func (h *Handler) handleDeleteApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	if err := h.svc.DeleteApplication(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id")); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// GET /v1/applications/{id}/lifecycle
func (h *Handler) handleGetLifecycle(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	state, err := h.svc.GetLifecycleState(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

// POST /v1/applications/{id}/lifecycle
func (h *Handler) handleTransitionLifecycle(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in struct {
		Status AppStatus `json:"status"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	state, err := h.svc.TransitionLifecycle(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in.Status)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if in.Status == AppStatusDisabled && h.onApplicationRevoked != nil {
		h.onApplicationRevoked(tc.Workspace.ID, r.PathValue("id"))
	}
	writeJSON(w, http.StatusOK, state)
}

// POST /v1/applications/{id}/members
func (h *Handler) handleAddApplicationMember(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in AddApplicationMemberInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	member, err := h.svc.AddApplicationMember(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, member)
}

// GET /v1/applications/{id}/members
func (h *Handler) handleListApplicationMembers(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	members, err := h.svc.ListApplicationMembers(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"members": members,
		"count":   len(members),
	})
}

// DELETE /v1/applications/{id}/members/{developer_id}
func (h *Handler) handleRemoveApplicationMember(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	if err := h.svc.RemoveApplicationMember(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), r.PathValue("developer_id")); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /v1/applications/{id}/versions
func (h *Handler) handleCreateVersion(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in CreateVersionInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	ver, err := h.svc.CreateApplicationVersion(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, ver)
}

// GET /v1/applications/{id}/versions
func (h *Handler) handleListVersions(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	versions, err := h.svc.ListApplicationVersions(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"versions": versions,
		"count":    len(versions),
	})
}

// GET /v1/applications/{id}/versions/{version_id}
func (h *Handler) handleGetVersion(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	ver, err := h.svc.GetApplicationVersion(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"), r.PathValue("version_id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ver)
}
