package controlplane

import (
	"net/http"
)

func (h *Handler) registerGovernanceRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	// Capability review, schema/policy configuration, and enable/disable
	mux.Handle("GET /v1/capabilities/{cap_id}", protect(http.HandlerFunc(h.handleGetCapability)))
	mux.Handle("PATCH /v1/capabilities/{cap_id}", protect(http.HandlerFunc(h.handleUpdateCapability)))

	// Application immutable version snapshots & publish lifecycle
	mux.Handle("POST /v1/applications/{id}/publish", protect(http.HandlerFunc(h.handlePublishApplication)))
	mux.Handle("POST /v1/applications/{id}/unpublish", protect(http.HandlerFunc(h.handleUnpublishApplication)))
}

// GET /v1/capabilities/{cap_id}
func (h *Handler) handleGetCapability(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	capObj, err := h.svc.GetCapability(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("cap_id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, capObj)
}

// PATCH /v1/capabilities/{cap_id}
func (h *Handler) handleUpdateCapability(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	var in UpdateCapabilityInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	updated, err := h.svc.UpdateCapability(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("cap_id"), in)
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	if in.Enabled != nil && !*in.Enabled && h.onApplicationRevoked != nil {
		h.onApplicationRevoked(tc.Workspace.ID, updated.ApplicationID)
	}
	writeJSON(w, http.StatusOK, updated)
}

// POST /v1/applications/{id}/publish
func (h *Handler) handlePublishApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	res, err := h.svc.PublishApplication(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /v1/applications/{id}/unpublish
func (h *Handler) handleUnpublishApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}
	app, err := h.svc.UnpublishApplication(r.Context(), tc.Workspace.ID, tc.Developer.ID, r.PathValue("id"))
	if err != nil {
		writeInteroperabilityError(w, r, err)
		return
	}
	if h.onApplicationRevoked != nil {
		h.onApplicationRevoked(tc.Workspace.ID, r.PathValue("id"))
	}
	writeJSON(w, http.StatusOK, app)
}
