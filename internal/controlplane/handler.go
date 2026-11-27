package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxRequestBodyBytes = 1 << 20 // 1 MB maximum JSON payload size

// TenantEvictor allows the HTTP layer to notify the rate limiter when a workspace is deleted
// without creating a circular package import between controlplane and middleware.
type TenantEvictor interface {
	EvictTenant(workspaceID string)
}

// Handler exposes Zel's Control Plane REST API endpoints.
type Handler struct {
	svc     *Service
	evictor TenantEvictor
}

// NewHandler creates an HTTP Handler backed by the Control Plane Service.
func NewHandler(svc *Service, evictor TenantEvictor) *Handler {
	return &Handler{
		svc:     svc,
		evictor: evictor,
	}
}

// RegisterRoutes mounts all public and tenant-protected endpoints onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	// Public routes
	mux.HandleFunc("GET /healthz", h.handleHealth)
	mux.HandleFunc("POST /v1/developers", h.handleRegisterDeveloper)

	// Developer & workspace lifecycle routes
	mux.Handle("GET /v1/me", protect(http.HandlerFunc(h.handleGetMe)))
	mux.Handle("GET /v1/developers/{id}", protect(http.HandlerFunc(h.handleGetDeveloper)))
	mux.Handle("DELETE /v1/workspaces/current", protect(http.HandlerFunc(h.handleDeleteWorkspace)))

	// Core Application CRUD
	mux.Handle("POST /v1/applications", protect(http.HandlerFunc(h.handleCreateApplication)))
	mux.Handle("GET /v1/applications", protect(http.HandlerFunc(h.handleListApplications)))
	mux.Handle("GET /v1/applications/{id}", protect(http.HandlerFunc(h.handleGetApplication)))
	mux.Handle("PATCH /v1/applications/{id}", protect(http.HandlerFunc(h.handleUpdateApplication)))
	mux.Handle("DELETE /v1/applications/{id}", protect(http.HandlerFunc(h.handleDeleteApplication)))

	// Application Ownership & Membership
	mux.Handle("POST /v1/applications/{id}/members", protect(http.HandlerFunc(h.handleAddApplicationMember)))
	mux.Handle("GET /v1/applications/{id}/members", protect(http.HandlerFunc(h.handleListApplicationMembers)))
	mux.Handle("DELETE /v1/applications/{id}/members/{developer_id}", protect(http.HandlerFunc(h.handleRemoveApplicationMember)))

	// Immutable Application Versions
	mux.Handle("POST /v1/applications/{id}/versions", protect(http.HandlerFunc(h.handleCreateApplicationVersion)))
	mux.Handle("GET /v1/applications/{id}/versions", protect(http.HandlerFunc(h.handleListApplicationVersions)))
	mux.Handle("GET /v1/applications/{id}/versions/{version_id}", protect(http.HandlerFunc(h.handleGetApplicationVersion)))

	// Version-Scoped Component Registration
	mux.Handle("POST /v1/applications/{id}/versions/{version_id}/components", protect(http.HandlerFunc(h.handleRegisterComponent)))
	mux.Handle("GET /v1/applications/{id}/versions/{version_id}/components", protect(http.HandlerFunc(h.handleListComponents)))

	// Deployment Records & Status
	mux.Handle("POST /v1/applications/{id}/deployments", protect(http.HandlerFunc(h.handleCreateDeployment)))
	mux.Handle("GET /v1/applications/{id}/deployments", protect(http.HandlerFunc(h.handleListDeployments)))
	mux.Handle("GET /v1/deployments/{deployment_id}", protect(http.HandlerFunc(h.handleGetDeployment)))

	// Explicit path-scoped tenant aliases (/v1/workspaces/{workspace_id}/...)
	mux.Handle("POST /v1/workspaces/{workspace_id}/applications", protect(http.HandlerFunc(h.handleCreateApplication)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications", protect(http.HandlerFunc(h.handleListApplications)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications/{id}", protect(http.HandlerFunc(h.handleGetApplication)))
	mux.Handle("PATCH /v1/workspaces/{workspace_id}/applications/{id}", protect(http.HandlerFunc(h.handleUpdateApplication)))
	mux.Handle("DELETE /v1/workspaces/{workspace_id}/applications/{id}", protect(http.HandlerFunc(h.handleDeleteApplication)))
	mux.Handle("POST /v1/workspaces/{workspace_id}/applications/{id}/members", protect(http.HandlerFunc(h.handleAddApplicationMember)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications/{id}/members", protect(http.HandlerFunc(h.handleListApplicationMembers)))
	mux.Handle("DELETE /v1/workspaces/{workspace_id}/applications/{id}/members/{developer_id}", protect(http.HandlerFunc(h.handleRemoveApplicationMember)))
	mux.Handle("POST /v1/workspaces/{workspace_id}/applications/{id}/versions", protect(http.HandlerFunc(h.handleCreateApplicationVersion)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications/{id}/versions", protect(http.HandlerFunc(h.handleListApplicationVersions)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications/{id}/versions/{version_id}", protect(http.HandlerFunc(h.handleGetApplicationVersion)))
	mux.Handle("POST /v1/workspaces/{workspace_id}/applications/{id}/versions/{version_id}/components", protect(http.HandlerFunc(h.handleRegisterComponent)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications/{id}/versions/{version_id}/components", protect(http.HandlerFunc(h.handleListComponents)))
	mux.Handle("POST /v1/workspaces/{workspace_id}/applications/{id}/deployments", protect(http.HandlerFunc(h.handleCreateDeployment)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/applications/{id}/deployments", protect(http.HandlerFunc(h.handleListDeployments)))
	mux.Handle("GET /v1/workspaces/{workspace_id}/deployments/{deployment_id}", protect(http.HandlerFunc(h.handleGetDeployment)))
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "zel-control-plane",
	})
}

func (h *Handler) handleRegisterDeveloper(w http.ResponseWriter, r *http.Request) {
	var in RegisterDeveloperInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	out, err := h.svc.RegisterDeveloper(r.Context(), in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusCreated, out)
}

func (h *Handler) handleGetMe(w http.ResponseWriter, r *http.Request) {
	dev, ws, err := h.svc.GetDeveloperProfile(r.Context(), "")
	if err != nil {
		writeError(w, r, err)
		return
	}

	tc, _ := TenantFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"developer": dev,
		"workspace": ws,
		"role":      tc.Role,
	})
}

func (h *Handler) handleGetDeveloper(w http.ResponseWriter, r *http.Request) {
	devID := r.PathValue("id")
	dev, ws, err := h.svc.GetDeveloperProfile(r.Context(), devID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"developer": dev,
		"workspace": ws,
	})
}

func (h *Handler) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return
	}

	if err := h.svc.OffboardWorkspace(r.Context()); err != nil {
		writeError(w, r, err)
		return
	}

	if h.evictor != nil {
		h.evictor.EvictTenant(tc.WorkspaceID)
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	var in CreateApplicationInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	app, err := h.svc.CreateApplication(r.Context(), in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusCreated, app)
}

func (h *Handler) handleListApplications(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := ApplicationFilter{
		OwnerID:     q.Get("owner"),
		Environment: q.Get("environment"),
		Status:      AppStatus(strings.ToLower(strings.TrimSpace(q.Get("status")))),
	}

	apps, err := h.svc.ListApplications(r.Context(), filter)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"applications": apps,
		"count":        len(apps),
	})
}

func (h *Handler) handleGetApplication(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	app, err := h.svc.GetApplication(r.Context(), appID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, app)
}

func (h *Handler) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	var in UpdateApplicationInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	app, err := h.svc.UpdateApplication(r.Context(), appID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, app)
}

func (h *Handler) handleDeleteApplication(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	if err := h.svc.DeleteApplication(r.Context(), appID); err != nil {
		writeError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleAddApplicationMember(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	var in AddApplicationMemberInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	member, err := h.svc.AddApplicationMember(r.Context(), appID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusCreated, member)
}

func (h *Handler) handleListApplicationMembers(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	members, err := h.svc.ListApplicationMembers(r.Context(), appID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"members": members,
		"count":   len(members),
	})
}

func (h *Handler) handleRemoveApplicationMember(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	targetDevID := r.PathValue("developer_id")
	if err := h.svc.RemoveApplicationMember(r.Context(), appID, targetDevID); err != nil {
		writeError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleCreateApplicationVersion(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	var in CreateApplicationVersionInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	ver, err := h.svc.CreateApplicationVersion(r.Context(), appID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusCreated, ver)
}

func (h *Handler) handleListApplicationVersions(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	versions, err := h.svc.ListApplicationVersions(r.Context(), appID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"versions": versions,
		"count":    len(versions),
	})
}

func (h *Handler) handleGetApplicationVersion(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	versionID := r.PathValue("version_id")
	ver, err := h.svc.GetApplicationVersion(r.Context(), appID, versionID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, ver)
}

func (h *Handler) handleRegisterComponent(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	versionID := r.PathValue("version_id")
	var in RegisterComponentInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	comp, err := h.svc.RegisterComponent(r.Context(), appID, versionID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusCreated, comp)
}

func (h *Handler) handleListComponents(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	versionID := r.PathValue("version_id")
	components, err := h.svc.ListComponents(r.Context(), appID, versionID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"components": components,
		"count":      len(components),
	})
}

func (h *Handler) handleCreateDeployment(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	var in CreateDeploymentInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeError(w, r, fmt.Errorf("%w: %v", ErrInvalidInput, err))
		return
	}

	dep, err := h.svc.CreateDeployment(r.Context(), appID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}

	// PRD Section 8.1: Return 202 Accepted when recording asynchronous deployment work.
	writeJSON(w, http.StatusAccepted, dep)
}

func (h *Handler) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("id")
	deployments, err := h.svc.ListDeployments(r.Context(), appID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deployments": deployments,
		"count":       len(deployments),
	})
}

func (h *Handler) handleGetDeployment(w http.ResponseWriter, r *http.Request) {
	deploymentID := r.PathValue("deployment_id")
	dep, err := h.svc.GetDeployment(r.Context(), deploymentID)
	if err != nil {
		writeError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, dep)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is empty")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	message := "an unexpected error occurred"

	switch {
	case errors.Is(err, ErrInvalidInput):
		status = http.StatusBadRequest
		code = "invalid_input"
		message = err.Error()
	case errors.Is(err, ErrUnauthorized):
		status = http.StatusUnauthorized
		code = "unauthorized"
		message = "authentication required"
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
		code = "forbidden"
		message = err.Error()
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
		code = "not_found"
		message = "requested resource was not found"
	case errors.Is(err, ErrConflict):
		status = http.StatusConflict
		code = "conflict"
		message = "resource already exists"
	case errors.Is(err, ErrQuotaExceeded):
		status = http.StatusTooManyRequests
		code = "quota_exceeded"
		message = err.Error()
	}

	message = strings.TrimPrefix(message, ErrInvalidInput.Error()+": ")
	message = strings.TrimPrefix(message, ErrForbidden.Error()+": ")
	message = strings.TrimPrefix(message, ErrQuotaExceeded.Error()+": ")

	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":       code,
			"message":    message,
			"request_id": r.Header.Get("X-Request-ID"),
		},
	})
}
