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

const maxManifestBytes = 1 << 20 // 1 MiB limit for uploaded agent.yaml files

type TenantEvictor interface {
	EvictTenant(workspaceID string)
}

// Handler exposes Zel's versioned REST control-plane endpoints.
type Handler struct {
	svc     *Service
	evictor TenantEvictor
	github  *github.Service
}

// SetGitHubService attaches the GitHub integration service to the HTTP handler.
func (h *Handler) SetGitHubService(gh *github.Service) {
	h.github = gh
}

// NewHandler constructs a Handler wired to Service and an optional tenant evictor.
func NewHandler(svc *Service, evictor TenantEvictor) *Handler {
	return &Handler{
		svc:     svc,
		evictor: evictor,
	}
}

// RegisterRoutes attaches public and tenant-protected endpoints to mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	// Public developer onboarding
	mux.HandleFunc("POST /v1/developers", h.handleOnboardDeveloper)

	// Workspace & standalone manifest validation
	mux.Handle("GET /v1/me", protect(http.HandlerFunc(h.handleGetMe)))
	mux.Handle("DELETE /v1/workspaces/current", protect(http.HandlerFunc(h.handleDeleteWorkspace)))
	mux.Handle("POST /v1/manifest:validate", protect(http.HandlerFunc(h.handleValidateManifestGlobal)))

	// Applications CRUD
	mux.Handle("POST /v1/applications", protect(http.HandlerFunc(h.handleCreateApplication)))
	mux.Handle("GET /v1/applications", protect(http.HandlerFunc(h.handleListApplications)))
	mux.Handle("GET /v1/applications/{id}", protect(http.HandlerFunc(h.handleGetApplication)))
	mux.Handle("PATCH /v1/applications/{id}", protect(http.HandlerFunc(h.handleUpdateApplication)))
	mux.Handle("DELETE /v1/applications/{id}", protect(http.HandlerFunc(h.handleDeleteApplication)))

	// Application Descriptor Engine & Lifecycle State Machine
	mux.Handle("POST /v1/applications/{id}/manifest:validate", protect(http.HandlerFunc(h.handleValidateAppManifest)))
	mux.Handle("POST /v1/applications/{id}/descriptor", protect(http.HandlerFunc(h.handleRegisterDescriptor)))
	mux.Handle("GET /v1/applications/{id}/descriptor", protect(http.HandlerFunc(h.handleGetLatestDescriptor)))
	mux.Handle("GET /v1/applications/{id}/versions/{version_id}/descriptor", protect(http.HandlerFunc(h.handleGetVersionDescriptor)))
	mux.Handle("GET /v1/applications/{id}/lifecycle", protect(http.HandlerFunc(h.handleGetLifecycle)))
	mux.Handle("POST /v1/applications/{id}/lifecycle", protect(http.HandlerFunc(h.handleTransitionLifecycle)))

	// Application Membership RBAC
	mux.Handle("GET /v1/applications/{id}/members", protect(http.HandlerFunc(h.handleListApplicationMembers)))
	mux.Handle("POST /v1/applications/{id}/members", protect(http.HandlerFunc(h.handleAddApplicationMember)))
	mux.Handle("DELETE /v1/applications/{id}/members/{developer_id}", protect(http.HandlerFunc(h.handleRemoveApplicationMember)))

	// Application Versions & Components
	mux.Handle("POST /v1/applications/{id}/versions", protect(http.HandlerFunc(h.handleCreateVersion)))
	mux.Handle("GET /v1/applications/{id}/versions", protect(http.HandlerFunc(h.handleListVersions)))
	mux.Handle("GET /v1/applications/{id}/versions/{version_id}", protect(http.HandlerFunc(h.handleGetVersion)))
	mux.Handle("GET /v1/applications/{id}/components", protect(http.HandlerFunc(h.handleListLatestComponents)))
	mux.Handle("POST /v1/applications/{id}/versions/{version_id}/components", protect(http.HandlerFunc(h.handleRegisterComponent)))
	mux.Handle("GET /v1/applications/{id}/versions/{version_id}/components", protect(http.HandlerFunc(h.handleListComponents)))

	// Asynchronous Deployments & Execution Logs
	mux.Handle("POST /v1/applications/{id}/deployments", protect(http.HandlerFunc(h.handleCreateDeployment)))
	mux.Handle("GET /v1/applications/{id}/deployments", protect(http.HandlerFunc(h.handleListDeployments)))
	mux.Handle("GET /v1/deployments/{id}", protect(http.HandlerFunc(h.handleGetDeployment)))
	mux.Handle("GET /v1/deployments/{id}/logs", protect(http.HandlerFunc(h.handleListDeploymentLogs)))

	if h.github != nil {
		h.registerGitHubRoutes(mux, protect)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	reqID := r.Header.Get("X-Request-ID")

	var mve *ManifestValidationError
	if errors.As(err, &mve) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": map[string]any{
				"code":       "invalid_manifest",
				"message":    mve.Error(),
				"details":    mve.Validation.Errors,
				"request_id": reqID,
			},
		})
		return
	}

	status := http.StatusInternalServerError
	code := "internal_error"
	msg := "an internal error occurred"

	switch {
	case errors.Is(err, ErrInvalidInput):
		status = http.StatusBadRequest
		code = "invalid_input"
		msg = err.Error()
	case errors.Is(err, ErrUnauthorized):
		status = http.StatusUnauthorized
		code = "unauthorized"
		msg = "invalid or missing credentials"
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
		code = "forbidden"
		msg = err.Error()
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
		code = "not_found"
		msg = "requested resource was not found"
	case errors.Is(err, ErrConflict):
		status = http.StatusConflict
		code = "conflict"
		msg = "resource already exists"
	case errors.Is(err, ErrQuotaExceeded):
		status = http.StatusTooManyRequests
		code = "quota_exceeded"
		msg = err.Error()
	}

	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":       code,
			"message":    msg,
			"request_id": reqID,
		},
	})
}

func decodeStrictJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return fmt.Errorf("%w: request body is required", ErrInvalidInput)
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxManifestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: request body must contain a single JSON object", ErrInvalidInput)
	}
	return nil
}

func decodeOptionalStrictJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxManifestBytes))
	if err != nil {
		return fmt.Errorf("%w: failed to read request body: %v", ErrInvalidInput, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("%w: request body must contain a single JSON object", ErrInvalidInput)
	}
	return nil
}

// readManifestPayload accepts either raw agent.yaml bytes (e.g., Content-Type: application/yaml
// or curl --data-binary @agent.yaml) or a JSON envelope {"manifest_yaml": "..."}.
func readManifestPayload(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, fmt.Errorf("%w: agent.yaml payload is required", ErrInvalidInput)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxManifestBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to read request body: %v", ErrInvalidInput, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, fmt.Errorf("%w: agent.yaml payload cannot be empty", ErrInvalidInput)
	}

	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(contentType, "application/json") {
		var envelope struct {
			ManifestYAML string `json:"manifest_yaml"`
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&envelope); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if strings.TrimSpace(envelope.ManifestYAML) == "" {
			return nil, fmt.Errorf("%w: manifest_yaml field is required", ErrInvalidInput)
		}
		return []byte(envelope.ManifestYAML), nil
	}

	return raw, nil
}

func mustTenant(w http.ResponseWriter, r *http.Request) (TenantContext, bool) {
	tc, ok := TenantFromContext(r.Context())
	if !ok {
		writeError(w, r, ErrUnauthorized)
		return TenantContext{}, false
	}
	return tc, true
}

// --- Onboarding & Workspace ---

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

func (h *Handler) handleGetMe(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"developer": tc.Developer,
		"workspace": tc.Workspace,
		"role":      tc.Role,
	})
}

func (h *Handler) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteCurrentWorkspace(r.Context(), tc.WorkspaceID, tc.DeveloperID); err != nil {
		writeError(w, r, err)
		return
	}
	if h.evictor != nil {
		h.evictor.EvictTenant(tc.WorkspaceID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Applications CRUD ---

func (h *Handler) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in CreateApplicationInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	app, err := h.svc.CreateApplication(r.Context(), tc.WorkspaceID, tc.DeveloperID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, app)
}

func (h *Handler) handleListApplications(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	filter := ApplicationFilter{
		OwnerID:     strings.TrimSpace(q.Get("owner")),
		Environment: strings.ToLower(strings.TrimSpace(q.Get("environment"))),
		Status:      AppStatus(strings.ToLower(strings.TrimSpace(q.Get("status")))),
	}
	apps, err := h.svc.ListApplications(r.Context(), tc.WorkspaceID, tc.DeveloperID, filter)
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
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	app, err := h.svc.GetApplication(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (h *Handler) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in UpdateApplicationInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	app, err := h.svc.UpdateApplication(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, app)
}

func (h *Handler) handleDeleteApplication(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteApplication(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id")); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Application Descriptor Engine & Lifecycle State Machine ---

func (h *Handler) handleValidateManifestGlobal(w http.ResponseWriter, r *http.Request) {
	if _, ok := mustTenant(w, r); !ok {
		return
	}
	rawYAML, err := readManifestPayload(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	parsed, err := h.svc.ValidateManifest(rawYAML)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":    true,
		"manifest": parsed,
	})
}

func (h *Handler) handleValidateAppManifest(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	rawYAML, err := readManifestPayload(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	parsed, err := h.svc.ValidateApplicationManifest(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), rawYAML)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":    true,
		"manifest": parsed,
	})
}

func (h *Handler) handleRegisterDescriptor(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	rawYAML, err := readManifestPayload(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	res, err := h.svc.RegisterDescriptor(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), rawYAML)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *Handler) writeDescriptorResponse(w http.ResponseWriter, r *http.Request, view DescriptorView) {
	accept := strings.ToLower(r.Header.Get("Accept"))
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "yaml" || strings.Contains(accept, "application/yaml") || strings.Contains(accept, "text/yaml") {
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(view.ManifestYAML))
		if !strings.HasSuffix(view.ManifestYAML, "\n") {
			_, _ = w.Write([]byte("\n"))
		}
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (h *Handler) handleGetLatestDescriptor(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	view, err := h.svc.GetDescriptor(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), "")
	if err != nil {
		writeError(w, r, err)
		return
	}
	h.writeDescriptorResponse(w, r, view)
}

func (h *Handler) handleGetVersionDescriptor(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	view, err := h.svc.GetDescriptor(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), r.PathValue("version_id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	h.writeDescriptorResponse(w, r, view)
}

func (h *Handler) handleGetLifecycle(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	state, err := h.svc.GetLifecycleState(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (h *Handler) handleTransitionLifecycle(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in struct {
		Status AppStatus `json:"status"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	target := AppStatus(strings.ToLower(strings.TrimSpace(string(in.Status))))
	state, err := h.svc.TransitionLifecycle(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), target)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

// --- Application Membership RBAC ---

func (h *Handler) handleListApplicationMembers(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	members, err := h.svc.ListApplicationMembers(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"members": members,
		"count":   len(members),
	})
}

func (h *Handler) handleAddApplicationMember(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in AddApplicationMemberInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	member, err := h.svc.AddApplicationMember(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, member)
}

func (h *Handler) handleRemoveApplicationMember(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	if err := h.svc.RemoveApplicationMember(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), r.PathValue("developer_id")); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Versions & Components ---

func (h *Handler) handleCreateVersion(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in CreateVersionInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	ver, err := h.svc.CreateApplicationVersion(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, ver)
}

func (h *Handler) handleListVersions(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	versions, err := h.svc.ListApplicationVersions(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"versions": versions,
		"count":    len(versions),
	})
}

func (h *Handler) handleGetVersion(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	ver, err := h.svc.GetApplicationVersion(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), r.PathValue("version_id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ver)
}

func (h *Handler) handleListLatestComponents(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	comps, err := h.svc.ListLatestComponents(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"components": comps,
		"count":      len(comps),
	})
}

func (h *Handler) handleRegisterComponent(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in RegisterComponentInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	comp, err := h.svc.RegisterComponent(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), r.PathValue("version_id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, comp)
}

func (h *Handler) handleListComponents(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	comps, err := h.svc.ListComponents(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), r.PathValue("version_id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"components": comps,
		"count":      len(comps),
	})
}

// --- Asynchronous Deployments & Execution Logs ---

func (h *Handler) handleCreateDeployment(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	var in CreateDeploymentInput
	if err := decodeOptionalStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	in.IdempotencyKey = strings.TrimSpace(r.Header.Get("Idempotency-Key"))

	dep, created, err := h.svc.CreateDeployment(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if !created {
		w.Header().Set("X-Idempotent-Replay", "true")
	}
	writeJSON(w, http.StatusAccepted, dep)
}

func (h *Handler) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	deps, err := h.svc.ListDeployments(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deployments": deps,
		"count":       len(deps),
	})
}

func (h *Handler) handleGetDeployment(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	dep, err := h.svc.GetDeployment(r.Context(), tc.WorkspaceID, tc.DeveloperID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, dep)
}

func (h *Handler) handleListDeploymentLogs(w http.ResponseWriter, r *http.Request) {
	tc, ok := mustTenant(w, r)
	if !ok {
		return
	}
	deploymentID := r.PathValue("id")
	logs, err := h.svc.ListDeploymentLogs(r.Context(), tc.WorkspaceID, tc.DeveloperID, deploymentID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deployment_id": deploymentID,
		"logs":          logs,
		"count":         len(logs),
	})
}
