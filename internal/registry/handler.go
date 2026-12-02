package registry

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zel/internal/controlplane"
)

// Handler exposes HTTP endpoints for the tenant-scoped Discovery Registry.
type Handler struct {
	svc *Service
}

// NewHandler constructs a Registry HTTP handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterRoutes mounts tenant-authenticated registry routes onto mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/registry/applications", protect(http.HandlerFunc(h.handleListApplications)))
	mux.Handle("GET /v1/registry/capabilities", protect(http.HandlerFunc(h.handleListCapabilities)))
	mux.Handle("GET /v1/registry/capabilities/{cap_id}", protect(http.HandlerFunc(h.handleGetCapability)))
}

// GET /v1/registry/applications
func (h *Handler) handleListApplications(w http.ResponseWriter, r *http.Request) {
	tc, ok := controlplane.TenantFromContext(r.Context())
	if !ok {
		writeRegistryError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	q := r.URL.Query()
	filter := ApplicationFilter{
		Query:       q.Get("q"),
		Protocol:    q.Get("protocol"),
		Environment: q.Get("environment"),
		Status:      q.Get("status"),
		Limit:       parseIntQuery(q.Get("limit")),
		Offset:      parseIntQuery(q.Get("offset")),
	}

	apps, err := h.svc.ListApplications(r.Context(), tc.Workspace.ID, filter)
	if err != nil {
		handleRegistryServiceError(w, r, err)
		return
	}

	writeRegistryJSON(w, http.StatusOK, map[string]any{
		"applications": apps,
		"count":        len(apps),
	})
}

// GET /v1/registry/capabilities
func (h *Handler) handleListCapabilities(w http.ResponseWriter, r *http.Request) {
	tc, ok := controlplane.TenantFromContext(r.Context())
	if !ok {
		writeRegistryError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	q := r.URL.Query()
	filter := CapabilityFilter{
		Query:         q.Get("q"),
		ApplicationID: firstNonEmpty(q.Get("application_id"), q.Get("app")),
		Protocol:      q.Get("protocol"),
		RiskLevel:     firstNonEmpty(q.Get("risk_level"), q.Get("risk")),
		Limit:         parseIntQuery(q.Get("limit")),
		Offset:        parseIntQuery(q.Get("offset")),
	}

	if rawInc := strings.TrimSpace(q.Get("include_unpublished")); rawInc != "" {
		b, err := strconv.ParseBool(rawInc)
		if err != nil {
			writeRegistryError(w, r, http.StatusBadRequest, "invalid_input", "include_unpublished must be true or false")
			return
		}
		filter.IncludeUnpublished = b
	}

	if rawEnabled := strings.ToLower(strings.TrimSpace(q.Get("enabled"))); rawEnabled != "" {
		if rawEnabled == "all" {
			filter.EnabledAll = true
			if q.Get("include_unpublished") == "" {
				filter.IncludeUnpublished = true
			}
		} else {
			b, err := strconv.ParseBool(rawEnabled)
			if err != nil {
				writeRegistryError(w, r, http.StatusBadRequest, "invalid_input", "enabled must be true, false, or all")
				return
			}
			filter.Enabled = &b
			if !b && q.Get("include_unpublished") == "" {
				filter.IncludeUnpublished = true
			}
		}
	}

	if rawConfirm := strings.TrimSpace(q.Get("confirmation_required")); rawConfirm != "" {
		b, err := strconv.ParseBool(rawConfirm)
		if err != nil {
			writeRegistryError(w, r, http.StatusBadRequest, "invalid_input", "confirmation_required must be true or false")
			return
		}
		filter.ConfirmationRequired = &b
	}

	caps, err := h.svc.ListCapabilities(r.Context(), tc.Workspace.ID, filter)
	if err != nil {
		handleRegistryServiceError(w, r, err)
		return
	}

	writeRegistryJSON(w, http.StatusOK, map[string]any{
		"capabilities": caps,
		"count":        len(caps),
	})
}

// GET /v1/registry/capabilities/{cap_id}
func (h *Handler) handleGetCapability(w http.ResponseWriter, r *http.Request) {
	tc, ok := controlplane.TenantFromContext(r.Context())
	if !ok {
		writeRegistryError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	item, err := h.svc.GetCapability(r.Context(), tc.Workspace.ID, r.PathValue("cap_id"))
	if err != nil {
		handleRegistryServiceError(w, r, err)
		return
	}

	writeRegistryJSON(w, http.StatusOK, item)
}

func handleRegistryServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidFilter):
		writeRegistryError(w, r, http.StatusBadRequest, "invalid_input", err.Error())
	case errors.Is(err, ErrNotFound):
		writeRegistryError(w, r, http.StatusNotFound, "not_found", err.Error())
	default:
		writeRegistryError(w, r, http.StatusInternalServerError, "internal_error", "an unexpected internal error occurred")
	}
}

func writeRegistryJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeRegistryError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	requestID := strings.TrimSpace(w.Header().Get("X-Request-ID"))
	if requestID == "" {
		requestID = strings.TrimSpace(r.Header.Get("X-Request-ID"))
	}
	writeRegistryJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":       code,
			"message":    msg,
			"request_id": requestID,
		},
	})
}

func parseIntQuery(raw string) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
