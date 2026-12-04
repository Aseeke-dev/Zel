package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"

	"zel/internal/controlplane"

	"golang.org/x/time/rate"
)

type requestIDContextKey struct{}

// TenantContext compatibility types mirror the tenant fields used by gateway tests
// and external middleware callers.
type WorkspaceInfo struct {
	ID string
}

type DeveloperInfo struct {
	ID string
}

type TenantContext struct {
	Workspace     WorkspaceInfo
	Developer     DeveloperInfo
	Role          controlplane.WorkspaceRole
	APIKeyID      string
	GrantedScopes []string
}

func WithTenant(ctx context.Context, tc TenantContext) context.Context {
	return controlplane.WithTenant(ctx, controlplane.TenantContext{
		WorkspaceID:   tc.Workspace.ID,
		DeveloperID:   tc.Developer.ID,
		Workspace:     controlplane.Workspace{ID: tc.Workspace.ID},
		Developer:     controlplane.Developer{ID: tc.Developer.ID},
		Role:          tc.Role,
		APIKeyID:      tc.APIKeyID,
		GrantedScopes: tc.GrantedScopes,
	})
}

func TenantFromContext(ctx context.Context) (TenantContext, bool) {
	tc, ok := controlplane.TenantFromContext(ctx)
	if !ok {
		return TenantContext{}, false
	}
	return TenantContext{
		Workspace:     WorkspaceInfo{ID: tc.Workspace.ID},
		Developer:     DeveloperInfo{ID: tc.Developer.ID},
		Role:          tc.Role,
		APIKeyID:      tc.APIKeyID,
		GrantedScopes: tc.GrantedScopes,
	}, true
}

func RequestIDFromContext(ctx context.Context) string {
	if reqID, ok := ctx.Value(requestIDContextKey{}).(string); ok {
		return reqID
	}
	return ""
}

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if reqID == "" {
			if generated, err := controlplane.NewID("req"); err == nil {
				reqID = generated
			}
		}
		r.Header.Set("X-Request-ID", reqID)
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), requestIDContextKey{}, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func TenantAuth(svc *controlplane.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawKey := extractBearerToken(r.Header.Get("Authorization"))
			if rawKey == "" {
				writeMiddlewareError(w, r, http.StatusUnauthorized, "unauthorized", "missing or malformed Authorization Bearer token")
				return
			}

			targetSlug := extractSubdomainSlug(r.Host)
			targetWorkspaceID := strings.TrimSpace(r.PathValue("workspace_id"))
			if targetWorkspaceID == "" {
				targetWorkspaceID = strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
			}

			dev, ws, member, apiKey, err := svc.AuthenticateTokenWithAPIKey(r.Context(), rawKey, targetWorkspaceID, targetSlug)
			if err != nil {
				switch {
				case errors.Is(err, controlplane.ErrUnauthorized):
					writeMiddlewareError(w, r, http.StatusUnauthorized, "unauthorized", "invalid API key")
				case errors.Is(err, controlplane.ErrForbidden):
					writeMiddlewareError(w, r, http.StatusForbidden, "forbidden", "workspace access denied")
				default:
					writeMiddlewareError(w, r, http.StatusInternalServerError, "internal_error", "failed to resolve tenant context")
				}
				return
			}

			tc := controlplane.TenantContext{
				DeveloperID:   dev.ID,
				WorkspaceID:   ws.ID,
				Developer:     dev,
				Workspace:     ws,
				Role:          member.Role,
				Quotas:        ws.Quotas,
				APIKeyID:      apiKey.ID,
				GrantedScopes: apiKey.Scopes,
			}
			ctx := controlplane.WithTenant(r.Context(), tc)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

type tenantBucket struct {
	limiter *rate.Limiter
	rps     float64
	burst   int
}

type TenantRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tenantBucket
}

// NewTenantRateLimiter initializes an empty per-tenant rate limiter registry.
func NewTenantRateLimiter() *TenantRateLimiter {
	return &TenantRateLimiter{
		buckets: make(map[string]*tenantBucket),
	}
}

// Middleware checks and consumes one token from the active workspace's rate bucket.
func (trl *TenantRateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tc, ok := controlplane.TenantFromContext(r.Context())
		if !ok {
			writeMiddlewareError(w, r, http.StatusUnauthorized, "unauthorized", "missing tenant context")
			return
		}

		limiter := trl.getOrCreateLimiter(tc.WorkspaceID, tc.Quotas.RequestsPerSec, tc.Quotas.BurstSize)
		if !limiter.Allow() {
			w.Header().Set("Retry-After", "1")
			writeMiddlewareError(w, r, http.StatusTooManyRequests, "rate_limit_exceeded", "tenant API rate limit exceeded; retry shortly")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// EvictTenant removes a workspace's rate limiter state upon tenant offboarding.
func (trl *TenantRateLimiter) EvictTenant(workspaceID string) {
	trl.mu.Lock()
	defer trl.mu.Unlock()
	delete(trl.buckets, workspaceID)
}

func (trl *TenantRateLimiter) getOrCreateLimiter(workspaceID string, rps float64, burst int) *rate.Limiter {
	trl.mu.Lock()
	defer trl.mu.Unlock()

	b, exists := trl.buckets[workspaceID]
	if !exists || b.rps != rps || b.burst != burst {
		b = &tenantBucket{
			limiter: rate.NewLimiter(rate.Limit(rps), burst),
			rps:     rps,
			burst:   burst,
		}
		trl.buckets[workspaceID] = b
	}
	return b.limiter
}

func extractBearerToken(authHeader string) string {
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func extractSubdomainSlug(host string) string {
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	hostname = strings.ToLower(strings.TrimSpace(hostname))

	// Ignore raw IP addresses and bare localhost.
	if hostname == "" || hostname == "localhost" || net.ParseIP(hostname) != nil {
		return ""
	}

	// Support local testing with subdomains like "acme.localhost".
	if strings.HasSuffix(hostname, ".localhost") {
		sub := strings.TrimSuffix(hostname, ".localhost")
		if sub != "" && sub != "api" && sub != "www" {
			return sub
		}
		return ""
	}

	// Support production domains like "acme.api.zel.dev".
	parts := strings.Split(hostname, ".")
	if len(parts) >= 3 && parts[0] != "api" && parts[0] != "www" {
		return parts[0]
	}
	return ""
}

func writeMiddlewareError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"error": map[string]string{
			"code":       code,
			"message":    message,
			"request_id": r.Header.Get("X-Request-ID"),
		},
	})
}
