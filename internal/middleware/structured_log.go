package middleware

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"zel/internal/redact"
)

type statusCapturingWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(p []byte) (int, error) {
	return w.ResponseWriter.Write(p)
}

type AccessLogEntry struct {
	Timestamp   string `json:"ts"`
	Level       string `json:"level"`
	Event       string `json:"event"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	LatencyMs   int64  `json:"latency_ms"`
	RequestID   string `json:"request_id,omitempty"`
	ExecutionID string `json:"execution_id,omitempty"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	DeveloperID string `json:"developer_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	PrincipalID string `json:"principal_id,omitempty"`
}

// StructuredAccessLogger emits secret-redacted JSON access/execution logs for every request.
func StructuredAccessLogger(out io.Writer) func(http.Handler) http.Handler {
	if out == nil {
		out = os.Stdout
	}
	var mu sync.Mutex

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusCapturingWriter{
				ResponseWriter: w,
				status:         http.StatusOK,
			}

			next.ServeHTTP(rec, r)

			ctx := r.Context()
			entry := AccessLogEntry{
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				Level:       "info",
				Event:       "http.request",
				Method:      r.Method,
				Path:        redact.String(r.URL.RequestURI()),
				Status:      rec.status,
				LatencyMs:   time.Since(start).Milliseconds(),
				RequestID:   RequestIDFromContext(ctx),
				ExecutionID: rec.Header().Get("X-Zel-Execution-Id"),
			}

			if rec.status >= 500 {
				entry.Level = "error"
			} else if rec.status >= 400 {
				entry.Level = "warn"
			}

			if tenant, ok := TenantFromContext(ctx); ok {
				entry.WorkspaceID = tenant.Workspace.ID
				entry.DeveloperID = tenant.Developer.ID
			}
			if ac, ok := AgentFromContext(ctx); ok {
				entry.WorkspaceID = ac.WorkspaceID
				entry.AgentID = ac.AgentID
				if ac.PrincipalID != nil {
					entry.PrincipalID = *ac.PrincipalID
				}
			}

			line, err := json.Marshal(entry)
			if err == nil {
				mu.Lock()
				_, _ = out.Write(append(line, '\n'))
				mu.Unlock()
			}
		})
	}
}
