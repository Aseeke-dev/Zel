package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zel/internal/redact"

	"github.com/jackc/pgx/v5"
)

type AuditEventItem struct {
	ID                 string         `json:"id"`
	WorkspaceID        string         `json:"workspace_id"`
	ApplicationID      *string        `json:"application_id,omitempty"`
	CapabilityID       *string        `json:"capability_id,omitempty"`
	ExecutionID        *string        `json:"execution_id,omitempty"`
	RequestID          string         `json:"request_id,omitempty"`
	ActorType          string         `json:"actor_type"`
	ActorID            string         `json:"actor_id"`
	EventType          string         `json:"event_type"`
	Decision           string         `json:"decision"`
	Outcome            string         `json:"outcome"`
	UpstreamStatusCode *int           `json:"upstream_status_code,omitempty"`
	LatencyMs          int64          `json:"latency_ms"`
	Metadata           map[string]any `json:"metadata,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
}

type AuditFilter struct {
	ApplicationID string
	CapabilityID  string
	ActorID       string
	ExecutionID   string
	EventType     string
	Decision      string
	From          *time.Time
	To            *time.Time
	Limit         int
	Offset        int
}

type MetricsBreakdown struct {
	ID           string  `json:"id"`
	Name         string  `json:"name,omitempty"`
	Total        int64   `json:"total"`
	Succeeded    int64   `json:"succeeded"`
	Failed       int64   `json:"failed"`
	Denied       int64   `json:"denied"`
	TimedOut     int64   `json:"timed_out"`
	Pending      int64   `json:"pending"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	P50LatencyMs float64 `json:"p50_latency_ms"`
	P95LatencyMs float64 `json:"p95_latency_ms"`
}

type MetricsSummary struct {
	WorkspaceID   string             `json:"workspace_id"`
	From          *time.Time         `json:"from,omitempty"`
	To            *time.Time         `json:"to,omitempty"`
	Total         int64              `json:"total"`
	Succeeded     int64              `json:"succeeded"`
	Failed        int64              `json:"failed"`
	Denied        int64              `json:"denied"`
	TimedOut      int64              `json:"timed_out"`
	Pending       int64              `json:"pending"`
	AvgLatencyMs  float64            `json:"avg_latency_ms"`
	P50LatencyMs  float64            `json:"p50_latency_ms"`
	P95LatencyMs  float64            `json:"p95_latency_ms"`
	P99LatencyMs  float64            `json:"p99_latency_ms"`
	ByApplication []MetricsBreakdown `json:"by_application"`
	ByCapability  []MetricsBreakdown `json:"by_capability"`
	ByAgent       []MetricsBreakdown `json:"by_agent"`
}

func (s *Service) ListAuditEvents(ctx context.Context, workspaceID string, f AuditFilter) ([]AuditEventItem, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	where := []string{"workspace_id = $1"}
	args := []any{workspaceID}
	argIdx := 2

	addFilter := func(clause string, val any) {
		where = append(where, fmt.Sprintf(clause, argIdx))
		args = append(args, val)
		argIdx++
	}

	if v := strings.TrimSpace(f.ApplicationID); v != "" {
		addFilter("application_id = $%d", v)
	}
	if v := strings.TrimSpace(f.CapabilityID); v != "" {
		addFilter("capability_id = $%d", v)
	}
	if v := strings.TrimSpace(f.ActorID); v != "" {
		addFilter("actor_id = $%d", v)
	}
	if v := strings.TrimSpace(f.ExecutionID); v != "" {
		addFilter("execution_id = $%d", v)
	}
	if v := strings.TrimSpace(f.EventType); v != "" {
		addFilter("event_type = $%d", v)
	}
	if v := strings.TrimSpace(f.Decision); v != "" {
		addFilter("decision = $%d", v)
	}
	if f.From != nil {
		addFilter("created_at >= $%d", *f.From)
	}
	if f.To != nil {
		addFilter("created_at <= $%d", *f.To)
	}

	whereSQL := strings.Join(where, " AND ")

	var total int
	countSQL := fmt.Sprintf("SELECT COUNT(*) FROM audit_events WHERE %s", whereSQL)
	if err := s.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit events: %w", err)
	}

	querySQL := fmt.Sprintf(`
		SELECT
			id, workspace_id, application_id, capability_id, execution_id,
			request_id, actor_type, actor_id, event_type, decision,
			outcome, upstream_status_code, latency_ms, metadata, created_at
		FROM audit_events
		WHERE %s
		ORDER BY created_at DESC, id DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, argIdx, argIdx+1)
	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, querySQL, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	var items []AuditEventItem
	for rows.Next() {
		item, err := scanAuditEventRow(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (s *Service) GetAuditEvent(ctx context.Context, workspaceID, auditID string) (AuditEventItem, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT
			id, workspace_id, application_id, capability_id, execution_id,
			request_id, actor_type, actor_id, event_type, decision,
			outcome, upstream_status_code, latency_ms, metadata, created_at
		FROM audit_events
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, auditID)

	item, err := scanAuditEventRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AuditEventItem{}, ErrNotFound
		}
		return AuditEventItem{}, err
	}
	return item, nil
}

func scanAuditEventRow(scanner interface{ Scan(dest ...any) error }) (AuditEventItem, error) {
	var (
		item    AuditEventItem
		metaRaw []byte
	)
	if err := scanner.Scan(
		&item.ID,
		&item.WorkspaceID,
		&item.ApplicationID,
		&item.CapabilityID,
		&item.ExecutionID,
		&item.RequestID,
		&item.ActorType,
		&item.ActorID,
		&item.EventType,
		&item.Decision,
		&item.Outcome,
		&item.UpstreamStatusCode,
		&item.LatencyMs,
		&metaRaw,
		&item.CreatedAt,
	); err != nil {
		return AuditEventItem{}, err
	}
	item.Decision = redact.String(item.Decision)
	item.Outcome = redact.String(item.Outcome)
	if len(metaRaw) > 0 {
		var rawMap map[string]any
		if err := json.Unmarshal(metaRaw, &rawMap); err == nil {
			if scrubbed, ok := redact.JSONValue(rawMap).(map[string]any); ok {
				item.Metadata = scrubbed
			}
		}
	}
	return item, nil
}

func (s *Service) GetMetricsSummary(ctx context.Context, workspaceID string, from, to *time.Time) (MetricsSummary, error) {
	summary := MetricsSummary{
		WorkspaceID:   workspaceID,
		From:          from,
		To:            to,
		ByApplication: []MetricsBreakdown{},
		ByCapability:  []MetricsBreakdown{},
		ByAgent:       []MetricsBreakdown{},
	}

	where := []string{"e.workspace_id = $1"}
	args := []any{workspaceID}
	idx := 2
	if from != nil {
		where = append(where, fmt.Sprintf("e.created_at >= $%d", idx))
		args = append(args, *from)
		idx++
	}
	if to != nil {
		where = append(where, fmt.Sprintf("e.created_at <= $%d", idx))
		args = append(args, *to)
		idx++
	}
	whereSQL := strings.Join(where, " AND ")

	// 1. Workspace-wide totals and latency percentiles.
	overallSQL := fmt.Sprintf(`
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE e.status = 'succeeded'),
			COUNT(*) FILTER (WHERE e.status = 'failed'),
			COUNT(*) FILTER (WHERE e.status = 'denied'),
			COUNT(*) FILTER (WHERE e.status = 'timed_out'),
			COUNT(*) FILTER (WHERE e.status = 'pending_confirmation'),
			COALESCE(AVG(e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8
		FROM executions e
		WHERE %s
	`, whereSQL)
	if err := s.pool.QueryRow(ctx, overallSQL, args...).Scan(
		&summary.Total,
		&summary.Succeeded,
		&summary.Failed,
		&summary.Denied,
		&summary.TimedOut,
		&summary.Pending,
		&summary.AvgLatencyMs,
		&summary.P50LatencyMs,
		&summary.P95LatencyMs,
		&summary.P99LatencyMs,
	); err != nil {
		return MetricsSummary{}, fmt.Errorf("aggregate workspace execution metrics: %w", err)
	}

	// 2. Breakdown by application.
	appSQL := fmt.Sprintf(`
		SELECT
			e.application_id,
			COALESCE(a.name, ''),
			COUNT(*),
			COUNT(*) FILTER (WHERE e.status = 'succeeded'),
			COUNT(*) FILTER (WHERE e.status = 'failed'),
			COUNT(*) FILTER (WHERE e.status = 'denied'),
			COUNT(*) FILTER (WHERE e.status = 'timed_out'),
			COUNT(*) FILTER (WHERE e.status = 'pending_confirmation'),
			COALESCE(AVG(e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8
		FROM executions e
		LEFT JOIN applications a ON a.id = e.application_id AND a.workspace_id = e.workspace_id
		WHERE %s
		GROUP BY e.application_id, a.name
		ORDER BY COUNT(*) DESC
	`, whereSQL)
	if rows, err := s.pool.Query(ctx, appSQL, args...); err == nil {
		summary.ByApplication = scanBreakdownRows(rows)
	}

	// 3. Breakdown by capability.
	capSQL := fmt.Sprintf(`
		SELECT
			e.capability_id,
			COALESCE(c.name, ''),
			COUNT(*),
			COUNT(*) FILTER (WHERE e.status = 'succeeded'),
			COUNT(*) FILTER (WHERE e.status = 'failed'),
			COUNT(*) FILTER (WHERE e.status = 'denied'),
			COUNT(*) FILTER (WHERE e.status = 'timed_out'),
			COUNT(*) FILTER (WHERE e.status = 'pending_confirmation'),
			COALESCE(AVG(e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8
		FROM executions e
		LEFT JOIN capabilities c ON c.id = e.capability_id AND c.workspace_id = e.workspace_id
		WHERE %s
		GROUP BY e.capability_id, c.name
		ORDER BY COUNT(*) DESC
	`, whereSQL)
	if rows, err := s.pool.Query(ctx, capSQL, args...); err == nil {
		summary.ByCapability = scanBreakdownRows(rows)
	}

	// 4. Breakdown by agent.
	agentWhere := whereSQL + " AND e.actor_type = 'agent'"
	agentSQL := fmt.Sprintf(`
		SELECT
			e.actor_id,
			COALESCE(ag.name, ''),
			COUNT(*),
			COUNT(*) FILTER (WHERE e.status = 'succeeded'),
			COUNT(*) FILTER (WHERE e.status = 'failed'),
			COUNT(*) FILTER (WHERE e.status = 'denied'),
			COUNT(*) FILTER (WHERE e.status = 'timed_out'),
			COUNT(*) FILTER (WHERE e.status = 'pending_confirmation'),
			COALESCE(AVG(e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY e.latency_ms) FILTER (WHERE e.latency_ms > 0), 0)::float8
		FROM executions e
		LEFT JOIN agent_clients ag ON ag.id = e.actor_id AND ag.workspace_id = e.workspace_id
		WHERE %s
		GROUP BY e.actor_id, ag.name
		ORDER BY COUNT(*) DESC
	`, agentWhere)
	if rows, err := s.pool.Query(ctx, agentSQL, args...); err == nil {
		summary.ByAgent = scanBreakdownRows(rows)
	}

	return summary, nil
}

func scanBreakdownRows(rows pgx.Rows) []MetricsBreakdown {
	defer rows.Close()
	out := []MetricsBreakdown{}
	for rows.Next() {
		var b MetricsBreakdown
		if err := rows.Scan(
			&b.ID, &b.Name, &b.Total, &b.Succeeded, &b.Failed, &b.Denied,
			&b.TimedOut, &b.Pending, &b.AvgLatencyMs, &b.P50LatencyMs, &b.P95LatencyMs,
		); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// RegisterObservabilityRoutes mounts audit trail and usage metrics routes onto mux.
func (h *Handler) RegisterObservabilityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/audit-events", h.HandleListAuditEvents)
	mux.HandleFunc("GET /v1/audit-events/{id}", h.HandleGetAuditEvent)
	mux.HandleFunc("GET /v1/metrics/summary", h.HandleGetMetricsSummary)
}

func (h *Handler) HandleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" {
		writeError(w, r, fmt.Errorf("%w: developer authentication required", ErrForbidden))
		return
	}

	q := r.URL.Query()
	filter := AuditFilter{
		ApplicationID: q.Get("application_id"),
		CapabilityID:  q.Get("capability_id"),
		ActorID:       q.Get("actor_id"),
		ExecutionID:   q.Get("execution_id"),
		EventType:     q.Get("event_type"),
		Decision:      q.Get("decision"),
	}
	if v, err := strconv.Atoi(q.Get("limit")); err == nil {
		filter.Limit = v
	}
	if v, err := strconv.Atoi(q.Get("offset")); err == nil {
		filter.Offset = v
	}
	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		t, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			writeError(w, r, fmt.Errorf("%w: from must be an RFC3339 timestamp", ErrInvalidInput))
			return
		}
		filter.From = &t
	}
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		t, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			writeError(w, r, fmt.Errorf("%w: to must be an RFC3339 timestamp", ErrInvalidInput))
			return
		}
		filter.To = &t
	}

	items, total, err := h.svc.ListAuditEvents(r.Context(), tenant.WorkspaceID, filter)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if items == nil {
		items = []AuditEventItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit_events": items,
		"total":        total,
		"limit":        maxInt(filter.Limit, 50),
		"offset":       maxInt(filter.Offset, 0),
	})
}

func (h *Handler) HandleGetAuditEvent(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" {
		writeError(w, r, fmt.Errorf("%w: developer authentication required", ErrForbidden))
		return
	}
	item, err := h.svc.GetAuditEvent(r.Context(), tenant.WorkspaceID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_event": item})
}

func (h *Handler) HandleGetMetricsSummary(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" {
		writeError(w, r, fmt.Errorf("%w: developer authentication required", ErrForbidden))
		return
	}

	q := r.URL.Query()
	var fromPtr, toPtr *time.Time
	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		t, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			writeError(w, r, fmt.Errorf("%w: from must be an RFC3339 timestamp", ErrInvalidInput))
			return
		}
		fromPtr = &t
	}
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		t, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			writeError(w, r, fmt.Errorf("%w: to must be an RFC3339 timestamp", ErrInvalidInput))
			return
		}
		toPtr = &t
	}

	summary, err := h.svc.GetMetricsSummary(r.Context(), tenant.WorkspaceID, fromPtr, toPtr)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func maxInt(v, fallback int) int {
	if v <= 0 {
		return fallback
	}
	return v
}
