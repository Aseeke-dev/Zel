package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"zel/internal/redact"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	AuditEventAllowed              = "execution.allowed"
	AuditEventDenied               = "execution.denied"
	AuditEventConfirmationRequired = "execution.confirmation_required"
	AuditEventSucceeded            = "execution.succeeded"
	AuditEventFailed               = "execution.failed"
	AuditEventTestRun              = "execution.test_run"
)

type AuditEvent struct {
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

type AuditRecorder interface {
	Record(ctx context.Context, ev AuditEvent, secrets ...string) error
}

func NewAuditEventID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate audit event id: %w", err)
	}
	return "aud_" + hex.EncodeToString(b), nil
}

type PGAuditRecorder struct{ pool *pgxpool.Pool }

func NewPGAuditRecorder(pool *pgxpool.Pool) *PGAuditRecorder {
	return &PGAuditRecorder{pool: pool}
}

func (r *PGAuditRecorder) Record(ctx context.Context, ev AuditEvent, secrets ...string) error {
	if r == nil || r.pool == nil {
		return nil
	}
	if ev.ID == "" {
		id, err := NewAuditEventID()
		if err != nil {
			return err
		}
		ev.ID = id
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	ev.Decision = redact.String(ev.Decision, secrets...)
	ev.Outcome = redact.String(ev.Outcome, secrets...)
	metaJSON := []byte(`{}`)
	if len(ev.Metadata) > 0 {
		scrubbed := redact.JSONValue(ev.Metadata, secrets...)
		encoded, err := json.Marshal(scrubbed)
		if err != nil {
			return fmt.Errorf("marshal audit metadata: %w", err)
		}
		metaJSON = encoded
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO audit_events (
			id, workspace_id, application_id, capability_id, execution_id,
			request_id, actor_type, actor_id, event_type, decision,
			outcome, upstream_status_code, latency_ms, metadata, created_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
	`, ev.ID, ev.WorkspaceID, ev.ApplicationID, ev.CapabilityID, ev.ExecutionID,
		ev.RequestID, ev.ActorType, ev.ActorID, ev.EventType, ev.Decision,
		ev.Outcome, ev.UpstreamStatusCode, ev.LatencyMs, metaJSON, ev.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert audit event %s: %w", ev.ID, err)
	}
	return nil
}
