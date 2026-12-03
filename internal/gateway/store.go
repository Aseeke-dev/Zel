package gateway

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ExecutionStore manages PostgreSQL persistence for Data Plane execution records.
type ExecutionStore struct {
	pool *pgxpool.Pool
}

func NewExecutionStore(pool *pgxpool.Pool) *ExecutionStore {
	return &ExecutionStore{pool: pool}
}

func (s *ExecutionStore) Create(ctx context.Context, rec ExecutionRecord) error {
	if rec.ID == "" {
		id, err := NewExecutionID()
		if err != nil {
			return err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Mode == "" {
		rec.Mode = ModeLive
	}

	_, err := s.pool.Exec(ctx, `
		INSERT INTO executions (
			id, workspace_id, application_id, version_id, capability_id,
			request_id, actor_type, actor_id, principal_id, mode, status,
			confirmation_token_hash, upstream_status_code, latency_ms,
			error_code, error_message, created_at, completed_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10, $11,
			$12, $13, $14,
			$15, $16, $17, $18
		)
	`,
		rec.ID, rec.WorkspaceID, rec.ApplicationID, rec.VersionID, rec.CapabilityID,
		rec.RequestID, rec.ActorType, rec.ActorID, rec.PrincipalID, string(rec.Mode), string(rec.Status),
		rec.ConfirmationTokenHash, rec.UpstreamStatusCode, rec.LatencyMs,
		rec.ErrorCode, rec.ErrorMessage, rec.CreatedAt, rec.CompletedAt,
	)
	if err != nil {
		return fmt.Errorf("insert execution %s: %w", rec.ID, err)
	}
	return nil
}

func (s *ExecutionStore) Complete(
	ctx context.Context,
	execID, workspaceID string,
	status ExecutionStatus,
	upstreamStatusCode *int,
	latencyMs int64,
	errCode, errMsg *string,
) error {
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE executions
		SET
			status = $3,
			upstream_status_code = $4,
			latency_ms = $5,
			error_code = $6,
			error_message = $7,
			completed_at = $8
		WHERE workspace_id = $1 AND id = $2
	`,
		workspaceID, execID, string(status), upstreamStatusCode, latencyMs, errCode, errMsg, now,
	)
	if err != nil {
		return fmt.Errorf("complete execution %s: %w", execID, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *ExecutionStore) GetByID(ctx context.Context, workspaceID, execID string) (ExecutionRecord, error) {
	var rec ExecutionRecord
	var modeStr, statusStr string

	err := s.pool.QueryRow(ctx, `
		SELECT
			id, workspace_id, application_id, version_id, capability_id,
			request_id, actor_type, actor_id, principal_id, mode, status,
			confirmation_token_hash, upstream_status_code, latency_ms,
			error_code, error_message, created_at, completed_at
		FROM executions
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, execID).Scan(
		&rec.ID, &rec.WorkspaceID, &rec.ApplicationID, &rec.VersionID, &rec.CapabilityID,
		&rec.RequestID, &rec.ActorType, &rec.ActorID, &rec.PrincipalID, &modeStr, &statusStr,
		&rec.ConfirmationTokenHash, &rec.UpstreamStatusCode, &rec.LatencyMs,
		&rec.ErrorCode, &rec.ErrorMessage, &rec.CreatedAt, &rec.CompletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ExecutionRecord{}, ErrNotFound
		}
		return ExecutionRecord{}, fmt.Errorf("get execution %s: %w", execID, err)
	}
	rec.Mode = ExecutionMode(modeStr)
	rec.Status = ExecutionStatus(statusStr)
	return rec, nil
}

func (s *ExecutionStore) List(ctx context.Context, workspaceID string, f ListExecutionsFilter) ([]ExecutionRecord, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	clauses := []string{"workspace_id = $1"}
	args := []any{workspaceID}
	argIdx := 2

	if f.ApplicationID != "" {
		clauses = append(clauses, "application_id = $"+strconv.Itoa(argIdx))
		args = append(args, f.ApplicationID)
		argIdx++
	}
	if f.CapabilityID != "" {
		clauses = append(clauses, "capability_id = $"+strconv.Itoa(argIdx))
		args = append(args, f.CapabilityID)
		argIdx++
	}
	if f.Status != "" {
		clauses = append(clauses, "status = $"+strconv.Itoa(argIdx))
		args = append(args, string(f.Status))
		argIdx++
	}
	if f.Mode != "" {
		clauses = append(clauses, "mode = $"+strconv.Itoa(argIdx))
		args = append(args, string(f.Mode))
		argIdx++
	}

	query := fmt.Sprintf(`
		SELECT
			id, workspace_id, application_id, version_id, capability_id,
			request_id, actor_type, actor_id, principal_id, mode, status,
			confirmation_token_hash, upstream_status_code, latency_ms,
			error_code, error_message, created_at, completed_at
		FROM executions
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, strings.Join(clauses, " AND "), argIdx, argIdx+1)
	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list executions: %w", err)
	}
	defer rows.Close()

	var out []ExecutionRecord
	for rows.Next() {
		var rec ExecutionRecord
		var modeStr, statusStr string
		if err := rows.Scan(
			&rec.ID, &rec.WorkspaceID, &rec.ApplicationID, &rec.VersionID, &rec.CapabilityID,
			&rec.RequestID, &rec.ActorType, &rec.ActorID, &rec.PrincipalID, &modeStr, &statusStr,
			&rec.ConfirmationTokenHash, &rec.UpstreamStatusCode, &rec.LatencyMs,
			&rec.ErrorCode, &rec.ErrorMessage, &rec.CreatedAt, &rec.CompletedAt,
		); err != nil {
			return nil, fmt.Errorf("scan execution row: %w", err)
		}
		rec.Mode = ExecutionMode(modeStr)
		rec.Status = ExecutionStatus(statusStr)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate execution rows: %w", err)
	}
	return out, nil
}
