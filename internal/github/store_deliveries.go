package github

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// WebhookDelivery records an incoming GitHub webhook event and its processing outcome.
type WebhookDelivery struct {
	DeliveryID    string    `json:"delivery_id"`
	EventType     string    `json:"event_type"`
	RepoFullName  string    `json:"repo_full_name"`
	Branch        string    `json:"branch"`
	CommitSHA     string    `json:"commit_sha"`
	ApplicationID string    `json:"application_id,omitempty"`
	DeploymentID  string    `json:"deployment_id,omitempty"`
	Status        string    `json:"status"` // processed | ignored | rejected
	Reason        string    `json:"reason,omitempty"`
	ReceivedAt    time.Time `json:"received_at"`
}

func (s *Store) GetWebhookDelivery(ctx context.Context, deliveryID string) (WebhookDelivery, bool, error) {
	var d WebhookDelivery
	var appID *string
	err := s.pool.QueryRow(ctx, `
		SELECT delivery_id, event_type, repo_full_name, branch, commit_sha,
		       application_id, deployment_id, status, reason, received_at
		FROM webhook_deliveries
		WHERE delivery_id = $1
	`, deliveryID).Scan(
		&d.DeliveryID,
		&d.EventType,
		&d.RepoFullName,
		&d.Branch,
		&d.CommitSHA,
		&appID,
		&d.DeploymentID,
		&d.Status,
		&d.Reason,
		&d.ReceivedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return WebhookDelivery{}, false, nil
		}
		return WebhookDelivery{}, false, fmt.Errorf("get webhook delivery: %w", err)
	}
	if appID != nil {
		d.ApplicationID = *appID
	}
	return d, true, nil
}

// RecordWebhookDelivery inserts a delivery audit record. If delivery_id already exists,
// it is a no-op so concurrent duplicate deliveries never fail with a constraint error.
func (s *Store) RecordWebhookDelivery(ctx context.Context, d WebhookDelivery) error {
	var appID any
	if d.ApplicationID != "" {
		appID = d.ApplicationID
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO webhook_deliveries (
			delivery_id, event_type, repo_full_name, branch, commit_sha,
			application_id, deployment_id, status, reason
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (delivery_id) DO NOTHING
	`,
		d.DeliveryID,
		d.EventType,
		d.RepoFullName,
		d.Branch,
		d.CommitSHA,
		appID,
		d.DeploymentID,
		d.Status,
		d.Reason,
	)
	if err != nil {
		return fmt.Errorf("record webhook delivery: %w", err)
	}
	return nil
}
