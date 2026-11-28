package github

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const nullCommitSHA = "0000000000000000000000000000000000000000"

// DeploymentTriggerRequest carries validated GitHub push metadata to the Deployment Orchestrator.
type DeploymentTriggerRequest struct {
	WorkspaceID    string
	ApplicationID  string
	CommitSHA      string
	Branch         string
	DeliveryID     string
	PusherName     string
	IdempotencyKey string
}

// TriggeredDeployment summarizes a deployment enqueued from a GitHub webhook.
type TriggeredDeployment struct {
	ApplicationID string `json:"application_id"`
	DeploymentID  string `json:"deployment_id"`
	Status        string `json:"status"`
}

// DeploymentTrigger abstracts handing off validated repository events to the Deployment Orchestrator.
type DeploymentTrigger interface {
	TriggerGitHubDeployment(ctx context.Context, req DeploymentTriggerRequest) (TriggeredDeployment, error)
}

// SetDeploymentTrigger attaches the control-plane deployment orchestrator to the GitHub service.
func (s *Service) SetDeploymentTrigger(trigger DeploymentTrigger) {
	s.trigger = trigger
}

// WebhookResult describes the outcome of processing an incoming GitHub webhook request.
type WebhookResult struct {
	DeliveryID  string                `json:"delivery_id"`
	EventType   string                `json:"event_type"`
	Status      string                `json:"status"` // processed | ignored | duplicate
	Reason      string                `json:"reason,omitempty"`
	Deployments []TriggeredDeployment `json:"deployments,omitempty"`
}

type githubPushPayload struct {
	Ref        string `json:"ref"`
	After      string `json:"after"`
	Deleted    bool   `json:"deleted"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repository"`
	Pusher struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"pusher"`
	Sender struct {
		Login string `json:"login"`
	} `json:"sender"`
}

// HandleWebhook authenticates, filters, deduplicates, and processes an incoming GitHub webhook.
func (s *Service) HandleWebhook(
	ctx context.Context,
	eventType, deliveryID, signatureHeader string,
	rawBody []byte,
) (WebhookResult, error) {
	eventType = strings.TrimSpace(eventType)
	deliveryID = strings.TrimSpace(deliveryID)

	if eventType == "" || deliveryID == "" {
		return WebhookResult{}, fmt.Errorf("%w: X-GitHub-Event and X-GitHub-Delivery headers are required", ErrInvalidInput)
	}

	// 1. Deduplicate repeated webhook deliveries using X-GitHub-Delivery UUID.
	if existing, found, err := s.store.GetWebhookDelivery(ctx, deliveryID); err != nil {
		return WebhookResult{}, err
	} else if found {
		var existingDeps []TriggeredDeployment
		if existing.DeploymentID != "" && existing.ApplicationID != "" {
			existingDeps = append(existingDeps, TriggeredDeployment{
				ApplicationID: existing.ApplicationID,
				DeploymentID:  existing.DeploymentID,
				Status:        "queued",
			})
		}
		return WebhookResult{
			DeliveryID:  deliveryID,
			EventType:   eventType,
			Status:      "duplicate",
			Reason:      "delivery already processed",
			Deployments: existingDeps,
		}, nil
	}

	// 2. Extract repository identity to locate connected applications and signing secrets.
	var payload githubPushPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return WebhookResult{}, fmt.Errorf("%w: malformed webhook json payload: %v", ErrInvalidInput, err)
	}
	repoFullName := strings.TrimSpace(payload.Repository.FullName)
	if repoFullName == "" {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     "payload missing repository.full_name",
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     "payload missing repository.full_name",
		}, nil
	}

	bindings, err := s.store.ListRepositoriesByFullName(ctx, repoFullName)
	if err != nil {
		return WebhookResult{}, err
	}
	if len(bindings) == 0 {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:   deliveryID,
			EventType:    eventType,
			RepoFullName: repoFullName,
			Status:       "ignored",
			Reason:       "no connected application for repository",
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     "no connected application for repository",
		}, nil
	}

	// 3. Verify X-Hub-Signature-256 against the connected application webhook secret(s).
	var verifiedBindings []ApplicationRepository
	for _, b := range bindings {
		secret, decErr := s.cipher.DecryptString(b.WebhookSecretEncrypted)
		if decErr != nil {
			continue
		}
		if VerifyGitHubSignature(secret, rawBody, signatureHeader) {
			verifiedBindings = append(verifiedBindings, b)
		}
	}

	if len(verifiedBindings) == 0 {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:   deliveryID,
			EventType:    eventType,
			RepoFullName: repoFullName,
			Status:       "rejected",
			Reason:       "invalid or missing X-Hub-Signature-256",
		})
		return WebhookResult{}, fmt.Errorf("%w: invalid webhook signature", ErrUnauthorized)
	}

	// 4. Acknowledge GitHub webhook registration ping events cleanly.
	if eventType == "ping" {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:    deliveryID,
			EventType:     eventType,
			RepoFullName:  repoFullName,
			ApplicationID: verifiedBindings[0].ApplicationID,
			Status:        "processed",
			Reason:        "ping event acknowledged",
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "processed",
			Reason:     "ping event acknowledged",
		}, nil
	}

	// 5. Ignore non-push events.
	if eventType != "push" {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:    deliveryID,
			EventType:     eventType,
			RepoFullName:  repoFullName,
			ApplicationID: verifiedBindings[0].ApplicationID,
			Status:        "ignored",
			Reason:        fmt.Sprintf("unsupported event type %q", eventType),
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     fmt.Sprintf("unsupported event type %q", eventType),
		}, nil
	}

	// 6. Extract branch and commit SHA; ignore tag pushes and branch deletions.
	if !strings.HasPrefix(payload.Ref, "refs/heads/") {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:    deliveryID,
			EventType:     eventType,
			RepoFullName:  repoFullName,
			CommitSHA:     strings.TrimSpace(payload.After),
			ApplicationID: verifiedBindings[0].ApplicationID,
			Status:        "ignored",
			Reason:        fmt.Sprintf("ref %q is not a branch push", payload.Ref),
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     "non-branch ref ignored",
		}, nil
	}

	branch := strings.TrimPrefix(payload.Ref, "refs/heads/")
	commitSHA := strings.TrimSpace(payload.After)

	if payload.Deleted || commitSHA == "" || commitSHA == nullCommitSHA {
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:    deliveryID,
			EventType:     eventType,
			RepoFullName:  repoFullName,
			Branch:        branch,
			CommitSHA:     commitSHA,
			ApplicationID: verifiedBindings[0].ApplicationID,
			Status:        "ignored",
			Reason:        "branch deletion event ignored",
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     "branch deletion event ignored",
		}, nil
	}

	pusherName := strings.TrimSpace(payload.Pusher.Name)
	if pusherName == "" {
		pusherName = strings.TrimSpace(payload.Sender.Login)
	}

	// 7. Filter by auto_deploy_enabled and deploy_branch, then forward to Orchestrator.
	var triggered []TriggeredDeployment
	var ignoreReasons []string

	for _, binding := range verifiedBindings {
		if !binding.AutoDeployEnabled {
			ignoreReasons = append(ignoreReasons, fmt.Sprintf("app %s has auto_deploy disabled", binding.ApplicationID))
			continue
		}
		if branch != binding.DeployBranch {
			ignoreReasons = append(ignoreReasons, fmt.Sprintf("branch %q does not match deploy_branch %q", branch, binding.DeployBranch))
			continue
		}
		if s.trigger == nil {
			return WebhookResult{}, fmt.Errorf("deployment trigger is not configured")
		}

		res, trigErr := s.trigger.TriggerGitHubDeployment(ctx, DeploymentTriggerRequest{
			WorkspaceID:    binding.WorkspaceID,
			ApplicationID:  binding.ApplicationID,
			CommitSHA:      commitSHA,
			Branch:         branch,
			DeliveryID:     deliveryID,
			PusherName:     pusherName,
			IdempotencyKey: "github:" + deliveryID + ":" + binding.ApplicationID,
		})
		if trigErr != nil {
			return WebhookResult{}, fmt.Errorf("trigger deployment for app %s: %w", binding.ApplicationID, trigErr)
		}
		triggered = append(triggered, res)
	}

	if len(triggered) == 0 {
		reason := strings.Join(ignoreReasons, "; ")
		if reason == "" {
			reason = "no matching auto-deploy branch"
		}
		_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
			DeliveryID:    deliveryID,
			EventType:     eventType,
			RepoFullName:  repoFullName,
			Branch:        branch,
			CommitSHA:     commitSHA,
			ApplicationID: verifiedBindings[0].ApplicationID,
			Status:        "ignored",
			Reason:        reason,
		})
		return WebhookResult{
			DeliveryID: deliveryID,
			EventType:  eventType,
			Status:     "ignored",
			Reason:     reason,
		}, nil
	}

	_ = s.store.RecordWebhookDelivery(ctx, WebhookDelivery{
		DeliveryID:    deliveryID,
		EventType:     eventType,
		RepoFullName:  repoFullName,
		Branch:        branch,
		CommitSHA:     commitSHA,
		ApplicationID: triggered[0].ApplicationID,
		DeploymentID:  triggered[0].DeploymentID,
		Status:        "processed",
		Reason:        fmt.Sprintf("triggered %d deployment(s) for commit %s", len(triggered), commitSHA),
	})

	return WebhookResult{
		DeliveryID:  deliveryID,
		EventType:   eventType,
		Status:      "processed",
		Deployments: triggered,
	}, nil
}
