package gateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/crypto"
	"zel/internal/policy"
	"zel/internal/redact"
	"zel/internal/vault"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TargetResolver abstracts capability resolution so Engine works with PostgreSQL or test doubles.
type TargetResolver interface {
	Resolve(ctx context.Context, req ResolveRequest) (ResolvedTarget, error)
}

// ExecutionRepository abstracts persistence for `executions` rows.
type ExecutionRepository interface {
	Create(ctx context.Context, rec ExecutionRecord) error
	Complete(
		ctx context.Context,
		execID, workspaceID string,
		status ExecutionStatus,
		upstreamStatusCode *int,
		latencyMs int64,
		errCode, errMsg *string,
	) error
	GetByID(ctx context.Context, workspaceID, execID string) (ExecutionRecord, error)
	List(ctx context.Context, workspaceID string, f ListExecutionsFilter) ([]ExecutionRecord, error)
}

// RateLimitError wraps ErrRateLimited with the backoff duration for HTTP Retry-After headers.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("%s: retry after %s", ErrRateLimited.Error(), e.RetryAfter.Round(time.Millisecond))
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// ExecuteRequest captures the normalized runtime invocation input entering the Gateway.
type ExecuteRequest struct {
	WorkspaceID           string
	CapabilityID          string
	ApplicationID         string
	ApplicationSlug       string
	CapabilityName        string
	Mode                  ExecutionMode
	Arguments             map[string]any
	RequestID             string
	ActorType             string
	ActorID               string
	APIKeyID              string
	Role                  string
	GrantedScopes         []string
	AllowedApplicationIDs []string
	DelegatedScopes       []string
	ExecutionID           string
	ConfirmationToken     string
	PrincipalID           *string
}

// ExecuteResponse is the structured result returned by the Execution Gateway.
type ExecuteResponse struct {
	ExecutionID        string          `json:"execution_id"`
	RequestID          string          `json:"request_id,omitempty"`
	WorkspaceID        string          `json:"workspace_id"`
	ApplicationID      string          `json:"application_id"`
	ApplicationSlug    string          `json:"application_slug"`
	VersionID          *string         `json:"version_id,omitempty"`
	CapabilityID       string          `json:"capability_id"`
	CapabilityName     string          `json:"capability_name"`
	Mode               ExecutionMode   `json:"mode"`
	Status             ExecutionStatus `json:"status"`
	Output             any             `json:"output"`
	UpstreamStatusCode *int            `json:"upstream_status_code,omitempty"`
	LatencyMs          int64           `json:"latency_ms"`
}

type ConfirmationRequiredError struct {
	ExecutionID       string     `json:"execution_id"`
	CapabilityID      string     `json:"capability_id"`
	CapabilityName    string     `json:"capability_name"`
	RiskLevel         string     `json:"risk_level"`
	ConfirmationToken string     `json:"confirmation_token"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	Message           string     `json:"message"`
}

func (e *ConfirmationRequiredError) Error() string { return e.Message }

type ConfirmRequest struct {
	WorkspaceID           string
	ExecutionID           string
	ConfirmationToken     string
	ActorType             string
	ActorID               string
	Role                  string
	APIKeyID              string
	PrincipalID           *string
	AllowedApplicationIDs []string
	GrantedScopes         []string
	DelegatedScopes       []string
}

// Engine is the stateless Data Plane orchestrator for capability invocations.
type Engine struct {
	resolver      TargetResolver
	store         ExecutionRepository
	limiter       *ExecutionLimiter
	router        *Router
	custody       *CredentialCustody
	injector      *AuthInjector
	policyEngine  *policy.Engine
	auditRecorder AuditRecorder
}

// InputValidationError wraps ErrInvalidInput with structured JSON Schema field diagnostics.
type InputValidationError struct {
	Issues []capability.ValidationIssue `json:"issues"`
}

func (e *InputValidationError) Error() string {
	ve := &capability.ValidationError{Issues: e.Issues}
	return fmt.Sprintf("%s: %s", ErrInvalidInput.Error(), ve.Error())
}

func (e *InputValidationError) Unwrap() error {
	return ErrInvalidInput
}

type redactedError struct {
	message string
	err     error
}

func (e *redactedError) Error() string {
	return e.message
}

func (e *redactedError) Unwrap() error {
	return e.err
}

func scrubError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	return &redactedError{
		message: redact.String(err.Error(), secrets...),
		err:     err,
	}
}

// NewEngine constructs a PostgreSQL-backed Execution Gateway engine.
func NewEngine(pool *pgxpool.Pool, limiter *ExecutionLimiter, router *Router, vaultServices ...*vault.Service) *Engine {
	if limiter == nil {
		limiter = NewExecutionLimiter(DefaultWorkspaceExecutionRPM)
	}
	if router == nil {
		router = NewRouter()
	}
	var custody *CredentialCustody
	if len(vaultServices) > 0 && vaultServices[0] != nil {
		custody = NewCredentialCustody(vaultServices[0])
	} else if cipher, cipherErr := crypto.NewCipherFromEnv(os.Getenv("ZEL_ENCRYPTION_KEY")); cipherErr == nil {
		vaultSvc := vault.NewService(pool, cipher)
		custody = NewCredentialCustody(vaultSvc)
	}
	return &Engine{
		resolver:     NewResolver(pool),
		store:        NewExecutionStore(pool),
		limiter:      limiter,
		router:       router,
		custody:      custody,
		injector:     NewAuthInjector(),
		policyEngine: policy.NewEngine(pool),
	}
}

// NewEngineFull constructs an engine with policy and audit dependencies.
func NewEngineFull(pool *pgxpool.Pool, limiter *ExecutionLimiter, router *Router, vaultSvc *vault.Service, policyEngine *policy.Engine, auditRecorder AuditRecorder) *Engine {
	if limiter == nil {
		limiter = NewExecutionLimiter(DefaultWorkspaceExecutionRPM)
	}
	if router == nil {
		router = NewRouter()
	}
	if policyEngine == nil {
		policyEngine = policy.NewEngine(pool)
	}
	engine := &Engine{
		resolver:      NewResolver(pool),
		store:         NewExecutionStore(pool),
		limiter:       limiter,
		router:        router,
		policyEngine:  policyEngine,
		auditRecorder: auditRecorder,
		injector:      NewAuthInjector(),
	}
	if vaultSvc != nil {
		engine.custody = NewCredentialCustody(vaultSvc)
	}
	return engine
}

// NewEngineWithDeps allows injecting custom resolver/repository implementations in unit tests.
func NewEngineWithDeps(resolver TargetResolver, store ExecutionRepository, limiter *ExecutionLimiter, router *Router) *Engine {
	if limiter == nil {
		limiter = NewExecutionLimiter(DefaultWorkspaceExecutionRPM)
	}
	if router == nil {
		router = NewRouter()
	}
	return &Engine{
		resolver: resolver,
		store:    store,
		limiter:  limiter,
		router:   router,
	}
}

// Execute resolves the target capability, enforces rate limits and per-capability timeouts,
// routes the invocation through the appropriate adapter, and persists execution telemetry.
func (e *Engine) Execute(ctx context.Context, req ExecuteRequest) (ExecuteResponse, error) {
	if strings.TrimSpace(req.WorkspaceID) == "" {
		return ExecuteResponse{}, fmt.Errorf("%w: workspace_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(req.ActorID) == "" {
		return ExecuteResponse{}, fmt.Errorf("%w: actor_id is required", ErrInvalidInput)
	}
	actorType := strings.TrimSpace(req.ActorType)
	if actorType == "" {
		actorType = "developer"
	}
	mode := req.Mode
	if mode == "" {
		mode = ModeLive
	}

	if req.ExecutionID != "" && req.ConfirmationToken != "" {
		return e.ConfirmExecution(ctx, ConfirmRequest{
			WorkspaceID:           req.WorkspaceID,
			ExecutionID:           req.ExecutionID,
			ConfirmationToken:     req.ConfirmationToken,
			ActorType:             actorType,
			ActorID:               req.ActorID,
			Role:                  req.Role,
			APIKeyID:              req.APIKeyID,
			PrincipalID:           req.PrincipalID,
			AllowedApplicationIDs: req.AllowedApplicationIDs,
			GrantedScopes:         req.GrantedScopes,
			DelegatedScopes:       req.DelegatedScopes,
		})
	}

	args := req.Arguments
	if args == nil {
		args = map[string]any{}
	}

	execID, err := NewExecutionID()
	if err != nil {
		return ExecuteResponse{}, err
	}

	target, err := e.resolver.Resolve(ctx, ResolveRequest{
		WorkspaceID:     req.WorkspaceID,
		CapabilityID:    req.CapabilityID,
		ApplicationSlug: req.ApplicationSlug,
		CapabilityName:  req.CapabilityName,
		Mode:            mode,
	})
	if err != nil {
		return ExecuteResponse{}, err
	}
	if req.ApplicationID != "" && target.ApplicationID != req.ApplicationID {
		return ExecuteResponse{}, ErrForbidden
	}

	if valErr := capability.ValidateInput(target.Capability.InputSchema, args); valErr != nil {
		var schemaErr *capability.ValidationError
		if errors.As(valErr, &schemaErr) {
			return ExecuteResponse{}, &InputValidationError{Issues: schemaErr.Issues}
		}
		return ExecuteResponse{}, fmt.Errorf("%w: %v", ErrInvalidInput, valErr)
	}

	now := time.Now().UTC()

	var evalEffectiveRPM *int
	if e.policyEngine != nil {
		eval, policyErr := e.policyEngine.Evaluate(ctx, policy.ActorContext{
			WorkspaceID:           target.WorkspaceID,
			ApplicationID:         target.ApplicationID,
			ActorType:             actorType,
			ActorID:               req.ActorID,
			APIKeyID:              req.APIKeyID,
			PrincipalID:           req.PrincipalID,
			Role:                  req.Role,
			AllowedApplicationIDs: req.AllowedApplicationIDs,
			GrantedScopes:         req.GrantedScopes,
			DelegatedScopes:       req.DelegatedScopes,
		}, policy.TargetContext{
			ApplicationID:   target.ApplicationID,
			ApplicationName: target.ApplicationName,
			ApplicationSlug: target.ApplicationSlug,
			AppStatus:       target.AppStatus,
			Mode:            string(mode),
			Capability:      target.Capability,
		})
		evalEffectiveRPM = eval.EffectiveRateLimitRPM
		appID, capID := target.ApplicationID, target.Capability.ID
		baseAudit := AuditEvent{
			WorkspaceID:   target.WorkspaceID,
			ApplicationID: &appID,
			CapabilityID:  &capID,
			ExecutionID:   &execID,
			RequestID:     req.RequestID,
			ActorType:     actorType,
			ActorID:       req.ActorID,
			LatencyMs:     0,
		}
		if policyErr != nil {
			status := StatusDenied
			errCode := "policy_denied"
			errMsg := redact.String(policyErr.Error())
			_ = e.store.Create(ctx, ExecutionRecord{
				ID: execID, WorkspaceID: target.WorkspaceID, ApplicationID: target.ApplicationID,
				VersionID: target.VersionID, CapabilityID: target.Capability.ID,
				RequestID: req.RequestID, ActorType: actorType, ActorID: req.ActorID,
				PrincipalID: req.PrincipalID, Mode: mode, Status: status,
				Arguments: args, LatencyMs: 0, ErrorCode: &errCode, ErrorMessage: &errMsg,
				CreatedAt: now, CompletedAt: &now,
			})
			baseAudit.EventType = AuditEventDenied
			baseAudit.Decision = "deny"
			baseAudit.Outcome = "denied"
			baseAudit.Metadata = map[string]any{"reason": errMsg}
			if e.auditRecorder != nil {
				_ = e.auditRecorder.Record(ctx, baseAudit)
			}
			switch {
			case errors.Is(policyErr, policy.ErrInsufficientScope):
				return ExecuteResponse{}, fmt.Errorf("%w: %v", ErrInsufficientScope, policyErr)
			case errors.Is(policyErr, policy.ErrApplicationNotAllowed):
				return ExecuteResponse{}, ErrNotPublished
			case errors.Is(policyErr, policy.ErrCapabilityDisabled):
				return ExecuteResponse{}, ErrCapabilityDisabled
			case errors.Is(policyErr, policy.ErrInsufficientRole):
				return ExecuteResponse{}, ErrForbidden
			case errors.Is(policyErr, policy.ErrApplicationNotAllowedForAgent):
				return ExecuteResponse{}, ErrForbidden
			default:
				return ExecuteResponse{}, ErrForbidden
			}
		}
		if eval.Decision == policy.DecisionConfirmationRequired {
			_ = e.store.Create(ctx, ExecutionRecord{
				ID: execID, WorkspaceID: target.WorkspaceID, ApplicationID: target.ApplicationID,
				VersionID: target.VersionID, CapabilityID: target.Capability.ID,
				RequestID: req.RequestID, ActorType: actorType, ActorID: req.ActorID,
				PrincipalID: req.PrincipalID, Mode: mode, Status: StatusPendingConfirmation,
				ConfirmationTokenHash: &eval.ConfirmationTokenHash,
				ConfirmationExpiresAt: eval.ConfirmationExpiresAt,
				Arguments:             args, LatencyMs: 0, CreatedAt: now,
			})
			baseAudit.EventType = AuditEventConfirmationRequired
			baseAudit.Decision = "confirmation_required"
			baseAudit.Outcome = "pending"
			baseAudit.Metadata = map[string]any{"confirmation_expires_at": eval.ConfirmationExpiresAt}
			if e.auditRecorder != nil {
				_ = e.auditRecorder.Record(ctx, baseAudit)
			}
			return ExecuteResponse{
					ExecutionID: execID, RequestID: req.RequestID, WorkspaceID: target.WorkspaceID,
					ApplicationID: target.ApplicationID, ApplicationSlug: target.ApplicationSlug,
					VersionID: target.VersionID, CapabilityID: target.Capability.ID,
					CapabilityName: target.Capability.Name, Mode: mode, Status: StatusPendingConfirmation,
				}, &ConfirmationRequiredError{
					ExecutionID: execID, CapabilityID: target.Capability.ID,
					CapabilityName: target.Capability.Name, RiskLevel: string(target.Capability.RiskLevel),
					ConfirmationToken: eval.ConfirmationToken, ExpiresAt: eval.ConfirmationExpiresAt,
					Message: eval.Reason,
				}
		}
		if eval.Decision == policy.DecisionAllow {
			appID, capID := target.ApplicationID, target.Capability.ID
			eventType := AuditEventAllowed
			if mode == ModeTest {
				eventType = AuditEventTestRun
			}
			if e.auditRecorder != nil {
				_ = e.auditRecorder.Record(ctx, AuditEvent{
					WorkspaceID: target.WorkspaceID, ApplicationID: &appID, CapabilityID: &capID,
					ExecutionID: &execID, RequestID: req.RequestID, ActorType: actorType, ActorID: req.ActorID,
					EventType: eventType, Decision: "allow", Outcome: "authorized",
				})
			}
		}
	}

	// Enforce two-tier workspace + per-capability token-bucket rate limits before network I/O.
	if allowed, retryAfter := e.limiter.AllowWithLimit(target.WorkspaceID, target.Capability.ID, evalEffectiveRPM, target.Capability.RateLimitRPM); !allowed {
		errCode := "rate_limit_exceeded"
		errMsg := fmt.Sprintf("rate limit exceeded; retry after %s", retryAfter.Round(time.Millisecond))
		completedAt := time.Now().UTC()
		_ = e.store.Create(ctx, ExecutionRecord{
			ID:            execID,
			WorkspaceID:   target.WorkspaceID,
			ApplicationID: target.ApplicationID,
			VersionID:     target.VersionID,
			CapabilityID:  target.Capability.ID,
			RequestID:     req.RequestID,
			ActorType:     actorType,
			ActorID:       req.ActorID,
			PrincipalID:   req.PrincipalID,
			Mode:          mode,
			Status:        StatusDenied,
			LatencyMs:     0,
			ErrorCode:     &errCode,
			ErrorMessage:  &errMsg,
			CreatedAt:     now,
			CompletedAt:   &completedAt,
		})
		return ExecuteResponse{
			ExecutionID:     execID,
			RequestID:       req.RequestID,
			WorkspaceID:     target.WorkspaceID,
			ApplicationID:   target.ApplicationID,
			ApplicationSlug: target.ApplicationSlug,
			VersionID:       target.VersionID,
			CapabilityID:    target.Capability.ID,
			CapabilityName:  target.Capability.Name,
			Mode:            mode,
			Status:          StatusDenied,
		}, &RateLimitError{RetryAfter: retryAfter}
	}

	// Persist the execution record prior to outbound dispatch so correlation IDs are durable.
	inFlightCode := "in_flight"
	if err := e.store.Create(ctx, ExecutionRecord{
		ID:            execID,
		WorkspaceID:   target.WorkspaceID,
		ApplicationID: target.ApplicationID,
		VersionID:     target.VersionID,
		CapabilityID:  target.Capability.ID,
		RequestID:     req.RequestID,
		ActorType:     actorType,
		ActorID:       req.ActorID,
		PrincipalID:   req.PrincipalID,
		Mode:          mode,
		Status:        StatusFailed,
		ErrorCode:     &inFlightCode,
		CreatedAt:     now,
	}); err != nil {
		return ExecuteResponse{}, err
	}

	timeoutMs := clampTimeoutMs(target.Capability.TimeoutMs)
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	var (
		decryptedCred vault.DecryptedCredential
		activeSecrets []string
	)
	if e.custody != nil {
		resolvedCred, credErr := e.custody.ResolveConnectionCredential(execCtx, target)
		if credErr != nil {
			status, errCode, errMsg, upstreamStatus, wrappedErr := classifyExecutionError(execCtx, credErr, timeoutMs)
			errMsg = redact.String(errMsg)
			_ = e.store.Complete(ctx, execID, target.WorkspaceID, status, upstreamStatus, 0, &errCode, &errMsg)
			if wrappedErr != nil {
				wrappedErr = scrubError(wrappedErr)
			}
			return ExecuteResponse{
				ExecutionID:     execID,
				RequestID:       req.RequestID,
				WorkspaceID:     target.WorkspaceID,
				ApplicationID:   target.ApplicationID,
				ApplicationSlug: target.ApplicationSlug,
				VersionID:       target.VersionID,
				CapabilityID:    target.Capability.ID,
				CapabilityName:  target.Capability.Name,
				Mode:            mode,
				Status:          status,
			}, wrappedErr
		}
		decryptedCred = resolvedCred
		activeSecrets = ExtractSecretValues(resolvedCred)
	}

	inv := Invocation{
		ExecutionID:   execID,
		RequestID:     req.RequestID,
		WorkspaceID:   target.WorkspaceID,
		ApplicationID: target.ApplicationID,
		VersionID:     target.VersionID,
		Mode:          mode,
		Capability:    target.Capability,
		Connection:    target.Connection,
		Credential:    decryptedCred,
		ActiveSecrets: activeSecrets,
		Arguments:     args,
		ActorType:     actorType,
		ActorID:       req.ActorID,
		PrincipalID:   req.PrincipalID,
	}

	start := time.Now()
	result, routeErr := e.router.Route(execCtx, inv)
	latencyMs := time.Since(start).Milliseconds()

	if routeErr != nil {
		status, errCode, errMsg, upstreamStatus, wrappedErr := classifyExecutionError(execCtx, routeErr, timeoutMs)
		errMsg = redact.String(errMsg, activeSecrets...)
		if wrappedErr != nil {
			wrappedErr = scrubError(wrappedErr, activeSecrets...)
		}
		_ = e.store.Complete(ctx, execID, target.WorkspaceID, status, upstreamStatus, latencyMs, &errCode, &errMsg)
		if e.auditRecorder != nil {
			appID, capID := target.ApplicationID, target.Capability.ID
			_ = e.auditRecorder.Record(ctx, AuditEvent{
				WorkspaceID: target.WorkspaceID, ApplicationID: &appID, CapabilityID: &capID,
				ExecutionID: &execID, RequestID: req.RequestID, ActorType: actorType, ActorID: req.ActorID,
				EventType: AuditEventFailed, Decision: "allow", Outcome: "failed",
				UpstreamStatusCode: upstreamStatus, LatencyMs: latencyMs,
				Metadata: map[string]any{"error_code": errCode, "error_message": errMsg},
			}, activeSecrets...)
		}

		return ExecuteResponse{
			ExecutionID:        execID,
			RequestID:          req.RequestID,
			WorkspaceID:        target.WorkspaceID,
			ApplicationID:      target.ApplicationID,
			ApplicationSlug:    target.ApplicationSlug,
			VersionID:          target.VersionID,
			CapabilityID:       target.Capability.ID,
			CapabilityName:     target.Capability.Name,
			Mode:               mode,
			Status:             status,
			UpstreamStatusCode: upstreamStatus,
			LatencyMs:          latencyMs,
		}, wrappedErr
	}

	if err := e.store.Complete(ctx, execID, target.WorkspaceID, StatusSucceeded, result.UpstreamStatusCode, latencyMs, nil, nil); err != nil {
		return ExecuteResponse{}, err
	}
	if e.auditRecorder != nil {
		appID, capID := target.ApplicationID, target.Capability.ID
		_ = e.auditRecorder.Record(ctx, AuditEvent{
			WorkspaceID: target.WorkspaceID, ApplicationID: &appID, CapabilityID: &capID,
			ExecutionID: &execID, RequestID: req.RequestID, ActorType: actorType, ActorID: req.ActorID,
			EventType: AuditEventSucceeded, Decision: "allow", Outcome: "succeeded",
			UpstreamStatusCode: result.UpstreamStatusCode, LatencyMs: latencyMs,
		}, activeSecrets...)
	}

	return ExecuteResponse{
		ExecutionID:        execID,
		RequestID:          req.RequestID,
		WorkspaceID:        target.WorkspaceID,
		ApplicationID:      target.ApplicationID,
		ApplicationSlug:    target.ApplicationSlug,
		VersionID:          target.VersionID,
		CapabilityID:       target.Capability.ID,
		CapabilityName:     target.Capability.Name,
		Mode:               mode,
		Status:             StatusSucceeded,
		Output:             result.Output,
		UpstreamStatusCode: result.UpstreamStatusCode,
		LatencyMs:          latencyMs,
	}, nil
}

// ConfirmExecution atomically consumes a HITL token and dispatches the pending call once.
func (e *Engine) ConfirmExecution(ctx context.Context, req ConfirmRequest) (ExecuteResponse, error) {
	consumer, ok := e.store.(interface {
		ConsumeConfirmation(context.Context, string, string, string) (ExecutionRecord, error)
	})
	if !ok {
		return ExecuteResponse{}, ErrInvalidConfirmation
	}
	pending, err := e.store.GetByID(ctx, req.WorkspaceID, req.ExecutionID)
	if err != nil {
		return ExecuteResponse{}, ErrInvalidConfirmation
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	actorMismatch := pending.ActorID != req.ActorID
	if req.ActorType != "" && pending.ActorType != req.ActorType {
		actorMismatch = true
	}
	if actorMismatch {
		if role != "owner" && role != "maintainer" {
			return ExecuteResponse{}, ErrForbidden
		}
	}

	target, err := e.resolver.Resolve(ctx, ResolveRequest{
		WorkspaceID:  req.WorkspaceID,
		CapabilityID: pending.CapabilityID,
		Mode:         pending.Mode,
	})
	if err != nil {
		return ExecuteResponse{}, err
	}
	if req.ActorType == "agent" && e.policyEngine != nil {
		_, policyErr := e.policyEngine.Evaluate(ctx, policy.ActorContext{
			WorkspaceID:           req.WorkspaceID,
			ApplicationID:         target.ApplicationID,
			ActorType:             req.ActorType,
			ActorID:               req.ActorID,
			PrincipalID:           req.PrincipalID,
			AllowedApplicationIDs: req.AllowedApplicationIDs,
			GrantedScopes:         req.GrantedScopes,
			DelegatedScopes:       req.DelegatedScopes,
		}, policy.TargetContext{
			ApplicationID:   target.ApplicationID,
			AppStatus:       target.AppStatus,
			Mode:            string(pending.Mode),
			Capability:      target.Capability,
			HasValidConfirm: true,
		})
		if policyErr != nil {
			return ExecuteResponse{}, ErrForbidden
		}
	}
	rec, err := consumer.ConsumeConfirmation(ctx, req.WorkspaceID, req.ExecutionID, policy.HashConfirmationToken(req.ConfirmationToken))
	if err != nil {
		return ExecuteResponse{}, fmt.Errorf("%w", ErrInvalidConfirmation)
	}

	timeoutMs := clampTimeoutMs(target.Capability.TimeoutMs)
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	var decryptedCred vault.DecryptedCredential
	var activeSecrets []string
	if e.custody != nil {
		decryptedCred, err = e.custody.ResolveConnectionCredential(execCtx, target)
		if err != nil {
			status, errCode, errMsg, upstreamStatus, wrapped := classifyExecutionError(execCtx, err, timeoutMs)
			errMsg = redact.String(errMsg)
			_ = e.store.Complete(ctx, rec.ID, rec.WorkspaceID, status, upstreamStatus, 0, &errCode, &errMsg)
			return ExecuteResponse{ExecutionID: rec.ID, Status: status}, scrubError(wrapped)
		}
		activeSecrets = ExtractSecretValues(decryptedCred)
	}

	inv := Invocation{
		ExecutionID:   rec.ID,
		RequestID:     rec.RequestID,
		WorkspaceID:   rec.WorkspaceID,
		ApplicationID: rec.ApplicationID,
		VersionID:     rec.VersionID,
		Mode:          rec.Mode,
		Capability:    target.Capability,
		Connection:    target.Connection,
		Credential:    decryptedCred,
		ActiveSecrets: activeSecrets,
		Arguments:     rec.Arguments,
		ActorType:     rec.ActorType,
		ActorID:       rec.ActorID,
		PrincipalID:   rec.PrincipalID,
	}
	start := time.Now()
	result, routeErr := e.router.Route(execCtx, inv)
	latency := time.Since(start).Milliseconds()
	appID, capID := rec.ApplicationID, rec.CapabilityID
	if routeErr != nil {
		status, errCode, errMsg, upstreamStatus, wrapped := classifyExecutionError(execCtx, routeErr, timeoutMs)
		errMsg = redact.String(errMsg, activeSecrets...)
		_ = e.store.Complete(ctx, rec.ID, rec.WorkspaceID, status, upstreamStatus, latency, &errCode, &errMsg)
		if e.auditRecorder != nil {
			_ = e.auditRecorder.Record(ctx, AuditEvent{
				WorkspaceID: rec.WorkspaceID, ApplicationID: &appID, CapabilityID: &capID,
				ExecutionID: &rec.ID, RequestID: rec.RequestID, ActorType: rec.ActorType, ActorID: rec.ActorID,
				EventType: AuditEventFailed, Decision: "allow", Outcome: "failed",
				UpstreamStatusCode: upstreamStatus, LatencyMs: latency,
				Metadata: map[string]any{"error_code": errCode, "error_message": errMsg},
			}, activeSecrets...)
		}
		return ExecuteResponse{
			ExecutionID: rec.ID, RequestID: rec.RequestID, WorkspaceID: rec.WorkspaceID,
			ApplicationID: rec.ApplicationID, CapabilityID: rec.CapabilityID,
			CapabilityName: target.Capability.Name, Mode: rec.Mode, Status: status,
			UpstreamStatusCode: upstreamStatus, LatencyMs: latency,
		}, scrubError(wrapped, activeSecrets...)
	}
	if err := e.store.Complete(ctx, rec.ID, rec.WorkspaceID, StatusSucceeded, result.UpstreamStatusCode, latency, nil, nil); err != nil {
		return ExecuteResponse{}, err
	}
	if e.auditRecorder != nil {
		_ = e.auditRecorder.Record(ctx, AuditEvent{
			WorkspaceID: rec.WorkspaceID, ApplicationID: &appID, CapabilityID: &capID,
			ExecutionID: &rec.ID, RequestID: rec.RequestID, ActorType: rec.ActorType, ActorID: rec.ActorID,
			EventType: AuditEventSucceeded, Decision: "allow", Outcome: "succeeded",
			UpstreamStatusCode: result.UpstreamStatusCode, LatencyMs: latency,
		}, activeSecrets...)
	}
	return ExecuteResponse{
		ExecutionID: rec.ID, RequestID: rec.RequestID, WorkspaceID: rec.WorkspaceID,
		ApplicationID: rec.ApplicationID, CapabilityID: rec.CapabilityID,
		CapabilityName: target.Capability.Name, Mode: rec.Mode, Status: StatusSucceeded,
		Output: result.Output, UpstreamStatusCode: result.UpstreamStatusCode, LatencyMs: latency,
	}, nil
}

// GetExecution retrieves a single workspace-scoped execution record.
func (e *Engine) GetExecution(ctx context.Context, workspaceID, execID string) (ExecutionRecord, error) {
	return e.store.GetByID(ctx, workspaceID, execID)
}

// ListExecutions returns filtered execution history for a workspace.
func (e *Engine) ListExecutions(ctx context.Context, workspaceID string, f ListExecutionsFilter) ([]ExecutionRecord, error) {
	return e.store.List(ctx, workspaceID, f)
}

func clampTimeoutMs(ms int) int {
	if ms <= 0 {
		return capability.DefaultTimeoutMs
	}
	if ms < capability.MinTimeoutMs {
		return capability.MinTimeoutMs
	}
	if ms > capability.MaxTimeoutMs {
		return capability.MaxTimeoutMs
	}
	return ms
}

func classifyExecutionError(execCtx context.Context, err error, timeoutMs int) (ExecutionStatus, string, string, *int, error) {
	var adapterErr *AdapterError
	hasAdapterErr := errors.As(err, &adapterErr)

	var upstreamStatus *int
	if hasAdapterErr {
		upstreamStatus = adapterErr.UpstreamStatusCode
	}

	if errors.Is(err, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) || (hasAdapterErr && adapterErr.TimedOut) {
		msg := fmt.Sprintf("upstream execution timed out after %dms", timeoutMs)
		return StatusTimedOut, "upstream_timeout", msg, upstreamStatus, fmt.Errorf("%w: %s", ErrUpstreamTimeout, msg)
	}

	if errors.Is(err, ErrCredentialRevoked) {
		return StatusDenied, "credential_revoked", err.Error(), upstreamStatus, err
	}
	if errors.Is(err, ErrConnectionMissing) {
		return StatusFailed, "connection_missing", err.Error(), upstreamStatus, err
	}
	if errors.Is(err, ErrInvalidInput) {
		return StatusFailed, "invalid_input", err.Error(), upstreamStatus, err
	}
	if errors.Is(err, ErrConnectorUnavailable) {
		return StatusFailed, "connector_unavailable", err.Error(), upstreamStatus, err
	}
	if errors.Is(err, ErrUnsupportedProtocol) {
		return StatusFailed, "unsupported_protocol", err.Error(), upstreamStatus, err
	}
	if errors.Is(err, ErrUnsupportedNetworkMode) {
		return StatusFailed, "unsupported_network_mode", err.Error(), upstreamStatus, err
	}

	if hasAdapterErr {
		code := adapterErr.Code
		if code == "" {
			code = "upstream_error"
		}
		msg := adapterErr.Error()
		return StatusFailed, code, msg, upstreamStatus, fmt.Errorf("%w: %s", ErrUpstreamFailed, msg)
	}

	return StatusFailed, "upstream_error", err.Error(), upstreamStatus, fmt.Errorf("%w: %w", ErrUpstreamFailed, err)
}
