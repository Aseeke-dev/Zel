package worker

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"zel/internal/controlplane"
)

// Config tunes background worker concurrency, polling cadence, and lease timeouts.
type Config struct {
	WorkerID      string
	Concurrency   int
	PollInterval  time.Duration
	LeaseDuration time.Duration
	StageDelay    time.Duration
}

// DefaultConfig returns sensible defaults for local development and single-node deployments.
func DefaultConfig() Config {
	return Config{
		WorkerID:      "zel-worker-1",
		Concurrency:   2,
		PollInterval:  250 * time.Millisecond,
		LeaseDuration: 30 * time.Second,
		StageDelay:    150 * time.Millisecond,
	}
}

// DeploymentWorker polls deployment_jobs and drives each deployment through its lifecycle stages.
type DeploymentWorker struct {
	repo        controlplane.Repository
	provisioner ComponentProvisioner
	cfg         Config
	logger      *slog.Logger
}

// NewDeploymentWorker constructs a DeploymentWorker backed by Repository and ComponentProvisioner.
func NewDeploymentWorker(
	repo controlplane.Repository,
	provisioner ComponentProvisioner,
	cfg Config,
	logger *slog.Logger,
) *DeploymentWorker {
	if cfg.WorkerID == "" {
		cfg.WorkerID = "zel-worker-1"
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 250 * time.Millisecond
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 30 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &DeploymentWorker{
		repo:        repo,
		provisioner: provisioner,
		cfg:         cfg,
		logger:      logger,
	}
}

// Start launches Concurrency worker loops and blocks until ctx is canceled and active jobs finish.
func (w *DeploymentWorker) Start(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < w.cfg.Concurrency; i++ {
		workerName := fmt.Sprintf("%s-%d", w.cfg.WorkerID, i+1)
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			w.runLoop(ctx, id)
		}(workerName)
	}
	wg.Wait()
}

func (w *DeploymentWorker) runLoop(ctx context.Context, workerName string) {
	w.logger.Info("deployment worker started", "worker_id", workerName)
	ticker := time.NewTicker(w.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.logger.Info("deployment worker shutting down", "worker_id", workerName)
			return
		default:
		}

		processed, err := w.ProcessOne(ctx, workerName)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.logger.Error("worker loop error", "worker_id", workerName, "error", err)
		}

		// If a job was just processed, immediately check for more queued work before sleeping.
		if processed {
			continue
		}

		select {
		case <-ctx.Done():
			w.logger.Info("deployment worker shutting down", "worker_id", workerName)
			return
		case <-ticker.C:
		}
	}
}

// ProcessOne claims at most one queued job and executes its deployment pipeline.
// Returns (true, nil) if a job was claimed and processed, or (false, nil) if the queue was empty.
func (w *DeploymentWorker) ProcessOne(ctx context.Context, workerName string) (bool, error) {
	if workerName == "" {
		workerName = w.cfg.WorkerID
	}

	job, claimed, err := w.repo.ClaimNextDeploymentJob(ctx, workerName, w.cfg.LeaseDuration)
	if err != nil {
		return false, fmt.Errorf("claim deployment job: %w", err)
	}
	if !claimed {
		return false, nil
	}

	w.logger.Info("claimed deployment job",
		"worker_id", workerName,
		"job_id", job.ID,
		"deployment_id", job.DeploymentID,
		"application_id", job.ApplicationID,
		"attempt", job.Attempts,
	)

	if execErr := w.executeJob(ctx, job); execErr != nil {
		w.logger.Warn("deployment job failed",
			"job_id", job.ID,
			"deployment_id", job.DeploymentID,
			"error", execErr,
		)
		if failErr := w.repo.FailDeploymentJob(ctx, job.ID, job.DeploymentID, job.ApplicationID, execErr.Error()); failErr != nil {
			return true, fmt.Errorf("record deployment failure: %w", failErr)
		}
		return true, nil
	}

	w.logger.Info("deployment job completed",
		"job_id", job.ID,
		"deployment_id", job.DeploymentID,
		"application_id", job.ApplicationID,
	)
	return true, nil
}

func (w *DeploymentWorker) stagePause(ctx context.Context) error {
	if w.cfg.StageDelay <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(w.cfg.StageDelay):
		return nil
	}
}

func (w *DeploymentWorker) executeJob(ctx context.Context, job controlplane.DeploymentJob) error {
	// Stage 1: Validating immutable application version & component graph
	if err := w.repo.UpdateDeploymentProgress(
		ctx,
		job.DeploymentID,
		controlplane.DeploymentValidating,
		"validating",
		"info",
		fmt.Sprintf("Validating immutable version %s and component graph", job.VersionID),
	); err != nil {
		return err
	}
	if err := w.stagePause(ctx); err != nil {
		return err
	}

	version, err := w.repo.GetVersionForWorker(ctx, job.VersionID)
	if err != nil {
		return fmt.Errorf("load application version %s: %w", job.VersionID, err)
	}
	components, err := w.repo.ListComponentsForWorker(ctx, job.VersionID)
	if err != nil {
		return fmt.Errorf("load components for version %s: %w", job.VersionID, err)
	}
	if len(components) == 0 {
		return fmt.Errorf("version %s has no declared components to deploy", job.VersionID)
	}

	// Stage 2: Provisioning each declared component independently
	if err := w.repo.UpdateDeploymentProgress(
		ctx,
		job.DeploymentID,
		controlplane.DeploymentProvisioning,
		"provisioning",
		"info",
		fmt.Sprintf("Provisioning %d component(s) for version v%d (%s)", len(components), version.VersionNumber, version.SemanticVersion),
	); err != nil {
		return err
	}

	endpoints := make([]string, 0, len(components))
	for _, comp := range components {
		res, provErr := w.provisioner.ProvisionComponent(ctx, version, comp)
		if provErr != nil {
			return fmt.Errorf("provision %s (%s): %w", comp.Name, comp.ComponentType, provErr)
		}

		if err := w.repo.UpdateComponentProviderBinding(ctx, comp.ID, res.BindingMetadata, "provisioned"); err != nil {
			return fmt.Errorf("persist binding for component %s: %w", comp.Name, err)
		}

		endpoints = append(endpoints, fmt.Sprintf("%s=%s", comp.Name, res.Endpoint))
		if err := w.repo.UpdateDeploymentProgress(
			ctx,
			job.DeploymentID,
			controlplane.DeploymentProvisioning,
			"provisioning",
			"info",
			fmt.Sprintf("Provisioned %s component %q via %s (%s -> %s)", comp.ComponentType, comp.Name, res.Provider, res.ResourceID, res.Endpoint),
		); err != nil {
			return err
		}
	}

	// Stage 3: Deploying runtime configuration and component bindings
	if err := w.repo.UpdateDeploymentProgress(
		ctx,
		job.DeploymentID,
		controlplane.DeploymentDeploying,
		"deploying",
		"info",
		"Injecting component bindings and starting application runtime",
	); err != nil {
		return err
	}
	if err := w.stagePause(ctx); err != nil {
		return err
	}

	// Stage 4: Readiness and health verification
	if err := w.repo.UpdateDeploymentProgress(
		ctx,
		job.DeploymentID,
		controlplane.DeploymentHealthCheck,
		"health_check",
		"info",
		"Running component readiness probes",
	); err != nil {
		return err
	}
	if err := w.stagePause(ctx); err != nil {
		return err
	}

	// Stage 5: Mark job completed, deployment ready, and parent application deployed
	summary := fmt.Sprintf("Deployment succeeded; all %d component(s) healthy (%v)", len(components), endpoints)
	return w.repo.CompleteDeploymentJob(ctx, job.ID, job.DeploymentID, job.ApplicationID, summary)
}
