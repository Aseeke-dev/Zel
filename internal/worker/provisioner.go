package worker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"zel/internal/controlplane"
)

// ProvisionResult captures non-secret provider metadata produced when a component is provisioned.
type ProvisionResult struct {
	Provider        string
	ResourceID      string
	Endpoint        string
	Protocol        string
	BindingMetadata map[string]any
}

// ComponentProvisioner abstracts hosting-layer operations for individual application components.
// Month 2 uses SimulatedProvisioner; Month 3 swaps in real compute, database, and storage adapters.
type ComponentProvisioner interface {
	ProvisionComponent(ctx context.Context, version controlplane.ApplicationVersion, comp controlplane.ApplicationComponent) (ProvisionResult, error)
}

// SimulatedProvisioner models realistic multi-component provisioning without calling external cloud APIs.
type SimulatedProvisioner struct {
	StepDelay time.Duration
}

// NewSimulatedProvisioner creates a simulated hosting provisioner with an optional per-step delay.
func NewSimulatedProvisioner(stepDelay time.Duration) *SimulatedProvisioner {
	return &SimulatedProvisioner{
		StepDelay: stepDelay,
	}
}

func (p *SimulatedProvisioner) sleep(ctx context.Context) error {
	if p.StepDelay <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(p.StepDelay):
		return nil
	}
}

func (p *SimulatedProvisioner) ProvisionComponent(
	ctx context.Context,
	version controlplane.ApplicationVersion,
	comp controlplane.ApplicationComponent,
) (ProvisionResult, error) {
	if err := p.sleep(ctx); err != nil {
		return ProvisionResult{}, err
	}

	// Allow manifests or tests to trigger a deterministic failure for diagnostics verification.
	if failFlag, ok := comp.Config["simulate_fail"].(bool); ok && failFlag {
		return ProvisionResult{}, fmt.Errorf("simulated provider error provisioning component %q (%s)", comp.Name, comp.ComponentType)
	}

	safeAppSlug := sanitizeHostLabel(version.ApplicationID)
	safeCompSlug := sanitizeHostLabel(comp.Name)
	shortSuffix := comp.ID
	if len(shortSuffix) > 8 {
		shortSuffix = shortSuffix[len(shortSuffix)-8:]
	}

	switch comp.ComponentType {
	case controlplane.ComponentCompute, controlplane.ComponentBackend:
		resID := fmt.Sprintf("sim_compute_%s", shortSuffix)
		endpoint := fmt.Sprintf("https://%s-%s.zel.run", safeAppSlug, safeCompSlug)
		return ProvisionResult{
			Provider:   "zel-sim-compute",
			ResourceID: resID,
			Endpoint:   endpoint,
			Protocol:   "https",
			BindingMetadata: map[string]any{
				"provider":    "zel-sim-compute",
				"resource_id": resID,
				"endpoint":    endpoint,
				"runtime":     comp.Runtime,
				"framework":   comp.Framework,
				"region":      "local-sim-1",
				"simulated":   true,
			},
		}, nil

	case controlplane.ComponentDatabase:
		engine := "postgresql"
		if e, ok := comp.Config["engine"].(string); ok && strings.TrimSpace(e) != "" {
			engine = strings.TrimSpace(e)
		}
		resID := fmt.Sprintf("sim_db_%s", shortSuffix)
		// Record non-secret connection metadata; credentials remain isolated from public API payloads.
		endpoint := fmt.Sprintf("postgres://zel-db-%s.internal:5432/%s?sslmode=require", shortSuffix, safeCompSlug)
		return ProvisionResult{
			Provider:   "zel-sim-postgres",
			ResourceID: resID,
			Endpoint:   endpoint,
			Protocol:   engine,
			BindingMetadata: map[string]any{
				"provider":    "zel-sim-postgres",
				"resource_id": resID,
				"endpoint":    endpoint,
				"engine":      engine,
				"secret_ref":  fmt.Sprintf("vault://zel/apps/%s/components/%s/dsn", version.ApplicationID, comp.ID),
				"region":      "local-sim-1",
				"simulated":   true,
			},
		}, nil

	case controlplane.ComponentStorage:
		access := "private"
		if a, ok := comp.Config["access"].(string); ok && strings.TrimSpace(a) != "" {
			access = strings.TrimSpace(a)
		}
		resID := fmt.Sprintf("sim_bucket_%s", shortSuffix)
		endpoint := fmt.Sprintf("s3://zel-%s-%s", safeAppSlug, shortSuffix)
		return ProvisionResult{
			Provider:   "zel-sim-object-storage",
			ResourceID: resID,
			Endpoint:   endpoint,
			Protocol:   "s3",
			BindingMetadata: map[string]any{
				"provider":    "zel-sim-object-storage",
				"resource_id": resID,
				"endpoint":    endpoint,
				"access":      access,
				"region":      "local-sim-1",
				"simulated":   true,
			},
		}, nil

	case controlplane.ComponentWorker:
		resID := fmt.Sprintf("sim_worker_%s", shortSuffix)
		return ProvisionResult{
			Provider:   "zel-sim-worker",
			ResourceID: resID,
			Endpoint:   fmt.Sprintf("worker://%s-%s.internal", safeAppSlug, safeCompSlug),
			Protocol:   "internal",
			BindingMetadata: map[string]any{
				"provider":    "zel-sim-worker",
				"resource_id": resID,
				"runtime":     comp.Runtime,
				"simulated":   true,
			},
		}, nil

	default:
		return ProvisionResult{}, fmt.Errorf("unsupported component type %q", comp.ComponentType)
	}
}

func sanitizeHostLabel(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-")
	if cleaned == "" {
		return "app"
	}
	if len(cleaned) > 24 {
		return cleaned[:24]
	}
	return cleaned
}
