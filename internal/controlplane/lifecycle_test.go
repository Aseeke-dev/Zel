package controlplane_test

import (
	"errors"
	"strings"
	"testing"

	"zel/internal/controlplane"
)

func TestLifecycleStateMachine_ValidProgression(t *testing.T) {
	steps := []struct {
		from controlplane.AppStatus
		to   controlplane.AppStatus
	}{
		{controlplane.AppStatusCreated, controlplane.AppStatusConfigured},
		{controlplane.AppStatusConfigured, controlplane.AppStatusReadyForDeployment},
		{controlplane.AppStatusReadyForDeployment, controlplane.AppStatusDeployed},
		{controlplane.AppStatusDeployed, controlplane.AppStatusSuspended},
		{controlplane.AppStatusSuspended, controlplane.AppStatusDeployed},
		{controlplane.AppStatusDeployed, controlplane.AppStatusConfigured}, // New descriptor version uploaded
		{controlplane.AppStatusConfigured, controlplane.AppStatusFailed},
		{controlplane.AppStatusFailed, controlplane.AppStatusConfigured},
		{controlplane.AppStatusConfigured, controlplane.AppStatusDeleted},
	}

	for _, step := range steps {
		if err := controlplane.ValidateTransition(step.from, step.to); err != nil {
			t.Fatalf("expected transition %q -> %q to succeed, got error: %v", step.from, step.to, err)
		}
	}
}

func TestLifecycleStateMachine_RejectsInvalidTransitions(t *testing.T) {
	invalid := []struct {
		from controlplane.AppStatus
		to   controlplane.AppStatus
	}{
		{controlplane.AppStatusCreated, controlplane.AppStatusDeployed},
		{controlplane.AppStatusCreated, controlplane.AppStatusReadyForDeployment},
		{controlplane.AppStatusConfigured, controlplane.AppStatusDeployed},
		{controlplane.AppStatusDeleted, controlplane.AppStatusCreated},
		{controlplane.AppStatusDeleted, controlplane.AppStatusConfigured},
	}

	for _, tc := range invalid {
		err := controlplane.ValidateTransition(tc.from, tc.to)
		if err == nil {
			t.Fatalf("expected invalid transition %q -> %q to fail", tc.from, tc.to)
		}
		if !errors.Is(err, controlplane.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %q -> %q, got %v", tc.from, tc.to, err)
		}
		if tc.from != controlplane.AppStatusDeleted && !strings.Contains(err.Error(), "allowed next states") {
			t.Fatalf("expected actionable next-state hint in error, got: %v", err)
		}
	}
}
