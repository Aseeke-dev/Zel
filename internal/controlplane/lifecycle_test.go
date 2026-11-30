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
		{controlplane.AppStatusDraft, controlplane.AppStatusConfigured},
		{controlplane.AppStatusConfigured, controlplane.AppStatusConfigured},
		{controlplane.AppStatusConfigured, controlplane.AppStatusPublished},
		{controlplane.AppStatusPublished, controlplane.AppStatusConfigured},
		{controlplane.AppStatusPublished, controlplane.AppStatusDisabled},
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
		{controlplane.AppStatusDraft, controlplane.AppStatusPublished},
		{controlplane.AppStatusDisabled, controlplane.AppStatusDraft},
		{controlplane.AppStatusDisabled, controlplane.AppStatusConfigured},
	}

	for _, tc := range invalid {
		err := controlplane.ValidateTransition(tc.from, tc.to)
		if err == nil {
			t.Fatalf("expected invalid transition %q -> %q to fail", tc.from, tc.to)
		}
		if !errors.Is(err, controlplane.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %q -> %q, got %v", tc.from, tc.to, err)
		}
		if tc.from != controlplane.AppStatusDisabled && !strings.Contains(err.Error(), "allowed next states") {
			t.Fatalf("expected actionable next-state hint in error, got: %v", err)
		}
	}
}
