package controlplane

import (
	"fmt"
	"strings"
)

// allowedAppTransitions defines the directed state graph for an application's lifecycle.
// Any transition not explicitly listed here is rejected to prevent invalid state jumps.
var allowedAppTransitions = map[AppStatus][]AppStatus{
	AppStatusCreated: {
		AppStatusConfigured,
		AppStatusFailed,
		AppStatusDeleted,
	},
	AppStatusConfigured: {
		AppStatusConfigured, // Re-uploading an updated agent.yaml keeps the app configured
		AppStatusReadyForDeployment,
		AppStatusFailed,
		AppStatusSuspended,
		AppStatusDeleted,
	},
	AppStatusReadyForDeployment: {
		AppStatusDeployed,
		AppStatusConfigured, // Uploading a new manifest version requires re-verifying readiness
		AppStatusFailed,
		AppStatusSuspended,
		AppStatusDeleted,
	},
	AppStatusDeployed: {
		AppStatusConfigured, // Uploading a new manifest version prepares the next release
		AppStatusReadyForDeployment,
		AppStatusFailed,
		AppStatusSuspended,
		AppStatusDeleted,
	},
	AppStatusFailed: {
		AppStatusConfigured, // Uploading a fixed manifest recovers from failure
		AppStatusReadyForDeployment,
		AppStatusDeleted,
	},
	AppStatusSuspended: {
		AppStatusConfigured,
		AppStatusReadyForDeployment,
		AppStatusDeployed,
		AppStatusDeleted,
	},
	AppStatusDeleted: {}, // Terminal state: deleted applications cannot transition further
}

// IsValidAppStatus reports whether status is one of the 7 recognized lifecycle states.
func IsValidAppStatus(status AppStatus) bool {
	_, exists := allowedAppTransitions[status]
	return exists
}

// AllowedTransitions returns a copy of valid next states from the given current state.
func AllowedTransitions(from AppStatus) []AppStatus {
	next, exists := allowedAppTransitions[from]
	if !exists {
		return nil
	}
	out := make([]AppStatus, len(next))
	copy(out, next)
	return out
}

// ValidateTransition verifies whether an application can legally move from `from` to `to`.
// Returns an ErrInvalidInput-wrapped error listing valid next states when disallowed.
func ValidateTransition(from, to AppStatus) error {
	if !IsValidAppStatus(from) {
		return fmt.Errorf("%w: unknown current application state %q", ErrInvalidInput, from)
	}
	if !IsValidAppStatus(to) {
		return fmt.Errorf("%w: unknown target application state %q", ErrInvalidInput, to)
	}

	allowed := allowedAppTransitions[from]
	for _, candidate := range allowed {
		if candidate == to {
			return nil
		}
	}

	if len(allowed) == 0 {
		return fmt.Errorf("%w: cannot transition from terminal state %q to %q", ErrInvalidInput, from, to)
	}

	names := make([]string, len(allowed))
	for i, s := range allowed {
		names[i] = string(s)
	}
	return fmt.Errorf(
		"%w: invalid lifecycle transition from %q to %q (allowed next states: %s)",
		ErrInvalidInput,
		from,
		to,
		strings.Join(names, ", "),
	)
}
