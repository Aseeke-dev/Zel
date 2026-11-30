package controlplane

import (
	"fmt"
	"strings"
)

// allowedAppTransitions defines the directed state graph for an application's interoperability lifecycle.
// Any transition not explicitly listed here is rejected to prevent invalid state jumps.
var allowedAppTransitions = map[AppStatus][]AppStatus{
	AppStatusDraft: {
		AppStatusConfigured,
		AppStatusDisabled,
	},
	AppStatusConfigured: {
		AppStatusConfigured,
		AppStatusPublished,
		AppStatusDisabled,
	},
	AppStatusPublished: {
		AppStatusConfigured,
		AppStatusDisabled,
	},
	AppStatusDisabled: {},
}

// IsValidAppStatus reports whether status is one of the 4 recognized lifecycle states.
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
