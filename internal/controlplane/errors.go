package controlplane

import "errors"

var (
	// ErrNotFound is returned when a resource does not exist OR belongs to another tenant.
	ErrNotFound = errors.New("resource not found")

	// ErrConflict is returned on duplicate unique fields (e.g., duplicate email or workspace slug).
	ErrConflict = errors.New("resource already exists")

	// ErrInvalidInput is returned when request payloads fail domain validation.
	ErrInvalidInput = errors.New("invalid input")

	// ErrUnauthorized is returned when authentication credentials are missing or invalid.
	ErrUnauthorized = errors.New("unauthorized")

	// ErrForbidden is returned when an authenticated member lacks role permissions.
	ErrForbidden = errors.New("forbidden")

	// ErrQuotaExceeded is returned when a tenant hits a noisy-neighbor resource cap.
	ErrQuotaExceeded = errors.New("tenant quota exceeded")
)
