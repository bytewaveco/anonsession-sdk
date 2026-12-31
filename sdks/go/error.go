package anonsession

import "fmt"

// AnonSessionError is a structured error returned by AnonSession HTTP clients,
// JWKS verification, Proof-of-Work solving, and webhook handlers.
type AnonSessionError struct {
	// Status is the HTTP status code associated with the failure (for example 401, 403, 409, 429).
	Status int
	// Code is the machine-readable AnonSession error code (for example "challenge_required", "token_expired").
	Code string
	// Message is the human-readable description of the failure.
	Message string
}

// NewError creates a structured AnonSessionError.
func NewError(status int, code, message string) *AnonSessionError {
	return &AnonSessionError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

// Error implements the standard error interface.
func (e *AnonSessionError) Error() string {
	return fmt.Sprintf("AnonSessionError(%d %s): %s", e.Status, e.Code, e.Message)
}
