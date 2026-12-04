package domain

// Canonical HTTP-compatible status codes used by APIError without coupling
// internal/domain to net/http.
const (
	StatusBadRequest          = 400
	StatusUnauthorized        = 401
	StatusForbidden           = 403
	StatusNotFound            = 404
	StatusMethodNotAllowed    = 405
	StatusConflict            = 409
	StatusUnprocessableEntity = 422
	StatusTooManyRequests     = 429
	StatusInternalServerError = 500
	StatusServiceUnavailable  = 503
)

// ValidationIssue describes a single field-level validation failure.
type ValidationIssue struct {
	Field          string         `json:"field,omitempty"`
	Label          string         `json:"label,omitempty"`
	Code           string         `json:"code"`
	Message        string         `json:"message"`
	Constraint     map[string]any `json:"constraint,omitempty"`
	Instruction    string         `json:"instruction,omitempty"`
	SearchEndpoint string         `json:"searchEndpoint,omitempty"`
}

// APIError is the canonical error payload returned across all planes.
type APIError struct {
	Status    int               `json:"-"`
	Code      string            `json:"code"`
	Message   string            `json:"message"`
	Retryable bool              `json:"retryable"`
	Applied   bool              `json:"applied"`
	Issues    []ValidationIssue `json:"issues,omitempty"`
	Details   map[string]any    `json:"details,omitempty"`
	Cause     error             `json:"-"`
}

// ErrorEnvelope wraps an APIError under the canonical "error" root key.
type ErrorEnvelope struct {
	Error *APIError `json:"error"`
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func defaultCode(code, fallback string) string {
	if code == "" {
		return fallback
	}
	return code
}

func ErrBadRequest(code, message string) *APIError {
	return &APIError{
		Status:    StatusBadRequest,
		Code:      defaultCode(code, "bad_request"),
		Message:   message,
		Retryable: false,
		Applied:   false,
	}
}

func ErrUnauthorized(message string) *APIError {
	return ErrUnauthorizedCode("unauthorized", message)
}

func ErrUnauthorizedCode(code, message string) *APIError {
	if message == "" {
		message = "authentication required"
	}
	return &APIError{
		Status:    StatusUnauthorized,
		Code:      defaultCode(code, "unauthorized"),
		Message:   message,
		Retryable: false,
		Applied:   false,
	}
}

func ErrForbidden(code, message string) *APIError {
	if message == "" {
		message = "forbidden"
	}
	return &APIError{
		Status:    StatusForbidden,
		Code:      defaultCode(code, "forbidden"),
		Message:   message,
		Retryable: false,
		Applied:   false,
	}
}

func ErrNotFound(code, message string) *APIError {
	if message == "" {
		message = "resource not found"
	}
	return &APIError{
		Status:    StatusNotFound,
		Code:      defaultCode(code, "not_found"),
		Message:   message,
		Retryable: false,
		Applied:   false,
	}
}

func ErrMethodNotAllowed(message string) *APIError {
	if message == "" {
		message = "method not allowed"
	}
	return &APIError{
		Status:    StatusMethodNotAllowed,
		Code:      "method_not_allowed",
		Message:   message,
		Retryable: false,
		Applied:   false,
	}
}

func ErrConflict(code, message string) *APIError {
	if message == "" {
		message = "conflict"
	}
	return &APIError{
		Status:    StatusConflict,
		Code:      defaultCode(code, "conflict"),
		Message:   message,
		Retryable: false,
		Applied:   false,
	}
}

func ErrConflictWithDetails(code, message string, details map[string]any) *APIError {
	err := ErrConflict(code, message)
	err.Details = details
	return err
}

func ErrValidation(message string, issues ...ValidationIssue) *APIError {
	return ErrUnprocessable("validation_error", message, issues...)
}

func ErrUnprocessable(code, message string, issues ...ValidationIssue) *APIError {
	if message == "" {
		message = "validation failed"
	}
	return &APIError{
		Status:    StatusUnprocessableEntity,
		Code:      defaultCode(code, "validation_error"),
		Message:   message,
		Retryable: false,
		Applied:   false,
		Issues:    issues,
	}
}

func ErrRateLimited(message string) *APIError {
	if message == "" {
		message = "rate limit exceeded"
	}
	return &APIError{
		Status:    StatusTooManyRequests,
		Code:      "rate_limited",
		Message:   message,
		Retryable: true,
		Applied:   false,
	}
}

func ErrInternal(message string, cause error) *APIError {
	if message == "" {
		message = "internal server error"
	}
	return &APIError{
		Status:    StatusInternalServerError,
		Code:      "internal_error",
		Message:   message,
		Retryable: true,
		Applied:   false,
		Cause:     cause,
	}
}

func ErrServiceUnavailable(message string) *APIError {
	return ErrServiceUnavailableCode("service_unavailable", message)
}

func ErrServiceUnavailableCode(code, message string) *APIError {
	if message == "" {
		message = "service unavailable"
	}
	return &APIError{
		Status:    StatusServiceUnavailable,
		Code:      defaultCode(code, "service_unavailable"),
		Message:   message,
		Retryable: true,
		Applied:   false,
	}
}
