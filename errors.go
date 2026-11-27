package inthra

import (
	"errors"
	"fmt"
)

// Error is returned for non-success API responses.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("inthra: %d %s", e.Status, e.Message)
}

// IsNotFound reports whether the API returned 404.
func IsNotFound(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Status == 404
}

// IsUnauthorized reports whether the API returned 401.
func IsUnauthorized(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Status == 401
}

// IsRateLimited reports whether the API returned 429.
func IsRateLimited(err error) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Status == 429
}
