// Package errs defines the user-facing error type shared by ocjail packages.
// CLI code prints these errors as-is, while unexpected errors are reported
// with additional diagnostic wording.
package errs

import (
	"errors"
	"fmt"
)

// Error is a user-facing error safe to show without a stack trace.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

// Errorf creates a user-facing error with a formatted message.
func Errorf(format string, args ...any) error {
	return &Error{Message: fmt.Sprintf(format, args...)}
}

// IsUser reports whether err is or wraps a user-facing *Error.
func IsUser(err error) bool {
	var target *Error
	return errors.As(err, &target)
}
