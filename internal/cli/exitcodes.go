// Package cli implements the landrop command-line interface, flags, reporting, and exit codes.
package cli

import (
	"errors"
	"fmt"
)

const (
	// ExitOK indicates normal completion.
	ExitOK = 0
	// ExitErr indicates an unexpected runtime or I/O error.
	ExitErr = 1
	// ExitUsage indicates invalid CLI flags, arguments, or configuration.
	ExitUsage = 2
	// ExitTimeout indicates the server shut down due to idle timeout.
	ExitTimeout = 3
)

// ExitError associates a specific process exit code with an error.
type ExitError struct {
	Code int
	Err  error
}

// Error returns the underlying error message.
func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap exposes the wrapped error for errors.Is / errors.As.
func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// UsageError wraps err with ExitUsage (code 2).
func UsageError(err error) error {
	if err == nil {
		return nil
	}
	return &ExitError{Code: ExitUsage, Err: err}
}

// UsageErrorf formats a usage error with ExitUsage (code 2).
func UsageErrorf(format string, args ...any) error {
	return &ExitError{Code: ExitUsage, Err: fmt.Errorf(format, args...)}
}

// ExitCode maps any error returned by Execute to a stable process exit code.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return ExitErr
}
