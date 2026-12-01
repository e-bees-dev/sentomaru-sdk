package sentomaru

import (
	"errors"
	"strings"
)

// ConfigError reports an invalid configuration. New returns it and builds no client: the application must not start
// (equivalent to ValidateOnStart in the .NET adapter). Every problem is listed at once.
type ConfigError struct {
	Errors []string
}

func (e *ConfigError) Error() string {
	return "Sentomaru: configuração inválida:\n- " + strings.Join(e.Errors, "\n- ")
}

// ErrBodyTooLarge: the received body is over 64 KiB and is not forwarded to Sentomaru (413 body-limit).
var ErrBodyTooLarge = errors.New("body-limit")

// ErrMissingRawBody: the integration did not hand over the raw body bytes (an integration error, never the request's).
var ErrMissingRawBody = errors.New("raw request body was not captured")

// ForwardFormatError: there is no valid @target-uri for the request (400 forward-format). Sentomaru is not called.
type ForwardFormatError struct {
	Reason string
}

func (e *ForwardFormatError) Error() string { return "forward-format: " + e.Reason }
