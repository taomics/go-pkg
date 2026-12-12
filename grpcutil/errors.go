package grpcutil

import (
	"strings"
	"unicode"

	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc/codes"
)

// AuthError returns an Unauthenticated error with a generic client-facing message
// and a formatted server-side log message.
func AuthError(format string, args ...any) error {
	return Errorf(codes.Unauthenticated, "auth error", format, args...)
}

// DBError returns an Internal error with a generic client-facing message ("internal error")
// and a formatted server-side log message.
func DBError(format string, args ...any) error {
	return Errorf(codes.Internal, internalErrorMsg, format, args...)
}

// RequiredError returns an InvalidArgument error indicating that a required field is missing.
func RequiredError(key string) error {
	if len(key) > 0 {
		runes := []rune(key)
		runes[0] = unicode.ToUpper(runes[0])
		key = string(runes)
	}

	return Error(codes.InvalidArgument, key+" is required", "req.Get"+key+" is nil")
}

// NotFoundError returns a NotFound error with a generic client-facing message.
// Avoid passing unmasked PII as value; if key references an email address, string values are masked.
func NotFoundError(key string, value any) error {
	if strings.Contains(strings.ToLower(key), "email") {
		if s, ok := value.(string); ok {
			if masked := log.MaskEmail(s); masked != "" {
				value = masked
			}
		}
	}

	return Errorf(codes.NotFound, "not found", "no such %s: %v", key, value)
}

// NotUserError returns a PermissionDenied error for an authenticated caller who is not a registered user.
// Do not use for looking up arbitrary third-party email addresses to avoid account enumeration.
func NotUserError(email string) error {
	return Errorf(codes.PermissionDenied, "not user", "no such user: %s", log.MaskEmail(email))
}

// NotAdvisorError returns a PermissionDenied error for an authenticated caller who is not a registered advisor.
// Do not use for looking up arbitrary third-party email addresses to avoid account enumeration.
func NotAdvisorError(email string) error {
	return Errorf(codes.PermissionDenied, "not advisor", "no such advisor: %s", log.MaskEmail(email))
}
