package grpcutil

import (
	"context"
	"errors"
	"net/mail"
	"strings"

	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/log"
)

const emailAuthPrefix = "email "

// DevEmailAuthenticator is an insecure Authenticator for local development and
// testing only. It accepts an Authorization header in the form "email <address>"
// without cryptographic verification and stores the email in the context via
// auth.SetEmail.
//
// DO NOT USE IN PRODUCTION.
type DevEmailAuthenticator struct{}

// NewDevEmailAuthenticator returns a DevEmailAuthenticator for local
// development and testing and logs a warning on creation.
// DO NOT USE IN PRODUCTION.
func NewDevEmailAuthenticator() DevEmailAuthenticator {
	log.Errorln("WARNING: DevEmailAuthenticator is enabled; DO NOT USE IN PRODUCTION")

	return DevEmailAuthenticator{}
}

// Authenticate parses an "email <address>" Authorization header without
// cryptographic verification and stores the parsed email address in ctx.
func (DevEmailAuthenticator) Authenticate(ctx context.Context, authHeader string) (context.Context, error) {
	email, err := parseDevEmail(authHeader)
	if err != nil {
		return ctx, err
	}

	return auth.SetEmail(ctx, email), nil
}

func parseDevEmail(ah string) (string, error) {
	if !strings.HasPrefix(ah, emailAuthPrefix) {
		return "", errors.New("no email")
	}

	raw := ah[len(emailAuthPrefix):]
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return "", errors.New("invalid email")
	}

	addr, err := mail.ParseAddress(raw)
	if err != nil || addr.Name != "" || addr.Address != raw {
		return "", errors.New("invalid email")
	}

	return addr.Address, nil
}
