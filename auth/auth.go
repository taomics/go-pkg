package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/taomics/go-pkg/oidc"
)

type contextKey string

const (
	keyEmail   contextKey = "email"
	keySubject contextKey = "subject"
	keyIssuer  contextKey = "issuer"
)

const (
	bearerPrefix     = "bearer "
	lenBearer        = len(bearerPrefix)
	maxTokenSize     = 16 * 1024 // 16KB
	maxAuthHeaderLen = lenBearer + maxTokenSize
	emailVerifiedKey = "email_verified"
	googleIssuer     = "https://accounts.google.com"
)

// Email extracts the authenticated user's email address from the context.
// It returns an error if the context is nil or the email is not present or empty.
func Email(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("no email")
	}

	v := ctx.Value(keyEmail)

	s, ok := v.(string)
	if !ok || s == "" {
		return "", errors.New("no email")
	}

	return s, nil
}

// SetEmail stores the authenticated user's email address in the context
// and returns the updated context.
// This is intended for use by authenticators, development middleware, and tests.
func SetEmail(ctx context.Context, email string) context.Context {
	return context.WithValue(ctx, keyEmail, email)
}

// Subject extracts the authenticated user's OIDC subject ("sub") from the context.
// It returns an error if the context is nil or the subject is not present or empty.
func Subject(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("no subject")
	}

	v := ctx.Value(keySubject)

	s, ok := v.(string)
	if !ok || s == "" {
		return "", errors.New("no subject")
	}

	return s, nil
}

// SetSubject stores the authenticated user's subject ("sub") in the context
// and returns the updated context.
func SetSubject(ctx context.Context, sub string) context.Context {
	return context.WithValue(ctx, keySubject, sub)
}

// Issuer extracts the authenticated user's OIDC issuer ("iss") from the context.
// It returns an error if the context is nil or the issuer is not present or empty.
func Issuer(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("no issuer")
	}

	v := ctx.Value(keyIssuer)

	s, ok := v.(string)
	if !ok || s == "" {
		return "", errors.New("no issuer")
	}

	return s, nil
}

// SetIssuer stores the authenticated user's issuer ("iss") in the context
// and returns the updated context.
func SetIssuer(ctx context.Context, iss string) context.Context {
	return context.WithValue(ctx, keyIssuer, iss)
}

type authenticatorConfig struct {
	oidcOpts             []oidc.VerifierOption
	requireVerifiedEmail bool
}

// Option defines a functional option for configuring an Authenticator.
type Option func(*authenticatorConfig)

// WithOIDC configures OIDC token verification using the provided oidc.VerifierOption values.
// Calling WithOIDC multiple times appends options in order.
func WithOIDC(opts ...oidc.VerifierOption) Option {
	return func(c *authenticatorConfig) {
		c.oidcOpts = append(c.oidcOpts, opts...)
	}
}

// WithRequireVerifiedEmail enforces that authenticated OIDC tokens contain a truthy
// "email_verified" claim (boolean true for Google; boolean true or string "true" for other issuers).
// By default this check is disabled to preserve compatibility with providers such as
// Azure AD B2C that may omit "email_verified".
func WithRequireVerifiedEmail() Option {
	return func(c *authenticatorConfig) {
		c.requireVerifiedEmail = true
	}
}

// Authenticator validates incoming authentication credentials and populates
// the authenticated identity in the returned context.
type Authenticator struct {
	verifier             *oidc.Verifier
	requireVerifiedEmail bool
}

// NewAuthenticator creates a new Authenticator configured with the given options.
// At least one authentication method (such as WithOIDC) must be configured.
// Callers should call Shutdown when the Authenticator is no longer needed to
// release background JWKS refresh workers.
func NewAuthenticator(ctx context.Context, opts ...Option) (*Authenticator, error) {
	cfg := authenticatorConfig{
		oidcOpts:             nil,
		requireVerifiedEmail: false,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if len(cfg.oidcOpts) == 0 {
		return nil, errors.New("at least one authentication method must be configured")
	}

	verifier, err := oidc.NewVerifier(ctx, cfg.oidcOpts...)
	if err != nil {
		return nil, fmt.Errorf("initialize oidc verifier: %w", err)
	}

	return &Authenticator{
		verifier:             verifier,
		requireVerifiedEmail: cfg.requireVerifiedEmail,
	}, nil
}

// Shutdown stops underlying background workers (such as the OIDC JWKS cache)
// and releases resources.
func (a *Authenticator) Shutdown(ctx context.Context) error {
	if a == nil || a.verifier == nil {
		return nil
	}

	if err := a.verifier.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown oidc verifier: %w", err)
	}

	return nil
}

// Authenticate validates the provided Authorization header (which must use the
// RFC 6750 Bearer scheme, matched case-insensitively), cryptographically verifies
// the OIDC ID token, extracts the user's identity (email, subject, issuer), and
// stores them in the returned context.
func (a *Authenticator) Authenticate(ctx context.Context, authHeader string) (context.Context, error) {
	if a == nil || a.verifier == nil {
		return ctx, errors.New("authenticator is not initialized")
	}

	token, err := extractBearerToken(authHeader)
	if err != nil {
		return ctx, err
	}

	t, err := a.verifier.Parse(ctx, []byte(token))
	if err != nil {
		return ctx, fmt.Errorf("token parse error: %w", err)
	}

	if a.requireVerifiedEmail {
		if err := checkEmailVerified(t); err != nil {
			return ctx, err
		}
	}

	email, err := oidc.Email(t)
	if err != nil {
		return ctx, fmt.Errorf("failed to get email: %w", err)
	}

	return setTokenIdentity(ctx, t, email), nil
}

func setTokenIdentity(ctx context.Context, t jwt.Token, email string) context.Context {
	ctx = SetEmail(ctx, email)

	if sub, ok := t.Subject(); ok && sub != "" {
		ctx = SetSubject(ctx, sub)
	}

	if iss, ok := t.Issuer(); ok && iss != "" {
		ctx = SetIssuer(ctx, iss)
	}

	return ctx
}

func extractBearerToken(ah string) (string, error) {
	if ah == "" {
		return "", errors.New("authorization header is empty")
	}

	if len(ah) > maxAuthHeaderLen {
		return "", fmt.Errorf("authorization header exceeds maximum length (%d bytes)", maxAuthHeaderLen)
	}

	if len(ah) < lenBearer || !strings.EqualFold(ah[:lenBearer], bearerPrefix) {
		return "", errors.New("authorization header must use bearer scheme")
	}

	token := ah[lenBearer:]
	if token == "" || strings.TrimSpace(token) != token {
		return "", errors.New("bearer token is empty or contains surrounding whitespace")
	}

	return token, nil
}

func checkEmailVerified(t jwt.Token) error {
	raw, err := jwt.Get[any](t, emailVerifiedKey)
	if err != nil {
		return errors.New("email_verified claim is required")
	}

	switch v := raw.(type) {
	case bool:
		if v {
			return nil
		}
	case string:
		iss, _ := t.Issuer()
		if iss != googleIssuer && v == "true" {
			return nil
		}
	}

	return errors.New("email is not verified")
}
