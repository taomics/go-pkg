package auth_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/oidc"
)

type mockTransport struct {
	roundTripFunc func(req *http.Request) (*http.Response, error)
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTripFunc(req)
}

type testFixture struct {
	key        jwk.Key
	httpClient *http.Client
}

//nolint:ireturn
func newTestKey(t *testing.T) jwk.Key {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate private key: %v", err)
	}

	jwkKey, err := jwk.Import[jwk.Key](privateKey)
	if err != nil {
		t.Fatalf("failed to create JWK: %v", err)
	}

	if err := jwkKey.Set(jwk.KeyIDKey, "test-kid"); err != nil {
		t.Fatalf("failed to set KeyIDKey: %v", err)
	}

	if err := jwkKey.Set(jwk.AlgorithmKey, jwa.RS256()); err != nil {
		t.Fatalf("failed to set AlgorithmKey: %v", err)
	}

	return jwkKey
}

func marshalPublicJWKS(t *testing.T, key jwk.Key) string {
	t.Helper()

	pubKey, err := key.PublicKey()
	if err != nil {
		t.Fatalf("failed to create public JWK: %v", err)
	}

	jwks := jwk.NewSet()
	if err := jwks.AddKey(pubKey); err != nil {
		t.Fatalf("failed to add public key to JWKS: %v", err)
	}

	jwksJSON, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("failed to marshal JWKS: %v", err)
	}

	return string(jwksJSON)
}

func newTestFixture(t *testing.T) *testFixture {
	t.Helper()

	jwkKey := newTestKey(t)
	jwksJSON := marshalPublicJWKS(t, jwkKey)

	mock := &mockTransport{
		roundTripFunc: func(req *http.Request) (*http.Response, error) {
			return mockOIDCResponse(req, jwksJSON), nil
		},
	}

	return &testFixture{
		key: jwkKey,
		httpClient: &http.Client{
			Transport: mock,
		},
	}
}

func mockOIDCResponse(req *http.Request, jwksJSON string) *http.Response {
	var body string

	status := http.StatusOK

	switch req.URL.String() {
	case "https://accounts.google.com/.well-known/openid-configuration":
		body = `{
			"issuer": "https://accounts.google.com",
			"authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
			"token_endpoint": "https://oauth2.googleapis.com/token",
			"jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
			"response_types_supported": ["code", "token", "id_token"],
			"subject_types_supported": ["public"],
			"id_token_signing_alg_values_supported": ["RS256"]
		}`
	case "https://www.googleapis.com/oauth2/v3/certs":
		body = jwksJSON
	case "https://appleid.apple.com/.well-known/openid-configuration":
		body = `{
			"issuer": "https://appleid.apple.com",
			"authorization_endpoint": "https://appleid.apple.com/auth/authorize",
			"token_endpoint": "https://appleid.apple.com/auth/token",
			"jwks_uri": "https://appleid.apple.com/auth/keys",
			"response_types_supported": ["code", "token", "id_token"],
			"subject_types_supported": ["public"],
			"id_token_signing_alg_values_supported": ["RS256"]
		}`
	case "https://appleid.apple.com/auth/keys":
		body = jwksJSON
	case "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/mypolicy/v2.0/.well-known/openid-configuration":
		body = `{
			"issuer": "https://mytenant.b2clogin.com/mytenant-uuid/v2.0",
			"authorization_endpoint": "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/oauth2/v2.0/authorize",
			"token_endpoint": "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/oauth2/v2.0/token",
			"jwks_uri": "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/mypolicy/discovery/v2.0/keys",
			"response_types_supported": ["code", "token", "id_token"],
			"subject_types_supported": ["public"],
			"id_token_signing_alg_values_supported": ["RS256"]
		}`
	case "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/mypolicy/discovery/v2.0/keys":
		body = jwksJSON
	default:
		status = http.StatusNotFound
		body = "not found"
	}

	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json")

	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     hdr,
		Request:    req,
	}
}

func (f *testFixture) newAuthenticator(t *testing.T, oidcOpts []oidc.VerifierOption, extraOpts ...auth.Option) *auth.Authenticator {
	t.Helper()

	allOIDCOpts := append([]oidc.VerifierOption{oidc.WithHTTPClient(f.httpClient)}, oidcOpts...)
	opts := append([]auth.Option{auth.WithOIDC(allOIDCOpts...)}, extraOpts...)

	a, err := auth.NewAuthenticator(t.Context(), opts...)
	if err != nil {
		t.Fatalf("NewAuthenticator failed: %v", err)
	}

	t.Cleanup(func() {
		_ = a.Shutdown(t.Context())
	})

	return a
}

func (f *testFixture) createToken(t *testing.T, issuer, aud, sub, email string, extraClaims map[string]any) string {
	t.Helper()

	token := jwt.New()

	_ = token.Set(jwt.IssuerKey, issuer)
	_ = token.Set(jwt.AudienceKey, aud)
	_ = token.Set(jwt.SubjectKey, sub)
	_ = token.Set(jwt.ExpirationKey, time.Now().Add(time.Hour))

	if email != "" {
		if issuer == "https://appleid.apple.com" || issuer == "https://accounts.google.com" {
			_ = token.Set("email", email)
		} else {
			_ = token.Set("preferred_username", email)
		}
	}

	for k, v := range extraClaims {
		_ = token.Set(k, v)
	}

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), f.key))
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	return string(signed)
}

func TestContextHelpers_MissingAndNil(t *testing.T) {
	t.Parallel()

	// Nil context should return errors safely without panicking.
	if _, err := auth.Email(nil); err == nil { //nolint:staticcheck
		t.Error("expected error for nil context in Email")
	}

	if _, err := auth.Subject(nil); err == nil { //nolint:staticcheck
		t.Error("expected error for nil context in Subject")
	}

	if _, err := auth.Issuer(nil); err == nil { //nolint:staticcheck
		t.Error("expected error for nil context in Issuer")
	}

	ctx := t.Context()

	if _, err := auth.Email(ctx); err == nil {
		t.Error("expected error when no email in context")
	}

	if _, err := auth.Subject(ctx); err == nil {
		t.Error("expected error when no subject in context")
	}

	if _, err := auth.Issuer(ctx); err == nil {
		t.Error("expected error when no issuer in context")
	}
}

func TestContextHelpers_SetAndGet(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ctx = auth.SetEmail(ctx, "test@example.com")
	ctx = auth.SetSubject(ctx, "sub-123")
	ctx = auth.SetIssuer(ctx, "https://accounts.google.com")

	email, err := auth.Email(ctx)
	if err != nil || email != "test@example.com" {
		t.Errorf("Email() = (%q, %v), want (%q, nil)", email, err, "test@example.com")
	}

	sub, err := auth.Subject(ctx)
	if err != nil || sub != "sub-123" {
		t.Errorf("Subject() = (%q, %v), want (%q, nil)", sub, err, "sub-123")
	}

	iss, err := auth.Issuer(ctx)
	if err != nil || iss != "https://accounts.google.com" {
		t.Errorf("Issuer() = (%q, %v), want (%q, nil)", iss, err, "https://accounts.google.com")
	}
}

func TestNewAuthenticator_Errors(t *testing.T) {
	t.Parallel()

	t.Run("No Options", func(t *testing.T) {
		t.Parallel()

		if _, err := auth.NewAuthenticator(t.Context()); err == nil {
			t.Error("expected error when no options provided")
		}
	})

	t.Run("Empty WithOIDC", func(t *testing.T) {
		t.Parallel()

		if _, err := auth.NewAuthenticator(t.Context(), auth.WithOIDC()); err == nil {
			t.Error("expected error when WithOIDC has no options")
		}
	})

	t.Run("Invalid OIDC Config Empty Audience", func(t *testing.T) {
		t.Parallel()

		if _, err := auth.NewAuthenticator(t.Context(), auth.WithOIDC(oidc.WithGoogle())); err == nil {
			t.Error("expected error when Google audience is missing")
		}
	})

	t.Run("Invalid OIDC Config Empty ADB2C Tenant", func(t *testing.T) {
		t.Parallel()

		if _, err := auth.NewAuthenticator(t.Context(), auth.WithOIDC(oidc.WithAzureADB2C("", "test-aud"))); err == nil {
			t.Error("expected error when Azure AD B2C tenant is empty")
		}
	})
}

func TestAuthenticate_Google(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(t, []oidc.VerifierOption{oidc.WithGoogle("google-aud")})

	token := f.createToken(t, "https://accounts.google.com", "google-aud", "google-sub", "google@example.com", nil)

	ctx, err := a.Authenticate(t.Context(), "Bearer "+token)
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	email, err := auth.Email(ctx)
	if err != nil || email != "google@example.com" {
		t.Errorf("Email() = (%q, %v), want (%q, nil)", email, err, "google@example.com")
	}

	sub, err := auth.Subject(ctx)
	if err != nil || sub != "google-sub" {
		t.Errorf("Subject() = (%q, %v), want (%q, nil)", sub, err, "google-sub")
	}

	iss, err := auth.Issuer(ctx)
	if err != nil || iss != "https://accounts.google.com" {
		t.Errorf("Issuer() = (%q, %v), want (%q, nil)", iss, err, "https://accounts.google.com")
	}
}

func TestAuthenticate_Apple(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(t, []oidc.VerifierOption{oidc.WithApple("apple-aud")})

	token := f.createToken(t, "https://appleid.apple.com", "apple-aud", "apple-sub", "apple@example.com", nil)

	ctx, err := a.Authenticate(t.Context(), "Bearer "+token)
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	email, err := auth.Email(ctx)
	if err != nil || email != "apple@example.com" {
		t.Errorf("Email() = (%q, %v), want (%q, nil)", email, err, "apple@example.com")
	}

	sub, err := auth.Subject(ctx)
	if err != nil || sub != "apple-sub" {
		t.Errorf("Subject() = (%q, %v), want (%q, nil)", sub, err, "apple-sub")
	}
}

func TestAuthenticate_AzureADB2C(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(t, []oidc.VerifierOption{oidc.WithAzureADB2C("mytenant", "b2c-aud")})

	token := f.createToken(
		t,
		"https://mytenant.b2clogin.com/mytenant-uuid/v2.0",
		"b2c-aud",
		"b2c-sub",
		"b2c@example.com",
		map[string]any{"tfp": "mypolicy"},
	)

	ctx, err := a.Authenticate(t.Context(), "Bearer "+token)
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	email, err := auth.Email(ctx)
	if err != nil || email != "b2c@example.com" {
		t.Errorf("Email() = (%q, %v), want (%q, nil)", email, err, "b2c@example.com")
	}

	sub, err := auth.Subject(ctx)
	if err != nil || sub != "b2c-sub" {
		t.Errorf("Subject() = (%q, %v), want (%q, nil)", sub, err, "b2c-sub")
	}
}

func TestAuthenticate_CaseInsensitiveBearer(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(t, []oidc.VerifierOption{oidc.WithGoogle("google-aud")})

	token := f.createToken(t, "https://accounts.google.com", "google-aud", "google-sub", "google@example.com", nil)

	for _, prefix := range []string{"Bearer ", "bearer ", "BEARER ", "BeArEr "} {
		ctx, err := a.Authenticate(t.Context(), prefix+token)
		if err != nil {
			t.Errorf("Authenticate with prefix %q failed: %v", prefix, err)
			continue
		}

		email, err := auth.Email(ctx)
		if err != nil || email != "google@example.com" {
			t.Errorf("Email() with prefix %q = (%q, %v)", prefix, email, err)
		}
	}
}

func TestAuthenticate_RequireVerifiedEmail(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(
		t,
		[]oidc.VerifierOption{
			oidc.WithGoogle("google-aud"),
			oidc.WithApple("apple-aud"),
		},
		auth.WithRequireVerifiedEmail(),
	)

	t.Run("Google verified bool true", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "google-aud", "sub-1", "ok@example.com", map[string]any{"email_verified": true})
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("Google verified string true rejected", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "google-aud", "sub-1", "ok@example.com", map[string]any{"email_verified": "true"})
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error for Google string email_verified")
		}
	})

	t.Run("Google unverified false rejected", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "google-aud", "sub-1", "no@example.com", map[string]any{"email_verified": false})
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error for email_verified=false")
		}
	})

	t.Run("Google missing email_verified rejected", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "google-aud", "sub-1", "no@example.com", nil)
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error when email_verified is missing")
		}
	})

	t.Run("Apple verified string true accepted", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://appleid.apple.com", "apple-aud", "sub-2", "apple@example.com", map[string]any{"email_verified": "true"})
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("Apple verified bool true accepted", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://appleid.apple.com", "apple-aud", "sub-2", "apple@example.com", map[string]any{"email_verified": true})
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("Apple verified string false rejected", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://appleid.apple.com", "apple-aud", "sub-2", "apple@example.com", map[string]any{"email_verified": "false"})
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error for Apple email_verified=false")
		}
	})
}

func TestAuthenticate_Uninitialized(t *testing.T) {
	t.Parallel()

	var nilAuth *auth.Authenticator
	if _, err := nilAuth.Authenticate(t.Context(), "Bearer token"); err == nil {
		t.Error("expected error for nil Authenticator")
	}

	if err := nilAuth.Shutdown(t.Context()); err != nil {
		t.Errorf("expected nil error on Shutdown of nil Authenticator, got %v", err)
	}

	var zeroAuth auth.Authenticator
	if _, err := zeroAuth.Authenticate(t.Context(), "Bearer token"); err == nil {
		t.Error("expected error for zero-value Authenticator")
	}
}

func TestAuthenticate_HeaderErrors(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(t, []oidc.VerifierOption{oidc.WithGoogle("google-aud")})

	t.Run("Empty Auth Header", func(t *testing.T) {
		t.Parallel()

		if _, err := a.Authenticate(t.Context(), ""); err == nil {
			t.Error("expected error for empty auth header")
		}
	})

	t.Run("Oversized Auth Header", func(t *testing.T) {
		t.Parallel()

		oversized := "Bearer " + strings.Repeat("a", 16*1024+1)
		if _, err := a.Authenticate(t.Context(), oversized); err == nil {
			t.Error("expected error for oversized auth header")
		}
	})

	t.Run("Non-Bearer Scheme Does Not Leak Credentials", func(t *testing.T) {
		t.Parallel()

		sampleValue := "dXNlcjpwYXNz"

		_, err := a.Authenticate(t.Context(), "Basic "+sampleValue)
		if err == nil {
			t.Fatal("expected error for Basic auth scheme")
		}

		if strings.Contains(err.Error(), "Basic") || strings.Contains(err.Error(), sampleValue) {
			t.Errorf("error message leaked authorization header content: %q", err.Error())
		}
	})

	t.Run("Empty Bearer Token", func(t *testing.T) {
		t.Parallel()

		if _, err := a.Authenticate(t.Context(), "Bearer "); err == nil {
			t.Error("expected error for empty bearer token")
		}
	})

	t.Run("Bearer Token With Leading Space", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "google-aud", "sub-1", "google@example.com", nil)
		if _, err := a.Authenticate(t.Context(), "Bearer  "+tok); err == nil {
			t.Error("expected error for bearer token with leading space")
		}
	})
}

func TestAuthenticate_TokenErrors(t *testing.T) {
	t.Parallel()

	f := newTestFixture(t)
	a := f.newAuthenticator(t, []oidc.VerifierOption{oidc.WithGoogle("google-aud")})

	t.Run("Invalid Token Format", func(t *testing.T) {
		t.Parallel()

		if _, err := a.Authenticate(t.Context(), "Bearer not-a-jwt"); err == nil {
			t.Error("expected error for invalid token format")
		}
	})

	t.Run("Expired Token", func(t *testing.T) {
		t.Parallel()

		token := jwt.New()
		_ = token.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = token.Set(jwt.AudienceKey, "google-aud")
		_ = token.Set(jwt.SubjectKey, "sub-exp")
		_ = token.Set(jwt.ExpirationKey, time.Now().Add(-time.Hour))
		_ = token.Set("email", "expired@example.com")

		signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), f.key))
		if err != nil {
			t.Fatalf("failed to sign token: %v", err)
		}

		if _, err := a.Authenticate(t.Context(), "Bearer "+string(signed)); err == nil {
			t.Error("expected error for expired token")
		}
	})

	t.Run("Wrong Audience", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "other-app-aud", "sub-1", "google@example.com", nil)
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error for wrong audience")
		}
	})

	t.Run("Unregistered Issuer Rejected", func(t *testing.T) {
		t.Parallel()

		// Authenticator only trusts Google; Apple token must be rejected.
		tok := f.createToken(t, "https://appleid.apple.com", "google-aud", "sub-1", "apple@example.com", nil)
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error for unregistered issuer")
		}
	})

	t.Run("Missing Email Claim", func(t *testing.T) {
		t.Parallel()

		tok := f.createToken(t, "https://accounts.google.com", "google-aud", "sub-1", "", nil)
		if _, err := a.Authenticate(t.Context(), "Bearer "+tok); err == nil {
			t.Error("expected error for token missing email claim")
		}
	})
}
