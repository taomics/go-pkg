package oidc_test

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/taomics/go-pkg/oidc"
)

const (
	testKeyID = "test-kid"
)

// newKey generates a new RSA private key.
//
//nolint:ireturn
func newKey() (jwk.Key, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}

	key, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		return nil, fmt.Errorf("import raw key: %w", err)
	}

	if err := key.Set(jwk.KeyIDKey, testKeyID); err != nil {
		return nil, fmt.Errorf("set key ID: %w", err)
	}

	if err := key.Set(jwk.AlgorithmKey, jwa.RS256()); err != nil {
		return nil, fmt.Errorf("set key algorithm: %w", err)
	}

	return key, nil
}

// newJws returns a signed JWT token.
func newJws(key jwk.Key, alg jwa.SignatureAlgorithm, issuer, audience string, expiration time.Duration, claims map[string]any) (string, error) {
	token := jwt.New()
	if err := token.Set(jwt.IssuerKey, issuer); err != nil {
		return "", fmt.Errorf("set issuer: %w", err)
	}

	if err := token.Set(jwt.AudienceKey, audience); err != nil {
		return "", fmt.Errorf("set audience: %w", err)
	}

	if err := token.Set(jwt.ExpirationKey, time.Now().Add(expiration)); err != nil {
		return "", fmt.Errorf("set expiration: %w", err)
	}

	if err := token.Set(jwt.SubjectKey, "test-subject"); err != nil {
		return "", fmt.Errorf("set subject: %w", err)
	}

	for k, v := range claims {
		if err := token.Set(k, v); err != nil {
			return "", fmt.Errorf("set custom claim %q: %w", k, err)
		}
	}

	signed, err := jwt.Sign(token, jwt.WithKey(alg, key))
	if err != nil {
		return "", fmt.Errorf("sign token: %w", err)
	}

	return string(signed), nil
}

func TestNewVerifier(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		opts      []oidc.VerifierOption
		expectErr bool
	}{
		{
			name:      "no providers",
			opts:      nil,
			expectErr: true,
		},
		{
			name:      "google without audience",
			opts:      []oidc.VerifierOption{oidc.WithGoogle()},
			expectErr: true,
		},
		{
			name:      "google with empty audience",
			opts:      []oidc.VerifierOption{oidc.WithGoogle("")},
			expectErr: true,
		},
		{
			name:      "apple without audience",
			opts:      []oidc.VerifierOption{oidc.WithApple()},
			expectErr: true,
		},
		{
			name:      "adb2c with empty tenant rejected",
			opts:      []oidc.VerifierOption{oidc.WithAzureADB2C("", "aud")},
			expectErr: true,
		},
		{
			name:      "adb2c with explicit common tenant",
			opts:      []oidc.VerifierOption{oidc.WithAzureADB2C("common", "aud")},
			expectErr: false,
		},
		{
			name:      "adb2c with invalid tenant dots",
			opts:      []oidc.VerifierOption{oidc.WithAzureADB2C("evil.sub", "aud")},
			expectErr: true,
		},
		{
			name:      "adb2c with leading hyphen tenant",
			opts:      []oidc.VerifierOption{oidc.WithAzureADB2C("-bad", "aud")},
			expectErr: true,
		},
		{
			name:      "adb2c without audience",
			opts:      []oidc.VerifierOption{oidc.WithAzureADB2C("mytenant")},
			expectErr: true,
		},
		{
			name:      "custom provider with http cfgURI",
			opts:      []oidc.VerifierOption{oidc.WithProvider("http://issuer.example.com/.well-known/openid-configuration", "aud")},
			expectErr: true,
		},
		{
			name:      "custom provider without audience",
			opts:      []oidc.VerifierOption{oidc.WithProvider("https://issuer.example.com/.well-known/openid-configuration")},
			expectErr: true,
		},
		{
			name: "nil http client",
			opts: []oidc.VerifierOption{
				oidc.WithGoogle("aud"),
				oidc.WithHTTPClient(nil),
			},
			expectErr: true,
		},
		{
			name: "duplicate google provider",
			opts: []oidc.VerifierOption{
				oidc.WithGoogle("aud-1"),
				oidc.WithGoogle("aud-2"),
			},
			expectErr: true,
		},
		{
			name: "duplicate adb2c tenant case-insensitive",
			opts: []oidc.VerifierOption{
				oidc.WithAzureADB2C("MyTenant", "aud-1"),
				oidc.WithAzureADB2C("mytenant", "aud-2"),
			},
			expectErr: true,
		},
		{
			name: "duplicate adb2c common",
			opts: []oidc.VerifierOption{
				oidc.WithAzureADB2C("common", "aud-1"),
				oidc.WithAzureADB2C("COMMON", "aud-2"),
			},
			expectErr: true,
		},
		{
			name: "duplicate custom provider",
			opts: []oidc.VerifierOption{
				oidc.WithProvider("https://issuer.example.com/.well-known/openid-configuration", "aud-1"),
				oidc.WithProvider("https://issuer.example.com/.well-known/openid-configuration", "aud-2"),
			},
			expectErr: true,
		},
		{
			name: "valid multi-provider config",
			opts: []oidc.VerifierOption{
				oidc.WithGoogle("google-aud"),
				oidc.WithApple("apple-aud"),
				oidc.WithAzureADB2C("mytenant", "b2c-aud"),
				oidc.WithProvider("https://issuer.example.com/.well-known/openid-configuration", "custom-aud"),
			},
			expectErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			v, err := oidc.NewVerifier(t.Context(), tc.opts...)
			if tc.expectErr {
				if err == nil {
					_ = v.Shutdown(t.Context())
					t.Error("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if err := v.Shutdown(t.Context()); err != nil {
				t.Errorf("Shutdown failed: %v", err)
			}
		})
	}
}

//nolint:cyclop,gocognit,gocyclo,maintidx
func TestVerifier_Parse(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	pubKey, err := key.PublicKey()
	if err != nil {
		t.Fatalf("failed to create public key: %v", err)
	}

	jwks := jwk.NewSet()
	if err := jwks.AddKey(pubKey); err != nil {
		t.Fatalf("failed to add key to jwks: %v", err)
	}

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, map[string]any{
				"issuer":                                "https://issuer.example.com",
				"jwks_uri":                              "https://" + r.Host + "/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"subject_types_supported":               []string{"public"},
				"response_types_supported":              []string{"id_token"},
				"token_endpoint":                        "https://" + r.Host + "/token",
				"authorization_endpoint":                "https://" + r.Host + "/auth",
			})
		case "/jwks.json":
			writeJSON(w, jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)

	newTestVerifier := func(t *testing.T, extraOpts ...oidc.VerifierOption) *oidc.Verifier {
		t.Helper()

		opts := append([]oidc.VerifierOption{
			oidc.WithHTTPClient(ts.Client()),
			oidc.WithProvider(ts.URL+"/.well-known/openid-configuration", "test-audience", "second-audience"),
		}, extraOpts...)

		v, err := oidc.NewVerifier(t.Context(), opts...)
		if err != nil {
			t.Fatalf("NewVerifier failed: %v", err)
		}

		t.Cleanup(func() {
			_ = v.Shutdown(context.Background())
		})

		return v
	}

	t.Run("success", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		parsed, err := v.Parse(t.Context(), []byte(token))
		if err != nil {
			t.Fatalf("Parse() failed: %v", err)
		}

		iss, _ := parsed.Issuer()
		if iss != "https://issuer.example.com" {
			t.Errorf("issuer mismatch: got %q, want %q", iss, "https://issuer.example.com")
		}
	})

	t.Run("success with second configured audience", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "second-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err != nil {
			t.Fatalf("Parse() failed: %v", err)
		}
	})

	t.Run("verification error (wrong key)", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		wrongKey, err := newKey()
		if err != nil {
			t.Fatalf("failed to create wrong key: %v", err)
		}

		token, err := newJws(wrongKey, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected signature verification error, got nil")
		}
	})

	t.Run("token is too old (expired)", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", -time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected expiration error, got nil")
		}
	})

	t.Run("token with exp remaining less than margin is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", 30*time.Second, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected error for token with < 60s remaining, got nil")
		}
	})

	t.Run("token nbf within clock skew is accepted", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, map[string]any{
			jwt.NotBeforeKey: time.Now().Add(10 * time.Second),
		})
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err != nil {
			t.Errorf("expected success for nbf within clock skew margin, got error: %v", err)
		}
	})

	t.Run("token nbf too far in future is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, map[string]any{
			jwt.NotBeforeKey: time.Now().Add(2 * time.Minute),
		})
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected not active yet error, got nil")
		}
	})

	t.Run("invalid audience", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "wrong-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected audience mismatch error, got nil")
		}
	})

	t.Run("unregistered issuer is rejected even if google", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		token, err := newJws(key, jwa.RS256(), "https://accounts.google.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected error for unregistered google issuer, got nil")
		}
	})

	t.Run("alg not supported by provider metadata is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		rs384Key, err := newKey()
		if err != nil {
			t.Fatalf("failed to create key: %v", err)
		}

		_ = rs384Key.Set(jwk.AlgorithmKey, jwa.RS384())

		token, err := newJws(rs384Key, jwa.RS384(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected error for algorithm not listed in metadata, got nil")
		}
	})

	t.Run("symmetric HS256 token is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		symKey, err := jwk.Import[jwk.Key]([]byte("super-secret-symmetric-key-32bytes!"))
		if err != nil {
			t.Fatalf("import symmetric key: %v", err)
		}

		_ = symKey.Set(jwk.KeyIDKey, testKeyID)

		token, err := newJws(symKey, jwa.HS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create HS256 JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected error for symmetric HS256 token, got nil")
		}
	})

	t.Run("oct-only JWKS is rejected", func(t *testing.T) {
		t.Parallel()

		symKey, err := jwk.Import[jwk.Key]([]byte("super-secret-symmetric-key-32bytes!"))
		if err != nil {
			t.Fatalf("import symmetric key: %v", err)
		}

		_ = symKey.Set(jwk.KeyIDKey, testKeyID)

		octJWKS := jwk.NewSet()
		_ = octJWKS.AddKey(symKey)

		octTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				writeJSON(w, map[string]any{
					"issuer":                                "https://oct.example.com",
					"jwks_uri":                              "https://" + r.Host + "/jwks.json",
					"id_token_signing_alg_values_supported": []string{"RS256"},
					"subject_types_supported":               []string{"public"},
					"response_types_supported":              []string{"id_token"},
					"token_endpoint":                        "https://" + r.Host + "/token",
					"authorization_endpoint":                "https://" + r.Host + "/auth",
				})
			case "/jwks.json":
				writeJSON(w, octJWKS)
			default:
				http.NotFound(w, r)
			}
		}))
		defer octTs.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(octTs.Client()),
			oidc.WithProvider(octTs.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier failed: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://oct.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		_, err = v.Parse(t.Context(), []byte(token))
		if err == nil {
			t.Error("expected error when JWKS contains only oct keys, got nil")
		} else if !strings.Contains(err.Error(), "no usable signing key") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("jwks fetch error", func(t *testing.T) {
		t.Parallel()

		errorTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				writeJSON(w, map[string]any{
					"issuer":                                "https://issuer.example.com",
					"jwks_uri":                              "https://" + r.Host + "/jwks.json",
					"id_token_signing_alg_values_supported": []string{"RS256"},
					"subject_types_supported":               []string{"public"},
					"response_types_supported":              []string{"id_token"},
					"token_endpoint":                        "https://" + r.Host + "/token",
					"authorization_endpoint":                "https://" + r.Host + "/auth",
				})
			case "/jwks.json":
				http.Error(w, "internal server error", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer errorTs.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(errorTs.Client()),
			oidc.WithProvider(errorTs.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier failed: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected jwks fetch error, got nil")
		}
	})

	t.Run("metadata response exceeds size limit", func(t *testing.T) {
		t.Parallel()

		largeTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"issuer": "https://issuer.example.com", "dummy": "` + strings.Repeat("A", 1024*1024+10) + `"}`))
		}))
		defer largeTs.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(largeTs.Client()),
			oidc.WithProvider(largeTs.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier failed: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected metadata size limit error, got nil")
		}
	})

	t.Run("https to http redirect is rejected", func(t *testing.T) {
		t.Parallel()

		redirTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://insecure.example.com/.well-known/openid-configuration", http.StatusFound)
		}))
		defer redirTs.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(redirTs.Client()),
			oidc.WithProvider(redirTs.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier failed: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected redirect downgrade error, got nil")
		}
	})

	t.Run("missing kid in token header", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		noKidKey, err := newKey()
		if err != nil {
			t.Fatalf("failed to create key: %v", err)
		}

		_ = noKidKey.Remove(jwk.KeyIDKey)

		token, err := newJws(noKidKey, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		_, err = v.Parse(t.Context(), []byte(token))
		if err == nil {
			t.Error("expected missing kid error, got nil")
		} else if !strings.Contains(err.Error(), "no key ID") {
			t.Errorf("expected error message to contain 'no key ID', got: %v", err)
		}
	})

	t.Run("missing alg in token header", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		// {"typ":"JWT","kid":"test-kid"}
		header := "eyJ0eXAiOiJKV1QiLCJraWQiOiJ0ZXN0LWtpZCJ9"

		validToken, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("failed to create JWS: %v", err)
		}

		parts := strings.Split(validToken, ".")
		if len(parts) != 3 {
			t.Fatalf("unexpected token format")
		}

		invalidToken := header + "." + parts[1] + "." + parts[2]

		if _, err := v.Parse(t.Context(), []byte(invalidToken)); err == nil {
			t.Error("expected missing alg error, got nil")
		}
	})

	t.Run("empty and oversized tokens are rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		if _, err := v.Parse(t.Context(), nil); err == nil {
			t.Error("expected error for empty token, got nil")
		}

		oversized := make([]byte, 32*1024+1)
		if _, err := v.Parse(t.Context(), oversized); err == nil {
			t.Error("expected error for oversized token, got nil")
		}
	})

	t.Run("non-JWT typ header (at+jwt) is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://issuer.example.com")
		_ = tok.Set(jwt.AudienceKey, "test-audience")
		_ = tok.Set(jwt.SubjectKey, "test-subject")
		_ = tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour))

		hdrs := jws.NewHeaders()
		_ = hdrs.Set(jws.TypeKey, "at+jwt")

		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key, jws.WithProtectedHeaders(hdrs)))
		if err != nil {
			t.Fatalf("sign token: %v", err)
		}

		if _, err := v.Parse(t.Context(), signed); err == nil {
			t.Error("expected error for at+jwt typ header, got nil")
		}
	})

	t.Run("JWS JSON serialization is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		payload := []byte(`{"iss":"https://issuer.example.com","aud":"test-audience","sub":"s","exp":4102444800}`)

		signedJSON, err := jws.Sign(payload, jws.WithKey(jwa.RS256(), key), jws.WithJSON())
		if err != nil {
			t.Fatalf("jws.Sign JSON: %v", err)
		}

		if _, err := v.Parse(t.Context(), signedJSON); err == nil {
			t.Error("expected error for JWS JSON serialization, got nil")
		}
	})

	t.Run("missing sub claim is rejected", func(t *testing.T) {
		t.Parallel()

		v := newTestVerifier(t)

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://issuer.example.com")
		_ = tok.Set(jwt.AudienceKey, "test-audience")
		_ = tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour))

		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key))
		if err != nil {
			t.Fatalf("sign token: %v", err)
		}

		if _, err := v.Parse(t.Context(), signed); err == nil {
			t.Error("expected error for missing sub claim, got nil")
		}
	})

	t.Run("key_ops without verify is filtered out", func(t *testing.T) {
		t.Parallel()

		encOnlyPub, err := key.PublicKey()
		if err != nil {
			t.Fatalf("public key: %v", err)
		}

		_ = encOnlyPub.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpEncrypt})

		encJWKS := jwk.NewSet()
		_ = encJWKS.AddKey(encOnlyPub)

		encTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				writeJSON(w, map[string]any{
					"issuer":                                "https://enc-only.example.com",
					"jwks_uri":                              "https://" + r.Host + "/jwks.json",
					"id_token_signing_alg_values_supported": []string{"RS256"},
					"subject_types_supported":               []string{"public"},
					"response_types_supported":              []string{"id_token"},
					"token_endpoint":                        "https://" + r.Host + "/token",
					"authorization_endpoint":                "https://" + r.Host + "/auth",
				})
			case "/jwks.json":
				writeJSON(w, encJWKS)
			default:
				http.NotFound(w, r)
			}
		}))
		defer encTs.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(encTs.Client()),
			oidc.WithProvider(encTs.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://enc-only.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("newJws: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected error when key_ops excludes verify, got nil")
		}
	})

	t.Run("custom CheckRedirect still enforces HTTPS", func(t *testing.T) {
		t.Parallel()

		redirTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://insecure.example.com/.well-known/openid-configuration", http.StatusFound)
		}))
		defer redirTs.Close()

		customClient := *redirTs.Client()
		customClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return nil
		}

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(&customClient),
			oidc.WithProvider(redirTs.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://issuer.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("newJws: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err == nil {
			t.Error("expected HTTPS redirect enforcement even with custom CheckRedirect, got nil")
		}
	})
}

func TestVerifier_ConcurrentColdStart(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	jwksJSON := mustMakeJWKSJSON(t, key)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, map[string]any{
				"issuer":                                "https://concurrent.example.com",
				"jwks_uri":                              "https://" + r.Host + "/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"subject_types_supported":               []string{"public"},
				"response_types_supported":              []string{"id_token"},
				"token_endpoint":                        "https://" + r.Host + "/token",
				"authorization_endpoint":                "https://" + r.Host + "/auth",
			})
		case "/jwks.json":
			time.Sleep(20 * time.Millisecond)

			_, _ = w.Write([]byte(jwksJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	v, err := oidc.NewVerifier(t.Context(),
		oidc.WithHTTPClient(ts.Client()),
		oidc.WithProvider(ts.URL+"/.well-known/openid-configuration", "test-audience"),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	token, err := newJws(key, jwa.RS256(), "https://concurrent.example.com", "test-audience", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	const concurrency = 20

	var wg sync.WaitGroup

	errCh := make(chan error, concurrency)

	for range concurrency {
		wg.Go(func() {
			if _, err := v.Parse(t.Context(), []byte(token)); err != nil {
				errCh <- err
			}
		})
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent Parse failed: %v", err)
	}
}

//nolint:cyclop
func TestVerifier_SlowProviderDoesNotBlockOtherProvider(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	jwksJSON := mustMakeJWKSJSON(t, key)

	slowStarted := make(chan struct{})
	slowRelease := make(chan struct{})

	fastTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, map[string]any{
				"issuer":                                "https://fast.example.com",
				"jwks_uri":                              "https://" + r.Host + "/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"subject_types_supported":               []string{"public"},
				"response_types_supported":              []string{"id_token"},
				"token_endpoint":                        "https://" + r.Host + "/token",
				"authorization_endpoint":                "https://" + r.Host + "/auth",
			})
		case "/jwks.json":
			_, _ = w.Write([]byte(jwksJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fastTs.Close()

	slowTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, map[string]any{
				"issuer":                                "https://slow.example.com",
				"jwks_uri":                              "https://" + r.Host + "/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"subject_types_supported":               []string{"public"},
				"response_types_supported":              []string{"id_token"},
				"token_endpoint":                        "https://" + r.Host + "/token",
				"authorization_endpoint":                "https://" + r.Host + "/auth",
			})
		case "/jwks.json":
			close(slowStarted)
			<-slowRelease

			_, _ = w.Write([]byte(jwksJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer slowTs.Close()

	// Route TLS requests to either fastTs or slowTs via their respective transports.
	client := &http.Client{
		Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			if strings.HasPrefix(req.URL.String(), fastTs.URL) {
				return fastTs.Client().Transport.RoundTrip(req)
			}

			return slowTs.Client().Transport.RoundTrip(req)
		}),
	}

	v, err := oidc.NewVerifier(t.Context(),
		oidc.WithHTTPClient(client),
		oidc.WithProvider(fastTs.URL+"/.well-known/openid-configuration", "fast-aud"),
		oidc.WithProvider(slowTs.URL+"/.well-known/openid-configuration", "slow-aud"),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	fastTok, err := newJws(key, jwa.RS256(), "https://fast.example.com", "fast-aud", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws fast: %v", err)
	}

	slowTok, err := newJws(key, jwa.RS256(), "https://slow.example.com", "slow-aud", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws slow: %v", err)
	}

	// Warm up fast provider first.
	if _, err := v.Parse(t.Context(), []byte(fastTok)); err != nil {
		t.Fatalf("fast warmup Parse failed: %v", err)
	}

	// Start slow provider registration in background and wait until it is blocked in JWKS I/O.
	slowDone := make(chan error, 1)

	go func() {
		_, parseErr := v.Parse(t.Context(), []byte(slowTok))
		slowDone <- parseErr
	}()

	<-slowStarted

	// Fast provider MUST complete promptly without being blocked by slow provider's JWKS I/O.
	fastDone := make(chan error, 1)

	go func() {
		_, parseErr := v.Parse(t.Context(), []byte(fastTok))
		fastDone <- parseErr
	}()

	select {
	case err := <-fastDone:
		if err != nil {
			t.Fatalf("fast provider Parse failed while slow provider was registering: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		close(slowRelease)
		t.Fatal("fast provider Parse was blocked by slow provider JWKS registration")
	}

	close(slowRelease)

	if err := <-slowDone; err != nil {
		t.Fatalf("slow provider Parse failed: %v", err)
	}
}

//nolint:cyclop
func TestVerifier_DownCustomProviderDoesNotBlockHealthyCustomProvider(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	jwksJSON := mustMakeJWKSJSON(t, key)

	var downHits atomic.Int32

	downTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		downHits.Add(1)
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer downTs.Close()

	healthyTs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, map[string]any{
				"issuer":                                "https://" + r.Host,
				"jwks_uri":                              "https://" + r.Host + "/jwks.json",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"subject_types_supported":               []string{"public"},
				"response_types_supported":              []string{"id_token"},
				"token_endpoint":                        "https://" + r.Host + "/token",
				"authorization_endpoint":                "https://" + r.Host + "/auth",
			})
		case "/jwks.json":
			w.Header().Set("Content-Type", "application/json")

			_, _ = w.Write([]byte(jwksJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	defer healthyTs.Close()

	client := &http.Client{
		Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			if strings.HasPrefix(req.URL.String(), downTs.URL) {
				return downTs.Client().Transport.RoundTrip(req)
			}

			return healthyTs.Client().Transport.RoundTrip(req)
		}),
	}

	// Register the down custom provider BEFORE the healthy custom provider.
	v, err := oidc.NewVerifier(t.Context(),
		oidc.WithHTTPClient(client),
		oidc.WithProvider(downTs.URL+"/.well-known/openid-configuration", "down-aud"),
		oidc.WithProvider(healthyTs.URL+"/.well-known/openid-configuration", "healthy-aud"),
	)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	healthyTok, err := newJws(key, jwa.RS256(), healthyTs.URL, "healthy-aud", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	// Cold start and subsequent calls for the healthy provider must not hit the down provider.
	for range 3 {
		if _, err := v.Parse(t.Context(), []byte(healthyTok)); err != nil {
			t.Fatalf("healthy provider Parse failed: %v", err)
		}
	}

	if hits := downHits.Load(); hits != 0 {
		t.Errorf("expected 0 requests to down custom provider, got %d", hits)
	}
}

type testRoundTripper func(req *http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func mustMakeJWKSJSON(t *testing.T, key jwk.Key) string {
	t.Helper()

	pubKey, err := key.PublicKey()
	if err != nil {
		t.Fatalf("failed to create public key: %v", err)
	}

	jwks := jwk.NewSet()
	if err := jwks.AddKey(pubKey); err != nil {
		t.Fatalf("failed to add key to jwks: %v", err)
	}

	jwksJSON, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("failed to marshal jwks: %v", err)
	}

	return string(jwksJSON)
}

//nolint:cyclop
func TestVerifier_ProviderAudienceIsolation(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	jwksJSON := mustMakeJWKSJSON(t, key)

	client := &http.Client{
		Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			var body string

			switch req.URL.String() {
			case "https://accounts.google.com/.well-known/openid-configuration":
				body = `{
					"issuer": "https://accounts.google.com",
					"jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
					"id_token_signing_alg_values_supported": ["RS256"],
					"subject_types_supported": ["public"],
					"response_types_supported": ["id_token"],
					"token_endpoint": "https://oauth2.googleapis.com/token",
					"authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth"
				}`
			case "https://appleid.apple.com/.well-known/openid-configuration":
				body = `{
					"issuer": "https://appleid.apple.com",
					"jwks_uri": "https://appleid.apple.com/auth/keys",
					"id_token_signing_alg_values_supported": ["RS256"],
					"subject_types_supported": ["public"],
					"response_types_supported": ["id_token"],
					"token_endpoint": "https://appleid.apple.com/auth/token",
					"authorization_endpoint": "https://appleid.apple.com/auth/authorize"
				}`
			case "https://www.googleapis.com/oauth2/v3/certs", "https://appleid.apple.com/auth/keys":
				body = jwksJSON
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("not found")),
					Request:    req,
				}, nil
			}

			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    req,
			}, nil
		}),
	}

	v, err := oidc.NewVerifier(t.Context(),
		oidc.WithHTTPClient(client),
		oidc.WithGoogle("google-client-id"),
		oidc.WithApple("apple-client-id"),
	)
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	// Google token with google-client-id succeeds.
	validGoogleTok, err := newJws(key, jwa.RS256(), "https://accounts.google.com", "google-client-id", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	if _, err := v.Parse(t.Context(), []byte(validGoogleTok)); err != nil {
		t.Fatalf("expected valid Google token to succeed: %v", err)
	}

	// Google token with Apple's audience MUST fail.
	crossAudTok, err := newJws(key, jwa.RS256(), "https://accounts.google.com", "apple-client-id", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	if _, err := v.Parse(t.Context(), []byte(crossAudTok)); err == nil {
		t.Error("expected Google token with Apple audience to be rejected, got nil")
	}
}

//nolint:cyclop
func TestVerifier_ADB2CCommonAuthority(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	jwksJSON := mustMakeJWKSJSON(t, key)

	client := &http.Client{
		Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			var body string

			switch req.URL.String() {
			case "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration":
				body = `{
					"issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
					"jwks_uri": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
					"id_token_signing_alg_values_supported": ["RS256"],
					"subject_types_supported": ["pairwise"],
					"response_types_supported": ["code", "id_token"],
					"token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
					"authorization_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
				}`
			case "https://login.microsoftonline.com/common/discovery/v2.0/keys":
				body = jwksJSON
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("not found")),
					Request:    req,
				}, nil
			}

			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    req,
			}, nil
		}),
	}

	v, err := oidc.NewVerifier(t.Context(),
		oidc.WithHTTPClient(client),
		oidc.WithAzureADB2C("common", "common-client-id"),
	)
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	const tid = "9188040d-6c67-4c5b-b112-36a304b66dad"

	validTok, err := newJws(key, jwa.RS256(), "https://login.microsoftonline.com/"+tid+"/v2.0", "common-client-id", time.Hour, map[string]any{
		"tid": tid,
	})
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	if _, err := v.Parse(t.Context(), []byte(validTok)); err != nil {
		t.Fatalf("expected valid common authority token to succeed: %v", err)
	}

	mismatchTok, err := newJws(key, jwa.RS256(), "https://login.microsoftonline.com/"+tid+"/v2.0", "common-client-id", time.Hour, map[string]any{
		"tid": "00000000-0000-0000-0000-000000000000",
	})
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	if _, err := v.Parse(t.Context(), []byte(mismatchTok)); err == nil {
		t.Error("expected mismatched tid/iss token to be rejected, got nil")
	}

	missingTIDTok, err := newJws(key, jwa.RS256(), "https://login.microsoftonline.com/"+tid+"/v2.0", "common-client-id", time.Hour, nil)
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	if _, err := v.Parse(t.Context(), []byte(missingTIDTok)); err == nil {
		t.Error("expected token without tid to be rejected, got nil")
	}

	invalidTIDTok, err := newJws(key, jwa.RS256(), "https://login.microsoftonline.com/not-a-uuid/v2.0", "common-client-id", time.Hour, map[string]any{
		"tid": "not-a-uuid",
	})
	if err != nil {
		t.Fatalf("newJws: %v", err)
	}

	if _, err := v.Parse(t.Context(), []byte(invalidTIDTok)); err == nil {
		t.Error("expected token with non-UUID tid to be rejected, got nil")
	}
}

//nolint:cyclop
func TestVerifier_HTTPClientUsedForJWKS(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	jwksJSON := mustMakeJWKSJSON(t, key)

	var metadataFetched, jwksFetched bool

	client := &http.Client{
		Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case "https://custom-client-test.example.com/.well-known/openid-configuration":
				metadataFetched = true
				body := `{
					"issuer": "https://custom-client-test.example.com",
					"jwks_uri": "https://custom-client-test.example.com/keys",
					"id_token_signing_alg_values_supported": ["RS256"],
					"subject_types_supported": ["public"],
					"response_types_supported": ["id_token"],
					"token_endpoint": "https://custom-client-test.example.com/token",
					"authorization_endpoint": "https://custom-client-test.example.com/auth"
				}`

				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    req,
				}, nil
			case "https://custom-client-test.example.com/keys":
				jwksFetched = true

				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(jwksJSON)),
					Request:    req,
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader("not found")),
					Request:    req,
				}, nil
			}
		}),
	}

	v, err := oidc.NewVerifier(t.Context(),
		oidc.WithHTTPClient(client),
		oidc.WithProvider("https://custom-client-test.example.com/.well-known/openid-configuration", "aud"),
	)
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	set, err := v.JWKSet(t.Context(), "https://custom-client-test.example.com/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("JWKSet failed: %v", err)
	}

	if set.Len() == 0 {
		t.Error("expected non-empty key set")
	}

	if !metadataFetched {
		t.Error("expected metadata to be fetched via configured HTTP client")
	}

	if !jwksFetched {
		t.Error("expected JWKS to be fetched via configured HTTP client")
	}

	if _, err := v.JWKSet(t.Context(), "http://custom-client-test.example.com/.well-known/openid-configuration"); err == nil {
		t.Error("expected JWKSet to reject http cfguri, got nil")
	}
}

//nolint:cyclop,gocognit
func TestEmail(t *testing.T) {
	t.Parallel()

	t.Run("Google success preserves original case", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", "Google@Example.COM")

		email, err := oidc.Email(tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if email != "Google@Example.COM" {
			t.Errorf("got %q, want %q", email, "Google@Example.COM")
		}
	})

	t.Run("rejects email with surrounding whitespace", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", " google@example.com ")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error for email with surrounding whitespace, got nil")
		}
	})

	t.Run("Apple success", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://appleid.apple.com")
		_ = tok.Set("email", "apple@example.com")

		email, err := oidc.Email(tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if email != "apple@example.com" {
			t.Errorf("got %q, want %q", email, "apple@example.com")
		}
	})

	t.Run("rejects RFC 5322 display name wrapper", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", "Admin <attacker@evil.com>")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error for RFC 5322 display name email, got nil")
		}
	})

	t.Run("rejects angle bracket wrapped address", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", "<user@example.com>")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error for angle bracket wrapped email, got nil")
		}
	})

	t.Run("ADB2C preferred_username success", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://tenant.b2clogin.com/tfp/")
		_ = tok.Set("preferred_username", "adb2c-pref@example.com")

		email, err := oidc.Email(tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if email != "adb2c-pref@example.com" {
			t.Errorf("got %q, want %q", email, "adb2c-pref@example.com")
		}
	})

	t.Run("ADB2C emails array success", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://tenant.b2clogin.com/tfp/")
		_ = tok.Set("emails", []any{"invalid-email", "ADB2C-Array@Example.com"})

		email, err := oidc.Email(tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if email != "ADB2C-Array@Example.com" {
			t.Errorf("got %q, want %q", email, "ADB2C-Array@Example.com")
		}
	})

	t.Run("ADB2C regex rejects spoofed dot characters", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://loginXmicrosoftonlineYcom/tenant/v2.0")
		_ = tok.Set("preferred_username", "user@example.com")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error for spoofed microsoftonline issuer, got nil")
		}
	})

	t.Run("unsupported issuer", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://unsupported.com")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("invalid email format", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", "not-an-email")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("empty email", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", "")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("unexpected type email", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://accounts.google.com")
		_ = tok.Set("email", 123)

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("ADB2C no email in token", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://tenant.b2clogin.com/tfp/")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("ADB2C unexpected emails value type", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://tenant.b2clogin.com/tfp/")
		_ = tok.Set("emails", "not-an-array")

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("ADB2C preferred_username wrong type", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set(jwt.IssuerKey, "https://tenant.b2clogin.com/tfp/")
		_ = tok.Set("preferred_username", 123)
		_ = tok.Set("emails", []any{"invalid-email"})

		if _, err := oidc.Email(tok); err == nil {
			t.Error("expected error, got nil")
		}
	})
}

//nolint:cyclop,gocognit
func TestMakeADB2CConfigurationURI(t *testing.T) {
	t.Parallel()

	t.Run("common tenant without policy", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()

		uri, err := oidc.Export_makeADB2CConfigurationURI("common", tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		expected := "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"
		if uri != expected {
			t.Errorf("got %q, want %q", uri, expected)
		}
	})

	t.Run("empty tenant rejected", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()

		if _, err := oidc.Export_makeADB2CConfigurationURI("", tok); err == nil {
			t.Error("expected error for empty tenant, got nil")
		}
	})

	t.Run("invalid tenant rejected", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()

		for _, bad := range []string{"evil.sub", "../bad", "-leading", "trailing-", strings.Repeat("a", 64)} {
			if _, err := oidc.Export_makeADB2CConfigurationURI(bad, tok); err == nil {
				t.Errorf("expected error for tenant %q, got nil", bad)
			}
		}
	})

	t.Run("common tenant with policy (error)", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("tfp", "B2C_1_signin")

		if _, err := oidc.Export_makeADB2CConfigurationURI("common", tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("specific tenant with policy", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("tfp", "B2C_1_signin")

		uri, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		expected := "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/B2C_1_signin/v2.0/.well-known/openid-configuration"
		if uri != expected {
			t.Errorf("got %q, want %q", uri, expected)
		}
	})

	t.Run("specific tenant without policy", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()

		uri, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		expected := "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/v2.0/.well-known/openid-configuration"
		if uri != expected {
			t.Errorf("got %q, want %q", uri, expected)
		}
	})

	t.Run("invalid tfp type", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("tfp", 123)

		if _, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("specific tenant with policy in acr", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("acr", "B2C_1_signin_acr")

		uri, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		expected := "https://mytenant.b2clogin.com/mytenant.onmicrosoft.com/B2C_1_signin_acr/v2.0/.well-known/openid-configuration"
		if uri != expected {
			t.Errorf("got %q, want %q", uri, expected)
		}
	})

	t.Run("invalid acr type", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("acr", 123)

		if _, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok); err == nil {
			t.Error("expected error, got nil")
		}
	})

	t.Run("invalid tfp format (traversal)", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("tfp", "../malicious_policy")

		if _, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok); err == nil {
			t.Error("expected error for traversal in tfp, got nil")
		}
	})

	t.Run("invalid acr format (special chars)", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("acr", "policy/with/slashes")

		if _, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok); err == nil {
			t.Error("expected error for slashes in acr, got nil")
		}
	})

	t.Run("too long tfp rejected", func(t *testing.T) {
		t.Parallel()

		tok := jwt.New()
		_ = tok.Set("tfp", strings.Repeat("a", 129))

		if _, err := oidc.Export_makeADB2CConfigurationURI("mytenant", tok); err == nil {
			t.Error("expected error for overly long tfp, got nil")
		}
	})
}

func TestVerifier_MetaCacheEviction(t *testing.T) {
	t.Parallel()

	v, err := oidc.NewVerifier(t.Context(), oidc.WithGoogle("aud"))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	defer func() { _ = v.Shutdown(context.Background()) }()

	oidc.SetMetaCacheConfigForTest(v, time.Minute, 2)

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	meta := &oidc.ProviderMetadata{Issuer: "https://issuer.example.com"}

	// Fill up to maxEntries (2).
	oidc.StoreMetadataForTest(v, "https://a.example.com", meta, base)
	oidc.StoreMetadataForTest(v, "https://b.example.com", meta, base.Add(10*time.Second))

	if keys := oidc.MetaCacheKeys(v); len(keys) != 2 {
		t.Fatalf("expected 2 entries, got %d (%v)", len(keys), keys)
	}

	// Adding a 3rd entry before expiration evicts the oldest ("a").
	oidc.StoreMetadataForTest(v, "https://c.example.com", meta, base.Add(20*time.Second))

	keys := oidc.MetaCacheKeys(v)
	if len(keys) != 2 {
		t.Fatalf("expected 2 entries after cap eviction, got %d (%v)", len(keys), keys)
	}

	if slices.Contains(keys, "https://a.example.com") {
		t.Errorf("expected oldest entry to be evicted, got %v", keys)
	}

	// Storing after TTL expires evicts all expired entries ("b" and "c").
	oidc.StoreMetadataForTest(v, "https://d.example.com", meta, base.Add(5*time.Minute))

	keys = oidc.MetaCacheKeys(v)
	if len(keys) != 1 || keys[0] != "https://d.example.com" {
		t.Errorf("expected only fresh entry after TTL sweep, got %v", keys)
	}
}

//nolint:cyclop,gocognit
func TestVerifier_Parse_MLDSA(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		alg    jwa.SignatureAlgorithm
		params mldsa.Parameters
	}{
		{name: "ML-DSA-44", alg: jwa.MLDSA44(), params: mldsa.MLDSA44()},
		{name: "ML-DSA-65", alg: jwa.MLDSA65(), params: mldsa.MLDSA65()},
		{name: "ML-DSA-87", alg: jwa.MLDSA87(), params: mldsa.MLDSA87()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			priv, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatalf("mldsa.GenerateKey: %v", err)
			}

			key, err := jwk.Import[jwk.Key](priv)
			if err != nil {
				t.Fatalf("jwk.Import: %v", err)
			}

			_ = key.Set(jwk.KeyIDKey, "mldsa-kid")

			jwksJSON := mustMakeJWKSJSON(t, key)

			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					writeJSON(w, map[string]any{
						"issuer":                                "https://mldsa.example.com",
						"jwks_uri":                              "https://" + r.Host + "/jwks.json",
						"id_token_signing_alg_values_supported": []string{tc.alg.String()},
						"subject_types_supported":               []string{"public"},
						"response_types_supported":              []string{"id_token"},
						"token_endpoint":                        "https://" + r.Host + "/token",
						"authorization_endpoint":                "https://" + r.Host + "/auth",
					})
				case "/jwks.json":
					_, _ = w.Write([]byte(jwksJSON))
				default:
					http.NotFound(w, r)
				}
			}))
			defer ts.Close()

			v, err := oidc.NewVerifier(t.Context(),
				oidc.WithHTTPClient(ts.Client()),
				oidc.WithProvider(ts.URL+"/.well-known/openid-configuration", "mldsa-audience"),
			)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			defer func() { _ = v.Shutdown(context.Background()) }()

			token, err := newJws(key, tc.alg, "https://mldsa.example.com", "mldsa-audience", time.Hour, nil)
			if err != nil {
				t.Fatalf("newJws: %v", err)
			}

			parsed, err := v.Parse(t.Context(), []byte(token))
			if err != nil {
				t.Fatalf("Parse() failed for %s: %v", tc.name, err)
			}

			iss, _ := parsed.Issuer()
			if iss != "https://mldsa.example.com" {
				t.Errorf("issuer mismatch: got %q", iss)
			}

			// Verify wrong ML-DSA key is rejected.
			wrongPriv, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatalf("mldsa.GenerateKey wrong: %v", err)
			}

			wrongKey, err := jwk.Import[jwk.Key](wrongPriv)
			if err != nil {
				t.Fatalf("jwk.Import wrong: %v", err)
			}

			_ = wrongKey.Set(jwk.KeyIDKey, "mldsa-kid")

			badToken, err := newJws(wrongKey, tc.alg, "https://mldsa.example.com", "mldsa-audience", time.Hour, nil)
			if err != nil {
				t.Fatalf("newJws wrong: %v", err)
			}

			if _, err := v.Parse(t.Context(), []byte(badToken)); err == nil {
				t.Errorf("expected wrong %s key to fail verification, got nil", tc.name)
			}
		})
	}
}

//nolint:cyclop
func TestVerifier_UnknownKtyInJWKS(t *testing.T) {
	t.Parallel()

	key, err := newKey()
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	pubKey, err := key.PublicKey()
	if err != nil {
		t.Fatalf("public key: %v", err)
	}

	pubKeyJSON, err := json.Marshal(pubKey)
	if err != nil {
		t.Fatalf("marshal rsa key: %v", err)
	}

	mixedJWKS := `{"keys":[{"kty":"FUTURE_PQC","kid":"future-kid","alg":"FUTURE-DSA","pub":"AAAA"},` + string(pubKeyJSON) + `]}`
	unknownOnlyJWKS := `{"keys":[{"kty":"FUTURE_PQC","kid":"future-kid","alg":"FUTURE-DSA","pub":"AAAA"}]}`

	t.Run("RSA verification continues when JWKS contains unknown kty", func(t *testing.T) {
		t.Parallel()

		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				writeJSON(w, map[string]any{
					"issuer":                                "https://mixed-kty.example.com",
					"jwks_uri":                              "https://" + r.Host + "/jwks.json",
					"id_token_signing_alg_values_supported": []string{"RS256"},
					"subject_types_supported":               []string{"public"},
					"response_types_supported":              []string{"id_token"},
					"token_endpoint":                        "https://" + r.Host + "/token",
					"authorization_endpoint":                "https://" + r.Host + "/auth",
				})
			case "/jwks.json":
				_, _ = w.Write([]byte(mixedJWKS))
			default:
				http.NotFound(w, r)
			}
		}))
		defer ts.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(ts.Client()),
			oidc.WithProvider(ts.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://mixed-kty.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("newJws: %v", err)
		}

		if _, err := v.Parse(t.Context(), []byte(token)); err != nil {
			t.Fatalf("Parse() should succeed when JWKS contains an unknown kty alongside valid RSA key: %v", err)
		}
	})

	t.Run("JWKS with only unknown kty is rejected", func(t *testing.T) {
		t.Parallel()

		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				writeJSON(w, map[string]any{
					"issuer":                                "https://unknown-only.example.com",
					"jwks_uri":                              "https://" + r.Host + "/jwks.json",
					"id_token_signing_alg_values_supported": []string{"RS256"},
					"subject_types_supported":               []string{"public"},
					"response_types_supported":              []string{"id_token"},
					"token_endpoint":                        "https://" + r.Host + "/token",
					"authorization_endpoint":                "https://" + r.Host + "/auth",
				})
			case "/jwks.json":
				_, _ = w.Write([]byte(unknownOnlyJWKS))
			default:
				http.NotFound(w, r)
			}
		}))
		defer ts.Close()

		v, err := oidc.NewVerifier(t.Context(),
			oidc.WithHTTPClient(ts.Client()),
			oidc.WithProvider(ts.URL+"/.well-known/openid-configuration", "test-audience"),
		)
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		defer func() { _ = v.Shutdown(context.Background()) }()

		token, err := newJws(key, jwa.RS256(), "https://unknown-only.example.com", "test-audience", time.Hour, nil)
		if err != nil {
			t.Fatalf("newJws: %v", err)
		}

		_, err = v.Parse(t.Context(), []byte(token))
		if err == nil {
			t.Fatal("expected error when JWKS contains only unknown kty, got nil")
		}

		if !strings.Contains(err.Error(), "no usable signing key") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}
