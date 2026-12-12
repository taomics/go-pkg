//go:build integration

package oidc_test

import (
	"os"
	"testing"

	"github.com/taomics/go-pkg/oidc"
)

func TestJWKSet_Google(t *testing.T) {
	t.Parallel()
	testJWKSet(t, oidc.Export_googleConfigurationURI, oidc.WithGoogle("dummy-aud"))
}

func TestParse_Google(t *testing.T) {
	t.Parallel()

	aud := os.Getenv("GOOGLE_AUDIENCE")
	if aud == "" {
		t.Skip("GOOGLE_AUDIENCE is not set")
	}

	testParse(t, "GOOGLE_ID_TOKEN", oidc.WithGoogle(aud))
}
