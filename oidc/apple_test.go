//go:build integration

package oidc_test

import (
	"os"
	"testing"

	"github.com/taomics/go-pkg/oidc"
)

func TestJWKSet_Apple(t *testing.T) {
	t.Parallel()
	testJWKSet(t, oidc.Export_appleConfigurationURI, oidc.WithApple("dummy-aud"))
}

func TestParse_Apple(t *testing.T) {
	t.Parallel()

	aud := os.Getenv("APPLE_AUDIENCE")
	if aud == "" {
		t.Skip("APPLE_AUDIENCE is not set")
	}

	testParse(t, "APPLE_ID_TOKEN", oidc.WithApple(aud))
}
