//go:build integration

package oidc_test

import (
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/taomics/go-pkg/oidc"
)

func TestJWKSet_adb2c(t *testing.T) {
	t.Parallel()

	// test with common authority
	cfguri, err := oidc.Export_makeADB2CConfigurationURI("common", jwt.New())
	if err != nil {
		t.Fatal(err)
	}

	testJWKSet(t, cfguri, oidc.WithAzureADB2C("common", "dummy-aud"))
}

func TestParse_ADB2C(t *testing.T) {
	t.Parallel()

	tenant := os.Getenv("ADB2C_TENANT")
	if tenant == "" {
		tenant = "common"

		t.Log("NO SET ADB2C_TENANT (using common authority)")
	}

	aud := os.Getenv("ADB2C_AUDIENCE")
	if aud == "" {
		t.Skip("ADB2C_AUDIENCE is not set")
	}

	testParse(t, "ADB2C_ID_TOKEN", oidc.WithAzureADB2C(tenant, aud))
}
