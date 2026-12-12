package oidc_test

import (
	"testing"

	"github.com/taomics/go-pkg/oidc"
)

//nolint:gosec
func TestProviderMetadata_Valid(t *testing.T) {
	t.Parallel()

	validMetadata := func() *oidc.ProviderMetadata {
		return &oidc.ProviderMetadata{
			Issuer:                           "https://issuer.example.com",
			JWKSURI:                          "https://issuer.example.com/jwks",
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
			SubjectTypesSupported:            []string{"public"},
			ResponseTypesSupported:           []string{"id_token"},
			TokenEndpoint:                    "https://issuer.example.com/token",
			AuthorizationEndpoint:            "https://issuer.example.com/auth",
		}
	}

	t.Run("success", func(t *testing.T) {
		t.Parallel()

		meta := validMetadata()
		if err := meta.Valid(); err != nil {
			t.Errorf("should be valid, but got error: %v", err)
		}
	})

	testCases := []struct {
		name      string
		mutator   func(*oidc.ProviderMetadata)
		expectErr bool
	}{
		{
			name:      "missing issuer",
			mutator:   func(m *oidc.ProviderMetadata) { m.Issuer = "" },
			expectErr: true,
		},
		{
			name:      "http issuer rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.Issuer = "http://issuer.example.com" },
			expectErr: true,
		},
		{
			name:      "issuer with query rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.Issuer = "https://issuer.example.com?a=1" },
			expectErr: true,
		},
		{
			name:      "issuer with fragment rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.Issuer = "https://issuer.example.com#frag" },
			expectErr: true,
		},
		{
			name:      "issuer with userinfo rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.Issuer = "https://user@issuer.example.com" },
			expectErr: true,
		},
		{
			name:      "missing jwks_uri",
			mutator:   func(m *oidc.ProviderMetadata) { m.JWKSURI = "" },
			expectErr: true,
		},
		{
			name:      "http jwks_uri rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.JWKSURI = "http://issuer.example.com/jwks" },
			expectErr: true,
		},
		{
			name:      "missing token_endpoint",
			mutator:   func(m *oidc.ProviderMetadata) { m.TokenEndpoint = "" },
			expectErr: true,
		},
		{
			name:      "http token_endpoint rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.TokenEndpoint = "http://issuer.example.com/token" },
			expectErr: true,
		},
		{
			name:      "missing authorization_endpoint",
			mutator:   func(m *oidc.ProviderMetadata) { m.AuthorizationEndpoint = "" },
			expectErr: true,
		},
		{
			name:      "http authorization_endpoint rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.AuthorizationEndpoint = "http://issuer.example.com/auth" },
			expectErr: true,
		},
		{
			name:      "http userinfo_endpoint rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.UserinfoEndpoint = "http://issuer.example.com/userinfo" },
			expectErr: true,
		},
		{
			name:      "https userinfo_endpoint accepted",
			mutator:   func(m *oidc.ProviderMetadata) { m.UserinfoEndpoint = "https://issuer.example.com/userinfo" },
			expectErr: false,
		},
		{
			name:      "http registration_endpoint rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.RegistrationEndpoint = "http://issuer.example.com/reg" },
			expectErr: true,
		},
		{
			name:      "javascript op_policy_uri rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.OPPolicyURI = "javascript:alert(1)" },
			expectErr: true,
		},
		{
			name:      "javascript op_tos_uri rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.OPTermsOfServiceURI = "javascript:alert(1)" },
			expectErr: true,
		},
		{
			name:      "javascript service_documentation rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.ServiceDocumentation = "javascript:alert(1)" },
			expectErr: true,
		},
		{
			name:      "https op_policy_uri accepted",
			mutator:   func(m *oidc.ProviderMetadata) { m.OPPolicyURI = "https://issuer.example.com/policy" },
			expectErr: false,
		},
		{
			name:      "missing id_token_signing_alg_values_supported",
			mutator:   func(m *oidc.ProviderMetadata) { m.IDTokenSigningAlgValuesSupported = nil },
			expectErr: true,
		},
		{
			name:      "empty id_token_signing_alg_values_supported",
			mutator:   func(m *oidc.ProviderMetadata) { m.IDTokenSigningAlgValuesSupported = []string{} },
			expectErr: true,
		},
		{
			name:      "none-only id_token_signing_alg_values_supported rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.IDTokenSigningAlgValuesSupported = []string{"none"} },
			expectErr: true,
		},
		{
			name: "none in token_endpoint_auth_signing_alg_values_supported rejected",
			mutator: func(m *oidc.ProviderMetadata) {
				m.TokenEndpointAuthSigningAlgValuesSupported = []string{"RS256", "none"}
			},
			expectErr: true,
		},
		{
			name:      "missing subject_types_supported",
			mutator:   func(m *oidc.ProviderMetadata) { m.SubjectTypesSupported = nil },
			expectErr: true,
		},
		{
			name:      "empty element in subject_types_supported rejected",
			mutator:   func(m *oidc.ProviderMetadata) { m.SubjectTypesSupported = []string{""} },
			expectErr: true,
		},
		{
			name:      "missing response_types_supported",
			mutator:   func(m *oidc.ProviderMetadata) { m.ResponseTypesSupported = nil },
			expectErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			meta := validMetadata()
			tc.mutator(meta)

			err := meta.Valid()
			if tc.expectErr && err == nil {
				t.Error("expected error, but got nil")
			}

			if !tc.expectErr && err != nil {
				t.Errorf("did not expect error, but got: %v", err)
			}
		})
	}
}
