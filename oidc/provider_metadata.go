/*
Copyright (c) 2023 The OpenID Foundation.

The OpenID Foundation (OIDF) grants to any Contributor, developer, implementer, or other interested party a non-exclusive, royalty free, worldwide copyright license to reproduce, prepare derivative works from, distribute, perform and display, this Implementers Draft or Final Specification solely for the purposes of (i) developing specifications, and (ii) implementing Implementers Drafts and Final Specifications based on such documents, provided that attribution be made to the OIDF as the source of the material, but that such attribution does not indicate an endorsement by the OIDF.

The technology described in this specification was made available from contributions from various sources, including members of the OpenID Foundation and others. Although the OpenID Foundation has taken steps to help ensure that the technology is available for distribution, it takes no position regarding the validity or scope of any intellectual property or other rights that might be claimed to pertain to the implementation or use of the technology described in this specification or the extent to which any license under such rights might or might not be available; neither does it represent that it has made any independent effort to identify any such rights. The OpenID Foundation and the contributors to this specification make no (and hereby expressly disclaim any) warranties (express, implied, or otherwise), including implied warranties of merchantability, non-infringement, fitness for a particular purpose, or title, related to this specification, and the entire risk as to implementing this specification is assumed by the implementer. The OpenID Intellectual Property Rights policy requires contributors to offer a patent promise not to assert certain patent claims against other contributors and against implementers. The OpenID Foundation invites any interested party to bring to its attention any copyrights, patents, patent applications, or other proprietary rights that may cover technology that may be required to practice this specification.
*/

package oidc

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

const httpsScheme = "https"

// ProviderMetadata represents the OpenID Connect 1.0 Provider Metadata.
// This code is based on the OpenID Connect 1.0 specification, which is
// licensed under the Apache License, Version 2.0.
//
// see https://openid.net/specs/openid-connect-discovery-1_0.html
type ProviderMetadata struct {
	// REQUIRED. URL using the https scheme with no query or fragment components that the OP asserts as its Issuer Identifier. If Issuer discovery is supported (see Section 2), this value MUST be identical to the issuer value returned by WebFinger. This also MUST be identical to the iss Claim value in ID Tokens issued from this Issuer.
	Issuer string `json:"issuer"`

	// REQUIRED. URL of the OP's OAuth 2.0 Authorization Endpoint [OpenID.Core]. This URL MUST use the https scheme and MAY contain port, path, and query parameter components.
	AuthorizationEndpoint string `json:"authorization_endpoint"`

	// REQUIRED. URL of the OP's OAuth 2.0 Token Endpoint [OpenID.Core]. This URL MUST use the https scheme and MAY contain port, path, and query parameter components.
	TokenEndpoint string `json:"token_endpoint"`

	// RECOMMENDED. URL of the OP's UserInfo Endpoint [OpenID.Core]. This URL MUST use the https scheme and MAY contain port, path, and query parameter components.
	UserinfoEndpoint string `json:"userinfo_endpoint"`

	// REQUIRED. URL of the OP's JWK Set [JWK] document, which MUST use the https scheme. This contains the signing key(s) the RP uses to validate signatures from the OP. The JWK Set MAY also contain the Server's encryption key(s), which are used by RPs to encrypt requests to the Server. When both signing and encryption keys are made available, a use (public key use) parameter value is REQUIRED for all keys in the referenced JWK Set to indicate each key's intended usage. Although some algorithms allow the same key to be used for both signatures and encryption, doing so is NOT RECOMMENDED, as it is less secure. The JWK x5c parameter MAY be used to provide X.509 representations of keys provided. When used, the bare key values MUST still be present and MUST match those in the certificate. The JWK Set MUST NOT contain private or symmetric key values.
	JWKSURI string `json:"jwks_uri"`

	// RECOMMENDED. URL of the OP's Dynamic Client Registration Endpoint [OpenID.Registration], which MUST use the https scheme.
	RegistrationEndpoint string `json:"registration_endpoint"`

	// RECOMMENDED. JSON array containing a list of the OAuth 2.0 [RFC6749] scope values that this server supports. The server MUST support the openid scope value. Servers MAY choose not to advertise some supported scope values even when this parameter is used, although those defined in [OpenID.Core] SHOULD be listed, if supported.
	ScopesSupported []string `json:"scopes_supported"`

	// REQUIRED. JSON array containing a list of the OAuth 2.0 response_type values that this OP supports. Dynamic OpenID Providers MUST support the code, id_token, and the id_token token Response Type values.
	ResponseTypesSupported []string `json:"response_types_supported"`

	// OPTIONAL. JSON array containing a list of the OAuth 2.0 response_mode values that this OP supports, as specified in OAuth 2.0 Multiple Response Type Encoding Practices [OAuth.Responses]. If omitted, the default for Dynamic OpenID Providers is ["query", "fragment"].
	ResponseModesSupported []string `json:"response_modes_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the OAuth 2.0 Grant Type values that this OP supports. Dynamic OpenID Providers MUST support the authorization_code and implicit Grant Type values and MAY support other Grant Types. If omitted, the default value is ["authorization_code", "implicit"].
	GrantTypesSupported []string `json:"grant_types_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the Authentication Context Class References that this OP supports.
	ACRValuesSupported []string `json:"acr_values_supported,omitempty"`

	// REQUIRED. JSON array containing a list of the Subject Identifier types that this OP supports. Valid types include pairwise and public.
	SubjectTypesSupported []string `json:"subject_types_supported"`

	// REQUIRED. JSON array containing a list of the JWS signing algorithms (alg values) supported by the OP for the ID Token to encode the Claims in a JWT [JWT]. The algorithm RS256 MUST be included. The value none MAY be supported but MUST NOT be used unless the Response Type used returns no ID Token from the Authorization Endpoint (such as when using the Authorization Code Flow).
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`

	// OPTIONAL. JSON array containing a list of the JWE encryption algorithms (alg values) supported by the OP for the ID Token to encode the Claims in a JWT [JWT].
	IDTokenEncryptionAlgValuesSupported []string `json:"id_token_encryption_alg_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWE encryption algorithms (enc values) supported by the OP for the ID Token to encode the Claims in a JWT [JWT].
	IDTokenEncryptionEncValuesSupported []string `json:"id_token_encryption_enc_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWS [JWS] signing algorithms (alg values) [JWA] supported by the UserInfo Endpoint to encode the Claims in a JWT [JWT]. The value none MAY be included.
	UserinfoSigningAlgValuesSupported []string `json:"userinfo_signing_alg_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWE [JWE] encryption algorithms (alg values) [JWA] supported by the UserInfo Endpoint to encode the Claims in a JWT [JWT].
	UserinfoEncryptionAlgValuesSupported []string `json:"userinfo_encryption_alg_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWE encryption algorithms (enc values) [JWA] supported by the UserInfo Endpoint to encode the Claims in a JWT [JWT].
	UserinfoEncryptionEncValuesSupported []string `json:"userinfo_encryption_enc_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWS signing algorithms (alg values) supported by the OP for Request Objects, which are described in Section 6.1 of OpenID Connect Core 1.0 [OpenID.Core]. These algorithms are used both when the Request Object is passed by value (using the request parameter) and when it is passed by reference (using the request_uri parameter). Servers SHOULD support none and RS256.
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported"`

	// OPTIONAL. JSON array containing a list of the JWE encryption algorithms (alg values) supported by the OP for Request Objects. These algorithms are used both when the Request Object is passed by value and when it is passed by reference.
	RequestObjectEncryptionAlgValuesSupported []string `json:"request_object_encryption_alg_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWE encryption algorithms (enc values) supported by the OP for Request Objects. These algorithms are used both when the Request Object is passed by value and when it is passed by reference.
	RequestObjectEncryptionEncValuesSupported []string `json:"request_object_encryption_enc_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of Client Authentication methods supported by this Token Endpoint. The options are client_secret_post, client_secret_basic, client_secret_jwt, and private_key_jwt, as described in Section 9 of OpenID Connect Core 1.0 [OpenID.Core]. Other authentication methods MAY be defined by extensions. If omitted, the default is client_secret_basic -- the HTTP Basic Authentication Scheme specified in Section 2.3.1 of OAuth 2.0 [RFC6749].
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the JWS signing algorithms (alg values) supported by the Token Endpoint for the signature on the JWT [JWT] used to authenticate the Client at the Token Endpoint for the private_key_jwt and client_secret_jwt authentication methods. Servers SHOULD support RS256. The value none MUST NOT be used.
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`

	// OPTIONAL. JSON array containing a list of the display parameter values that the OpenID Provider supports. These values are described in Section 3.1.2.1 of OpenID Connect Core 1.0 [OpenID.Core].
	DisplayValuesSupported []string `json:"display_values_supported"`

	// OPTIONAL. JSON array containing a list of the Claim Types that the OpenID Provider supports. These Claim Types are described in Section 5.6 of OpenID Connect Core 1.0 [OpenID.Core]. Values defined by this specification are normal, aggregated, and distributed. If omitted, the implementation supports only normal Claims.
	ClaimTypesSupported []string `json:"claim_types_supported,omitempty"`

	// RECOMMENDED. JSON array containing a list of the Claim Names of the Claims that the OpenID Provider MAY be able to supply values for. Note that for privacy or other reasons, this might not be an exhaustive list.
	ClaimsSupported []string `json:"claims_supported"`

	// OPTIONAL. URL of a page containing human-readable information that developers might want or need to know when using the OpenID Provider. In particular, if the OpenID Provider does not support Dynamic Client Registration, then information on how to register Clients needs to be provided in this documentation.
	ServiceDocumentation string `json:"service_documentation,omitempty"`

	// OPTIONAL. Languages and scripts supported for values in Claims being returned, represented as a JSON array of BCP47 [RFC5646] language tag values. Not all languages and scripts are necessarily supported for all Claim values.
	ClaimsLocalesSupported []string `json:"claims_locales_supported,omitempty"`

	// OPTIONAL. Languages and scripts supported for the user interface, represented as a JSON array of BCP47 [RFC5646] language tag values.
	UILocalesSupported []string `json:"ui_locales_supported,omitempty"`

	// OPTIONAL. Boolean value specifying whether the OP supports use of the claims parameter, with true indicating support. If omitted, the default value is false.
	ClaimsParameterSupported bool `json:"claims_parameter_supported,omitempty"`

	// OPTIONAL. Boolean value specifying whether the OP supports use of the request parameter, with true indicating support. If omitted, the default value is false.
	RequestParameterSupported bool `json:"request_parameter_supported,omitempty"`

	// OPTIONAL. Boolean value specifying whether the OP supports use of the request_uri parameter, with true indicating support. If omitted, the default value is true.
	RequestURIParameterSupported bool `json:"request_uri_parameter_supported,omitempty"`

	// OPTIONAL. Boolean value specifying whether the OP requires any request_uri values used to be pre-registered using the request_uris registration parameter. Pre-registration is REQUIRED when the value is true. If omitted, the default value is false.
	RequireRequestURIRegistration bool `json:"require_request_uri_registration,omitempty"`

	// OPTIONAL. URL that the OpenID Provider provides to the person registering the Client to read about the OP's requirements on how the Relying Party can use the data provided by the OP. The registration process SHOULD display this URL to the person registering the Client if it is given.
	OPPolicyURI string `json:"op_policy_uri,omitempty"`

	// OPTIONAL. URL that the OpenID Provider provides to the person registering the Client to read about the OpenID Provider's terms of service. The registration process SHOULD display this URL to the person registering the Client if it is given.
	OPTermsOfServiceURI string `json:"op_tos_uri,omitempty"`
}

// Valid validates the provider metadata fields to ensure they are compliant
// with OpenID Connect Discovery 1.0 Section 3 security requirements.
//
//nolint:cyclop
func (c ProviderMetadata) Valid() error {
	var errs []error

	if err := validateIssuerURL(c.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("issuer: %w", err))
	}

	if err := validateRequiredHTTPSURL(c.AuthorizationEndpoint); err != nil {
		errs = append(errs, fmt.Errorf("authorization_endpoint: %w", err))
	}

	if err := validateRequiredHTTPSURL(c.TokenEndpoint); err != nil {
		errs = append(errs, fmt.Errorf("token_endpoint: %w", err))
	}

	if c.UserinfoEndpoint != "" {
		if err := validateHTTPSURL(c.UserinfoEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("userinfo_endpoint: %w", err))
		}
	}

	if err := validateRequiredHTTPSURL(c.JWKSURI); err != nil {
		errs = append(errs, fmt.Errorf("jwks_uri: %w", err))
	}

	if c.RegistrationEndpoint != "" {
		if err := validateHTTPSURL(c.RegistrationEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("registration_endpoint: %w", err))
		}
	}

	if err := validateOptionalWebURL(c.ServiceDocumentation); err != nil {
		errs = append(errs, fmt.Errorf("service_documentation: %w", err))
	}

	if err := validateOptionalWebURL(c.OPPolicyURI); err != nil {
		errs = append(errs, fmt.Errorf("op_policy_uri: %w", err))
	}

	if err := validateOptionalWebURL(c.OPTermsOfServiceURI); err != nil {
		errs = append(errs, fmt.Errorf("op_tos_uri: %w", err))
	}

	if err := validateNonEmptyStringSlice(c.ResponseTypesSupported); err != nil {
		errs = append(errs, fmt.Errorf("response_types_supported: %w", err))
	}

	if err := validateNonEmptyStringSlice(c.SubjectTypesSupported); err != nil {
		errs = append(errs, fmt.Errorf("subject_types_supported: %w", err))
	}

	if err := validateIDTokenSigningAlgs(c.IDTokenSigningAlgValuesSupported); err != nil {
		errs = append(errs, fmt.Errorf("id_token_signing_alg_values_supported: %w", err))
	}

	if slices.Contains(c.TokenEndpointAuthSigningAlgValuesSupported, "none") {
		errs = append(errs, errors.New("token_endpoint_auth_signing_alg_values_supported: must not contain \"none\""))
	}

	return errors.Join(errs...)
}

func validateIssuerURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}

	u, err := parseHTTPSURL(raw)
	if err != nil {
		return err
	}

	if u.RawQuery != "" || u.ForceQuery {
		return errors.New("must not contain query component")
	}

	if u.Fragment != "" || u.RawFragment != "" {
		return errors.New("must not contain fragment component")
	}

	return nil
}

func validateRequiredHTTPSURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}

	return validateHTTPSURL(raw)
}

func validateHTTPSURL(raw string) error {
	_, err := parseHTTPSURL(raw)
	return err
}

func parseHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}

	if err := validateParsedHTTPSURL(u); err != nil {
		return nil, err
	}

	return u, nil
}

func validateParsedHTTPSURL(u *url.URL) error {
	if u == nil {
		return errors.New("invalid url: nil")
	}

	if u.Scheme != httpsScheme {
		return errors.New("must use https scheme")
	}

	if u.Host == "" {
		return errors.New("must contain host")
	}

	if u.User != nil {
		return errors.New("must not contain userinfo")
	}

	return nil
}

func validateOptionalWebURL(raw string) error {
	if raw == "" {
		return nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}

	if u.Scheme != httpsScheme && u.Scheme != "http" {
		return errors.New("must use https or http scheme")
	}

	if u.Host == "" {
		return errors.New("must contain host")
	}

	if u.User != nil {
		return errors.New("must not contain userinfo")
	}

	return nil
}

func validateNonEmptyStringSlice(values []string) error {
	if len(values) == 0 {
		return errors.New("is required")
	}

	for _, v := range values {
		if strings.TrimSpace(v) == "" {
			return errors.New("must not contain empty value")
		}
	}

	return nil
}

func validateIDTokenSigningAlgs(algs []string) error {
	if err := validateNonEmptyStringSlice(algs); err != nil {
		return err
	}

	for _, alg := range algs {
		if alg != "none" {
			return nil
		}
	}

	return errors.New("must contain at least one signing algorithm other than \"none\"")
}
