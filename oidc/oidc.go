package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jwx-go/jwkfetch/v4"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

const (
	expirationMargin     = 60 * time.Second
	registrationTimeout  = 5 * time.Second
	metadataFetchTimeout = 5 * time.Second
	defaultHTTPTimeout   = 10 * time.Second
	defaultMetadataTTL   = 1 * time.Hour
	maxMetadataSize      = 1024 * 1024 // 1MB
	maxMetaCacheEntries  = 1000
	maxTokenSize         = 32 * 1024 // 32KB
	maxRedirects         = 10
	openIDConfigSuffix   = "/.well-known/openid-configuration"
)

type providerKind int

const (
	providerGoogle providerKind = iota
	providerApple
	providerADB2C
	providerCustom
)

type providerConfig struct {
	kind      providerKind
	tenant    string
	cfgURI    string
	audiences []string
}

type cachedMetadata struct {
	meta      *ProviderMetadata
	expiresAt time.Time
}

type jwksRegistration struct {
	done chan struct{}
	err  error
}

type verifierConfig struct {
	httpClient *http.Client
	providers  []providerConfig
	errs       []error
}

// VerifierOption configures a Verifier.
type VerifierOption func(*verifierConfig)

// WithGoogle registers Google as an allowed OIDC provider with the given expected audiences.
// At least one non-empty audience must be provided.
func WithGoogle(audiences ...string) VerifierOption {
	return func(c *verifierConfig) {
		auds, err := validateAudiencesConfig(audiences)
		if err != nil {
			c.errs = append(c.errs, fmt.Errorf("google provider: %w", err))
			return
		}

		c.providers = append(c.providers, providerConfig{
			kind:      providerGoogle,
			tenant:    "",
			cfgURI:    googleConfigurationURI,
			audiences: auds,
		})
	}
}

// WithApple registers Apple as an allowed OIDC provider with the given expected audiences.
// At least one non-empty audience must be provided.
func WithApple(audiences ...string) VerifierOption {
	return func(c *verifierConfig) {
		auds, err := validateAudiencesConfig(audiences)
		if err != nil {
			c.errs = append(c.errs, fmt.Errorf("apple provider: %w", err))
			return
		}

		c.providers = append(c.providers, providerConfig{
			kind:      providerApple,
			tenant:    "",
			cfgURI:    appleConfigurationURI,
			audiences: auds,
		})
	}
}

// WithAzureADB2C registers an Azure AD B2C tenant as an allowed OIDC provider with the given expected audiences.
// The tenant must be non-empty: either a valid B2C tenant name or one of the well-known authorities
// ("common", "organizations", "consumers"), and at least one non-empty audience must be provided.
func WithAzureADB2C(tenant string, audiences ...string) VerifierOption {
	return func(c *verifierConfig) {
		if !isValidADB2CTenant(tenant) {
			c.errs = append(c.errs, errors.New("adb2c provider: invalid tenant"))
			return
		}

		auds, err := validateAudiencesConfig(audiences)
		if err != nil {
			c.errs = append(c.errs, fmt.Errorf("adb2c provider: %w", err))
			return
		}

		c.providers = append(c.providers, providerConfig{
			kind:      providerADB2C,
			tenant:    tenant,
			cfgURI:    "",
			audiences: auds,
		})
	}
}

// WithProvider registers a custom OIDC provider by its OpenID Connect Discovery configuration URI
// and the expected audiences.
// The cfgURI must use the https scheme and at least one non-empty audience must be provided.
func WithProvider(cfgURI string, audiences ...string) VerifierOption {
	return func(c *verifierConfig) {
		if err := validateHTTPSURL(cfgURI); err != nil {
			c.errs = append(c.errs, fmt.Errorf("custom provider cfgURI: %w", err))
			return
		}

		auds, err := validateAudiencesConfig(audiences)
		if err != nil {
			c.errs = append(c.errs, fmt.Errorf("custom provider: %w", err))
			return
		}

		c.providers = append(c.providers, providerConfig{
			kind:      providerCustom,
			tenant:    "",
			cfgURI:    cfgURI,
			audiences: auds,
		})
	}
}

// WithHTTPClient configures the HTTP client used for fetching provider metadata and JWKS.
// HTTPS-only redirect enforcement is always applied, wrapping any custom CheckRedirect.
// If Timeout is zero, a default timeout is applied.
func WithHTTPClient(client *http.Client) VerifierOption {
	return func(c *verifierConfig) {
		if client == nil {
			c.errs = append(c.errs, errors.New("http client must not be nil"))
			return
		}

		c.httpClient = client
	}
}

func validateAudiencesConfig(audiences []string) ([]string, error) {
	if len(audiences) == 0 {
		return nil, errors.New("at least one audience is required")
	}

	copied := make([]string, len(audiences))
	for i, aud := range audiences {
		if strings.TrimSpace(aud) == "" {
			return nil, errors.New("audience must not be empty")
		}

		copied[i] = aud
	}

	return copied, nil
}

type httpsWhitelist struct{}

func (httpsWhitelist) IsAllowed(rawURL string) bool {
	return validateHTTPSURL(rawURL) == nil
}

func httpsOnlyCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}

	if err := validateParsedHTTPSURL(req.URL); err != nil {
		return fmt.Errorf("redirect target rejected: %w", err)
	}

	return nil
}

func buildHTTPClient(base *http.Client) *http.Client {
	var client http.Client
	if base != nil {
		client = *base
	}

	if client.Timeout == 0 {
		client.Timeout = defaultHTTPTimeout
	}

	origCheckRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := httpsOnlyCheckRedirect(req, via); err != nil {
			return err
		}

		if origCheckRedirect != nil {
			return origCheckRedirect(req, via)
		}

		return nil
	}

	return &client
}

// Verifier parses and cryptographically validates OIDC ID tokens against
// explicitly registered providers and their configured audiences.
type Verifier struct {
	httpClient     *http.Client
	jwkCache       *jwkfetch.Cache
	providers      []providerConfig
	muJWK          sync.RWMutex
	registeredJWKS map[string]struct{}
	inFlightJWKS   map[string]*jwksRegistration
	muMeta         sync.RWMutex
	metaCache      map[string]cachedMetadata
	metaTTL        time.Duration
	maxMetaCache   int
}

// NewVerifier creates a new Verifier with the specified options.
// At least one provider option (e.g. WithGoogle, WithApple, WithAzureADB2C, WithProvider)
// must be supplied. Callers should call Shutdown when the Verifier is no longer needed
// to release background JWKS refresh workers.
func NewVerifier(ctx context.Context, opts ...VerifierOption) (*Verifier, error) {
	var cfg verifierConfig

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if len(cfg.errs) > 0 {
		return nil, errors.Join(cfg.errs...)
	}

	if len(cfg.providers) == 0 {
		return nil, errors.New("at least one provider must be configured")
	}

	if err := validateNoDuplicateProviders(cfg.providers); err != nil {
		return nil, err
	}

	httpClient := buildHTTPClient(cfg.httpClient)

	jwkCache, err := jwkfetch.NewCache(
		ctx,
		httprc.NewClient(httprc.WithWhitelist(httpsWhitelist{})),
		jwkfetch.WithHTTPClient(httpClient),
	)
	if err != nil {
		return nil, fmt.Errorf("initialize jwk cache: %w", err)
	}

	return &Verifier{
		httpClient:     httpClient,
		jwkCache:       jwkCache,
		providers:      cfg.providers,
		muJWK:          sync.RWMutex{},
		registeredJWKS: make(map[string]struct{}),
		inFlightJWKS:   make(map[string]*jwksRegistration),
		muMeta:         sync.RWMutex{},
		metaCache:      make(map[string]cachedMetadata),
		metaTTL:        defaultMetadataTTL,
		maxMetaCache:   maxMetaCacheEntries,
	}, nil
}

func providerKey(p providerConfig) string {
	switch p.kind {
	case providerGoogle:
		return "google"
	case providerApple:
		return "apple"
	case providerADB2C:
		return "adb2c:" + strings.ToLower(p.tenant)
	case providerCustom:
		return "custom:" + p.cfgURI
	default:
		return ""
	}
}

func validateNoDuplicateProviders(providers []providerConfig) error {
	seen := make(map[string]struct{}, len(providers))
	for _, p := range providers {
		key := providerKey(p)
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate provider configuration: %q", key)
		}

		seen[key] = struct{}{}
	}

	return nil
}

// Shutdown stops the underlying JWKS cache workers and releases resources.
func (v *Verifier) Shutdown(ctx context.Context) error {
	if err := v.jwkCache.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown jwk cache: %w", err)
	}

	return nil
}

// Parse parses and validates an OIDC ID token, returning the verified jwt.Token.
//
// It validates the JWS header algorithm (allowing only asymmetric algorithms advertised
// by the provider's metadata), matches the token's issuer against registered providers,
// verifies the audience against that provider's configured audiences, checks expiration
// and not-before claims, fetches the provider metadata and JWK set over HTTPS, filters
// out symmetric keys, and cryptographically verifies the token signature.
//
//nolint:cyclop,funlen,ireturn
func (v *Verifier) Parse(ctx context.Context, token []byte) (jwt.Token, error) {
	if len(token) == 0 {
		return nil, errors.New("token must not be empty")
	}

	if len(token) > maxTokenSize {
		return nil, fmt.Errorf("token size exceeds maximum limit (%d bytes)", maxTokenSize)
	}

	alg, err := extractAndValidateHeader(token)
	if err != nil {
		return nil, err
	}

	unverified, err := jwt.ParseInsecure(token)
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	iss, ok := unverified.Issuer()
	if !ok {
		return nil, errors.New("issuer not found in token")
	}

	if err := validateTokenTime(unverified); err != nil {
		return nil, err
	}

	provider, cfg, err := v.resolveProvider(ctx, iss, unverified)
	if err != nil {
		return nil, err
	}

	unverifiedAud, _ := unverified.Audience()
	if err := validateAudience(unverifiedAud, provider.audiences); err != nil {
		return nil, err
	}

	if !matchExpectedIssuer(provider, cfg, unverified, iss) {
		return nil, fmt.Errorf("issuer mismatch: token=%q, metadata=%q", iss, cfg.Issuer)
	}

	if !slices.Contains(cfg.IDTokenSigningAlgValuesSupported, alg.String()) {
		return nil, fmt.Errorf("signing algorithm %q is not supported by provider metadata", alg.String())
	}

	jwks, err := v.jwkSetForURI(ctx, cfg.JWKSURI)
	if err != nil {
		return nil, err
	}

	filteredJWKS, err := filterVerificationKeys(jwks)
	if err != nil {
		return nil, err
	}

	if filteredJWKS.Len() == 0 {
		return nil, errors.New("there is no usable signing key in JWKS")
	}

	parsedToken, err := jwt.Parse(
		token,
		jwt.WithKeySet(filteredJWKS, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithVerifyOption(jws.WithContext(ctx)),
		jwt.WithVerifyOption(jws.WithStrictECDSA(true)),
		jwt.WithVerifyOption(jws.WithValidateKey(true)),
		jwt.WithValidate(false),
	)
	if err != nil {
		return nil, fmt.Errorf("verify error: %w", err)
	}

	// Re-verify claims on the cryptographically verified token.
	verifiedIss, ok := parsedToken.Issuer()
	if !ok || !matchExpectedIssuer(provider, cfg, parsedToken, verifiedIss) {
		return nil, errors.New("verified token issuer mismatch")
	}

	if sub, ok := parsedToken.Subject(); !ok || sub == "" {
		return nil, errors.New("subject not found in token")
	}

	verifiedAud, _ := parsedToken.Audience()
	if err := validateAudience(verifiedAud, provider.audiences); err != nil {
		return nil, err
	}

	if err := validateTokenTime(parsedToken); err != nil {
		return nil, err
	}

	return parsedToken, nil
}

// JWKSet fetches and returns the JSON Web Key (JWK) set from the given OIDC configuration URI.
// The cfguri must use the https scheme.
//
//nolint:ireturn
func (v *Verifier) JWKSet(ctx context.Context, cfguri string) (jwk.Set, error) {
	cfg, err := v.fetchProviderMetadata(ctx, cfguri)
	if err != nil {
		return nil, fmt.Errorf("fetch provider metadata: %w", err)
	}

	return v.jwkSetForURI(ctx, cfg.JWKSURI)
}

//nolint:ireturn
func (v *Verifier) jwkSetForURI(ctx context.Context, jwksURI string) (jwk.Set, error) {
	if err := validateHTTPSURL(jwksURI); err != nil {
		return nil, fmt.Errorf("invalid jwks_uri: %w", err)
	}

	if err := v.ensureJWKSRegistered(ctx, jwksURI); err != nil {
		return nil, err
	}

	set, err := v.jwkCache.Lookup(ctx, jwksURI)
	if err != nil {
		return nil, fmt.Errorf("get jwk set: %w", err)
	}

	return set, nil
}

func (v *Verifier) ensureJWKSRegistered(ctx context.Context, jwksURI string) error {
	v.muJWK.RLock()
	_, ready := v.registeredJWKS[jwksURI]
	v.muJWK.RUnlock()

	if ready {
		return nil
	}

	v.muJWK.Lock()

	if _, ready := v.registeredJWKS[jwksURI]; ready {
		v.muJWK.Unlock()
		return nil
	}

	if reg, ok := v.inFlightJWKS[jwksURI]; ok {
		v.muJWK.Unlock()

		select {
		case <-reg.done:
			return reg.err
		case <-ctx.Done():
			return fmt.Errorf("wait jwks_uri registration: %w", ctx.Err())
		}
	}

	reg := &jwksRegistration{
		done: make(chan struct{}),
		err:  nil,
	}
	v.inFlightJWKS[jwksURI] = reg
	v.muJWK.Unlock()

	err := v.registerJWKSURI(ctx, jwksURI)

	v.muJWK.Lock()
	delete(v.inFlightJWKS, jwksURI)

	if err == nil {
		v.registeredJWKS[jwksURI] = struct{}{}
	}

	reg.err = err
	close(reg.done)
	v.muJWK.Unlock()

	return err
}

func (v *Verifier) registerJWKSURI(ctx context.Context, jwksURI string) error {
	if v.jwkCache.IsRegistered(ctx, jwksURI) {
		return nil
	}

	regCtx, regCancel := context.WithTimeout(ctx, registrationTimeout)
	defer regCancel()

	if err := v.jwkCache.Register(regCtx, jwksURI); err != nil && !errors.Is(err, httprc.ErrResourceAlreadyExists()) {
		return fmt.Errorf("register jwks_uri: %w", err)
	}

	return nil
}

func (v *Verifier) resolveProvider(ctx context.Context, iss string, token jwt.Token) (*providerConfig, *ProviderMetadata, error) {
	p, cfg, found, err := v.resolveBuiltinProvider(ctx, iss, token)
	if err != nil {
		return nil, nil, err
	}

	if found {
		return p, cfg, nil
	}

	return v.resolveCustomProvider(ctx, iss)
}

func (v *Verifier) resolveBuiltinProvider(ctx context.Context, iss string, token jwt.Token) (*providerConfig, *ProviderMetadata, bool, error) {
	for i := range v.providers {
		p := &v.providers[i]

		cfguri, matched, err := matchBuiltinProvider(p, iss, token)
		if err != nil {
			return nil, nil, false, err
		}

		if !matched {
			continue
		}

		aud, _ := token.Audience()
		if err := validateAudience(aud, p.audiences); err != nil {
			return nil, nil, false, err
		}

		cfg, err := v.fetchProviderMetadata(ctx, cfguri)
		if err != nil {
			return nil, nil, false, err
		}

		return p, cfg, true, nil
	}

	return nil, nil, false, nil
}

func (v *Verifier) resolveCustomProvider(ctx context.Context, iss string) (*providerConfig, *ProviderMetadata, error) {
	// Pass 1: check already-cached custom providers without any network I/O.
	for i := range v.providers {
		p := &v.providers[i]
		if p.kind != providerCustom {
			continue
		}

		if cfg, ok := v.lookupCachedMetadata(p.cfgURI); ok && cfg.Issuer == iss {
			return p, cfg, nil
		}
	}

	// Pass 2: prefer an uncached custom provider whose discovery URI matches iss.
	normalizedIss := strings.TrimSuffix(iss, "/")

	for i := range v.providers {
		p := &v.providers[i]
		if p.kind != providerCustom {
			continue
		}

		if strings.TrimSuffix(p.cfgURI, openIDConfigSuffix) != normalizedIss {
			continue
		}

		cfg, err := v.fetchProviderMetadata(ctx, p.cfgURI)
		if err != nil {
			return nil, nil, err
		}

		if cfg.Issuer == iss {
			return p, cfg, nil
		}
	}

	// Pass 3: fall back to remaining uncached custom providers.
	return v.resolveUncachedCustomProviders(ctx, iss, normalizedIss)
}

func (v *Verifier) resolveUncachedCustomProviders(ctx context.Context, iss, normalizedIss string) (*providerConfig, *ProviderMetadata, error) {
	var lastFetchErr error

	for i := range v.providers {
		p := &v.providers[i]
		if p.kind != providerCustom {
			continue
		}

		if _, cached := v.lookupCachedMetadata(p.cfgURI); cached {
			continue
		}

		if strings.TrimSuffix(p.cfgURI, openIDConfigSuffix) == normalizedIss {
			continue
		}

		cfg, err := v.fetchProviderMetadata(ctx, p.cfgURI)
		if err != nil {
			lastFetchErr = err
			continue
		}

		if cfg.Issuer == iss {
			return p, cfg, nil
		}
	}

	if lastFetchErr != nil {
		return nil, nil, lastFetchErr
	}

	return nil, nil, fmt.Errorf("not supported issuer: %q", iss)
}

func matchExpectedIssuer(p *providerConfig, cfg *ProviderMetadata, token jwt.Token, iss string) bool {
	if cfg.Issuer == iss {
		return true
	}

	if p.kind == providerADB2C && isADB2CWellKnownTenant(p.tenant) && strings.Contains(cfg.Issuer, "{tenantid}") {
		tid, err := jwt.Get[string](token, "tid")
		if err != nil || !isValidUUID(tid) {
			return false
		}

		return strings.Replace(cfg.Issuer, "{tenantid}", tid, 1) == iss
	}

	return false
}

func matchBuiltinProvider(p *providerConfig, iss string, token jwt.Token) (string, bool, error) {
	switch p.kind {
	case providerGoogle:
		if iss == googleIssuer {
			return p.cfgURI, true, nil
		}
	case providerApple:
		if iss == appleIssuer {
			return p.cfgURI, true, nil
		}
	case providerADB2C:
		if matchADB2CIssuer(p.tenant, iss) {
			cfguri, err := makeADB2CConfigurationURI(p.tenant, token)
			if err != nil {
				return "", false, fmt.Errorf("make adb2c configuration uri: %w", err)
			}

			return cfguri, true, nil
		}
	case providerCustom:
		return "", false, nil
	}

	return "", false, nil
}

func (v *Verifier) lookupCachedMetadata(cfguri string) (*ProviderMetadata, bool) {
	now := time.Now()

	v.muMeta.RLock()
	entry, ok := v.metaCache[cfguri]
	v.muMeta.RUnlock()

	if ok && now.Before(entry.expiresAt) {
		return entry.meta, true
	}

	return nil, false
}

func (v *Verifier) fetchProviderMetadata(ctx context.Context, cfguri string) (*ProviderMetadata, error) {
	if err := validateHTTPSURL(cfguri); err != nil {
		return nil, fmt.Errorf("invalid configuration uri: %w", err)
	}

	if meta, ok := v.lookupCachedMetadata(cfguri); ok {
		return meta, nil
	}

	fetchCtx, cancel := context.WithTimeout(ctx, metadataFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, cfguri, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid uri: %w", err)
	}

	res, err := v.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to configuration uri: %w", err)
	}

	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http get configuration uri: status=%d", res.StatusCode)
	}

	var cfg ProviderMetadata
	if err := json.NewDecoder(io.LimitReader(res.Body, maxMetadataSize)).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse provider metadata: %w", err)
	}

	if err := cfg.Valid(); err != nil {
		return nil, fmt.Errorf("invalid metadata: %w", err)
	}

	v.muMeta.Lock()
	v.storeMetadataLocked(cfguri, &cfg, time.Now())
	v.muMeta.Unlock()

	return &cfg, nil
}

func (v *Verifier) storeMetadataLocked(cfguri string, cfg *ProviderMetadata, now time.Time) {
	for k, entry := range v.metaCache {
		if !now.Before(entry.expiresAt) {
			delete(v.metaCache, k)
		}
	}

	if _, exists := v.metaCache[cfguri]; !exists && v.maxMetaCache > 0 && len(v.metaCache) >= v.maxMetaCache {
		var (
			oldestKey string
			oldestExp time.Time
		)

		for k, entry := range v.metaCache {
			if oldestKey == "" || entry.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = entry.expiresAt
			}
		}

		if oldestKey != "" {
			delete(v.metaCache, oldestKey)
		}
	}

	v.metaCache[cfguri] = cachedMetadata{
		meta:      cfg,
		expiresAt: now.Add(v.metaTTL),
	}
}

func extractAndValidateHeader(token []byte) (jwa.SignatureAlgorithm, error) {
	msg, err := jws.Parse(token, jws.WithCompact())
	if err != nil {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("invalid token: %w", err)
	}

	sigs := msg.Signatures()
	if len(sigs) != 1 {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("expected single signature, got %d", len(sigs))
	}

	headers := sigs[0].ProtectedHeaders()

	if typ, ok := headers.Type(); ok && !strings.EqualFold(typ, "JWT") {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("unsupported token type: %q", typ)
	}

	alg, ok := headers.Algorithm()
	if !ok {
		return jwa.EmptySignatureAlgorithm(), errors.New("missing alg in token header")
	}

	if !isAllowedAsymmetricAlg(alg) {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("unsupported signing algorithm: %q", alg.String())
	}

	return alg, nil
}

func isAllowedAsymmetricAlg(alg jwa.SignatureAlgorithm) bool {
	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
		jwa.ES256(), jwa.ES384(), jwa.ES512(),
		jwa.EdDSA(),
		jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87():
		return true
	default:
		return false
	}
}

//nolint:ireturn
func filterVerificationKeys(src jwk.Set) (jwk.Set, error) {
	filtered := jwk.NewSet()

	for _, key := range src.All() {
		if !isUsableVerificationKey(key) {
			continue
		}

		if err := filtered.AddKey(key); err != nil {
			return nil, fmt.Errorf("filter jwk set: %w", err)
		}
	}

	return filtered, nil
}

func isUsableVerificationKey(key jwk.Key) bool {
	if jwk.IsUnsupportedKey(key) || key.KeyType() == jwa.OctetSeq() {
		return false
	}

	if usage, ok := key.KeyUsage(); ok && usage != "" && usage != jwk.ForSignature.String() {
		return false
	}

	if ops, ok := key.KeyOps(); ok && len(ops) > 0 && !slices.Contains(ops, jwk.KeyOpVerify) {
		return false
	}

	return true
}

func validateAudience(tokenAudiences, allowedAudiences []string) error {
	for _, allowed := range allowedAudiences {
		if slices.Contains(tokenAudiences, allowed) {
			return nil
		}
	}

	return errors.New("invalid audience")
}

func validateTokenTime(t jwt.Token) error {
	exp, ok := t.Expiration()
	if !ok {
		return errors.New("expiration not found in token")
	}

	if time.Until(exp) < expirationMargin {
		return fmt.Errorf("token is too old: %s", exp)
	}

	if nbf, ok := t.NotBefore(); ok {
		if time.Now().Add(expirationMargin).Before(nbf) {
			return fmt.Errorf("token is not active yet: %s", nbf)
		}
	}

	return nil
}

// Email extracts and validates the email address claim from the given OIDC token.
//
// It supports extracting email addresses from provider-specific claims:
//   - Standard "email" claim (Google, Apple).
//   - "preferred_username" or the "emails" string array (Azure AD B2C).
//
// Extracted emails are validated as plain addr-spec addresses (rejecting RFC 5322
// display names, angle-bracket wrappers, or surrounding whitespace) and returned
// without transformation. Checking "email_verified" or normalizing case is the
// caller's responsibility.
func Email(t jwt.Token) (string, error) {
	iss, ok := t.Issuer()
	if !ok {
		return "", errors.New("issuer not found in token")
	}

	switch {
	case iss == appleIssuer:
		return email(t, appleEmailKey)
	case iss == googleIssuer:
		return email(t, googleEmailKey)
	case adb2cIssuerRegex.MatchString(iss):
		return adb2cEmail(t)
	default:
		return "", fmt.Errorf("email not supported for %q", iss)
	}
}

func email(t jwt.Token, key string) (string, error) {
	v, err := jwt.Get[string](t, key)
	if err != nil {
		return "", fmt.Errorf("there is no email in token: %w", err)
	}

	return validateEmail(v)
}

func validateEmail(s string) (string, error) {
	if s == "" {
		return "", errors.New("email must not be empty")
	}

	addr, err := mail.ParseAddress(s)
	if err != nil {
		return "", fmt.Errorf("invalid email: %w", err)
	}

	if addr.Name != "" || addr.Address != s {
		return "", errors.New("invalid email: must be a plain email address")
	}

	return s, nil
}
