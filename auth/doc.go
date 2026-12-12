// Package auth provides utilities for authenticating incoming requests and
// managing authenticated user identity (email, subject, issuer) within the context.
//
// It delegates OpenID Connect (OIDC) ID token verification to github.com/taomics/go-pkg/oidc,
// supporting Google, Apple, Azure AD B2C, and custom OIDC providers configured via
// explicit per-provider audiences.
//
// # Usage
//
// Create a long-lived Authenticator at application startup and shut it down on exit:
//
//	authenticator, err := auth.NewAuthenticator(ctx,
//		auth.WithOIDC(
//			oidc.WithGoogle("your-google-client-id"),
//			oidc.WithApple("your-apple-client-id"),
//			oidc.WithAzureADB2C("your-b2c-tenant", "your-b2c-client-id"),
//		),
//		// Optional: enforce "email_verified" when using providers that issue it (e.g. Google/Apple).
//		// auth.WithRequireVerifiedEmail(),
//	)
//	if err != nil {
//		// handle initialization error
//	}
//	defer func() { _ = authenticator.Shutdown(ctx) }()
//
// To authenticate an incoming request, pass the Authorization header to Authenticate:
//
//	ctx, err = authenticator.Authenticate(ctx, authHeader)
//	if err != nil {
//		// handle authentication error
//	}
//
// Once authenticated, retrieve the user's identity from the context:
//
//	email, err := auth.Email(ctx)
//	sub, err := auth.Subject(ctx)
//	iss, err := auth.Issuer(ctx)
package auth
