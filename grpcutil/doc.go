// Package grpcutil provides cross-service gRPC and ConnectRPC server utilities,
// including authentication interceptors, structured audit logging, panic recovery,
// and client-safe error helpers with protobuf error details support.
//
// # Usage
//
// Create a long-lived [github.com/taomics/go-pkg/auth.Authenticator] at startup
// (or inject a custom [Authenticator]) and register the logging and authentication
// interceptors together:
//
//	authenticator, err := auth.NewAuthenticator(ctx,
//		auth.WithOIDC(
//			oidc.WithGoogle("your-google-client-id"),
//		),
//	)
//	if err != nil {
//		return err
//	}
//	defer func() { _ = authenticator.Shutdown(ctx) }()
//
//	// gRPC server
//	srv := grpc.NewServer(
//		grpc.UnaryInterceptor(
//			grpcutil.LogUnaryInterceptors(
//				grpcutil.AuthUnaryInterceptor(authenticator),
//			),
//		),
//	)
//
//	// ConnectRPC handler (register LogUnaryInterceptorConnect outer, AuthUnaryInterceptorConnect inner)
//	opts := connect.WithInterceptors(
//		grpcutil.LogUnaryInterceptorConnect(),
//		grpcutil.AuthUnaryInterceptorConnect(authenticator),
//	)
//
// Both authentication interceptors reject requests containing duplicate
// Authorization headers and fail closed if authenticator is nil.
// [AuthUnaryInterceptorConnect] returns a [connect.Interceptor] that rejects
// streaming RPCs with [connect.CodeUnimplemented] (fail-closed).
//
// # Error Handling and Details
//
// Use [Error], [Errorf], or the helper constructors ([AuthError], [DBError],
// [RequiredError], [NotFoundError], [NotUserError], [NotAdvisorError]) to
// separate client-facing messages from server-side log messages.
//
// Errors created by this package implement GRPCStatus so their code, client
// message, and protobuf details propagate safely even without an interceptor,
// while Error() returns only the client-facing message.
//
// In [LogUnaryInterceptors] and [LogUnaryInterceptorConnect]:
//   - grpcutil errors are logged with their internal log message and converted
//     with their client message and protobuf details.
//   - Explicit gRPC status errors and *connect.Error values pass through as-is,
//     preserving their status code, message, and details.
//   - Raw Go errors are logged server-side and sanitized to Internal ("internal error")
//     for clients.
//
// [WithDetails] attaches protobuf details while preserving existing code,
// message, and details for grpcutil, gRPC status, and Connect errors. For raw
// Go errors, it sanitizes the client-facing status to codes.Internal
// ("internal error") while still attaching the details. Passing nil returns nil.
//
// # Audit Logging and Panic Recovery
//
// [LogUnaryInterceptors] and [LogUnaryInterceptorConnect] emit structured JSON
// logs via github.com/taomics/go-pkg/log containing grpc_method, grpc_status,
// masked client ip (preferring x-envoy-external-address, falling back to
// x-forwarded-for), truncated user_agent (max 512 bytes), and masked user email.
//
// Recovered panics are logged at CRITICAL severity with the stack trace in
// log.Entry.StackTrace (jsonPayload.stack_trace for Google Cloud Error Reporting)
// and return Internal ("internal error") with a nil response.
//
// # Local Development
//
// [DevEmailAuthenticator] ([NewDevEmailAuthenticator]) is an insecure
// [Authenticator] for local development and testing only. It accepts an
// Authorization header in the form "email <address>" without cryptographic
// verification and logs a warning upon creation.
//
// To ensure [DevEmailAuthenticator] is never compiled into production binaries,
// switch the authenticator constructor in your service using build tags:
//
//	// auth.go (//go:build !develop)
//	func newAuthenticator(ctx context.Context, cfg Config) (grpcutil.Authenticator, func(context.Context) error, error) {
//		noop := func(context.Context) error { return nil }
//		a, err := auth.NewAuthenticator(ctx, auth.WithOIDC(oidc.WithGoogle(cfg.GoogleClientID)))
//		if err != nil {
//			return nil, noop, err
//		}
//		return a, a.Shutdown, nil
//	}
//
//	// auth_develop.go (//go:build develop)
//	func newAuthenticator(_ context.Context, _ Config) (grpcutil.Authenticator, func(context.Context) error, error) {
//		return grpcutil.NewDevEmailAuthenticator(), func(context.Context) error { return nil }, nil
//	}
package grpcutil
