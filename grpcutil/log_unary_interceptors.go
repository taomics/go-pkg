package grpcutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	keyGRPCMethod = "grpc_method"
	keyGRPCStatus = "grpc_status"
	keyIP         = "ip"
	keyUser       = "user"
	keyUserAgent  = "user_agent"

	hAuthorization        = "authorization"
	hEnvoyExternalAddress = "x-envoy-external-address"
	hForwardedFor         = "x-forwarded-for"
	hUserAgent            = "user-agent"

	maxUserAgentLen = 512
)

type auditContextKey struct{}

type auditMetadata struct {
	mu    sync.Mutex
	email string
}

func (a *auditMetadata) setEmail(email string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.email = email
}

func (a *auditMetadata) getEmail() string {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.email
}

func withAuditMetadata(ctx context.Context, audit *auditMetadata) context.Context {
	return context.WithValue(ctx, auditContextKey{}, audit)
}

func recordAuditEmail(ctx context.Context) {
	audit, ok := ctx.Value(auditContextKey{}).(*auditMetadata)
	if !ok || audit == nil {
		return
	}

	if email, err := auth.Email(ctx); err == nil {
		audit.setEmail(email)
	}
}

func extractMaskedIP(envoyExternalAddr, forwardedFor string) string {
	if ip := maskIPCandidate(envoyExternalAddr); ip != "" {
		return ip
	}

	if forwardedFor == "" {
		return ""
	}

	first, _, _ := strings.Cut(forwardedFor, ",")

	return maskIPCandidate(first)
}

func maskIPCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}

	if ip := log.MaskIPAddress(s); ip != "" {
		return ip
	}

	if host, _, err := net.SplitHostPort(s); err == nil {
		return log.MaskIPAddress(host)
	}

	return ""
}

func truncateUserAgent(ua string) string {
	if len(ua) <= maxUserAgentLen {
		return ua
	}

	return strings.ToValidUTF8(ua[:maxUserAgentLen], "")
}

func populateGRPCRequestLabels(ctx context.Context, labels map[string]string) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return
	}

	var envoyAddr, forwardedFor string
	if arr := md.Get(hEnvoyExternalAddress); len(arr) > 0 {
		envoyAddr = arr[0]
	}

	if arr := md.Get(hForwardedFor); len(arr) > 0 {
		forwardedFor = arr[0]
	}

	if ip := extractMaskedIP(envoyAddr, forwardedFor); ip != "" {
		labels[keyIP] = ip
	}

	if arr := md.Get(hUserAgent); len(arr) > 0 {
		labels[keyUserAgent] = truncateUserAgent(arr[0])
	}
}

// LogUnaryInterceptors returns a gRPC unary server interceptor that chains the
// provided interceptors, emits structured audit logs, recovers panics, and
// sanitizes errors for clients.
func LogUnaryInterceptors(interceptors ...grpc.UnaryServerInterceptor) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) { //nolint:nonamedreturns
		lastCtx := ctx
		chain := func(ctx context.Context, req any) (any, error) {
			lastCtx = ctx //nolint:fatcontext
			return handler(ctx, req)
		}

		for _, intr := range slices.Backward(interceptors) {
			chain = buildChain(info, chain, intr, &lastCtx)
		}

		e := log.Entry{
			Severity:   log.Severity_INFO,
			Message:    "",
			StackTrace: "",
			Labels:     map[string]string{keyGRPCMethod: info.FullMethod, keyGRPCStatus: codes.OK.String()},
		}

		defer func(e *log.Entry) {
			if rerr := recover(); rerr != nil {
				e.Severity = log.Severity_CRITICAL
				e.Message = fmt.Sprintf("panic: %+v", rerr)
				e.StackTrace = string(debug.Stack())
				e.Labels[keyGRPCStatus] = codes.Internal.String()
				resp = nil
				err = status.Error(codes.Internal, internalErrorMsg)
			}

			log.Log(e)
		}(&e)

		populateGRPCRequestLabels(ctx, e.Labels)

		defer func() {
			if email, err := auth.Email(lastCtx); err == nil {
				if m := log.MaskEmail(email); m != "" {
					e.Labels[keyUser] = m
				}
			}
		}()

		resp, err = chain(ctx, req)
		if err == nil {
			return resp, nil
		}

		e.Severity = log.Severity_ERROR

		if gerr, ok := errors.AsType[*grpcError](err); ok {
			e.Message = gerr.logMessage()
			err = gerr.GRPCStatusError()
			e.Labels[keyGRPCStatus] = gerr.effectiveCode().String()
		} else if st, ok := status.FromError(err); ok {
			e.Message = err.Error()
			e.Labels[keyGRPCStatus] = st.Code().String()
		} else {
			e.Message = err.Error()
			e.Labels[keyGRPCStatus] = codes.Internal.String()
			err = status.Error(codes.Internal, internalErrorMsg)
		}

		return nil, err //nolint:wrapcheck
	}
}

func buildChain(info *grpc.UnaryServerInfo, handle grpc.UnaryHandler, intr grpc.UnaryServerInterceptor, lastCtx *context.Context) grpc.UnaryHandler {
	return func(ctx context.Context, req any) (any, error) {
		*lastCtx = ctx //nolint:fatcontext
		return intr(ctx, req, info, handle)
	}
}

// Azure Container Apps headers
// accept-encoding
// content-type
// grpc-accept-encoding
// user-agent
// x-arr-ssl
// x-envoy-expected-rq-timeout-ms
// x-envoy-external-address
// x-forwarded-for
// x-forwarded-proto
// x-k8se-app-kind
// x-k8se-app-name
// x-k8se-app-namespace
// x-k8se-protocol
// x-ms-containerapp-name
// x-ms-containerapp-revision-name
// x-request-id
