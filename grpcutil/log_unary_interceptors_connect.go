package grpcutil

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"

	"connectrpc.com/connect"
	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc/codes"
)

func populateConnectRequestLabels(header http.Header, labels map[string]string) {
	if ip := extractMaskedIP(header.Get(hEnvoyExternalAddress), header.Get(hForwardedFor)); ip != "" {
		labels[keyIP] = ip
	}

	if ua := header.Get(hUserAgent); ua != "" {
		labels[keyUserAgent] = truncateUserAgent(ua)
	}
}

// LogUnaryInterceptorConnect returns a Connect unary interceptor that emits
// structured audit logs, recovers panics, and sanitizes errors for clients.
func LogUnaryInterceptorConnect() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		//nolint:nonamedreturns /// need override err values
		return func(ctx context.Context, req connect.AnyRequest) (resp connect.AnyResponse, err error) {
			audit := new(auditMetadata)
			ctx = withAuditMetadata(ctx, audit)

			e := log.Entry{
				Severity:   log.Severity_INFO,
				Message:    "",
				StackTrace: "",
				Labels:     map[string]string{keyGRPCMethod: req.Spec().Procedure, keyGRPCStatus: codes.OK.String()},
			}

			defer func(e *log.Entry) {
				if rerr := recover(); rerr != nil {
					e.Severity = log.Severity_CRITICAL
					e.Message = fmt.Sprintf("panic: %+v", rerr)
					e.StackTrace = string(debug.Stack())
					e.Labels[keyGRPCStatus] = codes.Internal.String()
					resp = nil
					err = connect.NewError(connect.CodeInternal, errors.New(internalErrorMsg))
				}

				log.Log(e)
			}(&e)

			populateConnectRequestLabels(req.Header(), e.Labels)

			defer func() {
				email := audit.getEmail()
				if email == "" {
					email, _ = auth.Email(ctx)
				}

				if m := log.MaskEmail(email); m != "" {
					e.Labels[keyUser] = m
				}
			}()

			resp, err = next(ctx, req)
			if err == nil {
				return resp, nil
			}

			e.Severity = log.Severity_ERROR

			if gerr, ok := errors.AsType[*grpcError](err); ok {
				e.Message = gerr.logMessage()
				err = gerr.ConnectError()
				e.Labels[keyGRPCStatus] = gerr.effectiveCode().String()
			} else if cerr, ok := errors.AsType[*connect.Error](err); ok {
				e.Message = err.Error()
				e.Labels[keyGRPCStatus] = codes.Code(cerr.Code()).String()
			} else {
				e.Message = err.Error()
				e.Labels[keyGRPCStatus] = codes.Internal.String()
				err = connect.NewError(connect.CodeInternal, errors.New(internalErrorMsg))
			}

			return nil, err //nolint:wrapcheck
		}
	}
}
