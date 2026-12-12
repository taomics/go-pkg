package grpcutil

import (
	"context"

	"connectrpc.com/connect"
	"google.golang.org/grpc/codes"
)

// AuthUnaryInterceptorConnect returns a Connect interceptor that authenticates
// unary RPCs using the provided Authenticator and rejects streaming RPCs.
//
//nolint:ireturn
func AuthUnaryInterceptorConnect(authenticator Authenticator) connect.Interceptor {
	return connectAuthInterceptor{
		unary: func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				if authenticator == nil {
					return nil, Error(codes.Internal, internalErrorMsg, "auth: authenticator is nil")
				}

				ah, err := extractConnectAuthHeader(req.Header())
				if err != nil {
					return nil, Error(codes.Unauthenticated, "invalid authorization header", "auth: "+err.Error())
				}

				ctx, err = authenticator.Authenticate(ctx, ah)
				if err != nil {
					return nil, Error(codes.Unauthenticated, "invalid token", "auth: "+err.Error())
				}

				recordAuditEmail(ctx)

				return next(ctx, req)
			}
		},
	}
}
