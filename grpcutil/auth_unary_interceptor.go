package grpcutil

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

// AuthUnaryInterceptor returns a gRPC unary server interceptor that authenticates
// incoming requests using the provided Authenticator.
func AuthUnaryInterceptor(authenticator Authenticator) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if authenticator == nil {
			return nil, Error(codes.Internal, internalErrorMsg, "auth: authenticator is nil")
		}

		ah, err := extractGRPCAuthHeader(ctx)
		if err != nil {
			return nil, Error(codes.Unauthenticated, "invalid authorization header", "auth: "+err.Error())
		}

		ctx, err = authenticator.Authenticate(ctx, ah)
		if err != nil {
			return nil, Error(codes.Unauthenticated, "invalid token", "auth: "+err.Error())
		}

		return handler(ctx, req)
	}
}
