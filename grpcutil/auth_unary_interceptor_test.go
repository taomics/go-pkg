package grpcutil_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/grpcutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Compile-time check that *auth.Authenticator satisfies grpcutil.Authenticator.
var _ grpcutil.Authenticator = (*auth.Authenticator)(nil)

type stubAuthenticator struct {
	fn func(ctx context.Context, authHeader string) (context.Context, error)
}

func (s stubAuthenticator) Authenticate(ctx context.Context, authHeader string) (context.Context, error) {
	return s.fn(ctx, authHeader)
}

func TestAuthUnaryInterceptor_RejectsDuplicateAuthorizationHeaders(t *testing.T) {
	t.Parallel()

	t.Run("gRPC", func(t *testing.T) {
		t.Parallel()

		authCalled := false
		authenticator := stubAuthenticator{
			fn: func(ctx context.Context, _ string) (context.Context, error) {
				authCalled = true

				return ctx, errors.New("should not be called")
			},
		}

		interceptor := grpcutil.LogUnaryInterceptors(grpcutil.AuthUnaryInterceptor(authenticator))
		info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Protected"}

		md := metadata.MD{
			"authorization": []string{"Bearer short1", "Bearer short2"},
		}
		ctx := metadata.NewIncomingContext(t.Context(), md)

		_, err := interceptor(ctx, &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
			t.Error("handler should not be called")

			return &emptypb.Empty{}, nil
		})
		if err == nil {
			t.Fatal("expected error for duplicate authorization headers")
		}

		if authCalled {
			t.Error("authenticator should not be called when duplicate headers are present")
		}

		st, _ := status.FromError(err)
		if st.Code() != codes.Unauthenticated || st.Message() != "invalid authorization header" {
			t.Fatalf("unexpected gRPC error: code=%v msg=%q", st.Code(), st.Message())
		}
	})

	t.Run("Connect", func(t *testing.T) {
		t.Parallel()

		const procedure = "/test.v1.TestService/Protected"

		authCalled := false
		authenticator := stubAuthenticator{
			fn: func(ctx context.Context, _ string) (context.Context, error) {
				authCalled = true

				return ctx, errors.New("should not be called")
			},
		}

		handler := connect.NewUnaryHandler(
			procedure,
			func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
				t.Error("handler should not be called")

				return connect.NewResponse(&emptypb.Empty{}), nil
			},
			connect.WithInterceptors(
				grpcutil.LogUnaryInterceptorConnect(),
				grpcutil.AuthUnaryInterceptorConnect(authenticator),
			),
		)

		mux := http.NewServeMux()
		mux.Handle(procedure, handler)

		srv := httptest.NewServer(mux)
		defer srv.Close()

		client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)
		req := connect.NewRequest(&emptypb.Empty{})
		req.Header().Add("Authorization", "Bearer short1")
		req.Header().Add("Authorization", "Bearer short2")

		_, err := client.CallUnary(t.Context(), req)
		if err == nil {
			t.Fatal("expected error for duplicate Authorization headers, got nil")
		}

		if authCalled {
			t.Error("authenticator should not be called when duplicate headers are present")
		}

		if !strings.Contains(err.Error(), "invalid authorization header") {
			t.Errorf("Connect did not reject duplicate Authorization headers: %q", err.Error())
		}
	})
}

func TestAuthUnaryInterceptor_NilAuthenticatorFailsClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		authenticator grpcutil.Authenticator
		wantGRPC      codes.Code
		wantConnect   connect.Code
	}{
		{
			name:          "untyped_nil",
			authenticator: nil,
			wantGRPC:      codes.Internal,
			wantConnect:   connect.CodeInternal,
		},
		{
			name:          "typed_nil_auth_Authenticator",
			authenticator: (*auth.Authenticator)(nil),
			wantGRPC:      codes.Unauthenticated,
			wantConnect:   connect.CodeUnauthenticated,
		},
	}

	for _, tc := range cases {
		t.Run("gRPC/"+tc.name, func(t *testing.T) {
			t.Parallel()

			interceptor := grpcutil.LogUnaryInterceptors(grpcutil.AuthUnaryInterceptor(tc.authenticator))
			info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Protected"}
			ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer tok"))

			handlerCalled := false

			_, err := interceptor(ctx, &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
				handlerCalled = true

				return &emptypb.Empty{}, nil
			})

			if handlerCalled {
				t.Error("handler must not be called when authenticator is nil")
			}

			if status.Code(err) != tc.wantGRPC {
				t.Errorf("got code %v, want %v (err=%v)", status.Code(err), tc.wantGRPC, err)
			}
		})

		t.Run("Connect/"+tc.name, func(t *testing.T) {
			t.Parallel()

			const procedure = "/test.v1.TestService/Protected"

			handlerCalled := false

			handler := connect.NewUnaryHandler(
				procedure,
				func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
					handlerCalled = true

					return connect.NewResponse(&emptypb.Empty{}), nil
				},
				connect.WithInterceptors(
					grpcutil.LogUnaryInterceptorConnect(),
					grpcutil.AuthUnaryInterceptorConnect(tc.authenticator),
				),
			)

			mux := http.NewServeMux()
			mux.Handle(procedure, handler)

			srv := httptest.NewServer(mux)
			defer srv.Close()

			client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)
			req := connect.NewRequest(&emptypb.Empty{})
			req.Header().Set("Authorization", "Bearer tok")

			_, err := client.CallUnary(t.Context(), req)

			if handlerCalled {
				t.Error("handler must not be called when authenticator is nil")
			}

			if connect.CodeOf(err) != tc.wantConnect {
				t.Errorf("got code %v, want %v (err=%v)", connect.CodeOf(err), tc.wantConnect, err)
			}
		})
	}
}

func TestAuthUnaryInterceptor_AuthenticatesAndPropagatesIdentity(t *testing.T) {
	t.Parallel()

	const (
		validHeader = "Bearer valid-token"
		wantEmail   = "user@example.com"
		wantSubject = "sub-123"
		wantIssuer  = "https://accounts.google.com"
	)

	authenticator := stubAuthenticator{
		fn: func(ctx context.Context, authHeader string) (context.Context, error) {
			if authHeader != validHeader {
				return ctx, errors.New("token verification failed")
			}

			ctx = auth.SetEmail(ctx, wantEmail)
			ctx = auth.SetSubject(ctx, wantSubject)
			ctx = auth.SetIssuer(ctx, wantIssuer)

			return ctx, nil
		},
	}

	t.Run("gRPC_success", func(t *testing.T) {
		t.Parallel()

		interceptor := grpcutil.LogUnaryInterceptors(grpcutil.AuthUnaryInterceptor(authenticator))
		info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Protected"}
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", validHeader))

		_, err := interceptor(ctx, &emptypb.Empty{}, info, func(ctx context.Context, _ any) (any, error) {
			assertIdentity(t, ctx, wantEmail, wantSubject, wantIssuer)

			return &emptypb.Empty{}, nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("gRPC_invalid_token", func(t *testing.T) {
		t.Parallel()

		interceptor := grpcutil.LogUnaryInterceptors(grpcutil.AuthUnaryInterceptor(authenticator))
		info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Protected"}
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer wrong"))

		_, err := interceptor(ctx, &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
			t.Error("handler should not be called on invalid token")

			return &emptypb.Empty{}, nil
		})

		st, _ := status.FromError(err)
		if st.Code() != codes.Unauthenticated || st.Message() != "invalid token" {
			t.Errorf("got code=%v msg=%q, want Unauthenticated / invalid token", st.Code(), st.Message())
		}
	})

	t.Run("Connect_success", func(t *testing.T) {
		t.Parallel()

		const procedure = "/test.v1.TestService/Protected"

		handler := connect.NewUnaryHandler(
			procedure,
			func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
				assertIdentity(t, ctx, wantEmail, wantSubject, wantIssuer)

				return connect.NewResponse(&emptypb.Empty{}), nil
			},
			connect.WithInterceptors(
				grpcutil.LogUnaryInterceptorConnect(),
				grpcutil.AuthUnaryInterceptorConnect(authenticator),
			),
		)

		mux := http.NewServeMux()
		mux.Handle(procedure, handler)

		srv := httptest.NewServer(mux)
		defer srv.Close()

		client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)
		req := connect.NewRequest(&emptypb.Empty{})
		req.Header().Set("Authorization", validHeader)

		if _, err := client.CallUnary(t.Context(), req); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func assertIdentity(t *testing.T, ctx context.Context, wantEmail, wantSubject, wantIssuer string) {
	t.Helper()

	if got, err := auth.Email(ctx); err != nil || got != wantEmail {
		t.Errorf("auth.Email = (%q, %v), want (%q, nil)", got, err, wantEmail)
	}

	if got, err := auth.Subject(ctx); err != nil || got != wantSubject {
		t.Errorf("auth.Subject = (%q, %v), want (%q, nil)", got, err, wantSubject)
	}

	if got, err := auth.Issuer(ctx); err != nil || got != wantIssuer {
		t.Errorf("auth.Issuer = (%q, %v), want (%q, nil)", got, err, wantIssuer)
	}
}
