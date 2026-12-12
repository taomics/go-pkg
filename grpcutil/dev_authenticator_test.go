package grpcutil_test

import (
	"context"
	"net/http"
	"net/http/httptest"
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

// Compile-time check that DevEmailAuthenticator satisfies grpcutil.Authenticator.
var _ grpcutil.Authenticator = grpcutil.DevEmailAuthenticator{}

func TestDevEmailAuthenticator_Authenticate(t *testing.T) {
	t.Parallel()

	authenticator := grpcutil.NewDevEmailAuthenticator()

	t.Run("valid_email", func(t *testing.T) {
		t.Parallel()

		ctx, err := authenticator.Authenticate(t.Context(), "email user@example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		got, err := auth.Email(ctx)
		if err != nil || got != "user@example.com" {
			t.Errorf("auth.Email = (%q, %v), want (%q, nil)", got, err, "user@example.com")
		}
	})

	invalidHeaders := []struct {
		name   string
		header string
	}{
		{name: "empty_header", header: ""},
		{name: "wrong_scheme", header: "Bearer user@example.com"},
		{name: "empty_email", header: "email "},
		{name: "whitespace_only", header: "email    "},
		{name: "surrounding_whitespace", header: "email  user@example.com "},
		{name: "non_email_string", header: "email not-an-email"},
		{name: "display_name_format", header: "email Alice <alice@example.com>"},
		{name: "embedded_newline", header: "email user@example.com\r\n"},
	}

	for _, tc := range invalidHeaders {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, err := authenticator.Authenticate(t.Context(), tc.header)
			if err == nil {
				t.Errorf("expected error for header %q, got nil", tc.header)
			}

			if email, emailErr := auth.Email(ctx); emailErr == nil {
				t.Errorf("expected no email in context on failure, got %q", email)
			}
		})
	}
}

func TestDevEmailAuthenticator_WithInterceptors(t *testing.T) {
	t.Parallel()

	const wantEmail = "user@example.com"

	authenticator := grpcutil.NewDevEmailAuthenticator()

	t.Run("gRPC_accepts_valid_email", func(t *testing.T) {
		t.Parallel()

		interceptor := grpcutil.LogUnaryInterceptors(grpcutil.AuthUnaryInterceptor(authenticator))
		info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Protected"}
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "email "+wantEmail))

		var gotEmail string

		_, err := interceptor(ctx, &emptypb.Empty{}, info, func(ctx context.Context, _ any) (any, error) {
			gotEmail, _ = auth.Email(ctx)

			return &emptypb.Empty{}, nil
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if gotEmail != wantEmail {
			t.Errorf("got email %q, want %q", gotEmail, wantEmail)
		}
	})

	t.Run("gRPC_rejects_invalid_email", func(t *testing.T) {
		t.Parallel()

		interceptor := grpcutil.LogUnaryInterceptors(grpcutil.AuthUnaryInterceptor(authenticator))
		info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Protected"}
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "email "))

		_, err := interceptor(ctx, &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
			t.Error("handler should not be called")

			return &emptypb.Empty{}, nil
		})

		if status.Code(err) != codes.Unauthenticated {
			t.Errorf("got code %v, want Unauthenticated", status.Code(err))
		}
	})

	t.Run("Connect_accepts_valid_email_and_rejects_duplicate_headers", func(t *testing.T) {
		t.Parallel()

		const procedure = "/test.v1.TestService/Protected"

		var gotEmail string

		handler := connect.NewUnaryHandler(
			procedure,
			func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
				gotEmail, _ = auth.Email(ctx)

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

		// Valid single header
		req := connect.NewRequest(&emptypb.Empty{})
		req.Header().Set("Authorization", "email "+wantEmail)

		if _, err := client.CallUnary(t.Context(), req); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if gotEmail != wantEmail {
			t.Errorf("got email %q, want %q", gotEmail, wantEmail)
		}

		// Duplicate headers must be rejected
		dupReq := connect.NewRequest(&emptypb.Empty{})
		dupReq.Header().Add("Authorization", "email victim@example.com")
		dupReq.Header().Add("Authorization", "email attacker@example.com")

		_, err := client.CallUnary(t.Context(), dupReq)
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("got code %v for duplicate headers, want Unauthenticated", connect.CodeOf(err))
		}
	})
}
