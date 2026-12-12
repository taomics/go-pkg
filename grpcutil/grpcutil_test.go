package grpcutil_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/taomics/go-pkg/grpcutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func noopUnaryInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(ctx, req)
}

func TestGRPCError_DoesNotLeakLogMsg(t *testing.T) {
	t.Parallel()

	const internalDetail = "pq: password authentication failed for user db_admin"

	err := grpcutil.DBError("%s", internalDetail)

	st, ok := status.FromError(err)
	if !ok {
		t.Errorf("grpcError does not implement GRPCStatus(): status.FromError returned ok=false, code=%v, msg=%q", st.Code(), st.Message())
	}

	if strings.Contains(st.Message(), "db_admin") || strings.Contains(st.Message(), "password authentication failed") {
		t.Errorf("internal logMsg leaked via status.FromError: %q", st.Message())
	}
}

func TestConnect_DoesNotLeakLogMsgWithoutLogInterceptor(t *testing.T) {
	t.Parallel()

	const (
		procedure      = "/test.v1.TestService/LeakTest"
		internalDetail = "sql: select id from internal_accounts where owner_id=42"
	)

	handler := connect.NewUnaryHandler(
		procedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			return nil, grpcutil.DBError("%s", internalDetail)
		},
	)

	mux := http.NewServeMux()
	mux.Handle(procedure, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)

	_, err := client.CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))
	if err == nil {
		t.Fatal("expected error from Connect handler, got nil")
	}

	if strings.Contains(err.Error(), "internal_accounts") || strings.Contains(err.Error(), "owner_id=42") {
		t.Errorf("internal logMsg leaked to Connect client: %q", err.Error())
	}
}

func assertSanitizedGRPCError(t *testing.T, interceptor grpc.UnaryServerInterceptor, rawErr error) {
	t.Helper()

	info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/GetUser"}

	_, err := interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
		return nil, rawErr
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	st, _ := status.FromError(err)
	if strings.Contains(st.Message(), "internal_users") || strings.Contains(st.Message(), "db-primary.internal") {
		t.Errorf("raw internal error leaked to gRPC client: code=%v msg=%q", st.Code(), st.Message())
	}

	if st.Code() != codes.Internal {
		t.Errorf("expected codes.Internal for sanitized raw error, got %v", st.Code())
	}
}

func TestInterceptors_SanitizeRawErrors(t *testing.T) {
	t.Parallel()

	rawErr := errors.New(`pq: relation "internal_users" does not exist (host=db-primary.internal:5432)`)

	t.Run("LogUnaryInterceptors_gRPC", func(t *testing.T) {
		t.Parallel()
		assertSanitizedGRPCError(t, grpcutil.LogUnaryInterceptors(noopUnaryInterceptor), rawErr)
	})

	t.Run("LogUnaryInterceptorConnect", func(t *testing.T) {
		t.Parallel()

		const procedure = "/test.v1.TestService/GetUser"

		handler := connect.NewUnaryHandler(
			procedure,
			func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
				return nil, rawErr
			},
			connect.WithInterceptors(grpcutil.LogUnaryInterceptorConnect()),
		)

		mux := http.NewServeMux()
		mux.Handle(procedure, handler)

		srv := httptest.NewServer(mux)
		defer srv.Close()

		client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)

		_, err := client.CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))
		if err == nil {
			t.Fatal("expected error, got nil")
		}

		if strings.Contains(err.Error(), "internal_users") || strings.Contains(err.Error(), "db-primary.internal") {
			t.Errorf("raw internal error leaked through LogUnaryInterceptorConnect: %q", err.Error())
		}

		if connect.CodeOf(err) != connect.CodeInternal {
			t.Errorf("expected connect.CodeInternal for sanitized raw error, got %v", connect.CodeOf(err))
		}
	})
}

func TestWithDetails(t *testing.T) {
	t.Parallel()

	t.Run("does_not_leak_raw_error_message", func(t *testing.T) {
		t.Parallel()

		rawErr := errors.New("internal db error on host db-primary.internal")
		wrapped := grpcutil.WithDetails(rawErr, &emptypb.Empty{})

		interceptor := grpcutil.LogUnaryInterceptors(noopUnaryInterceptor)
		info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/WithDetails"}

		_, err := interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
			return nil, wrapped //nolint:wrapcheck
		})
		if err == nil {
			t.Fatal("expected error, got nil")
		}

		st, _ := status.FromError(err)
		if strings.Contains(st.Message(), "db-primary.internal") || strings.Contains(st.Message(), "internal db error") {
			t.Errorf("WithDetails leaked raw error message to client: %q", st.Message())
		}

		if st.Code() != codes.Internal {
			t.Errorf("expected codes.Internal, got %v", st.Code())
		}

		if len(st.Details()) != 1 {
			t.Errorf("expected 1 detail preserved on sanitized raw error, got %d", len(st.Details()))
		}
	})

	t.Run("nil_error_does_not_panic", func(t *testing.T) {
		t.Parallel()

		defer func() {
			if r := recover(); r != nil {
				t.Errorf("WithDetails(nil, ...) panicked: %v", r)
			}
		}()

		if got := grpcutil.WithDetails(nil, &emptypb.Empty{}); got != nil {
			t.Errorf("expected nil for WithDetails(nil, ...), got %v", got)
		}
	})
}

func TestWithDetails_PreservesGRPCErrorDetails(t *testing.T) {
	t.Parallel()

	d1 := wrapperspb.String("detail-1")
	d2 := wrapperspb.String("detail-2")
	base := grpcutil.Error(codes.InvalidArgument, "bad request", "internal validation log", d1)
	wrapped := grpcutil.WithDetails(base, d2)

	// Direct gRPC status.FromError (without interceptor)
	st, ok := status.FromError(wrapped)
	if !ok {
		t.Fatalf("expected status.FromError ok=true")
	}

	if st.Code() != codes.InvalidArgument || st.Message() != "bad request" {
		t.Fatalf("unexpected direct status: code=%v msg=%q", st.Code(), st.Message())
	}

	assertGRPCStringDetails(t, st, []string{"detail-1", "detail-2"})

	// Through LogUnaryInterceptors (gRPC)
	interceptor := grpcutil.LogUnaryInterceptors(noopUnaryInterceptor)
	info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Validate"}

	_, err := interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
		return nil, wrapped //nolint:wrapcheck
	})

	st2, _ := status.FromError(err)
	if st2.Code() != codes.InvalidArgument || st2.Message() != "bad request" {
		t.Fatalf("unexpected gRPC interceptor status: code=%v msg=%q", st2.Code(), st2.Message())
	}

	assertGRPCStringDetails(t, st2, []string{"detail-1", "detail-2"})

	// Through LogUnaryInterceptorConnect (Connect)
	const procedure = "/test.v1.TestService/Validate"

	handler := connect.NewUnaryHandler(
		procedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			return nil, wrapped //nolint:wrapcheck
		},
		connect.WithInterceptors(grpcutil.LogUnaryInterceptorConnect()),
	)

	mux := http.NewServeMux()
	mux.Handle(procedure, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)

	_, cerr := client.CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))
	if cerr == nil {
		t.Fatal("expected connect error, got nil")
	}

	connectErr, ok := errors.AsType[*connect.Error](cerr)
	if !ok {
		t.Fatalf("expected *connect.Error, got %T", cerr)
	}

	if connectErr.Code() != connect.CodeInvalidArgument || connectErr.Message() != "bad request" {
		t.Fatalf("unexpected connect error: code=%v msg=%q", connectErr.Code(), connectErr.Message())
	}

	assertConnectStringDetails(t, connectErr, []string{"detail-1", "detail-2"})
}

func TestWithDetails_PreservesStandardStatusDetails(t *testing.T) {
	t.Parallel()

	// Standard gRPC status.Status with detail -> WithDetails appends & LogUnaryInterceptors preserves
	stBase, err := status.New(codes.FailedPrecondition, "precondition failed").WithDetails(wrapperspb.String("st-1"))
	if err != nil {
		t.Fatalf("failed to create base status: %v", err)
	}

	withMore := grpcutil.WithDetails(stBase.Err(), wrapperspb.String("st-2"))

	stGot, ok := status.FromError(withMore)
	if !ok || stGot.Code() != codes.FailedPrecondition || stGot.Message() != "precondition failed" {
		t.Fatalf("unexpected status after WithDetails: ok=%v code=%v msg=%q", ok, stGot.Code(), stGot.Message())
	}

	assertGRPCStringDetails(t, stGot, []string{"st-1", "st-2"})

	// Standard gRPC status returned directly through LogUnaryInterceptors preserves details
	interceptor := grpcutil.LogUnaryInterceptors(noopUnaryInterceptor)
	info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/DirectStatus"}

	_, gotErr := interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
		return nil, stBase.Err()
	})

	stDirect, _ := status.FromError(gotErr)
	if stDirect.Code() != codes.FailedPrecondition || stDirect.Message() != "precondition failed" {
		t.Fatalf("unexpected direct gRPC status: code=%v msg=%q", stDirect.Code(), stDirect.Message())
	}

	assertGRPCStringDetails(t, stDirect, []string{"st-1"})
}

func TestLogUnaryInterceptorConnect_PreservesStandardConnectErrorDetails(t *testing.T) {
	t.Parallel()

	const procedure = "/test.v1.TestService/DirectConnect"

	handler := connect.NewUnaryHandler(
		procedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			ce := connect.NewError(connect.CodeFailedPrecondition, errors.New("precondition failed"))
			if cd, derr := connect.NewErrorDetail(wrapperspb.String("ce-1")); derr == nil {
				ce.AddDetail(cd)
			}

			return nil, ce //nolint:wrapcheck
		},
		connect.WithInterceptors(grpcutil.LogUnaryInterceptorConnect()),
	)

	mux := http.NewServeMux()
	mux.Handle(procedure, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)

	_, cerr := client.CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))

	connectErr, ok := errors.AsType[*connect.Error](cerr)
	if !ok || connectErr.Code() != connect.CodeFailedPrecondition || connectErr.Message() != "precondition failed" {
		t.Fatalf("unexpected direct connect error: ok=%v err=%v", ok, cerr)
	}

	assertConnectStringDetails(t, connectErr, []string{"ce-1"})
}

func assertGRPCStringDetails(t *testing.T, st *status.Status, want []string) {
	t.Helper()

	details := st.Details()
	if len(details) != len(want) {
		t.Fatalf("expected %d gRPC details, got %d", len(want), len(details))
	}

	for i, expected := range want {
		sv, ok := details[i].(*wrapperspb.StringValue)
		if !ok {
			t.Fatalf("detail[%d] expected *wrapperspb.StringValue, got %T", i, details[i])
		}

		if sv.GetValue() != expected {
			t.Errorf("detail[%d] = %q, want %q", i, sv.GetValue(), expected)
		}
	}
}

func assertConnectStringDetails(t *testing.T, cerr *connect.Error, want []string) {
	t.Helper()

	details := cerr.Details()
	if len(details) != len(want) {
		t.Fatalf("expected %d Connect details, got %d", len(want), len(details))
	}

	for i, expected := range want {
		v, err := details[i].Value()
		if err != nil {
			t.Fatalf("detail[%d].Value() error: %v", i, err)
		}

		sv, ok := v.(*wrapperspb.StringValue)
		if !ok {
			t.Fatalf("detail[%d] expected *wrapperspb.StringValue, got %T", i, v)
		}

		if sv.GetValue() != expected {
			t.Errorf("detail[%d] = %q, want %q", i, sv.GetValue(), expected)
		}
	}
}
