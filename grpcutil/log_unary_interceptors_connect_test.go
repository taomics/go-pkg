package grpcutil_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/grpcutil"
	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

type connectAuditStubAuth struct {
	email string
}

func (a connectAuditStubAuth) Authenticate(ctx context.Context, _ string) (context.Context, error) {
	return auth.SetEmail(ctx, a.email), nil
}

//nolint:paralleltest // mutates global log output via log.SetOutput
func TestLogUnaryInterceptorConnect_LogsAuditMetadata(t *testing.T) {
	var buf bytes.Buffer

	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
	})

	const (
		procedure = "/test.v1.TestService/GetProfile"
		userEmail = "alice@example.com"
		clientIP  = "203.0.113.42"
		userAgent = "test-connect-client/1.0"
	)

	handler := connect.NewUnaryHandler(
		procedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			return connect.NewResponse(&emptypb.Empty{}), nil
		},
		connect.WithInterceptors(
			grpcutil.LogUnaryInterceptorConnect(),
			grpcutil.AuthUnaryInterceptorConnect(connectAuditStubAuth{email: userEmail}),
		),
	)

	mux := http.NewServeMux()
	mux.Handle(procedure, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)
	req := connect.NewRequest(&emptypb.Empty{})
	req.Header().Set("Authorization", "Bearer dev-token")
	req.Header().Set("X-Forwarded-For", clientIP)
	req.Header().Set("User-Agent", userAgent)

	if _, err := client.CallUnary(t.Context(), req); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var entry struct {
		Severity string            `json:"severity"`
		Message  string            `json:"message"`
		Labels   map[string]string `json:"labels"`
	}

	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("failed to unmarshal log entry %q: %v", buf.String(), err)
	}

	if wantIP := log.MaskIPAddress(clientIP); entry.Labels["ip"] != wantIP {
		t.Errorf("log label ip = %q, want %q (raw log: %s)", entry.Labels["ip"], wantIP, buf.String())
	}

	if entry.Labels["user_agent"] != userAgent {
		t.Errorf("log label user_agent = %q, want %q (raw log: %s)", entry.Labels["user_agent"], userAgent, buf.String())
	}

	if wantUser := log.MaskEmail(userEmail); entry.Labels["user"] != wantUser {
		t.Errorf("log label user = %q, want %q (raw log: %s)", entry.Labels["user"], wantUser, buf.String())
	}
}

//nolint:paralleltest // mutates global error log output via log.SetErrorOutput
func TestLogUnaryInterceptorConnect_PanicRecovery(t *testing.T) {
	var buf bytes.Buffer

	log.SetErrorOutput(&buf)
	t.Cleanup(func() {
		log.SetErrorOutput(os.Stderr)
	})

	const (
		procedure = "/test.v1.TestService/Panic"
		userEmail = "alice@example.com"
	)

	handler := connect.NewUnaryHandler(
		procedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			panic("sensitive panic payload: connect_secret_77")
		},
		connect.WithInterceptors(
			grpcutil.LogUnaryInterceptorConnect(),
			grpcutil.AuthUnaryInterceptorConnect(connectAuditStubAuth{email: userEmail}),
		),
	)

	mux := http.NewServeMux()
	mux.Handle(procedure, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)
	req := connect.NewRequest(&emptypb.Empty{})
	req.Header().Set("Authorization", "email "+userEmail)

	_, err := client.CallUnary(t.Context(), req)
	if err == nil {
		t.Fatal("expected error on panic, got nil")
	}

	if connect.CodeOf(err) != connect.CodeInternal {
		t.Errorf("panic code = %v, want %v", connect.CodeOf(err), connect.CodeInternal)
	}

	if strings.Contains(err.Error(), "connect_secret_77") || strings.Contains(err.Error(), "goroutine") {
		t.Errorf("panic details leaked to Connect client: %q", err.Error())
	}

	assertPanicLogEntry(t, buf.Bytes(), log.MaskEmail(userEmail))
}

func assertPanicLogEntry(t *testing.T, raw []byte, wantUser string) {
	t.Helper()

	var entry struct {
		Severity   string            `json:"severity"`
		StackTrace string            `json:"stack_trace"`
		Labels     map[string]string `json:"labels"`
	}

	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatalf("failed to unmarshal log %q: %v", string(raw), err)
	}

	if entry.Severity != "CRITICAL" {
		t.Errorf("severity = %q, want CRITICAL", entry.Severity)
	}

	if entry.Labels["grpc_status"] != codes.Internal.String() {
		t.Errorf("grpc_status = %q, want %q", entry.Labels["grpc_status"], codes.Internal.String())
	}

	if entry.Labels["user"] != wantUser {
		t.Errorf("user = %q, want %q", entry.Labels["user"], wantUser)
	}

	if entry.StackTrace == "" || entry.Labels["stack_trace"] != "" {
		t.Errorf("expected top-level stack_trace and empty labels.stack_trace (stack_trace=%q, label=%q)", entry.StackTrace, entry.Labels["stack_trace"])
	}
}
