package grpcutil_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/taomics/go-pkg/auth"
	"github.com/taomics/go-pkg/grpcutil"
	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

//nolint:paralleltest // mutates global log output via log.SetOutput
func TestLogUnaryInterceptors_LogsAuthenticatedUser(t *testing.T) {
	var buf bytes.Buffer

	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
	})

	const userEmail = "alice@example.com"

	authInterceptor := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(auth.SetEmail(ctx, userEmail), req)
	}

	interceptor := grpcutil.LogUnaryInterceptors(authInterceptor)
	info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/GetProfile"}

	_, err := interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
		return &emptypb.Empty{}, nil
	})
	if err != nil {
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

	wantUser := log.MaskEmail(userEmail)
	if gotUser := entry.Labels["user"]; gotUser != wantUser {
		t.Errorf("log label user = %q, want %q (raw log: %s)", gotUser, wantUser, buf.String())
	}
}

//nolint:paralleltest // mutates global error log output via log.SetErrorOutput
func TestLogUnaryInterceptors_PanicRecovery(t *testing.T) {
	var buf bytes.Buffer

	log.SetErrorOutput(&buf)
	t.Cleanup(func() {
		log.SetErrorOutput(os.Stderr)
	})

	const userEmail = "alice@example.com"

	authInterceptor := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(auth.SetEmail(ctx, userEmail), req)
	}

	interceptor := grpcutil.LogUnaryInterceptors(authInterceptor)
	info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Panic"}

	resp, err := interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
		panic("sensitive panic payload: db_secret_42")
	})

	if resp != nil {
		t.Errorf("expected nil response on panic, got %v", resp)
	}

	st, _ := status.FromError(err)
	if st.Code() != codes.Internal || st.Message() != "internal error" {
		t.Errorf("panic status = (%v, %q), want (Internal, \"internal error\")", st.Code(), st.Message())
	}

	var entry struct {
		Severity   string            `json:"severity"`
		Message    string            `json:"message"`
		StackTrace string            `json:"stack_trace"`
		Labels     map[string]string `json:"labels"`
	}

	if uerr := json.Unmarshal(buf.Bytes(), &entry); uerr != nil {
		t.Fatalf("failed to unmarshal log %q: %v", buf.String(), uerr)
	}

	if entry.Severity != "CRITICAL" {
		t.Errorf("severity = %q, want CRITICAL", entry.Severity)
	}

	if entry.Labels["grpc_status"] != codes.Internal.String() {
		t.Errorf("grpc_status = %q, want %q", entry.Labels["grpc_status"], codes.Internal.String())
	}

	if entry.Labels["user"] != log.MaskEmail(userEmail) {
		t.Errorf("user = %q, want %q", entry.Labels["user"], log.MaskEmail(userEmail))
	}

	if entry.StackTrace == "" || entry.Labels["stack_trace"] != "" {
		t.Errorf("expected top-level stack_trace and empty labels.stack_trace (stack_trace=%q, label=%q)", entry.StackTrace, entry.Labels["stack_trace"])
	}
}

//nolint:paralleltest // mutates global log output via log.SetOutput
func TestLogUnaryInterceptors_IPAndUserAgentExtraction(t *testing.T) {
	longUA := strings.Repeat("あ", 200) // 600 bytes (> 512)

	cases := []struct {
		name     string
		md       metadata.MD
		wantIP   string
		wantUA   string
		checkMax bool
	}{
		{
			name: "envoy_external_address_takes_priority_over_xff",
			md: metadata.Pairs(
				"x-envoy-external-address", "198.51.100.77",
				"x-forwarded-for", "203.0.113.1, 10.0.0.1",
				"user-agent", "grpc-go/1.86",
			),
			wantIP: "198.51.100.0",
			wantUA: "grpc-go/1.86",
		},
		{
			name: "multi_hop_xff",
			md: metadata.Pairs(
				"x-forwarded-for", "203.0.113.42, 10.0.0.1",
			),
			wantIP: "203.0.113.0",
		},
		{
			name: "xff_with_port",
			md: metadata.Pairs(
				"x-forwarded-for", "203.0.113.42:54321",
			),
			wantIP: "203.0.113.0",
		},
		{
			name: "ipv6_xff",
			md: metadata.Pairs(
				"x-forwarded-for", "2001:db8:1234:5678::1",
			),
			wantIP: "2001:db8:1234::",
		},
		{
			name: "oversized_utf8_user_agent_truncated",
			md: metadata.Pairs(
				"user-agent", longUA,
			),
			checkMax: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer

			log.SetOutput(&buf)
			t.Cleanup(func() {
				log.SetOutput(os.Stderr)
			})

			interceptor := grpcutil.LogUnaryInterceptors()
			info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Ping"}
			ctx := metadata.NewIncomingContext(t.Context(), tc.md)

			if _, err := interceptor(ctx, &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
				return &emptypb.Empty{}, nil
			}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			var entry struct {
				Labels map[string]string `json:"labels"`
			}

			if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
				t.Fatalf("failed to unmarshal log %q: %v", buf.String(), err)
			}

			if entry.Labels["ip"] != tc.wantIP {
				t.Errorf("ip = %q, want %q", entry.Labels["ip"], tc.wantIP)
			}

			if tc.checkMax {
				gotUA := entry.Labels["user_agent"]
				if len(gotUA) == 0 || len(gotUA) > 512 {
					t.Errorf("truncated user_agent length = %d, want 1..512", len(gotUA))
				}

				if !utf8.ValidString(gotUA) {
					t.Error("truncated user_agent is not valid UTF-8")
				}
			} else if entry.Labels["user_agent"] != tc.wantUA {
				t.Errorf("user_agent = %q, want %q", entry.Labels["user_agent"], tc.wantUA)
			}
		})
	}
}
