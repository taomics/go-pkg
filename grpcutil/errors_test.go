package grpcutil_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/taomics/go-pkg/grpcutil"
	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestErrorHelpers_ClientStatusAndMessage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		err      error
		wantCode codes.Code
		wantMsg  string
	}{
		{
			name:     "AuthError",
			err:      grpcutil.AuthError("jwt expired: %s", "secret-detail"),
			wantCode: codes.Unauthenticated,
			wantMsg:  "auth error",
		},
		{
			name:     "DBError_hides_db_layer",
			err:      grpcutil.DBError("pq: deadlock on table %s", "users"),
			wantCode: codes.Internal,
			wantMsg:  "internal error",
		},
		{
			name:     "RequiredError",
			err:      grpcutil.RequiredError("userId"),
			wantCode: codes.InvalidArgument,
			wantMsg:  "UserId is required",
		},
		{
			name:     "RequiredError_empty_key",
			err:      grpcutil.RequiredError(""),
			wantCode: codes.InvalidArgument,
			wantMsg:  " is required",
		},
		{
			name:     "NotFoundError",
			err:      grpcutil.NotFoundError("order_id", 12345),
			wantCode: codes.NotFound,
			wantMsg:  "not found",
		},
		{
			name:     "NotUserError",
			err:      grpcutil.NotUserError("alice@example.com"),
			wantCode: codes.PermissionDenied,
			wantMsg:  "not user",
		},
		{
			name:     "NotAdvisorError",
			err:      grpcutil.NotAdvisorError("bob@example.com"),
			wantCode: codes.PermissionDenied,
			wantMsg:  "not advisor",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			st, ok := status.FromError(tc.err)
			if !ok {
				t.Fatalf("expected status.FromError ok=true")
			}

			if st.Code() != tc.wantCode {
				t.Errorf("code = %v, want %v", st.Code(), tc.wantCode)
			}

			if st.Message() != tc.wantMsg {
				t.Errorf("message = %q, want %q", st.Message(), tc.wantMsg)
			}
		})
	}
}

//nolint:paralleltest // mutates global error log output via log.SetErrorOutput
func TestErrorHelpers_MaskEmailInServerLogs(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		rawEmail  string
		wantMask  string
		wantInLog string
	}{
		{
			name:      "NotFoundError_masks_email_key",
			err:       grpcutil.NotFoundError("user_email", "alice@example.com"),
			rawEmail:  "alice@example.com",
			wantMask:  "a*@example.com",
			wantInLog: "no such user_email: a*@example.com",
		},
		{
			name:      "NotUserError_masks_email",
			err:       grpcutil.NotUserError("alice@example.com"),
			rawEmail:  "alice@example.com",
			wantMask:  "a*@example.com",
			wantInLog: "no such user: a*@example.com",
		},
		{
			name:      "NotAdvisorError_masks_email",
			err:       grpcutil.NotAdvisorError("advisor@example.com"),
			rawEmail:  "advisor@example.com",
			wantMask:  "ad*@example.com",
			wantInLog: "no such advisor: ad*@example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer

			log.SetErrorOutput(&buf)
			t.Cleanup(func() {
				log.SetErrorOutput(os.Stderr)
			})

			interceptor := grpcutil.LogUnaryInterceptors()
			info := &grpc.UnaryServerInfo{FullMethod: "/test.v1.TestService/Check"}

			_, _ = interceptor(t.Context(), &emptypb.Empty{}, info, func(_ context.Context, _ any) (any, error) {
				return nil, tc.err
			})

			var entry struct {
				Message string `json:"message"`
			}

			if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
				t.Fatalf("failed to unmarshal log %q: %v", buf.String(), err)
			}

			if strings.Contains(entry.Message, tc.rawEmail) {
				t.Errorf("unmasked email leaked into server log: %q", entry.Message)
			}

			if !strings.Contains(entry.Message, tc.wantMask) || entry.Message != tc.wantInLog {
				t.Errorf("log message = %q, want %q", entry.Message, tc.wantInLog)
			}
		})
	}
}
