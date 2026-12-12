package grpcutil_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/taomics/go-pkg/grpcutil"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestAuthUnaryInterceptorConnect_RejectsUnauthenticatedStreaming(t *testing.T) {
	t.Parallel()

	const procedure = "/test.v1.TestService/WatchSecrets"

	handlerCalled := false

	handler := connect.NewServerStreamHandler(
		procedure,
		func(_ context.Context, _ *connect.Request[emptypb.Empty], stream *connect.ServerStream[emptypb.Empty]) error {
			handlerCalled = true

			return stream.Send(&emptypb.Empty{})
		},
		connect.WithInterceptors(
			grpcutil.LogUnaryInterceptorConnect(),
			grpcutil.AuthUnaryInterceptorConnect(nil),
		),
	)

	mux := http.NewServeMux()
	mux.Handle(procedure, handler)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure)

	// No Authorization header is sent at all.
	stream, err := client.CallServerStream(t.Context(), connect.NewRequest(&emptypb.Empty{}))
	if err == nil {
		for stream.Receive() {
			// drain stream to observe final error
		}

		err = stream.Err()
		_ = stream.Close()
	}

	if handlerCalled {
		t.Errorf("unauthenticated streaming RPC executed the handler (auth interceptor bypassed)")
	}

	if err == nil {
		t.Errorf("expected unauthenticated/unimplemented error for streaming RPC without auth, got nil")
	}
}
