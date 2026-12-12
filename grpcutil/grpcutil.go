package grpcutil

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"connectrpc.com/connect"
	"github.com/taomics/go-pkg/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"
)

const internalErrorMsg = "internal error"

// Authenticator validates an incoming Authorization header and stores the
// authenticated user's identity in the returned context.
// *auth.Authenticator from github.com/taomics/go-pkg/auth satisfies this interface.
type Authenticator interface {
	Authenticate(ctx context.Context, authHeader string) (context.Context, error)
}

type grpcError struct {
	code    codes.Code
	details []proto.Message
	grpcMsg string
	logMsg  string
}

func (gerr *grpcError) Error() string {
	return gerr.grpcMsg
}

func (gerr *grpcError) GRPCStatus() *status.Status {
	s := status.New(gerr.effectiveCode(), gerr.grpcMsg)

	for _, detail := range gerr.details {
		if detail == nil {
			continue
		}

		s2, err := s.WithDetails(protoadapt.MessageV1Of(detail))
		if err != nil {
			log.Errorf("failed to add error detail: %v", err)

			continue
		}

		s = s2
	}

	return s
}

func (gerr *grpcError) GRPCStatusError() error {
	return gerr.GRPCStatus().Err() //nolint:wrapcheck
}

func (gerr *grpcError) ConnectError() *connect.Error {
	cerr := connect.NewError(connect.Code(gerr.effectiveCode()), errors.New(gerr.grpcMsg))

	for _, detail := range gerr.details {
		if detail == nil {
			continue
		}

		if cdetail, err := connect.NewErrorDetail(detail); err == nil {
			cerr.AddDetail(cdetail)
		} else {
			log.Errorf("failed to add error detail: %v", err)
		}
	}

	return cerr
}

func (gerr *grpcError) logMessage() string {
	if gerr.logMsg != "" {
		return gerr.logMsg
	}

	return gerr.grpcMsg
}

func (gerr *grpcError) effectiveCode() codes.Code {
	if gerr.code == codes.OK {
		return codes.Internal
	}

	return gerr.code
}

// Error creates a client-safe gRPC/Connect error with separate client-facing
// (grpcMsg) and server-side log (logMsg) messages and optional protobuf details.
func Error(c codes.Code, grpcMsg, logMsg string, details ...proto.Message) error {
	return &grpcError{code: c, details: slices.Clone(details), grpcMsg: grpcMsg, logMsg: logMsg}
}

// Errorf creates a client-safe gRPC/Connect error with a formatted server-side log message.
func Errorf(c codes.Code, grpcMsg, logFormat string, v ...any) error {
	return &grpcError{code: c, details: nil, grpcMsg: grpcMsg, logMsg: fmt.Sprintf(logFormat, v...)}
}

// WithDetails attaches protobuf error details to err while preserving existing
// code, message, and details for grpcutil, gRPC status, and Connect errors.
// Raw Go errors are sanitized to codes.Internal ("internal error") for clients.
// If err is nil, WithDetails returns nil.
func WithDetails(err error, details ...proto.Message) error {
	if err == nil {
		return nil
	}

	if ge, ok := errors.AsType[*grpcError](err); ok {
		newErr := *ge
		newErr.details = append(slices.Clone(ge.details), details...)

		return &newErr
	}

	if cerr, ok := errors.AsType[*connect.Error](err); ok {
		existing := make([]proto.Message, 0, len(cerr.Details())+len(details))

		for _, d := range cerr.Details() {
			if msg, derr := d.Value(); derr == nil {
				existing = append(existing, msg)
			} else {
				log.Errorf("failed to decode connect error detail: %v", derr)
			}
		}

		return &grpcError{
			code:    codes.Code(cerr.Code()),
			details: append(existing, details...),
			grpcMsg: cerr.Message(),
			logMsg:  cerr.Error(),
		}
	}

	if st, ok := status.FromError(err); ok {
		rawDetails := st.Details()
		existing := make([]proto.Message, 0, len(rawDetails)+len(details))

		for _, d := range rawDetails {
			switch m := d.(type) {
			case proto.Message:
				existing = append(existing, m)
			case protoadapt.MessageV1:
				existing = append(existing, protoadapt.MessageV2Of(m))
			}
		}

		return &grpcError{
			code:    st.Code(),
			details: append(existing, details...),
			grpcMsg: st.Message(),
			logMsg:  err.Error(),
		}
	}

	return &grpcError{
		code:    codes.Internal,
		details: slices.Clone(details),
		grpcMsg: internalErrorMsg,
		logMsg:  err.Error(),
	}
}

func extractGRPCAuthHeader(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", errors.New("failed to get grpc metadata")
	}

	arr := md.Get(hAuthorization)
	switch len(arr) {
	case 0:
		return "", nil
	case 1:
		return arr[0], nil
	default:
		return "", fmt.Errorf("authorization header should be 1, got %d", len(arr))
	}
}

func extractConnectAuthHeader(header http.Header) (string, error) {
	arr := header.Values(hAuthorization)
	switch len(arr) {
	case 0:
		return "", nil
	case 1:
		return arr[0], nil
	default:
		return "", fmt.Errorf("authorization header should be 1, got %d", len(arr))
	}
}

type connectAuthInterceptor struct {
	unary connect.UnaryInterceptorFunc
}

func (i connectAuthInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return i.unary(next)
}

func (i connectAuthInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i connectAuthInterceptor) WrapStreamingHandler(_ connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(_ context.Context, _ connect.StreamingHandlerConn) error {
		return connect.NewError(connect.CodeUnimplemented, errors.New("streaming rpc is not supported"))
	}
}
