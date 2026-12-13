package pubsub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// DefaultMaxBodyBytes is the default maximum HTTP request body size accepted by
// push subscription handlers (16 MiB, accommodating Pub/Sub's 10 MB payload
// limit plus base64 expansion and envelope metadata).
const DefaultMaxBodyBytes int64 = 16 << 20

var errRetryable = errors.New("retryable error")

// RetryableError marks err as a transient failure so push handlers respond
// with HTTP 500 (NACK) and Pub/Sub retries delivery. Returns nil if err is nil.
func RetryableError(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("%w: %w", errRetryable, err)
}

// RetryableErrorf formats a transient error that causes push handlers to
// respond with HTTP 500 (NACK). Supports %w error wrapping.
func RetryableErrorf(format string, args ...any) error {
	return fmt.Errorf("%w: %w", errRetryable, fmt.Errorf(format, args...))
}

// IsRetryable reports whether err (or any error in its chain) was marked as
// retryable via RetryableError or RetryableErrorf.
func IsRetryable(err error) bool {
	return errors.Is(err, errRetryable)
}

// PushMessage represents the HTTP JSON envelope sent by Google Cloud Pub/Sub
// push subscriptions.
// See: https://cloud.google.com/pubsub/docs/push#receive_push
type PushMessage struct {
	Message         MessageData `json:"message"`
	Subscription    string      `json:"subscription"`
	DeliveryAttempt int         `json:"deliveryAttempt,omitempty"`
}

// MessageData represents the Pub/Sub message body and metadata inside a PushMessage.
type MessageData struct {
	Data        []byte            `json:"data,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	MessageID   string            `json:"messageId"`
	PublishTime time.Time         `json:"publishTime"`
	OrderingKey string            `json:"orderingKey,omitempty"`
}

// RawHandlerFunc handles a decoded Pub/Sub PushMessage without unmarshaling
// Message.Data.
type RawHandlerFunc func(ctx context.Context, msg *PushMessage) error

// HandlerFunc handles a typed payload unmarshaled from PushMessage.Message.Data
// along with the full PushMessage metadata.
type HandlerFunc[T any] func(ctx context.Context, payload T, msg *PushMessage) error

type pushHandlerConfig struct {
	logger            *slog.Logger
	maxBodyBytes      int64
	nackOnDecodeError bool
}

// PushHandlerOption configures a push subscription HTTP handler.
type PushHandlerOption func(*pushHandlerConfig)

// WithLogger sets the structured logger used by the push handler.
// If logger is nil, slog.Default() is used.
func WithLogger(logger *slog.Logger) PushHandlerOption {
	return func(c *pushHandlerConfig) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// WithMaxBodyBytes sets the maximum allowed HTTP request body size in bytes.
// Values <= 0 are ignored and DefaultMaxBodyBytes is used instead.
func WithMaxBodyBytes(n int64) PushHandlerOption {
	return func(c *pushHandlerConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithNackOnDecodeError configures the handler to respond with HTTP 500 (NACK)
// instead of HTTP 200 (ACK) when the push envelope or JSON payload cannot be
// decoded, payload validation fails, or the message has neither data nor
// attributes. Useful when a dead-letter topic is attached.
func WithNackOnDecodeError() PushHandlerOption {
	return func(c *pushHandlerConfig) {
		c.nackOnDecodeError = true
	}
}

func buildPushHandlerConfig(opts []PushHandlerOption) pushHandlerConfig {
	cfg := pushHandlerConfig{
		logger:            nil,
		maxBodyBytes:      DefaultMaxBodyBytes,
		nackOnDecodeError: false,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return cfg
}

func (c pushHandlerConfig) log() *slog.Logger {
	if c.logger != nil {
		return c.logger
	}

	return slog.Default()
}

// NewPushHandler creates an http.HandlerFunc for Pub/Sub push subscriptions
// that JSON-unmarshals Message.Data into T (and calls T.Validate if T or *T
// implements Validator) before invoking handler.
//
// Returning an error wrapped with RetryableError / RetryableErrorf responds
// with HTTP 500 (NACK) so Pub/Sub retries delivery. Returning nil or any other
// error responds with HTTP 200 (ACK).
func NewPushHandler[T any](handler HandlerFunc[T], opts ...PushHandlerOption) http.HandlerFunc {
	if handler == nil {
		panic("pubsub: nil push handler")
	}

	cfg := buildPushHandlerConfig(opts)

	return NewRawPushHandler(func(ctx context.Context, msg *PushMessage) error {
		var payload T
		if err := json.Unmarshal(msg.Message.Data, &payload); err != nil {
			return wrapPayloadError(cfg, "decode message payload", err)
		}

		if err := validatePayload(&payload); err != nil {
			return wrapPayloadError(cfg, "validate message payload", err)
		}

		return handler(ctx, payload, msg)
	}, opts...)
}

func wrapPayloadError(cfg pushHandlerConfig, op string, err error) error {
	if cfg.nackOnDecodeError {
		return RetryableErrorf("%s: %w", op, err)
	}

	return fmt.Errorf("%s: %w", op, err)
}

// NewRawPushHandler creates an http.HandlerFunc for Pub/Sub push subscriptions
// that passes the decoded PushMessage envelope directly to handler.
//
// Returning an error wrapped with RetryableError / RetryableErrorf responds
// with HTTP 500 (NACK) so Pub/Sub retries delivery. Returning nil or any other
// error responds with HTTP 200 (ACK).
func NewRawPushHandler(handler RawHandlerFunc, opts ...PushHandlerOption) http.HandlerFunc {
	if handler == nil {
		panic("pubsub: nil push handler")
	}

	cfg := buildPushHandlerConfig(opts)

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		msg, ok := decodePushRequest(w, r, cfg)
		if !ok {
			return
		}

		if err := handler(r.Context(), msg); err != nil {
			retryable := IsRetryable(err)

			level := slog.LevelError
			if retryable {
				level = slog.LevelWarn
			}

			cfg.log().LogAttrs(r.Context(), level, "failed to handle pubsub message",
				slog.String("message_id", msg.Message.MessageID),
				slog.String("subscription", msg.Subscription),
				slog.Int("delivery_attempt", msg.DeliveryAttempt),
				slog.Int("body_bytes", len(msg.Message.Data)),
				slog.Bool("retryable", retryable),
				slog.Any("error", err),
			)

			if retryable {
				http.Error(w, "failed to handle message", http.StatusInternalServerError)
				return
			}
		}

		writeOK(r.Context(), w, cfg.log())
	}
}

func decodePushRequest(w http.ResponseWriter, r *http.Request, cfg pushHandlerConfig) (*PushMessage, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, cfg.maxBodyBytes)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		if maxBytesErr, ok := errors.AsType[*http.MaxBytesError](err); ok {
			cfg.log().WarnContext(r.Context(), "pubsub push request body too large",
				slog.Int64("limit_bytes", maxBytesErr.Limit),
				slog.Any("error", err),
			)
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)

			return nil, false
		}

		cfg.log().WarnContext(r.Context(), "failed to read pubsub push request body",
			slog.Any("error", err),
		)
		http.Error(w, "failed to read request body", http.StatusInternalServerError)

		return nil, false
	}

	var msg PushMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		cfg.log().ErrorContext(r.Context(), "failed to decode pubsub push envelope",
			slog.Any("error", err),
		)
		handleDecodeFailure(r.Context(), w, cfg, "invalid pubsub message")

		return nil, false
	}

	if len(msg.Message.Data) == 0 && len(msg.Message.Attributes) == 0 {
		cfg.log().ErrorContext(r.Context(), "empty pubsub message",
			slog.String("message_id", msg.Message.MessageID),
			slog.String("subscription", msg.Subscription),
		)
		handleDecodeFailure(r.Context(), w, cfg, "empty pubsub message")

		return nil, false
	}

	return &msg, true
}

func handleDecodeFailure(ctx context.Context, w http.ResponseWriter, cfg pushHandlerConfig, errMsg string) {
	if cfg.nackOnDecodeError {
		http.Error(w, errMsg, http.StatusInternalServerError)
		return
	}

	writeOK(ctx, w, cfg.log())
}

func writeOK(ctx context.Context, w http.ResponseWriter, logger *slog.Logger) {
	w.WriteHeader(http.StatusOK)

	if _, err := w.Write([]byte("OK")); err != nil {
		logger.WarnContext(ctx, "failed to write pubsub push response", slog.Any("error", err))
	}
}
