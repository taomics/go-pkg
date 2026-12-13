package pubsub_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/taomics/go-pkg/pubsub"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated read error")
}

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func assertValidPushPayload(t *testing.T, payload sampleEvent, meta *pubsub.PushMessage) {
	t.Helper()

	if payload.ID != 42 || payload.Name != "alice" {
		t.Errorf("unexpected payload: %+v", payload)
	}

	if meta.Message.MessageID != "2070443601311540" {
		t.Errorf("MessageID = %q, want %q", meta.Message.MessageID, "2070443601311540")
	}

	if meta.Message.Attributes["trace_id"] != "abc-123" {
		t.Errorf("Attributes = %+v, want trace_id=abc-123", meta.Message.Attributes)
	}

	if meta.Message.OrderingKey != "order-1" {
		t.Errorf("OrderingKey = %q, want order-1", meta.Message.OrderingKey)
	}

	wantTime := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	if !meta.Message.PublishTime.Equal(wantTime) {
		t.Errorf("PublishTime = %v, want %v", meta.Message.PublishTime, wantTime)
	}

	if meta.Subscription != "projects/test/subscriptions/my-sub" {
		t.Errorf("Subscription = %q", meta.Subscription)
	}

	if meta.DeliveryAttempt != 2 {
		t.Errorf("DeliveryAttempt = %d, want 2", meta.DeliveryAttempt)
	}
}

func makePushBody(t *testing.T, payload string) string {
	t.Helper()

	encoded := base64.StdEncoding.EncodeToString([]byte(payload))
	envelope := map[string]any{
		"message": map[string]any{
			"data":        encoded,
			"messageId":   "2070443601311540",
			"publishTime": "2026-12-12T10:00:00Z",
			"orderingKey": "order-1",
			"attributes": map[string]string{
				"trace_id": "abc-123",
			},
		},
		"subscription":    "projects/test/subscriptions/my-sub",
		"deliveryAttempt": 2,
	}

	b, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal push envelope: %v", err)
	}

	return string(b)
}

func TestRetryableErrorWrapping(t *testing.T) {
	t.Parallel()

	if pubsub.RetryableError(nil) != nil {
		t.Errorf("RetryableError(nil) != nil")
	}

	sentinel := errors.New("temporary failure")
	wrapped := pubsub.RetryableError(sentinel)

	if !pubsub.IsRetryable(wrapped) {
		t.Errorf("expected IsRetryable(wrapped) == true")
	}

	if !errors.Is(wrapped, sentinel) {
		t.Errorf("expected errors.Is(wrapped, sentinel) == true")
	}

	formatted := pubsub.RetryableErrorf("db timeout: %w", sentinel)
	if !pubsub.IsRetryable(formatted) {
		t.Errorf("expected IsRetryable(formatted) == true")
	}

	if !errors.Is(formatted, sentinel) {
		t.Errorf("expected errors.Is(formatted, sentinel) == true")
	}

	if pubsub.IsRetryable(sentinel) {
		t.Errorf("expected IsRetryable(sentinel) == false")
	}
}

func TestNewPushHandler(t *testing.T) {
	t.Parallel()

	validBody := makePushBody(t, `{"id":42,"name":"alice"}`)
	invalidPayloadBody := makePushBody(t, `not-json`)
	emptyDataBody := `{"message":{"messageId":"m-1"},"subscription":"projects/test/subscriptions/my-sub"}`

	tests := []struct {
		name           string
		method         string
		body           string
		opts           []pubsub.PushHandlerOption
		handleFunc     pubsub.HandlerFunc[sampleEvent]
		wantStatusCode int
	}{
		{
			name:   "valid message decodes payload and metadata",
			method: http.MethodPost,
			body:   validBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, payload sampleEvent, meta *pubsub.PushMessage) error {
				assertValidPushPayload(t, payload, meta)
				return nil
			},
			wantStatusCode: http.StatusOK,
		},
		{
			name:   "invalid method returns 405",
			method: http.MethodGet,
			body:   "",
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusMethodNotAllowed,
		},
		{
			name:   "invalid envelope json returns 200 ACK by default",
			method: http.MethodPost,
			body:   "invalid json",
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusOK,
		},
		{
			name:   "invalid envelope json returns 500 with WithNackOnDecodeError",
			method: http.MethodPost,
			body:   "invalid json",
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger()), pubsub.WithNackOnDecodeError()},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusInternalServerError,
		},
		{
			name:   "empty data returns 200 ACK by default",
			method: http.MethodPost,
			body:   emptyDataBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusOK,
		},
		{
			name:   "empty data returns 500 with WithNackOnDecodeError",
			method: http.MethodPost,
			body:   emptyDataBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger()), pubsub.WithNackOnDecodeError()},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusInternalServerError,
		},
		{
			name:   "invalid payload json returns 200 ACK by default",
			method: http.MethodPost,
			body:   invalidPayloadBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusOK,
		},
		{
			name:   "invalid payload json returns 500 with WithNackOnDecodeError",
			method: http.MethodPost,
			body:   invalidPayloadBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger()), pubsub.WithNackOnDecodeError()},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusInternalServerError,
		},
		{
			name:   "handler error defaults to 200 ACK",
			method: http.MethodPost,
			body:   validBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				return errors.New("invalid account")
			},
			wantStatusCode: http.StatusOK,
		},
		{
			name:   "retryable error returns 500 NACK",
			method: http.MethodPost,
			body:   validBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger())},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				return pubsub.RetryableErrorf("temporary db failure")
			},
			wantStatusCode: http.StatusInternalServerError,
		},
		{
			name:   "oversized body returns 413",
			method: http.MethodPost,
			body:   validBody,
			opts:   []pubsub.PushHandlerOption{pubsub.WithLogger(discardLogger()), pubsub.WithMaxBodyBytes(16)},
			handleFunc: func(_ context.Context, _ sampleEvent, _ *pubsub.PushMessage) error {
				t.Errorf("handler should not be called")
				return nil
			},
			wantStatusCode: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(pubsub.NewPushHandler(tt.handleFunc, tt.opts...))
			defer server.Close()

			req, err := http.NewRequestWithContext(context.Background(), tt.method, server.URL, strings.NewReader(tt.body))
			if err != nil {
				t.Fatalf("create request: %v", err)
			}

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("send request: %v", err)
			}
			defer func() {
				_ = resp.Body.Close()
			}()

			if resp.StatusCode != tt.wantStatusCode {
				t.Errorf("status code = %d, want %d", resp.StatusCode, tt.wantStatusCode)
			}
		})
	}
}

func TestNewRawPushHandler_BodyReadErrorReturns500(t *testing.T) {
	t.Parallel()

	h := pubsub.NewRawPushHandler(func(_ context.Context, _ *pubsub.PushMessage) error {
		t.Errorf("handler should not be called")
		return nil
	}, pubsub.WithLogger(discardLogger()))

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", failingReader{})
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status code = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
}

func TestPushHandlerPanicsOnNilHandler(t *testing.T) {
	t.Parallel()

	t.Run("NewPushHandler", func(t *testing.T) {
		t.Parallel()

		defer func() {
			if recover() == nil {
				t.Errorf("expected panic for nil handler")
			}
		}()

		_ = pubsub.NewPushHandler[sampleEvent](nil)
	})

	t.Run("NewRawPushHandler", func(t *testing.T) {
		t.Parallel()

		defer func() {
			if recover() == nil {
				t.Errorf("expected panic for nil handler")
			}
		}()

		_ = pubsub.NewRawPushHandler(nil)
	})
}

type failingResponseWriter struct {
	header http.Header
	code   int
}

func (w *failingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}

	return w.header
}

func (w *failingResponseWriter) WriteHeader(statusCode int) {
	w.code = statusCode
}

func (w *failingResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("simulated write error")
}

func TestNewRawPushHandler_ResponseWriteError(t *testing.T) {
	t.Parallel()

	h := pubsub.NewRawPushHandler(func(_ context.Context, _ *pubsub.PushMessage) error {
		return nil
	},
		nil,
		pubsub.WithLogger(discardLogger()),
		pubsub.WithMaxBodyBytes(0),
	)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"id":1}`)))
	rw := &failingResponseWriter{}

	h.ServeHTTP(rw, req)

	if rw.code != http.StatusOK {
		t.Errorf("status code = %d, want %d", rw.code, http.StatusOK)
	}
}

type recordHandler struct {
	levels []slog.Level
}

func (h *recordHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recordHandler) Handle(_ context.Context, r slog.Record) error {
	h.levels = append(h.levels, r.Level)
	return nil
}
func (h *recordHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordHandler) WithGroup(string) slog.Handler      { return h }

func TestPushHandler_LogLevels(t *testing.T) {
	t.Parallel()

	t.Run("retryable error logs at WARN", func(t *testing.T) {
		t.Parallel()

		rec := &recordHandler{}
		h := pubsub.NewRawPushHandler(func(_ context.Context, _ *pubsub.PushMessage) error {
			return pubsub.RetryableErrorf("transient")
		}, pubsub.WithLogger(slog.New(rec)))

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"id":1}`)))
		h.ServeHTTP(httptest.NewRecorder(), req)

		if len(rec.levels) != 1 || rec.levels[0] != slog.LevelWarn {
			t.Errorf("logged levels = %v, want [WARN]", rec.levels)
		}
	})

	t.Run("non-retryable error logs at ERROR", func(t *testing.T) {
		t.Parallel()

		rec := &recordHandler{}
		h := pubsub.NewRawPushHandler(func(_ context.Context, _ *pubsub.PushMessage) error {
			return errors.New("permanent")
		}, pubsub.WithLogger(slog.New(rec)))

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"id":1}`)))
		h.ServeHTTP(httptest.NewRecorder(), req)

		if len(rec.levels) != 1 || rec.levels[0] != slog.LevelError {
			t.Errorf("logged levels = %v, want [ERROR]", rec.levels)
		}
	})
}

//nolint:paralleltest // mutates global default logger via slog.SetDefault
func TestPushHandler_ResolvesDefaultLoggerLazily(t *testing.T) {
	// Register handler BEFORE slog.SetDefault is called.
	h := pubsub.NewRawPushHandler(func(_ context.Context, _ *pubsub.PushMessage) error {
		return errors.New("boom")
	})

	prev := slog.Default()
	rec := &recordHandler{}

	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() {
		slog.SetDefault(prev)
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"id":1}`)))
	h.ServeHTTP(httptest.NewRecorder(), req)

	if len(rec.levels) != 1 || rec.levels[0] != slog.LevelError {
		t.Errorf("expected deferred default logger to capture [ERROR], got %v", rec.levels)
	}
}

func TestNewRawPushHandler_AttributeOnlyMessage(t *testing.T) {
	t.Parallel()

	var called bool

	h := pubsub.NewRawPushHandler(func(_ context.Context, msg *pubsub.PushMessage) error {
		called = true

		if len(msg.Message.Data) != 0 {
			t.Errorf("expected empty data, got %q", msg.Message.Data)
		}

		if msg.Message.Attributes["event"] != "ping" {
			t.Errorf("attributes[event] = %q, want ping", msg.Message.Attributes["event"])
		}

		return nil
	}, pubsub.WithLogger(discardLogger()))

	body := `{"message":{"messageId":"attr-only-1","attributes":{"event":"ping"}},"subscription":"projects/test/subscriptions/my-sub"}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status code = %d, want %d", rec.Code, http.StatusOK)
	}

	if !called {
		t.Errorf("expected handler to be called for attribute-only message")
	}
}

func TestNewPushHandler_Validator(t *testing.T) {
	t.Parallel()

	t.Run("value receiver rejects invalid payload with 200 ACK by default", func(t *testing.T) {
		t.Parallel()

		recLog := &recordHandler{}
		h := pubsub.NewPushHandler(func(_ context.Context, _ validatedValueEvent, _ *pubsub.PushMessage) error {
			t.Errorf("handler should not be called when validation fails")
			return nil
		}, pubsub.WithLogger(slog.New(recLog)))

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"id":0}`)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("status code = %d, want %d", rec.Code, http.StatusOK)
		}

		if len(recLog.levels) != 1 || recLog.levels[0] != slog.LevelError {
			t.Errorf("logged levels = %v, want [ERROR]", recLog.levels)
		}
	})

	t.Run("pointer receiver returns 500 NACK with WithNackOnDecodeError", func(t *testing.T) {
		t.Parallel()

		h := pubsub.NewPushHandler(func(_ context.Context, _ validatedPointerEvent, _ *pubsub.PushMessage) error {
			t.Errorf("handler should not be called when validation fails")
			return nil
		}, pubsub.WithLogger(discardLogger()), pubsub.WithNackOnDecodeError())

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"name":""}`)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Errorf("status code = %d, want %d", rec.Code, http.StatusInternalServerError)
		}
	})

	t.Run("valid payload invokes handler", func(t *testing.T) {
		t.Parallel()

		var got validatedPointerEvent

		h := pubsub.NewPushHandler(func(_ context.Context, payload validatedPointerEvent, _ *pubsub.PushMessage) error {
			got = payload
			return nil
		}, pubsub.WithLogger(discardLogger()))

		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", strings.NewReader(makePushBody(t, `{"name":"alice"}`)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("status code = %d, want %d", rec.Code, http.StatusOK)
		}

		if got.Name != "alice" {
			t.Errorf("got.Name = %q, want alice", got.Name)
		}
	})
}
