package pubsub_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	gpubsub "cloud.google.com/go/pubsub/v2"
	"cloud.google.com/go/pubsub/v2/apiv1/pubsubpb"
	"cloud.google.com/go/pubsub/v2/pstest"
	"github.com/taomics/go-pkg/pubsub"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type sampleEvent struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func newTestClient(t *testing.T, topicID string) (*pstest.Server, *pubsub.Client) {
	t.Helper()

	ctx := context.Background()
	srv := pstest.NewServer()

	t.Cleanup(func() {
		_ = srv.Close()
	})

	conn, err := grpc.NewClient(srv.Addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial pstest: %v", err)
	}

	t.Cleanup(func() {
		_ = conn.Close()
	})

	client, err := pubsub.NewClient(ctx, "test-project",
		option.WithGRPCConn(conn),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	t.Cleanup(func() {
		_ = client.Close()
	})

	if topicID != "" {
		_, err := client.Unwrap().TopicAdminClient.CreateTopic(ctx, &pubsubpb.Topic{
			Name: "projects/test-project/topics/" + topicID,
		})
		if err != nil {
			t.Fatalf("create topic: %v", err)
		}
	}

	return srv, client
}

func TestWrapClientAndNewPublisherValidation(t *testing.T) {
	t.Parallel()

	if _, err := pubsub.NewClient(context.Background(), ""); !errors.Is(err, pubsub.ErrEmptyProjectID) {
		t.Errorf("NewClient(empty) error = %v, want %v", err, pubsub.ErrEmptyProjectID)
	}

	if _, err := pubsub.WrapClient(nil); !errors.Is(err, pubsub.ErrNilClient) {
		t.Errorf("WrapClient(nil) error = %v, want %v", err, pubsub.ErrNilClient)
	}

	var nilClient *pubsub.Client
	if nilClient.Unwrap() != nil {
		t.Errorf("nilClient.Unwrap() = %v, want nil", nilClient.Unwrap())
	}

	if err := nilClient.Close(); err != nil {
		t.Errorf("nilClient.Close() = %v, want nil", err)
	}

	if _, err := pubsub.NewPublisher[sampleEvent](nil, "my-topic"); !errors.Is(err, pubsub.ErrNilClient) {
		t.Errorf("NewPublisher(nil, topic) error = %v, want %v", err, pubsub.ErrNilClient)
	}

	_, client := newTestClient(t, "")
	if _, err := pubsub.NewPublisher[sampleEvent](client, ""); !errors.Is(err, pubsub.ErrEmptyTopicID) {
		t.Errorf("NewPublisher(client, empty) error = %v, want %v", err, pubsub.ErrEmptyTopicID)
	}

	wrapped, err := pubsub.WrapClient(client.Unwrap())
	if err != nil {
		t.Fatalf("WrapClient(valid) error = %v", err)
	}

	if wrapped.Unwrap() != client.Unwrap() {
		t.Errorf("WrapClient().Unwrap() mismatch")
	}
}

func TestPublisher_Publish(t *testing.T) {
	t.Parallel()

	const topicID = "events-topic"

	srv, client := newTestClient(t, topicID)

	pub, err := pubsub.NewPublisher[sampleEvent](client, topicID)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	defer pub.Stop()

	if got := pub.Topic(); got != topicID {
		t.Errorf("Topic() = %q, want %q", got, topicID)
	}

	attrs := map[string]string{"env": "test", "source": "unit"}
	want := sampleEvent{ID: 123, Name: "hello"}

	msgID, err := pub.Publish(context.Background(), want,
		nil,
		pubsub.WithAttributes(nil),
		pubsub.WithAttributes(attrs),
		pubsub.WithAttributes(map[string]string{"source": "override", "extra": "1"}),
	)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}

	if msgID == "" {
		t.Fatalf("expected non-empty message ID")
	}

	// Mutating caller map after Publish must not affect already published message.
	attrs["env"] = "mutated"

	assertPublishedEvent(t, srv, want, map[string]string{
		"env":    "test",
		"source": "override",
		"extra":  "1",
	})
}

func assertPublishedEvent(t *testing.T, srv *pstest.Server, want sampleEvent, wantAttrs map[string]string) {
	t.Helper()

	msgs := srv.Messages()
	if len(msgs) != 1 {
		t.Fatalf("server received %d messages, want 1", len(msgs))
	}

	var got sampleEvent
	if err := json.Unmarshal(msgs[0].Data, &got); err != nil {
		t.Fatalf("unmarshal published data: %v", err)
	}

	if got != want {
		t.Errorf("published payload = %+v, want %+v", got, want)
	}

	for k, v := range wantAttrs {
		if msgs[0].Attributes[k] != v {
			t.Errorf("attribute %q = %q, want %q", k, msgs[0].Attributes[k], v)
		}
	}
}

func TestPublisher_OrderingKey(t *testing.T) {
	t.Parallel()

	t.Run("fails when message ordering is not enabled", func(t *testing.T) {
		t.Parallel()

		const topicID = "unordered-topic"

		_, client := newTestClient(t, topicID)

		pub, err := pubsub.NewPublisher[sampleEvent](client, topicID)
		if err != nil {
			t.Fatalf("NewPublisher: %v", err)
		}
		defer pub.Stop()

		_, err = pub.Publish(context.Background(), sampleEvent{ID: 1, Name: "ordered"}, pubsub.WithOrderingKey("key-1"))
		if err == nil {
			t.Fatalf("expected error when publishing with ordering key without WithMessageOrdering")
		}
	})

	t.Run("succeeds when WithMessageOrdering is set", func(t *testing.T) {
		t.Parallel()

		const topicID = "ordered-topic"

		srv, client := newTestClient(t, topicID)

		pub, err := pubsub.NewPublisher[sampleEvent](client, topicID,
			pubsub.WithMessageOrdering(),
			pubsub.WithPublishSettings(gpubsub.DefaultPublishSettings),
		)
		if err != nil {
			t.Fatalf("NewPublisher: %v", err)
		}
		defer pub.Stop()

		msgID, err := pub.Publish(context.Background(), sampleEvent{ID: 2, Name: "ordered"}, pubsub.WithOrderingKey("key-1"))
		if err != nil {
			t.Fatalf("Publish with ordering key: %v", err)
		}

		if msgID == "" {
			t.Fatalf("expected non-empty message ID")
		}

		pub.ResumePublish("key-1")

		msgs := srv.Messages()
		if len(msgs) != 1 || msgs[0].OrderingKey != "key-1" {
			t.Errorf("expected ordering key 'key-1', got messages: %+v", msgs)
		}
	})
}

func TestPublisher_MarshalError(t *testing.T) {
	t.Parallel()

	_, client := newTestClient(t, "marshal-err-topic")

	pub, err := pubsub.NewPublisher[func()](client, "marshal-err-topic")
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	defer pub.Stop()

	if _, err := pub.Publish(context.Background(), func() {}); err == nil {
		t.Errorf("expected marshal error, got nil")
	}
}

type validatedValueEvent struct {
	ID int64 `json:"id"`
}

func (e validatedValueEvent) Validate() error {
	if e.ID <= 0 {
		return errors.New("id must be positive")
	}

	return nil
}

type validatedPointerEvent struct {
	Name string `json:"name"`
}

func (e *validatedPointerEvent) Validate() error {
	if e == nil || e.Name == "" {
		return errors.New("name is required")
	}

	return nil
}

func TestPublisher_Validator(t *testing.T) {
	t.Parallel()

	t.Run("value receiver rejects invalid message before publishing", func(t *testing.T) {
		t.Parallel()

		const topicID = "val-value-topic"

		srv, client := newTestClient(t, topicID)

		pub, err := pubsub.NewPublisher[validatedValueEvent](client, topicID)
		if err != nil {
			t.Fatalf("NewPublisher: %v", err)
		}
		defer pub.Stop()

		if _, err := pub.Publish(context.Background(), validatedValueEvent{ID: 0}); err == nil {
			t.Fatalf("expected validation error, got nil")
		}

		if len(srv.Messages()) != 0 {
			t.Errorf("expected 0 published messages on validation error, got %d", len(srv.Messages()))
		}

		if _, err := pub.Publish(context.Background(), validatedValueEvent{ID: 1}); err != nil {
			t.Fatalf("Publish valid message: %v", err)
		}
	})

	t.Run("pointer receiver validates both value and pointer type parameters", func(t *testing.T) {
		t.Parallel()

		const topicID = "val-ptr-topic"

		srv, client := newTestClient(t, topicID)

		pubVal, err := pubsub.NewPublisher[validatedPointerEvent](client, topicID)
		if err != nil {
			t.Fatalf("NewPublisher: %v", err)
		}
		defer pubVal.Stop()

		if _, err := pubVal.Publish(context.Background(), validatedPointerEvent{Name: ""}); err == nil {
			t.Fatalf("expected validation error for empty Name, got nil")
		}

		if len(srv.Messages()) != 0 {
			t.Errorf("expected 0 published messages, got %d", len(srv.Messages()))
		}

		pubPtr, err := pubsub.NewPublisher[*validatedPointerEvent](client, topicID)
		if err != nil {
			t.Fatalf("NewPublisher: %v", err)
		}
		defer pubPtr.Stop()

		if _, err := pubPtr.Publish(context.Background(), &validatedPointerEvent{Name: "ok"}); err != nil {
			t.Fatalf("Publish valid pointer message: %v", err)
		}
	})
}
