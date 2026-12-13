package pubsub

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	gpubsub "cloud.google.com/go/pubsub/v2"
)

// PublisherOption configures a Publisher created by NewPublisher.
type PublisherOption func(*gpubsub.Publisher)

// WithMessageOrdering enables ordered delivery for messages published with
// WithOrderingKey.
func WithMessageOrdering() PublisherOption {
	return func(p *gpubsub.Publisher) {
		p.EnableMessageOrdering = true
	}
}

// WithPublishSettings overrides the underlying Pub/Sub PublishSettings.
func WithPublishSettings(settings gpubsub.PublishSettings) PublisherOption {
	return func(p *gpubsub.Publisher) {
		p.PublishSettings = settings
	}
}

type publishOptions struct {
	attrs       map[string]string
	orderingKey string
}

// PublishOption configures a single Publish call.
type PublishOption func(*publishOptions)

// WithAttributes attaches key-value attributes to the published Pub/Sub message.
// Calling WithAttributes multiple times merges keys; later calls override earlier ones.
func WithAttributes(attrs map[string]string) PublishOption {
	return func(o *publishOptions) {
		if len(attrs) == 0 {
			return
		}

		if o.attrs == nil {
			o.attrs = make(map[string]string, len(attrs))
		}

		maps.Copy(o.attrs, attrs)
	}
}

// WithOrderingKey sets the ordering key on the published Pub/Sub message.
// The Publisher must be created with WithMessageOrdering to use ordering keys.
func WithOrderingKey(key string) PublishOption {
	return func(o *publishOptions) {
		o.orderingKey = key
	}
}

// Publisher publishes JSON-encoded messages of type T to a single Pub/Sub topic.
type Publisher[T any] struct {
	publisher *gpubsub.Publisher
	topicID   string
}

// NewPublisher creates a typed Publisher bound to topicID using a shared Client.
// Call Stop when the Publisher is no longer needed to flush pending batches.
func NewPublisher[T any](client *Client, topicID string, opts ...PublisherOption) (*Publisher[T], error) {
	if client == nil || client.c == nil {
		return nil, ErrNilClient
	}

	if topicID == "" {
		return nil, ErrEmptyTopicID
	}

	pub := client.c.Publisher(topicID)

	for _, opt := range opts {
		if opt != nil {
			opt(pub)
		}
	}

	return &Publisher[T]{
		publisher: pub,
		topicID:   topicID,
	}, nil
}

// Publish validates msg (if it implements Validator), JSON-marshals it,
// publishes it to the topic, blocks until the server acknowledges it (or ctx
// is canceled), and returns the server-assigned message ID.
func (p *Publisher[T]) Publish(ctx context.Context, msg T, opts ...PublishOption) (string, error) {
	if err := validatePayload(&msg); err != nil {
		return "", fmt.Errorf("validate message for topic %s: %w", p.topicID, err)
	}

	popts := publishOptions{
		attrs:       nil,
		orderingKey: "",
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&popts)
		}
	}

	data, err := json.Marshal(msg)
	if err != nil {
		return "", fmt.Errorf("marshal message for topic %s: %w", p.topicID, err)
	}

	//nolint:exhaustruct_v5
	result := p.publisher.Publish(ctx, &gpubsub.Message{
		Data:        data,
		Attributes:  popts.attrs,
		OrderingKey: popts.orderingKey,
	})

	id, err := result.Get(ctx)
	if err != nil {
		return "", fmt.Errorf("publish message to topic %s: %w", p.topicID, err)
	}

	return id, nil
}

// ResumePublish resumes publishing for an ordering key after a publish failure.
func (p *Publisher[T]) ResumePublish(orderingKey string) {
	p.publisher.ResumePublish(orderingKey)
}

// Topic returns the topic ID this Publisher publishes to.
func (p *Publisher[T]) Topic() string {
	return p.topicID
}

// Stop flushes all pending messages and stops background publishing goroutines.
// It does not close the shared Client.
func (p *Publisher[T]) Stop() {
	p.publisher.Stop()
}
