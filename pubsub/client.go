package pubsub

import (
	"context"
	"errors"
	"fmt"

	gpubsub "cloud.google.com/go/pubsub/v2"
	"google.golang.org/api/option"
)

// DetectProjectID is a sentinel value that instructs NewClient to detect the
// Google Cloud project ID from the environment / default credentials.
const DetectProjectID = gpubsub.DetectProjectID

var (
	// ErrNilClient is returned when a nil Client or underlying *pubsub.Client is provided.
	ErrNilClient = errors.New("pubsub client is nil")
	// ErrEmptyProjectID is returned when an empty project ID is provided to NewClient.
	ErrEmptyProjectID = errors.New("project ID is empty")
	// ErrEmptyTopicID is returned when an empty topic ID is provided to NewPublisher.
	ErrEmptyTopicID = errors.New("topic ID is empty")
)

// Client wraps a shared Google Cloud Pub/Sub client so multiple topic
// Publishers can reuse a single gRPC connection pool.
type Client struct {
	c *gpubsub.Client
}

// NewClient creates a new Client for the specified Google Cloud project.
// An empty projectID returns ErrEmptyProjectID to prevent accidental fallback
// when an environment variable is unset; pass DetectProjectID explicitly to
// detect the project ID from credentials/environment.
func NewClient(ctx context.Context, projectID string, opts ...option.ClientOption) (*Client, error) {
	if projectID == "" {
		return nil, ErrEmptyProjectID
	}

	c, err := gpubsub.NewClient(ctx, projectID, opts...)
	if err != nil {
		return nil, fmt.Errorf("create pubsub client: %w", err)
	}

	return &Client{c: c}, nil
}

// WrapClient wraps an existing *cloud.google.com/go/pubsub/v2.Client.
func WrapClient(c *gpubsub.Client) (*Client, error) {
	if c == nil {
		return nil, ErrNilClient
	}

	return &Client{c: c}, nil
}

// Unwrap returns the underlying *cloud.google.com/go/pubsub/v2.Client.
func (c *Client) Unwrap() *gpubsub.Client {
	if c == nil {
		return nil
	}

	return c.c
}

// Close closes the underlying Pub/Sub client and releases its resources.
// All Publishers created from this Client should be stopped before calling Close.
func (c *Client) Close() error {
	if c == nil || c.c == nil {
		return nil
	}

	if err := c.c.Close(); err != nil {
		return fmt.Errorf("close pubsub client: %w", err)
	}

	return nil
}
