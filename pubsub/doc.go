// Package pubsub provides a small, type-safe JSON wrapper over Google Cloud
// Pub/Sub (cloud.google.com/go/pubsub/v2) for publishing messages and handling
// HTTP push subscriptions.
//
// # Publishing
//
// Create a single long-lived Client per application and derive typed
// Publishers for each topic so gRPC connections are shared:
//
//	client, err := pubsub.NewClient(ctx, projectID)
//	if err != nil {
//		return err
//	}
//	defer client.Close()
//
//	pub, err := pubsub.NewPublisher[MyEvent](client, "my-topic")
//	if err != nil {
//		return err
//	}
//	defer pub.Stop()
//
//	msgID, err := pub.Publish(ctx, MyEvent{ID: 1})
//
// # Push Subscriptions
//
// Use NewPushHandler to decode the Pub/Sub push envelope and JSON payload into
// a typed value:
//
//	mux.Handle("/pubsub/my-topic", pubsub.NewPushHandler(
//		func(ctx context.Context, event MyEvent, meta *pubsub.PushMessage) error {
//			if err := process(ctx, event); err != nil {
//				if isTransient(err) {
//					return pubsub.RetryableError(err)
//				}
//				return err
//			}
//			return nil
//		},
//	))
//
// Returning an error wrapped with RetryableError or RetryableErrorf responds
// with HTTP 500 (NACK), causing Pub/Sub to retry delivery. Returning nil or
// any other error responds with HTTP 200 (ACK).
//
// # Security
//
// NewPushHandler and NewRawPushHandler do not verify OIDC JWT tokens on
// incoming requests. Protect push endpoints with Cloud Run IAM authentication
// or an HTTP authentication middleware before routing to these handlers.
package pubsub
