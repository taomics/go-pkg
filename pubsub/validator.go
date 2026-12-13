package pubsub

// Validator can optionally be implemented by message payload types.
//
// When a type T (or *T) implements Validator:
//   - Publisher[T].Publish calls Validate before marshaling and publishing the message.
//   - NewPushHandler[T] calls Validate after JSON unmarshaling and before invoking the handler.
type Validator interface {
	Validate() error
}

func validatePayload[T any](v *T) error {
	if val, ok := any(*v).(Validator); ok {
		return val.Validate() //nolint:wrapcheck
	}

	if val, ok := any(v).(Validator); ok {
		return val.Validate() //nolint:wrapcheck
	}

	return nil
}
