package log_test

import (
	"os"

	"github.com/taomics/go-pkg/log"
)

func Example() {
	// Enable structured JSON logging and redirect output to stdout for this example.
	log.EnableStructuredLogging(true)
	log.SetOutput(os.Stdout)

	defer func() {
		log.EnableStructuredLogging(false)
		log.SetOutput(os.Stderr)
	}()

	log.Log(&log.Entry{
		Severity: log.Severity_INFO,
		Message:  "order processed",
		Labels: map[string]string{
			"order_id": "12345",
		},
	})

	// Output:
	// {"severity":"INFO","message":"order processed","labels":{"order_id":"12345"}}
}

func Example_errorReporting() {
	// Redirect error output to stdout for this example.
	log.SetErrorOutput(os.Stdout)
	defer log.SetErrorOutput(os.Stderr)

	// In Google Cloud environments (Cloud Run, GKE), setting StackTrace enables
	// Cloud Error Reporting to automatically capture and group the error event.
	log.Log(&log.Entry{
		Severity:   log.Severity_ERROR,
		Message:    "database query failed",
		StackTrace: "goroutine 1 [running]:\nmain.queryUser()\n\t/app/main.go:42",
	})

	// Output:
	// {"severity":"ERROR","message":"database query failed","stack_trace":"goroutine 1 [running]:\nmain.queryUser()\n\t/app/main.go:42"}
}
