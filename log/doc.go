/*
Package log provides a flexible logger supporting both plain-text logging
and structured JSON logging compatible with Google Cloud Logging and Cloud Error Reporting.

# Overview

The package offers two primary modes of operation:
 1. Plain-text logging: standard library-like logging functions (Println, Printf, Errorln, Errorf)
    prefixed with severity labels ("INFO: ", "ERROR: ").
 2. Structured JSON logging: emits single-line JSON objects conforming to Google Cloud
    Logging conventions (severity, message, stack_trace, labels).

# Plain-Text Logging

By default, Println and Printf output to the info logger (defaulting to os.Stderr),
while Errorln, Errorf, Fatalln, and Fatalf output to the error logger (defaulting to os.Stderr).
Output destinations, prefixes, and standard log flags can be configured package-wide:

	log.SetOutput(os.Stdout)
	log.SetErrorOutput(os.Stderr)
	log.SetPrefix("APP: ")
	log.SetFlag(stdlog.LstdFlags | stdlog.Lshortfile) // stdlog is the standard library "log" package (import stdlog "log")

	log.Println("application initialized")
	log.Errorf("connection failed: %v", err)

# Structured Logging

Structured logging can be toggled globally for Print, Error, and Fatal helper functions:

	log.EnableStructuredLogging(true)
	log.Printf("processed order %s", orderID)
	// Emits: {"severity":"INFO","message":"processed order 12345"}

For rich structured logs with custom severities, labels, and stack traces, use Entry with Log:

	log.Log(&log.Entry{
		Severity: log.Severity_WARNING,
		Message:  "cache miss, falling back to database",
		Labels: map[string]string{
			"component": "user-cache",
			"user_id":   "42",
		},
	})

Entries with severity lower than Severity_ERROR are sent to the info logger output;
entries with Severity_ERROR or higher are sent to the error logger output.

# Cloud Error Reporting Integration

When running in Google Cloud environments (such as Cloud Run or GKE), Google Cloud Error
Reporting monitors Cloud Logging for structured error events.

For convenience, ErrorWithStack and ErrorWithStackf automatically capture the current call stack,
trim internal logger frames so that the calling function becomes the topmost grouping frame,
and emit a structured ERROR log:

	if unexpectedCondition {
		log.ErrorWithStackf("unexpected state for order %s: %v", orderID, state)
		return ErrInvalidState
	}

Alternatively, you can manually assign a stack trace to the Entry.StackTrace field when using Log:

	log.Log(&log.Entry{
		Severity:   log.Severity_ERROR,
		Message:    fmt.Sprintf("request failed: %v", err),
		StackTrace: string(debug.Stack()),
		Labels: map[string]string{
			"endpoint": "/api/v1/checkout",
		},
	})

Cloud Error Reporting evaluates the "stack_trace" field with highest precedence in JSON payloads.
When stack_trace is present, Cloud Error Reporting derives the service and revision/container name
automatically from the underlying cloud resource metadata, eliminating the need to manually configure
a serviceContext.

# Privacy and Masking

The package provides utility functions for masking sensitive user information before logging:

	email := log.MaskEmail("user.name@example.com") // "u***e@example.com"
	ip := log.MaskIPAddress("192.0.2.123")          // "192.0.2.0"
*/
package log
