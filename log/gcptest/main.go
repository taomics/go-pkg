// Command gcptest emits sample logs for Cloud Run Jobs and verifies
// Cloud Logging JSON output produced by gcloud logging read.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"os"

	"github.com/taomics/go-pkg/log"
)

const (
	sampleCount = 42
	sampleCode  = 500
	testEnv     = "gcptest"
)

func main() {
	verify := flag.Bool("verify", false, "verify Cloud Logging JSON read from stdin or -input")
	verifyErrorReportingFlag := flag.Bool("verify-error-reporting", false, "verify Cloud Error Reporting groupStats JSON read from stdin or -error-reporting-input")
	inputPath := flag.String("input", "", "path to Cloud Logging JSON file (defaults to stdin when -verify is set)")
	errorReportingInputPath := flag.String("error-reporting-input", "", "path to Error Reporting groupStats JSON file (defaults to stdin when -verify-error-reporting is set)")
	expectedService := flag.String("service", "go-pkg-log-gcptest", "expected service name for Error Reporting verification")

	flag.Parse()

	if *verify {
		if err := runVerify(*inputPath, os.Stdin, os.Stdout); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "verify failed: %v\n", err)

			os.Exit(1)
		}

		return
	}

	if *verifyErrorReportingFlag {
		if err := runVerifyErrorReporting(*errorReportingInputPath, *expectedService, os.Stdin, os.Stdout); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "error reporting verify failed: %v\n", err)

			os.Exit(1)
		}

		return
	}

	emitLogs()
}

func runVerify(inputPath string, stdin io.Reader, stdout io.Writer) error {
	r := stdin

	if inputPath != "" {
		f, err := os.Open(inputPath) //nolint:gosec // User-supplied CLI path for local verification.
		if err != nil {
			return fmt.Errorf("open input file: %w", err)
		}

		defer func() {
			_ = f.Close()
		}()

		r = f
	}

	return verifyCloudLogging(r, stdout)
}

func runVerifyErrorReporting(inputPath, service string, stdin io.Reader, stdout io.Writer) error {
	r := stdin

	if inputPath != "" {
		f, err := os.Open(inputPath) //nolint:gosec // User-supplied CLI path for local verification.
		if err != nil {
			return fmt.Errorf("open error reporting input file: %w", err)
		}

		defer func() {
			_ = f.Close()
		}()

		r = f
	}

	return verifyErrorReporting(r, stdout, service)
}

func emitLogs() {
	emitSeverities()
	emitLabelComparison()
	emitStructuredHelpers()
	emitPlainHelpers()
	emitMaskedLog()
	emitErrorReporting()
}

func emitSeverities() {
	severities := []struct {
		tag      string
		severity log.Severity
	}{
		{tag: "default", severity: log.Severity_DEFAULT},
		{tag: "debug", severity: log.Severity_DEBUG},
		{tag: "info", severity: log.Severity_INFO},
		{tag: "notice", severity: log.Severity_NOTICE},
		{tag: "warning", severity: log.Severity_WARNING},
		{tag: "error", severity: log.Severity_ERROR},
		{tag: "critical", severity: log.Severity_CRITICAL},
		{tag: "alert", severity: log.Severity_ALERT},
		{tag: "emergency", severity: log.Severity_EMERGENCY},
	}

	for _, s := range severities {
		log.Log(&log.Entry{
			Severity: s.severity,
			Message:  "[case:severity-" + s.tag + "] severity check",
		})
	}
}

func emitLabelComparison() {
	// Current log.Entry.Labels uses json tag "labels".
	log.Log(&log.Entry{
		Severity: log.Severity_INFO,
		Message:  "[case:entry-labels] current Entry.Labels",
		Labels: map[string]string{
			"env":  testEnv,
			"kind": "entry-labels",
		},
	})

	// Comparison payload using Cloud Logging's special labels field.
	control := struct {
		Severity log.Severity      `json:"severity"`
		Message  string            `json:"message"`
		Labels   map[string]string `json:"logging.googleapis.com/labels"`
	}{
		Severity: log.Severity_INFO,
		Message:  "[case:gcp-special-labels] logging.googleapis.com/labels control",
		Labels: map[string]string{
			"env":  testEnv,
			"kind": "gcp-special-labels",
		},
	}

	if err := json.NewEncoder(os.Stderr).Encode(control); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "encode control log: %v\n", err)
	}
}

func emitStructuredHelpers() {
	log.EnableStructuredLogging(true)
	log.Println("[case:structured-println]", "hello")
	log.Printf("[case:structured-printf] count=%d", sampleCount)
	log.Errorln("[case:structured-errorln]", "oops")
	log.Errorf("[case:structured-errorf] code=%d", sampleCode)
}

func emitPlainHelpers() {
	log.EnableStructuredLogging(false)
	log.SetFlag(stdlog.Lshortfile)
	log.Println("[case:plain-println]")
	log.Errorln("[case:plain-errorln]")
	log.SetFlag(0)
}

func emitMaskedLog() {
	log.Log(&log.Entry{
		Severity: log.Severity_INFO,
		Message:  "[case:mask] masked values",
		Labels: map[string]string{
			"email": log.MaskEmail("taro.yamada@example.com"),
			"ip":    log.MaskIPAddress("192.0.2.123"),
		},
	})
}

func emitErrorReporting() {
	log.ErrorWithStack("[case:error-reporting] sample error with stack trace for error reporting")
}
