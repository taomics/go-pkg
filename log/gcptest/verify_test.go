package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyCloudLogging(t *testing.T) {
	t.Parallel()

	sampleJSON := `[
		{"logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-default] severity check"},
		{"severity":"DEBUG","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-debug] severity check"},
		{"severity":"INFO","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-info] severity check"},
		{"severity":"NOTICE","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-notice] severity check"},
		{"severity":"WARNING","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-warning] severity check"},
		{"severity":"ERROR","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-error] severity check"},
		{"severity":"CRITICAL","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-critical] severity check"},
		{"severity":"ALERT","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-alert] severity check"},
		{"severity":"EMERGENCY","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123"},"textPayload":"[case:severity-emergency] severity check"},
		{"severity":"INFO","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123","run.googleapis.com/execution_name":"exec-1"},"jsonPayload":{"message":"[case:entry-labels] current Entry.Labels","labels":{"env":"gcptest","kind":"entry-labels"}}},
		{"severity":"INFO","logName":"projects/p/logs/run.googleapis.com%2Fstderr","labels":{"instanceId":"abc123","run.googleapis.com/execution_name":"exec-1","env":"gcptest","kind":"gcp-special-labels"},"textPayload":"[case:gcp-special-labels] logging.googleapis.com/labels control"},
		{"severity":"INFO","logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"[case:structured-println] hello"},
		{"severity":"INFO","logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"[case:structured-printf] count=42"},
		{"severity":"ERROR","logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"[case:structured-errorln] oops"},
		{"severity":"ERROR","logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"[case:structured-errorf] code=500"},
		{"logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"INFO: main.go:133: [case:plain-println]"},
		{"logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"ERROR: main.go:134: [case:plain-errorln]"},
		{"severity":"INFO","logName":"projects/p/logs/run.googleapis.com%2Fstderr","jsonPayload":{"message":"[case:mask] masked values","labels":{"email":"ta*@example.com","ip":"192.0.2.0"}}},
		{"severity":"ERROR","logName":"projects/p/logs/run.googleapis.com%2Fstderr","jsonPayload":{"message":"[case:error-reporting] sample error with stack trace for error reporting","stack_trace":"goroutine 1 [running]:\nmain.emitErrorReporting()\n\t/app/gcptest/main.go:160\nmain.main()\n\t/app/gcptest/main.go:60"}}
	]`

	var out bytes.Buffer
	if err := verifyCloudLogging(strings.NewReader(sampleJSON), &out); err != nil {
		t.Fatalf("verifyCloudLogging failed: %v\noutput:\n%s", err, out.String())
	}

	got := out.String()
	if strings.Contains(got, "instanceId") {
		t.Errorf("expected instanceId to be filtered out from summary:\n%s", got)
	}

	if !strings.Contains(got, "=== LABELS COMPARISON ===") {
		t.Errorf("expected labels comparison section in output:\n%s", got)
	}

	if !strings.Contains(got, "ALL CORE CHECKS PASSED") {
		t.Errorf("expected pass summary in output:\n%s", got)
	}
}

func TestVerifyCloudLoggingDetectsSeverityMismatch(t *testing.T) {
	t.Parallel()

	sampleJSON := `[
		{"severity":"ERROR","logName":"projects/p/logs/run.googleapis.com%2Fstderr","textPayload":"[case:severity-debug] severity check"}
	]`

	var out bytes.Buffer

	err := verifyCloudLogging(strings.NewReader(sampleJSON), &out)
	if err == nil {
		t.Fatal("expected error for mismatched severity and missing cases, got nil")
	}

	if !strings.Contains(out.String(), `[case:severity-debug]: severity="ERROR", want "DEBUG"`) {
		t.Errorf("expected severity mismatch report, got:\n%s", out.String())
	}
}

func TestVerifyErrorReporting(t *testing.T) {
	t.Parallel()

	sampleJSON := `{
		"errorGroupStats": [
			{
				"group": {
					"name": "projects/p/groups/123456",
					"groupId": "123456"
				},
				"count": "1",
				"representative": {
					"message": "[case:error-reporting] sample error with stack trace for error reporting\ngoroutine 1 [running]:\nmain.emitErrorReporting()",
					"serviceContext": {
						"service": "go-pkg-log-gcptest",
						"version": ""
					}
				}
			}
		]
	}`

	var out bytes.Buffer
	if err := verifyErrorReporting(strings.NewReader(sampleJSON), &out, "go-pkg-log-gcptest"); err != nil {
		t.Fatalf("verifyErrorReporting failed: %v\noutput:\n%s", err, out.String())
	}

	got := out.String()
	if !strings.Contains(got, "ERROR REPORTING CHECK PASSED") {
		t.Errorf("expected pass message in output:\n%s", got)
	}

	if !strings.Contains(got, "123456") {
		t.Errorf("expected groupID 123456 in output:\n%s", got)
	}
}

func TestVerifyErrorReportingNotFound(t *testing.T) {
	t.Parallel()

	sampleJSON := `{
		"errorGroupStats": [
			{
				"group": {
					"name": "projects/p/groups/999",
					"groupId": "999"
				},
				"count": "1",
				"representative": {
					"message": "unrelated error",
					"serviceContext": {
						"service": "other-service"
					}
				}
			}
		]
	}`

	var out bytes.Buffer

	err := verifyErrorReporting(strings.NewReader(sampleJSON), &out, "go-pkg-log-gcptest")
	if err == nil {
		t.Fatal("expected error when no matching group found, got nil")
	}

	if !strings.Contains(err.Error(), "no Error Reporting group found") {
		t.Errorf("expected 'no Error Reporting group found' error, got: %v", err)
	}
}
