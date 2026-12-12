package log_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	stdlog "log"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/taomics/go-pkg/log"
)

func resetDefaultLoggers(t *testing.T) {
	t.Helper()

	log.EnableStructuredLogging(false)
	log.SetOutput(os.Stderr)
	log.SetErrorOutput(os.Stderr)
	log.SetFlag(0)

	t.Cleanup(func() {
		log.EnableStructuredLogging(false)
		log.SetOutput(os.Stderr)
		log.SetErrorOutput(os.Stderr)
		log.SetFlag(0)
	})
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

func TestSeverityStringAndMarshalJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		severity log.Severity
		want     string
	}{
		{severity: log.Severity_DEFAULT, want: "DEFAULT"},
		{severity: log.Severity_DEBUG, want: "DEBUG"},
		{severity: log.Severity_INFO, want: "INFO"},
		{severity: log.Severity_NOTICE, want: "NOTICE"},
		{severity: log.Severity_WARNING, want: "WARNING"},
		{severity: log.Severity_ERROR, want: "ERROR"},
		{severity: log.Severity_CRITICAL, want: "CRITICAL"},
		{severity: log.Severity_ALERT, want: "ALERT"},
		{severity: log.Severity_EMERGENCY, want: "EMERGENCY"},
		{severity: log.Severity(999), want: "DEFAULT"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()

			if got := tt.severity.String(); got != tt.want {
				t.Errorf("Severity(%d).String() = %q, want %q", tt.severity, got, tt.want)
			}

			gotJSON, err := json.Marshal(tt.severity)
			if err != nil {
				t.Fatalf("json.Marshal(Severity(%d)) error: %v", tt.severity, err)
			}

			wantJSON := `"` + tt.want + `"`
			if string(gotJSON) != wantJSON {
				t.Errorf("json.Marshal(Severity(%d)) = %s, want %s", tt.severity, gotJSON, wantJSON)
			}
		})
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestLogPreservesSeverityAndDoesNotMutateEntry(t *testing.T) {
	tests := []struct {
		name         string
		severity     log.Severity
		wantSeverity string
		wantErrOut   bool
	}{
		{
			name:         "DEFAULT is preserved",
			severity:     log.Severity_DEFAULT,
			wantSeverity: "DEFAULT",
			wantErrOut:   false,
		},
		{
			name:         "DEBUG is preserved",
			severity:     log.Severity_DEBUG,
			wantSeverity: "DEBUG",
			wantErrOut:   false,
		},
		{
			name:         "INFO is preserved",
			severity:     log.Severity_INFO,
			wantSeverity: "INFO",
			wantErrOut:   false,
		},
		{
			name:         "WARNING is preserved",
			severity:     log.Severity_WARNING,
			wantSeverity: "WARNING",
			wantErrOut:   false,
		},
		{
			name:         "ERROR goes to error output",
			severity:     log.Severity_ERROR,
			wantSeverity: "ERROR",
			wantErrOut:   true,
		},
		{
			name:         "CRITICAL goes to error output",
			severity:     log.Severity_CRITICAL,
			wantSeverity: "CRITICAL",
			wantErrOut:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetDefaultLoggers(t)

			var infoBuf, errBuf bytes.Buffer
			log.SetOutput(&infoBuf)
			log.SetErrorOutput(&errBuf)

			e := &log.Entry{
				Severity: tt.severity,
				Message:  "test message",
			}
			log.Log(e)

			if e.Severity != tt.severity {
				t.Errorf("Log mutated caller Entry.Severity: got %v, want %v", e.Severity, tt.severity)
			}

			out := infoBuf.String()
			other := errBuf.String()

			if tt.wantErrOut {
				out = errBuf.String()
				other = infoBuf.String()
			}

			if other != "" {
				t.Errorf("unexpected output on other stream: %q", other)
			}

			var decoded struct {
				Severity string `json:"severity"`
				Message  string `json:"message"`
			}
			if err := json.Unmarshal([]byte(out), &decoded); err != nil {
				t.Fatalf("output is not valid JSON (%q): %v", out, err)
			}

			if decoded.Severity != tt.wantSeverity {
				t.Errorf("decoded severity = %q, want %q (raw: %s)", decoded.Severity, tt.wantSeverity, strings.TrimSpace(out))
			}
		})
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestStructuredPrintAndErrorSeverity(t *testing.T) {
	tests := []struct {
		name         string
		call         func()
		wantErrOut   bool
		wantSeverity string
		wantMessage  string
	}{
		{
			name:         "Println",
			call:         func() { log.Println("hello", "world") },
			wantErrOut:   false,
			wantSeverity: "INFO",
			wantMessage:  "hello world",
		},
		{
			name:         "Printf",
			call:         func() { log.Printf("count=%d", 42) },
			wantErrOut:   false,
			wantSeverity: "INFO",
			wantMessage:  "count=42",
		},
		{
			name:         "Errorln",
			call:         func() { log.Errorln("bad", "input") },
			wantErrOut:   true,
			wantSeverity: "ERROR",
			wantMessage:  "bad input",
		},
		{
			name:         "Errorf",
			call:         func() { log.Errorf("code=%d", 500) },
			wantErrOut:   true,
			wantSeverity: "ERROR",
			wantMessage:  "code=500",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetDefaultLoggers(t)

			var infoBuf, errBuf bytes.Buffer
			log.SetOutput(&infoBuf)
			log.SetErrorOutput(&errBuf)
			log.EnableStructuredLogging(true)

			tt.call()

			out := infoBuf.String()
			if tt.wantErrOut {
				out = errBuf.String()
			}

			var decoded struct {
				Severity string `json:"severity"`
				Message  string `json:"message"`
			}
			if err := json.Unmarshal([]byte(out), &decoded); err != nil {
				t.Fatalf("output is not valid JSON (%q): %v", out, err)
			}

			if decoded.Severity != tt.wantSeverity || decoded.Message != tt.wantMessage {
				t.Errorf("got (%q, %q), want (%q, %q)", decoded.Severity, decoded.Message, tt.wantSeverity, tt.wantMessage)
			}
		})
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestConcurrentEnableStructuredLogging(t *testing.T) {
	resetDefaultLoggers(t)

	log.SetOutput(io.Discard)
	log.SetErrorOutput(io.Discard)

	const workers = 4

	const iterations = 100

	var wg sync.WaitGroup
	wg.Add(workers + 1)

	go func() {
		defer wg.Done()

		for i := range iterations {
			log.EnableStructuredLogging(i%2 == 0)
		}
	}()

	for range workers {
		go func() {
			defer wg.Done()

			for i := range iterations {
				log.Println("info", i)
				log.Errorf("err %d", i)
			}
		}()
	}

	wg.Wait()
}

//nolint:paralleltest // Modifies package-level logger state.
func TestConcurrentLogAndSetOutput(t *testing.T) {
	resetDefaultLoggers(t)

	log.SetOutput(io.Discard)
	log.SetErrorOutput(io.Discard)

	const workers = 4

	const iterations = 100

	var wg sync.WaitGroup
	wg.Add(workers + 1)

	go func() {
		defer wg.Done()

		for range iterations {
			log.SetOutput(io.Discard)
			log.SetErrorOutput(io.Discard)
		}
	}()

	for range workers {
		go func() {
			defer wg.Done()

			for range iterations {
				log.Log(&log.Entry{Severity: log.Severity_INFO, Message: "info"})
				log.Log(&log.Entry{Severity: log.Severity_ERROR, Message: "error"})
			}
		}()
	}

	wg.Wait()
}

//nolint:paralleltest // Modifies package-level logger state.
func TestConcurrentJSONEncodeToBuffer(t *testing.T) {
	resetDefaultLoggers(t)

	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.EnableStructuredLogging(true)

	const workers = 8

	const iterations = 50

	var wg sync.WaitGroup
	wg.Add(workers)

	for w := range workers {
		go func(workerID int) {
			defer wg.Done()

			for i := range iterations {
				log.Printf("worker=%d iter=%d", workerID, i)
			}
		}(w)
	}

	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != workers*iterations {
		t.Errorf("got %d lines, want %d", len(lines), workers*iterations)
	}

	for idx, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Errorf("line %d is invalid JSON: %q", idx, line)

			break
		}
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestConcurrentLogAndPrintlnMixed(t *testing.T) {
	resetDefaultLoggers(t)

	var buf bytes.Buffer
	log.SetOutput(&buf)

	const workers = 4

	const iterations = 50

	var wg sync.WaitGroup
	wg.Add(workers * 2)

	for range workers {
		go func() {
			defer wg.Done()

			for i := range iterations {
				log.Println("plain", i)
			}
		}()

		go func() {
			defer wg.Done()

			for range iterations {
				log.Log(&log.Entry{Severity: log.Severity_INFO, Message: "json"})
			}
		}()
	}

	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != workers*iterations*2 {
		t.Errorf("got %d lines, want %d", len(lines), workers*iterations*2)
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestJSONEncodeErrorFallbackProducesValidJSON(t *testing.T) {
	resetDefaultLoggers(t)

	var errBuf bytes.Buffer

	log.SetOutput(failingWriter{err: errors.New("write \"failed\"\nnext line")})
	log.SetErrorOutput(&errBuf)
	log.EnableStructuredLogging(true)

	log.Log(&log.Entry{
		Severity: log.Severity_INFO,
		Message:  `hello "world"`,
	})

	got := strings.TrimSpace(errBuf.String())
	if got == "" {
		t.Fatal("expected fallback error output, got empty string")
	}

	if !json.Valid([]byte(got)) {
		t.Errorf("fallback error output is not valid JSON: %q", got)
	}
}

//nolint:paralleltest // Modifies package-level logger state and os.Stderr.
func TestJSONEncodeErrorFallbackWhenErrlogFailsProducesValidJSON(t *testing.T) {
	resetDefaultLoggers(t)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	origStderr := os.Stderr
	origStdlogOut := stdlog.Writer()

	os.Stderr = w
	stdlog.SetOutput(w)

	t.Cleanup(func() {
		os.Stderr = origStderr

		stdlog.SetOutput(origStdlogOut)

		_ = r.Close()
		_ = w.Close()
	})

	log.SetErrorOutput(failingWriter{err: errors.New("stderr write failed")})

	log.Log(&log.Entry{
		Severity: log.Severity_ERROR,
		Message:  `hello "errlog"`,
	})

	if err := w.Close(); err != nil {
		t.Fatalf("close write pipe: %v", err)
	}

	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read pipe: %v", err)
	}

	got := strings.TrimSpace(string(raw))
	if got == "" {
		t.Fatal("expected fallback output on stderr, got empty string")
	}

	if !json.Valid([]byte(got)) {
		t.Errorf("stderr fallback output is not valid JSON: %q", got)
	}

	var decoded struct {
		Severity string `json:"severity"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal([]byte(got), &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed (%q): %v", got, err)
	}

	if decoded.Severity != log.Severity_ERROR.String() {
		t.Errorf("decoded severity = %q, want %q", decoded.Severity, log.Severity_ERROR.String())
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestSetFlagShortfileReportsCaller(t *testing.T) {
	tests := []struct {
		name      string
		useErrBuf bool
		call      func()
	}{
		{
			name:      "Println",
			useErrBuf: false,
			call:      func() { log.Println("hello") },
		},
		{
			name:      "Printf",
			useErrBuf: false,
			call:      func() { log.Printf("hello %s", "world") },
		},
		{
			name:      "Errorln",
			useErrBuf: true,
			call:      func() { log.Errorln("oops") },
		},
		{
			name:      "Errorf",
			useErrBuf: true,
			call:      func() { log.Errorf("oops %d", 1) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetDefaultLoggers(t)

			var infoBuf, errBuf bytes.Buffer
			log.SetOutput(&infoBuf)
			log.SetErrorOutput(&errBuf)
			log.SetFlag(stdlog.Lshortfile)

			tt.call()

			got := infoBuf.String()
			if tt.useErrBuf {
				got = errBuf.String()
			}

			if !strings.Contains(got, "log_test.go:") {
				t.Errorf("expected caller file log_test.go in output, got %q", got)
			}
		})
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestEnableStructuredLoggingToggleRestoresPlainFormat(t *testing.T) {
	resetDefaultLoggers(t)

	var infoBuf, errBuf bytes.Buffer
	log.SetOutput(&infoBuf)
	log.SetErrorOutput(&errBuf)
	log.SetFlag(stdlog.Lshortfile)

	log.EnableStructuredLogging(true)
	log.EnableStructuredLogging(false)

	log.Println("plain info")
	log.Errorln("plain error")

	if !strings.HasPrefix(infoBuf.String(), "INFO: ") {
		t.Errorf("info output lost prefix after toggling structured logging: got %q", infoBuf.String())
	}

	if !strings.HasPrefix(errBuf.String(), "ERROR: ") {
		t.Errorf("error output lost prefix after toggling structured logging: got %q", errBuf.String())
	}

	if !strings.Contains(infoBuf.String(), "log_test.go:") {
		t.Errorf("info output lost Lshortfile flag after toggling structured logging: got %q", infoBuf.String())
	}

	if !strings.Contains(errBuf.String(), "log_test.go:") {
		t.Errorf("error output lost Lshortfile flag after toggling structured logging: got %q", errBuf.String())
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestLogStackTrace(t *testing.T) {
	tests := []struct {
		name          string
		entry         log.Entry
		wantKey       bool
		wantStack     string
		wantJSONCheck string
	}{
		{
			name: "with stack trace",
			entry: log.Entry{
				Severity:   log.Severity_ERROR,
				Message:    "an error occurred",
				StackTrace: "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:10",
			},
			wantKey:   true,
			wantStack: "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:10",
		},
		{
			name: "empty stack trace is omitted",
			entry: log.Entry{
				Severity: log.Severity_ERROR,
				Message:  "an error occurred",
			},
			wantKey: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetDefaultLoggers(t)

			var errBuf bytes.Buffer
			log.SetErrorOutput(&errBuf)

			log.Log(&tt.entry)

			out := strings.TrimSpace(errBuf.String())

			var decoded map[string]any
			if err := json.Unmarshal([]byte(out), &decoded); err != nil {
				t.Fatalf("output is not valid JSON (%q): %v", out, err)
			}

			val, exists := decoded["stack_trace"]
			if exists != tt.wantKey {
				t.Errorf("stack_trace key existence = %v, want %v (raw: %s)", exists, tt.wantKey, out)
			}

			if tt.wantKey {
				stackStr, ok := val.(string)
				if !ok || stackStr != tt.wantStack {
					t.Errorf("decoded stack_trace = %q, want %q", val, tt.wantStack)
				}
			}
		})
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestErrorWithStack(t *testing.T) {
	resetDefaultLoggers(t)

	var errBuf bytes.Buffer
	log.SetErrorOutput(&errBuf)

	log.ErrorWithStack("unexpected error occurred", 42)

	out := strings.TrimSpace(errBuf.String())

	var decoded struct {
		Severity   string `json:"severity"`
		Message    string `json:"message"`
		StackTrace string `json:"stack_trace"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("output is not valid JSON (%q): %v", out, err)
	}

	if decoded.Severity != "ERROR" {
		t.Errorf("severity = %q, want %q", decoded.Severity, "ERROR")
	}

	if decoded.Message != "unexpected error occurred 42" {
		t.Errorf("message = %q, want %q", decoded.Message, "unexpected error occurred 42")
	}

	if !strings.HasPrefix(decoded.StackTrace, "goroutine ") {
		t.Errorf("stack_trace missing goroutine header: %q", decoded.StackTrace)
	}

	// Verify that internal logging helper frames were chopped and the caller is top
	if strings.Contains(decoded.StackTrace, "github.com/taomics/go-pkg/log.ErrorWithStack") {
		t.Errorf("stack_trace should not contain log.ErrorWithStack frame:\n%s", decoded.StackTrace)
	}

	lines := strings.Split(decoded.StackTrace, "\n")
	if len(lines) < 3 {
		t.Fatalf("stack_trace too short:\n%s", decoded.StackTrace)
	}

	// The first frame after "goroutine ... [running]:" should be this test function
	topFrame := lines[1]
	if !strings.Contains(topFrame, "TestErrorWithStack") {
		t.Errorf("top frame should be caller TestErrorWithStack, got %q\nfull stack:\n%s", topFrame, decoded.StackTrace)
	}
}

//nolint:paralleltest // Modifies package-level logger state.
func TestErrorWithStackf(t *testing.T) {
	resetDefaultLoggers(t)

	var errBuf bytes.Buffer
	log.SetErrorOutput(&errBuf)

	log.ErrorWithStackf("failed to process order %s: code=%d", "ord-123", 500)

	out := strings.TrimSpace(errBuf.String())

	var decoded struct {
		Severity   string `json:"severity"`
		Message    string `json:"message"`
		StackTrace string `json:"stack_trace"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("output is not valid JSON (%q): %v", out, err)
	}

	if decoded.Severity != "ERROR" {
		t.Errorf("severity = %q, want %q", decoded.Severity, "ERROR")
	}

	if decoded.Message != "failed to process order ord-123: code=500" {
		t.Errorf("message = %q, want %q", decoded.Message, "failed to process order ord-123: code=500")
	}

	if strings.Contains(decoded.StackTrace, "github.com/taomics/go-pkg/log.ErrorWithStackf") {
		t.Errorf("stack_trace should not contain log.ErrorWithStackf frame:\n%s", decoded.StackTrace)
	}

	lines := strings.Split(decoded.StackTrace, "\n")
	if len(lines) < 3 {
		t.Fatalf("stack_trace too short:\n%s", decoded.StackTrace)
	}

	topFrame := lines[1]
	if !strings.Contains(topFrame, "TestErrorWithStackf") {
		t.Errorf("top frame should be caller TestErrorWithStackf, got %q\nfull stack:\n%s", topFrame, decoded.StackTrace)
	}
}

func TestChopStack(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "empty",
			input: "",
			want:  "",
		},
		{
			name:  "no newline",
			input: "single line without newline",
			want:  "single line without newline",
		},
		{
			name:  "no marker returns original",
			input: "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:10\n",
			want:  "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:10\n",
		},
		{
			name: "chops helper frames up to marker",
			input: "goroutine 1 [running]:\n" +
				"runtime/debug.Stack()\n\t/usr/local/go/src/runtime/debug/stack.go:26 +0x5e\n" +
				"github.com/taomics/go-pkg/log.errorWithStack({0x...})\n\t/app/log/log.go:120 +0x44\n" +
				"github.com/taomics/go-pkg/log.ErrorWithStack({0x...})\n\t/app/log/log.go:130 +0x55\n" +
				"main.handleOrder(0x1)\n\t/app/main.go:42 +0x120\n" +
				"main.main()\n\t/app/main.go:10 +0x22\n",
			want: "goroutine 1 [running]:\n" +
				"main.handleOrder(0x1)\n\t/app/main.go:42 +0x120\n" +
				"main.main()\n\t/app/main.go:10 +0x22\n",
		},
		{
			name: "chops ErrorWithStackf marker",
			input: "goroutine 42 [running]:\n" +
				"runtime/debug.Stack()\n\t/usr/local/go/src/runtime/debug/stack.go:26 +0x5e\n" +
				"github.com/taomics/go-pkg/log.errorWithStack({0x...})\n\t/app/log/log.go:120 +0x44\n" +
				"github.com/taomics/go-pkg/log.ErrorWithStackf({0x...})\n\t/app/log/log.go:135 +0x60\n" +
				"app/service.Process(0x2)\n\t/app/service/service.go:88 +0x300\n",
			want: "goroutine 42 [running]:\n" +
				"app/service.Process(0x2)\n\t/app/service/service.go:88 +0x300\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := log.ChopStack([]byte(tt.input))
			if got != tt.want {
				t.Errorf("ChopStack() =\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}
