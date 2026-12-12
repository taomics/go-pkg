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
