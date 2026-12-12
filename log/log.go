package log

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
)

// Severity represents the severity level of a log entry.
type Severity int

// Log severity levels compatible with Google Cloud Logging.
//
//nolint:revive // Keep underscored names for backwards compatibility.
const (
	Severity_DEFAULT   Severity = 0
	Severity_DEBUG     Severity = 100
	Severity_INFO      Severity = 200
	Severity_NOTICE    Severity = 300
	Severity_WARNING   Severity = 400
	Severity_ERROR     Severity = 500
	Severity_CRITICAL  Severity = 600
	Severity_ALERT     Severity = 700
	Severity_EMERGENCY Severity = 800
)

// String returns the string representation of the Severity.
//
//nolint:cyclop
func (s Severity) String() string {
	switch s {
	default:
		fallthrough
	case Severity_DEFAULT:
		return "DEFAULT"
	case Severity_DEBUG:
		return "DEBUG"
	case Severity_INFO:
		return "INFO"
	case Severity_NOTICE:
		return "NOTICE"
	case Severity_WARNING:
		return "WARNING"
	case Severity_ERROR:
		return "ERROR"
	case Severity_CRITICAL:
		return "CRITICAL"
	case Severity_ALERT:
		return "ALERT"
	case Severity_EMERGENCY:
		return "EMERGENCY"
	}
}

// MarshalJSON encodes the Severity as its string name.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + s.String() + `"`), nil
}

// Entry represents a structured log record.
type Entry struct {
	Severity Severity `json:"severity"`
	Message  string   `json:"message,omitempty"`
	//exhaustruct:optional
	StackTrace string `json:"stack_trace,omitempty"`
	//exhaustruct:optional
	Labels map[string]string `json:"labels,omitempty"`
}

const outputCallDepth = 3

// Println logs arguments at INFO severity.
func Println(v ...any) {
	if structured.Load() {
		jsonInfoln(v...)

		return
	}

	_ = infolog.output(fmt.Sprintln(v...))
}

// Printf logs a formatted message at INFO severity.
func Printf(format string, v ...any) {
	if structured.Load() {
		jsonInfof(format, v...)

		return
	}

	_ = infolog.output(fmt.Sprintf(format, v...))
}

// Errorln logs arguments at ERROR severity.
func Errorln(v ...any) {
	if structured.Load() {
		jsonErrorln(v...)

		return
	}

	_ = errlog.output(fmt.Sprintln(v...))
}

// Errorf logs a formatted message at ERROR severity.
func Errorf(format string, v ...any) {
	if structured.Load() {
		jsonErrorf(format, v...)

		return
	}

	_ = errlog.output(fmt.Sprintf(format, v...))
}

// ErrorWithStack logs arguments at ERROR severity accompanied by the caller's stack trace.
// The stack trace is trimmed so that the caller is the topmost frame, enabling
// Google Cloud Error Reporting to group errors by the call site.
func ErrorWithStack(v ...any) {
	s := strings.TrimSuffix(fmt.Sprintln(v...), "\n")
	errorWithStack(s)
}

// ErrorWithStackf logs a formatted message at ERROR severity accompanied by the caller's stack trace.
// The stack trace is trimmed so that the caller is the topmost frame, enabling
// Google Cloud Error Reporting to group errors by the call site.
func ErrorWithStackf(format string, v ...any) {
	s := fmt.Sprintf(format, v...)
	errorWithStack(s)
}

func errorWithStack(msg string) {
	stack := chopStack(debug.Stack())
	Log(&Entry{
		Severity:   Severity_ERROR,
		Message:    msg,
		StackTrace: stack,
	})
}

// chopStack trims a stack trace produced by debug.Stack() so that
// frames inside this package up to ErrorWithStack/ErrorWithStackf are removed,
// placing the caller frame at the top.
func chopStack(s []byte) string {
	nl := bytes.IndexByte(s, '\n')
	if nl < 0 {
		return string(s)
	}

	header := s[:nl+1]
	rest := s[nl+1:]

	const marker = "github.com/taomics/go-pkg/log.ErrorWithStack"

	idx := bytes.Index(rest, []byte(marker))
	if idx < 0 {
		return string(s)
	}

	lineEnd1 := bytes.IndexByte(rest[idx:], '\n')
	if lineEnd1 < 0 {
		return string(s)
	}

	next := idx + lineEnd1 + 1
	if next >= len(rest) {
		return string(s)
	}

	lineEnd2 := bytes.IndexByte(rest[next:], '\n')
	if lineEnd2 < 0 {
		return string(s)
	}

	afterCaller := next + lineEnd2 + 1
	if afterCaller >= len(rest) {
		return string(s)
	}

	var b strings.Builder
	b.Grow(len(header) + len(rest[afterCaller:]))
	b.Write(header)
	b.Write(rest[afterCaller:])

	return b.String()
}

// Fatalln logs arguments at ERROR severity and terminates the process with exit code 1.
func Fatalln(v ...any) {
	if structured.Load() {
		jsonErrorln(v...)
	} else if err := errlog.output(fmt.Sprintln(v...)); err != nil {
		log.Println(err.Error())
		log.Println(v...)
	}

	os.Exit(1)
}

// Fatalf logs a formatted message at ERROR severity and terminates the process with exit code 1.
func Fatalf(format string, v ...any) {
	if structured.Load() {
		jsonErrorf(format, v...)
	} else if err := errlog.output(fmt.Sprintf(format, v...)); err != nil {
		log.Println(err.Error())
		log.Printf(format, v...)
	}

	os.Exit(1)
}

// Log writes a structured log Entry as JSON to the info or error output
// depending on its Severity.
func Log(e *Entry) {
	if e == nil {
		return
	}

	if e.Severity < Severity_ERROR {
		encodeJSON(infolog, e)
	} else {
		encodeJSON(errlog, e)
	}
}

type logger struct {
	mu  sync.Mutex
	std *log.Logger
	enc *json.Encoder
}

func newLogger(w io.Writer, prefix string) *logger {
	return &logger{
		mu:  sync.Mutex{},
		std: log.New(w, prefix, 0),
		enc: json.NewEncoder(w),
	}
}

func (l *logger) setFlags(flag int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.std.SetFlags(flag)
}

func (l *logger) setPrefix(prefix string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.std.SetPrefix(prefix)
}

func (l *logger) setOutput(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.std.SetOutput(w)
	l.enc = json.NewEncoder(w)
}

func (l *logger) output(s string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.std.Output(outputCallDepth, s) //nolint:wrapcheck
}

func (l *logger) jsonEncode(e *Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.enc.Encode(e) //nolint:wrapcheck
}

var (
	infolog    = newLogger(os.Stderr, "INFO: ")
	errlog     = newLogger(os.Stderr, "ERROR: ")
	structured atomic.Bool
)

// SetFlag sets the output flags for plain-text info and error loggers.
func SetFlag(flag int) {
	infolog.setFlags(flag)
	errlog.setFlags(flag)
}

// SetPrefix sets the output prefix for plain-text info and error loggers.
func SetPrefix(prefix string) {
	infolog.setPrefix(prefix)
	errlog.setPrefix(prefix)
}

// SetOutput sets the output destination for the info logger.
func SetOutput(w io.Writer) {
	infolog.setOutput(w)
}

// SetErrorOutput sets the output destination for the error logger.
func SetErrorOutput(w io.Writer) {
	errlog.setOutput(w)
}

// EnableStructuredLogging toggles JSON structured logging for Print/Error/Fatal functions.
func EnableStructuredLogging(enable bool) {
	structured.Store(enable)
}

func encodeJSON(l *logger, e *Entry) {
	if e == nil {
		return
	}

	if err := l.jsonEncode(e); err != nil {
		fallback := &Entry{
			Severity: Severity_ERROR,
			Message:  fmt.Sprintf("%s: %+v", err, e),
		}

		if l != errlog {
			_ = errlog.jsonEncode(fallback)
		} else if data, marshalErr := json.Marshal(fallback); marshalErr == nil {
			_, _ = os.Stderr.Write(append(data, '\n'))
		}
	}
}

func jsonInfoln(v ...any) {
	s := strings.TrimSuffix(fmt.Sprintln(v...), "\n")
	encodeJSON(infolog, &Entry{Severity: Severity_INFO, Message: s})
}

func jsonInfof(format string, v ...any) {
	encodeJSON(infolog, &Entry{Severity: Severity_INFO, Message: fmt.Sprintf(format, v...)})
}

func jsonErrorln(v ...any) {
	s := strings.TrimSuffix(fmt.Sprintln(v...), "\n")
	encodeJSON(errlog, &Entry{Severity: Severity_ERROR, Message: s})
}

func jsonErrorf(format string, v ...any) {
	encodeJSON(errlog, &Entry{Severity: Severity_ERROR, Message: fmt.Sprintf(format, v...)})
}
