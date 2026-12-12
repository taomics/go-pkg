package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/taomics/go-pkg/log"
)

type cloudLogEntry struct {
	Severity    string            `json:"severity"`
	LogName     string            `json:"logName"`
	Labels      map[string]string `json:"labels"`
	JSONPayload map[string]any    `json:"jsonPayload"`
	TextPayload string            `json:"textPayload"`
	Timestamp   string            `json:"timestamp"`
}

type expectedCase struct {
	tag          string
	wantSeverity string
	wantJSON     bool
}

var errVerificationFailed = errors.New("one or more verification checks failed")

func verifyCloudLogging(r io.Reader, w io.Writer) error {
	var entries []cloudLogEntry
	if err := json.NewDecoder(r).Decode(&entries); err != nil {
		return fmt.Errorf("decode Cloud Logging JSON: %w", err)
	}

	if len(entries) == 0 {
		return errors.New("no Cloud Logging entries found")
	}

	writeSummaryTable(w, entries)
	writeLabelComparisonReport(w, entries)

	failures := checkExpectedCases(entries)
	failures = append(failures, checkLabelPlacement(entries)...)
	failures = append(failures, checkStackTrace(entries)...)

	if len(failures) > 0 {
		_, _ = fmt.Fprintln(w, "\n=== FAILURES ===")

		for _, msg := range failures {
			_, _ = fmt.Fprintf(w, "  FAIL: %s\n", msg)
		}

		return fmt.Errorf("%w (%d failures)", errVerificationFailed, len(failures))
	}

	_, _ = fmt.Fprintln(w, "\n=== RESULT: ALL CORE CHECKS PASSED ===")

	return nil
}

func writeSummaryTable(w io.Writer, entries []cloudLogEntry) {
	_, _ = fmt.Fprintf(w, "=== CLOUD LOGGING ENTRIES (%d) ===\n", len(entries))

	for i, e := range entries {
		sev := normalizeSeverity(e.Severity)
		stream := shortLogStream(e.LogName)
		customLabels := filterCustomLabels(e.Labels)

		payloadKind := "json"
		payloadText := formatJSONPayload(e.JSONPayload)

		if e.TextPayload != "" {
			payloadKind = "text"
			payloadText = strings.TrimSpace(e.TextPayload)
		}

		_, _ = fmt.Fprintf(
			w,
			"%2d. %-9s %-6s [%s] topLabels=%s payload=%s\n",
			i+1,
			sev,
			stream,
			payloadKind,
			formatStringMap(customLabels),
			payloadText,
		)
	}
}

func writeLabelComparisonReport(w io.Writer, entries []cloudLogEntry) {
	_, _ = fmt.Fprintln(w, "\n=== LABELS COMPARISON ===")

	for _, tag := range []string{"[case:entry-labels]", "[case:gcp-special-labels]"} {
		entry, ok := findEntryByTag(entries, tag)
		if !ok {
			_, _ = fmt.Fprintf(w, "  %s: NOT FOUND\n", tag)

			continue
		}

		topLabels := filterCustomLabels(entry.Labels)
		jsonLabels := entry.JSONPayload["labels"]

		_, _ = fmt.Fprintf(
			w,
			"  %s -> topLevel.labels=%s | jsonPayload.labels=%v\n",
			tag,
			formatStringMap(topLabels),
			jsonLabels,
		)
	}
}

// checkExpectedCases verifies Cloud Logging parsing results.
// Note: when structured JSON contains only Cloud Logging special fields
// (severity, message, logging.googleapis.com/labels), Cloud Logging strips
// the special fields and stores the remaining message as textPayload.
func checkExpectedCases(entries []cloudLogEntry) []string {
	defSev := log.Severity_DEFAULT.String()
	infoSev := log.Severity_INFO.String()
	errSev := log.Severity_ERROR.String()

	cases := []expectedCase{
		{tag: "[case:severity-default]", wantSeverity: defSev, wantJSON: false},
		{tag: "[case:severity-debug]", wantSeverity: log.Severity_DEBUG.String(), wantJSON: false},
		{tag: "[case:severity-info]", wantSeverity: infoSev, wantJSON: false},
		{tag: "[case:severity-notice]", wantSeverity: log.Severity_NOTICE.String(), wantJSON: false},
		{tag: "[case:severity-warning]", wantSeverity: log.Severity_WARNING.String(), wantJSON: false},
		{tag: "[case:severity-error]", wantSeverity: errSev, wantJSON: false},
		{tag: "[case:severity-critical]", wantSeverity: log.Severity_CRITICAL.String(), wantJSON: false},
		{tag: "[case:severity-alert]", wantSeverity: log.Severity_ALERT.String(), wantJSON: false},
		{tag: "[case:severity-emergency]", wantSeverity: log.Severity_EMERGENCY.String(), wantJSON: false},
		{tag: "[case:entry-labels]", wantSeverity: infoSev, wantJSON: true},
		{tag: "[case:gcp-special-labels]", wantSeverity: infoSev, wantJSON: false},
		{tag: "[case:structured-println]", wantSeverity: infoSev, wantJSON: false},
		{tag: "[case:structured-printf]", wantSeverity: infoSev, wantJSON: false},
		{tag: "[case:structured-errorln]", wantSeverity: errSev, wantJSON: false},
		{tag: "[case:structured-errorf]", wantSeverity: errSev, wantJSON: false},
		{tag: "[case:plain-println]", wantSeverity: defSev, wantJSON: false},
		{tag: "[case:plain-errorln]", wantSeverity: defSev, wantJSON: false},
		{tag: "[case:mask]", wantSeverity: infoSev, wantJSON: true},
		{tag: "[case:error-reporting]", wantSeverity: errSev, wantJSON: true},
	}

	var failures []string

	for _, tc := range cases {
		entry, ok := findEntryByTag(entries, tc.tag)
		if !ok {
			failures = append(failures, tc.tag+": entry not found")

			continue
		}

		if tc.wantJSON && len(entry.JSONPayload) == 0 {
			failures = append(failures, fmt.Sprintf("%s: expected jsonPayload, got textPayload=%q", tc.tag, entry.TextPayload))
		}

		if !tc.wantJSON && entry.TextPayload == "" {
			failures = append(failures, fmt.Sprintf("%s: expected textPayload, got jsonPayload=%v", tc.tag, entry.JSONPayload))
		}

		if tc.wantSeverity != "" {
			gotSev := normalizeSeverity(entry.Severity)
			if gotSev != tc.wantSeverity {
				failures = append(failures, fmt.Sprintf("%s: severity=%q, want %q", tc.tag, gotSev, tc.wantSeverity))
			}
		}
	}

	return failures
}

func checkLabelPlacement(entries []cloudLogEntry) []string {
	var failures []string

	if entry, ok := findEntryByTag(entries, "[case:entry-labels]"); ok {
		labels, _ := entry.JSONPayload["labels"].(map[string]any)
		if labels["env"] != testEnv || labels["kind"] != "entry-labels" {
			failures = append(failures, fmt.Sprintf("[case:entry-labels]: unexpected jsonPayload.labels=%v", labels))
		}
	}

	if entry, ok := findEntryByTag(entries, "[case:gcp-special-labels]"); ok {
		top := filterCustomLabels(entry.Labels)
		if top["env"] != testEnv || top["kind"] != "gcp-special-labels" {
			failures = append(failures, fmt.Sprintf("[case:gcp-special-labels]: unexpected topLevel.labels=%v", top))
		}
	}

	if entry, ok := findEntryByTag(entries, "[case:mask]"); ok {
		labels, _ := entry.JSONPayload["labels"].(map[string]any)
		if labels["email"] != "ta*@example.com" || labels["ip"] != "192.0.2.0" {
			failures = append(failures, fmt.Sprintf("[case:mask]: unexpected masked labels=%v", labels))
		}
	}

	return failures
}

func findEntryByTag(entries []cloudLogEntry, tag string) (*cloudLogEntry, bool) {
	for i := range entries {
		e := &entries[i]
		if strings.Contains(e.TextPayload, tag) {
			return e, true
		}

		if msg, ok := e.JSONPayload["message"].(string); ok && strings.Contains(msg, tag) {
			return e, true
		}
	}

	return nil, false
}

func normalizeSeverity(sev string) string {
	if sev == "" {
		return log.Severity_DEFAULT.String()
	}

	return sev
}

func shortLogStream(logName string) string {
	if strings.HasSuffix(logName, "stderr") {
		return "stderr"
	}

	if strings.HasSuffix(logName, "stdout") {
		return "stdout"
	}

	return "other"
}

func filterCustomLabels(labels map[string]string) map[string]string {
	out := make(map[string]string)

	for k, v := range labels {
		if strings.HasPrefix(k, "run.googleapis.com/") || k == "instanceId" {
			continue
		}

		out[k] = v
	}

	return out
}

func formatStringMap(m map[string]string) string {
	if len(m) == 0 {
		return "{}"
	}

	keys := slices.Sorted(maps.Keys(m))
	parts := make([]string, 0, len(keys))

	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, m[k]))
	}

	return "{" + strings.Join(parts, ", ") + "}"
}

func formatJSONPayload(payload map[string]any) string {
	if len(payload) == 0 {
		return "{}"
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Sprintf("%v", payload)
	}

	return string(b)
}

func checkStackTrace(entries []cloudLogEntry) []string {
	var failures []string

	entry, ok := findEntryByTag(entries, "[case:error-reporting]")
	if !ok {
		return []string{"[case:error-reporting]: entry not found"}
	}

	st, ok := entry.JSONPayload["stack_trace"].(string)
	if !ok || st == "" {
		return []string{fmt.Sprintf("[case:error-reporting]: missing or non-string jsonPayload.stack_trace=%v", entry.JSONPayload["stack_trace"])}
	}

	if !strings.Contains(st, "goroutine 1 [running]:") || !strings.Contains(st, "main.emitErrorReporting") {
		failures = append(failures, fmt.Sprintf("[case:error-reporting]: unexpected stack trace content: %q", st))
	}

	return failures
}

type errorReportingGroupStatsResponse struct {
	ErrorGroupStats []errorGroupStat `json:"errorGroupStats"`
}

type errorGroupStat struct {
	Group struct {
		Name    string `json:"name"`
		GroupID string `json:"groupId"`
	} `json:"group"`
	Count          string `json:"count"`
	Representative struct {
		Message        string `json:"message"`
		ServiceContext struct {
			Service string `json:"service"`
			Version string `json:"version"`
		} `json:"serviceContext"`
	} `json:"representative"`
}

func verifyErrorReporting(r io.Reader, w io.Writer, expectedService string) error {
	var resp errorReportingGroupStatsResponse
	if err := json.NewDecoder(r).Decode(&resp); err != nil {
		return fmt.Errorf("decode Error Reporting JSON: %w", err)
	}

	_, _ = fmt.Fprintf(w, "=== ERROR REPORTING GROUP STATS (%d groups) ===\n", len(resp.ErrorGroupStats))

	const expectedTag = "main.emitErrorReporting"

	var matchedGroup *errorGroupStat

	for i := range resp.ErrorGroupStats {
		stat := &resp.ErrorGroupStats[i]
		service := stat.Representative.ServiceContext.Service
		msg := stat.Representative.Message
		count := stat.Count
		groupID := stat.Group.GroupID

		_, _ = fmt.Fprintf(
			w,
			"%2d. service=%q count=%s groupID=%q message=%q\n",
			i+1,
			service,
			count,
			groupID,
			strings.TrimSpace(msg),
		)

		if service == expectedService && strings.Contains(msg, expectedTag) {
			matchedGroup = stat
		}
	}

	if matchedGroup == nil {
		return fmt.Errorf("no Error Reporting group found for service=%q containing function %q in message/stack trace", expectedService, expectedTag)
	}

	_, _ = fmt.Fprintf(
		w,
		"\n=== RESULT: ERROR REPORTING CHECK PASSED (groupID=%s, count=%s) ===\n",
		matchedGroup.Group.GroupID,
		matchedGroup.Count,
	)

	return nil
}
