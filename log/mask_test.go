package log_test

import (
	"testing"
	"unicode/utf8"

	"github.com/taomics/go-pkg/log"
)

func TestMaskEmailASCII(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "1 char", input: "a@example.com", want: "*@example.com"},
		{name: "2 chars", input: "ab@example.com", want: "*@example.com"},
		{name: "3 chars", input: "abc@example.com", want: "a*@example.com"},
		{name: "5 chars", input: "abcde@example.com", want: "a*@example.com"},
		{name: "6 chars", input: "abcdef@example.com", want: "ab*@example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := log.MaskEmail(tt.input)
			if got != tt.want {
				t.Errorf("MaskEmail(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestMaskEmailUTF8(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "2 multi-byte runes (6 bytes) should mask completely",
			input: "あい@example.com",
			want:  "*@example.com",
		},
		{
			name:  "3 multi-byte runes (9 bytes) should keep 1 rune",
			input: "あいう@example.com",
			want:  "あ*@example.com",
		},
		{
			name:  "6 multi-byte runes should keep 2 runes",
			input: "あいうえおか@example.com",
			want:  "あい*@example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := log.MaskEmail(tt.input)
			if !utf8.ValidString(got) {
				t.Errorf("MaskEmail(%q) produced invalid UTF-8: %q (%x)", tt.input, got, []byte(got))
			}

			if got != tt.want {
				t.Errorf("MaskEmail(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestMaskEmailMalformed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "no at sign", input: "invalid", want: ""},
		{name: "empty local part", input: "@example.com", want: ""},
		{name: "empty domain part", input: "user@", want: ""},
		{name: "multiple at signs", input: "a@b@example.com", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := log.MaskEmail(tt.input)
			if got != tt.want {
				t.Errorf("MaskEmail(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestMaskIPAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "invalid", input: "not-an-ip", want: ""},
		{name: "ipv4", input: "192.0.2.123", want: "192.0.2.0"},
		{name: "ipv6", input: "2001:db8:85a3:1234::8a2e:370:7334", want: "2001:db8:85a3::"},
		{name: "ipv4-mapped ipv6", input: "::ffff:192.0.2.123", want: "192.0.2.0"},
		{name: "ipv6 with zone id", input: "fe80::1%eth0", want: "fe80::"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := log.MaskIPAddress(tt.input)
			if got != tt.want {
				t.Errorf("MaskIPAddress(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
