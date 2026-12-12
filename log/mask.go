package log

import (
	"net/netip"
	"strings"
)

const (
	ipv4MaskBits = 24
	ipv6MaskBits = 48

	emailMaskKeepTwoThreshold = 5
	emailMaskKeepOneThreshold = 2
	emailMaskKeepTwoCount     = 2
	emailMaskKeepOneCount     = 1
)

// MaskIPAddress masks an IPv4 address to /24 or an IPv6 address to /48.
// It returns an empty string if ipStr is empty or not a valid IP address.
func MaskIPAddress(ipStr string) string {
	if ipStr == "" {
		return ""
	}

	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ""
	}

	addr = addr.Unmap().WithZone("")

	bits := ipv6MaskBits
	if addr.Is4() {
		bits = ipv4MaskBits
	}

	prefix, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}

	return prefix.Addr().String()
}

// MaskEmail masks the local part of an email address while preserving the domain.
// It returns an empty string if email is malformed.
func MaskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return ""
	}

	runes := []rune(local)
	if len(runes) > emailMaskKeepTwoThreshold {
		return string(runes[:emailMaskKeepTwoCount]) + "*@" + domain
	}

	if len(runes) > emailMaskKeepOneThreshold {
		return string(runes[:emailMaskKeepOneCount]) + "*@" + domain
	}

	return "*@" + domain
}
