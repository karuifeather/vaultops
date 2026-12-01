// Package observability provides secret redaction, local health checks, events, and notifications.
package observability

import (
	"regexp"
	"strings"
)

const maxSingleLineBytes = 512

var (
	ansiEscape     = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	bearerPattern  = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*bearer|bearer)\s+[A-Za-z0-9._~+/=-]+`)
	uriCredPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@`)
	jsonSecret     = regexp.MustCompile(`(?i)("(?:[^"]*(?:password|passphrase|token|secret|key|credential|authorization)[^"]*)"\s*:\s*")([^"\\]|\\.)*(")`)
	kvSecret       = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passphrase|token|secret|api[_-]?key|access[_-]?key|credential|authorization)[a-z0-9_.-]*)\s*([=:])\s*("[^"\r\n]*"|'[^'\r\n]*'|\S+)`)
)

// RedactLine strips control characters and redacts potential credentials from a single log/event line.
func RedactLine(line string) string {
	line = ansiEscape.ReplaceAllString(line, "")
	line = stripControls(line, false)
	line = bearerPattern.ReplaceAllString(line, "$1 [REDACTED]")
	line = uriCredPattern.ReplaceAllString(line, "$1[REDACTED]@")
	line = jsonSecret.ReplaceAllString(line, `$1[REDACTED]$3`)
	line = kvSecret.ReplaceAllString(line, `$1$2[REDACTED]`)
	return line
}

// RedactSingleLine produces a bounded, newline-free redacted summary safe for audit/event persistence.
func RedactSingleLine(msg string) string {
	msg = strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(msg))
	msg = RedactLine(msg)
	if len(msg) > maxSingleLineBytes {
		return msg[:maxSingleLineBytes]
	}
	return msg
}

// RedactLines redacts multi-line command/container logs while preserving line breaks.
func RedactLines(raw string) string {
	if raw == "" {
		return ""
	}
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		lines[i] = RedactLine(line)
	}
	return strings.Join(lines, "\n")
}

func stripControls(s string, keepNewline bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || (keepNewline && r == '\n') || (r >= 0x20 && r != 0x7f) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
