// Package grammar checks the identifier and text rules of draft-05
// Section 3 that templates and settings responses share.
package grammar

import (
	"strings"
	"unicode/utf8"
)

// ID reports whether s is a dc-id: 1 to 63 letters, digits, "-", "_" and
// ".". providerId, serviceId and groupId are dc-ids.
func ID(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}

	return allBytes(s, func(c byte) bool { return alnum(c) || c == '-' || c == '_' || c == '.' })
}

// PropertyName reports whether s is a property name: dc-template-property,
// dc-record-field or dc-settings-property. That is letters and digits, or
// "vnd." followed by dot-separated runs of letters.
func PropertyName(s string) bool {
	if s == "" {
		return false
	}

	if rest, vendor := strings.CutPrefix(s, "vnd."); vendor {
		for label := range strings.SplitSeq(rest, ".") {
			if label == "" || !allBytes(label, letter) {
				return false
			}
		}

		return true
	}

	return allBytes(s, alnum)
}

// AssignableText reports whether s is a string of minLen to maxLen Unicode
// Assignable code points (RFC 9839 Section 4.3): no surrogates or
// noncharacters, no control characters but TAB, LF and CR, and no DEL.
// dc-display-name is AssignableText(s, 1, 255).
func AssignableText(s string, minLen, maxLen int) bool {
	if !utf8.ValidString(s) {
		return false
	}

	n := utf8.RuneCountInString(s)
	if n < minLen || n > maxLen {
		return false
	}

	for _, r := range s {
		switch {
		case r < 0x20 && r != '\t' && r != '\n' && r != '\r',
			r >= 0x7f && r <= 0x9f,
			r >= 0xd800 && r <= 0xdfff,
			r >= 0xfdd0 && r <= 0xfdef,
			r&0xfffe == 0xfffe:
			return false
		}
	}

	return true
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func alnum(c byte) bool { return letter(c) || c >= '0' && c <= '9' }

func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}

	return true
}
