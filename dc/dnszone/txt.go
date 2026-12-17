package dnszone

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxStringLen is the maximum length in octets of one TXT character-string.
const MaxStringLen = 255

// ParseTXT splits TXT RDATA in presentation format into its
// character-strings (RFC 1035 Section 5.1). A string is either quoted
// ("v=spf1 ~all") or a run of characters without white space. In both, \X
// is the character X and \DDD the octet DDD. The strings are returned as
// octets; they need not be valid UTF-8. A string longer than MaxStringLen
// octets is an error: it cannot be sent in DNS.
func ParseTXT(data string) ([]string, error) {
	var strs []string

	for i := 0; i < len(data); {
		if isSpace(data[i]) {
			i++
			continue
		}

		var (
			s   string
			err error
		)
		if data[i] == '"' {
			s, i, err = readQuoted(data, i+1)
		} else {
			s, i, err = readUnquoted(data, i)
		}

		if err == nil && len(s) > MaxStringLen {
			err = fmt.Errorf("string of %d octets, over %d", len(s), MaxStringLen)
		}

		if err != nil {
			return nil, fmt.Errorf("%w %q: %w", ErrMalformedTXT, data, err)
		}

		strs = append(strs, s)
	}

	return strs, nil
}

// TXTText returns the text of TXT RDATA in presentation format: its
// character-strings joined.
func TXTText(data string) (string, error) {
	strs, err := ParseTXT(data)
	if err != nil {
		return "", err
	}

	return strings.Join(strs, ""), nil
}

// FormatTXT returns TXT RDATA in presentation format for text: quoted
// character-strings of at most MaxStringLen octets, separated by a space.
// Strings are split between UTF-8 sequences where the text is valid UTF-8.
// Quotes, backslashes and control characters are escaped. Empty text gives
// one empty string, "".
func FormatTXT(text string) string {
	var b strings.Builder

	for first := true; first || text != ""; first = false {
		n := splitAt(text, MaxStringLen)
		if !first {
			b.WriteByte(' ')
		}

		b.WriteByte('"')
		writeEscaped(&b, text[:n])
		b.WriteByte('"')

		text = text[n:]
	}

	return b.String()
}

// splitAt returns the length of the first string of at most max octets,
// moved back to the start of a UTF-8 sequence where it would cut one.
func splitAt(s string, limit int) int {
	if len(s) <= limit {
		return len(s)
	}

	n := limit
	for n > limit-utf8.UTFMax && n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}

	if n == 0 || !utf8.RuneStart(s[n]) {
		return limit // not UTF-8: split anywhere
	}

	return n
}

func writeEscaped(b *strings.Builder, s string) {
	for i := range len(s) {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
}

// readQuoted reads a quoted string whose opening quote is before data[i].
// It returns the string and the index after the closing quote.
func readQuoted(data string, i int) (string, int, error) {
	var b strings.Builder

	for i < len(data) {
		switch c := data[i]; c {
		case '"':
			return b.String(), i + 1, nil
		case '\\':
			n, err := readEscape(&b, data, i)
			if err != nil {
				return "", 0, err
			}

			i = n
		default:
			b.WriteByte(c)
			i++
		}
	}

	return "", 0, errors.New("unterminated quoted string")
}

// readUnquoted reads a string that starts at data[i] and runs to the next
// white space.
func readUnquoted(data string, i int) (string, int, error) {
	var b strings.Builder

	for i < len(data) && !isSpace(data[i]) {
		if data[i] != '\\' {
			b.WriteByte(data[i])
			i++
			continue
		}

		n, err := readEscape(&b, data, i)
		if err != nil {
			return "", 0, err
		}

		i = n
	}

	return b.String(), i, nil
}

// readEscape decodes the escape whose backslash is at data[i] and returns
// the index after it.
func readEscape(b *strings.Builder, data string, i int) (int, error) {
	if i+1 >= len(data) {
		return 0, errors.New("backslash at the end")
	}

	if !isDigit(data[i+1]) {
		b.WriteByte(data[i+1])
		return i + 2, nil
	}

	if i+3 >= len(data) || !isDigit(data[i+2]) || !isDigit(data[i+3]) {
		return 0, errors.New(`\DDD escape needs three digits`)
	}

	v, err := strconv.ParseUint(data[i+1:i+4], 10, 8)
	if err != nil {
		return 0, fmt.Errorf(`\%s is above 255`, data[i+1:i+4])
	}

	b.WriteByte(byte(v))

	return i + 4, nil
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
