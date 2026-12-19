package template

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrTXTData is wrapped by ParseTXTData errors.
var ErrTXTData = errors.New("template: malformed TXT data")

// ParseTXTData decodes the data of a TXT template record, after variable
// substitution, to its text (draft-05 Section 6.2). The data is TXT-DATA in
// presentation format, with one difference from a zone file: the quotes may
// be left out even when the text holds spaces.
//
//   - Quoted form: the value starts with `"`, after any white space. It is
//     one or more quoted strings separated by white space; they are joined.
//   - Unquoted form: any other value is one string, taken whole, spaces and
//     `"` included.
//
// In both, \X is the character X and \DDD the octet DDD, and the octets must
// be valid UTF-8. The text is not split into strings of 255 octets: that is
// done when the record is written (see dnszone.FormatTXT).
func ParseTXTData(data string) (string, error) {
	var out []byte

	start := len(data) - len(strings.TrimLeft(data, txtSpace))
	if start >= len(data) || data[start] != '"' {
		for i := 0; i < len(data); {
			n, err := txtChar(&out, data, i)
			if err != nil {
				return "", txtError(data, err)
			}

			i = n
		}

		return txtText(data, out)
	}

	for i := start; i < len(data); {
		if strings.IndexByte(txtSpace, data[i]) >= 0 {
			i++
			continue
		}

		if data[i] != '"' {
			return "", txtError(data, errors.New("text outside the quotes"))
		}

		n, err := txtQuoted(&out, data, i+1)
		if err != nil {
			return "", txtError(data, err)
		}

		i = n
		if i < len(data) && strings.IndexByte(txtSpace, data[i]) < 0 {
			return "", txtError(data, errors.New("text after a closing quote"))
		}
	}

	return txtText(data, out)
}

// txtSpace separates quoted strings (RFC 1035 Section 5.1).
const txtSpace = " \t\r\n"

// txtQuoted reads a quoted string whose opening quote is before data[i]
// and returns the index after its closing quote.
func txtQuoted(out *[]byte, data string, i int) (int, error) {
	for i < len(data) {
		if data[i] == '"' {
			return i + 1, nil
		}

		n, err := txtChar(out, data, i)
		if err != nil {
			return 0, err
		}

		i = n
	}

	return 0, errors.New("unbalanced quote")
}

// txtChar decodes the character or escape at data[i] and returns the index
// after it.
func txtChar(out *[]byte, data string, i int) (int, error) {
	if data[i] != '\\' {
		*out = append(*out, data[i])
		return i + 1, nil
	}

	if i+1 >= len(data) {
		return 0, errors.New("a backslash at the end")
	}

	r, size := utf8.DecodeRuneInString(data[i+1:])
	if !unicode.IsDigit(r) && !unicode.Is(otherDigits, r) {
		*out = append(*out, data[i+1:i+1+size]...)
		return i + 1 + size, nil
	}

	if i+4 > len(data) || !asciiDigits(data[i+1:i+4]) {
		return 0, fmt.Errorf(`\%s is not a \DDD escape`, data[i+1:min(i+4, len(data))])
	}

	v := int(data[i+1]-'0')*100 + int(data[i+2]-'0')*10 + int(data[i+3]-'0')
	if v > 255 {
		return 0, fmt.Errorf(`\%s is above 255`, data[i+1:i+4])
	}

	*out = append(*out, byte(v)) //nolint:gosec // v is at most 255, checked above

	return i + 4, nil
}

func txtText(data string, out []byte) (string, error) {
	if !utf8.Valid(out) {
		return "", txtError(data, errors.New("not valid UTF-8 after decoding its escapes"))
	}

	return string(out), nil
}

func txtError(data string, err error) error {
	return fmt.Errorf("%w %q: %w", ErrTXTData, data, err)
}

func asciiDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

// otherDigits are the runes with Numeric_Type Digit that are not decimal
// digits (Nd), such as "²" and "①". With unicode.Nd they are the runes
// Python's str.isdigit accepts, which the reference uses to tell a \DDD
// escape from \X: "\²" is a malformed \DDD escape, not "²".
var otherDigits = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x00B2, Hi: 0x00B3, Stride: 1},
		{Lo: 0x00B9, Hi: 0x00B9, Stride: 1},
		{Lo: 0x1369, Hi: 0x1371, Stride: 1},
		{Lo: 0x19DA, Hi: 0x19DA, Stride: 1},
		{Lo: 0x2070, Hi: 0x2070, Stride: 1},
		{Lo: 0x2074, Hi: 0x2079, Stride: 1},
		{Lo: 0x2080, Hi: 0x2089, Stride: 1},
		{Lo: 0x2460, Hi: 0x2468, Stride: 1},
		{Lo: 0x2474, Hi: 0x247C, Stride: 1},
		{Lo: 0x2488, Hi: 0x2490, Stride: 1},
		{Lo: 0x24EA, Hi: 0x24EA, Stride: 1},
		{Lo: 0x24F5, Hi: 0x24FD, Stride: 1},
		{Lo: 0x24FF, Hi: 0x24FF, Stride: 1},
		{Lo: 0x2776, Hi: 0x277E, Stride: 1},
		{Lo: 0x2780, Hi: 0x2788, Stride: 1},
		{Lo: 0x278A, Hi: 0x2792, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x10A40, Hi: 0x10A43, Stride: 1},
		{Lo: 0x10E60, Hi: 0x10E68, Stride: 1},
		{Lo: 0x11052, Hi: 0x1105A, Stride: 1},
		{Lo: 0x1F100, Hi: 0x1F10A, Stride: 1},
	},
}
