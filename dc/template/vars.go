package template

import (
	"errors"
	"fmt"
	"strings"
)

// ErrVariableSyntax is wrapped by Tokenize errors: a "%" that is neither
// "%%" nor part of a %variable%.
var ErrVariableSyntax = errors.New("template: invalid variable syntax")

// Token is a piece of a template field: literal text or a variable.
type Token struct {
	// Variable is set when Text is a variable name (without the "%").
	Variable bool
	// Text is the variable name, or the literal text with "%%" unescaped.
	Text string
}

// Tokenize splits a template field into literal text and variables
// (draft-05 Section 3, named-variable). "%%" is a literal "%", and
// %name% is a variable whose name is one or more letters, digits, "-" and
// "_". Any other "%" is an error wrapping ErrVariableSyntax. Literal tokens
// are never empty, and two never follow each other.
//
// Only template text is tokenized: values substituted for variables are
// used as they are.
func Tokenize(s string) ([]Token, error) {
	var (
		tokens  []Token
		literal strings.Builder
	)

	flush := func() {
		if literal.Len() > 0 {
			tokens = append(tokens, Token{Text: literal.String()})
			literal.Reset()
		}
	}

	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '%')
		if j < 0 {
			literal.WriteString(s[i:])
			break
		}

		j += i
		literal.WriteString(s[i:j])

		if strings.HasPrefix(s[j:], "%%") {
			literal.WriteByte('%')
			i = j + 2

			continue
		}

		end := j + 1
		for end < len(s) && variableChar(s[end]) {
			end++
		}

		if end == j+1 || end >= len(s) || s[end] != '%' {
			return nil, fmt.Errorf("%w: %q at offset %d: use %%%% for a literal %%", ErrVariableSyntax, s, j)
		}

		flush()
		tokens = append(tokens, Token{Variable: true, Text: s[j+1 : end]})
		i = end + 1
	}

	flush()

	return tokens, nil
}

// Variables returns the names of the variables in s, in order, with
// repeats.
func Variables(s string) ([]string, error) {
	tokens, err := Tokenize(s)
	if err != nil {
		return nil, err
	}

	var names []string
	for _, t := range tokens {
		if t.Variable {
			names = append(names, t.Text)
		}
	}

	return names, nil
}

// Built-in variables (draft-05 Section 6.2): always available, never
// asked of the user.
const (
	VarDomain = "domain"
	VarHost   = "host"
	VarFQDN   = "fqdn"
)

// predefinedParams are the apply parameters a template variable must not be
// named after (draft-05 Section 3 dc-predefined-param, Section 9.1.2),
// compared without regard to case.
var predefinedParams = map[string]bool{
	"providerid": true, "serviceid": true, "domain": true, "host": true,
	"redirect_uri": true, "state": true, "providername": true,
	"servicename": true, "groupid": true, "sig": true, "key": true,
	"crit": true, "client_id": true, "response_type": true, "scope": true,
}

// reservedVariable reports whether a variable is named like an apply
// parameter. The built-ins "domain" and "host", in that case, are not.
func reservedVariable(name string) bool {
	if name == VarDomain || name == VarHost || name == VarFQDN {
		return false
	}

	return predefinedParams[strings.ToLower(name)]
}

// literalText returns the text of a field without variables, with "%%"
// unescaped. ok is false when the field holds a variable.
func literalText(s string) (text string, ok bool, err error) {
	tokens, err := Tokenize(s)
	if err != nil {
		return "", false, err
	}

	var b strings.Builder
	for _, t := range tokens {
		if t.Variable {
			return "", false, nil
		}

		b.WriteString(t.Text)
	}

	return b.String(), true, nil
}

func variableChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
