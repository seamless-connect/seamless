package connect

import (
	"log/slog"
	"net/http"

	dctemplate "go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/ui"
)

// message is the data of message.html: what happened to a request, for
// the user.
type message struct {
	Title   string
	NoIndex bool
	// Outcome names what happened, for the log.
	Outcome string
	Heading string
	Message string
	// Facts name the request: its domain, service and DNS provider, those
	// that are known.
	Facts []fact
	// Next says what the user can do now.
	Next string
}

// fact is a labeled value on a page; Code sets the value as code.
type fact struct {
	Label, Value string
	Code         bool
}

// next is what a user can do after a request stopped.
type next struct {
	// Text says it on the page.
	Text string
	// code and description tell the service what happened, when the user
	// goes back to it (draft-05 Section 8.3.6); description is the
	// outcome when it is "".
	code, description string
}

// What a user can do after a request stopped.
var (
	// nextStartAgain is for a flow the user can start again.
	nextStartAgain = next{
		Text: "Go back to the service you came from and start again.",
		code: "access_denied",
	}
	// nextLater is for a failure that may pass.
	nextLater = next{
		Text: "Go back to the service you came from and try again in a few minutes.",
		code: "temporarily_unavailable",
	}
	// nextBrokenLink is for a link that will not work however often the
	// user tries.
	nextBrokenLink = next{
		Text: "Let the service you came from know that its link does not work. " +
			"You can also set up the DNS by hand, with the service's instructions.",
		code: "invalid_request",
	}
	// nextByHand is for a domain or service Seamless cannot connect.
	nextByHand = next{
		Text: "Set up the DNS by hand, with the instructions of the service you came from.",
		code: "invalid_request",
	}
)

// about is what a page knows of the request it answers. Its zero value
// knows nothing.
type about struct {
	Domain, Provider string
	// t is the template of the request; with it, the page names the
	// service, and the user may go back to it.
	t *dctemplate.Template
	// query is the apply's raw query string, and signed says that it
	// carries a valid signature of the service provider.
	query  string
	signed bool
}

// facts returns what a page shows of the request.
func (a about) facts() []fact {
	var facts []fact

	if a.Domain != "" {
		facts = append(facts, fact{Label: "domain", Value: a.Domain, Code: true})
	}

	if a.t != nil {
		facts = append(facts, fact{Label: "service", Value: a.t.ServiceName})
	}

	if a.Provider != "" {
		facts = append(facts, fact{Label: "DNS provider", Value: a.Provider})
	}

	return facts
}

// page answers a user agent with a page that says what happened and what
// the user can do next, and notes the outcome for the log. When the
// request names a redirect_uri that Seamless may send the user to, it
// sends them there with an error instead (draft-05 Section 8.3.6).
func (s *server) page(w http.ResponseWriter, r *http.Request, status int, a about, outcome, heading, msg string, n next) {
	if a.t != nil {
		description := n.description
		if description == "" {
			description = outcome
		}

		if location := s.back(a.t, a.query, a.signed, n.code, description); location != "" {
			note(r, slog.String("outcome", outcome), slog.Bool("returned", true))
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusFound)

			return
		}
	}

	s.render(w, r, status, "message.html", message{
		Title:   heading,
		NoIndex: true,
		Outcome: outcome,
		Heading: heading,
		Message: msg,
		Facts:   a.facts(),
		Next:    n.Text,
	})
}

// render writes the page named name, and notes the outcome for the log
// when data is a message.
func (s *server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	if m, ok := data.(message); ok {
		note(r, slog.String("outcome", m.Outcome))
	}

	if err := ui.Render(w, s.pages, status, name, data); err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "render failed", slog.String("page", name), slog.String("error", err.Error()))
	}
}
