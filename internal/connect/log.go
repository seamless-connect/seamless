package connect

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/seal"
	"go.seamlessconnect.org/seamless/provider"
)

// logLine holds what a handler notes for the log line of its request.
type logLine struct{ attrs []slog.Attr }

type logKey struct{}

// note adds attributes to the log line of r.
func note(r *http.Request, attrs ...slog.Attr) {
	if line, ok := r.Context().Value(logKey{}).(*logLine); ok {
		line.attrs = append(line.attrs, attrs...)
	}
}

// logRequests logs one line per request: the route pattern, the status, the
// duration and what the handler noted. The path and the query string are
// not logged: they hold the domain.
func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		line := &logLine{}
		ctx := context.WithValue(r.Context(), logKey{}, line)
		req := r.WithContext(ctx) // the mux sets req.Pattern
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

		next.ServeHTTP(rec, req)

		attrs := append([]slog.Attr{
			slog.String("route", req.Pattern),
			slog.Int("status", rec.status),
			slog.Int64("durationMs", time.Since(start).Milliseconds()),
		}, line.attrs...)
		s.log.LogAttrs(ctx, slog.LevelInfo, "request", attrs...)
	})
}

// statusRecorder records the status a handler writes; 200 if it writes
// none.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (rec *statusRecorder) WriteHeader(status int) {
	rec.status = status
	rec.ResponseWriter.WriteHeader(status)
}

// Unwrap lets an http.ResponseController reach the underlying writer.
func (rec *statusRecorder) Unwrap() http.ResponseWriter { return rec.ResponseWriter }

// maxDetail bounds the error message logged as a detail.
const maxDetail = 500

// redacted returns the message of err for the log, with every spelling of
// domain in it, as given or in A-labels and in any case, replaced by
// "<domain>", and cut to maxDetail bytes. Drivers name the domain in their
// errors, and the log keeps no domains.
func redacted(err error, domain string) string {
	msg := err.Error()

	names := []string{strings.TrimSuffix(domain, ".")}
	if name, err := provider.ZoneName(domain); err == nil {
		names = append(names, name)
	}

	for _, name := range names {
		if name != "" {
			msg = regexp.MustCompile("(?i)"+regexp.QuoteMeta(name)).ReplaceAllLiteralString(msg, "<domain>")
		}
	}

	if len(msg) > maxDetail {
		msg = strings.ToValidUTF8(msg[:maxDetail], "") + "..."
	}

	return msg
}

// errorKinds name the errors of Discover and Supported for the log. Their
// messages are not logged: they hold the domain.
var errorKinds = []errKind{
	{discovery.ErrInvalidInput, "invalid input"},
	{discovery.ErrUnsupported, "critical property not understood"},
	{discovery.ErrBlocked, "blocked"},
	{discovery.ErrLookup, "lookup failed"},
	{discovery.ErrEndpoint, "end-point failed"},
	{discovery.ErrZoneNotFound, "zone not found"},
	{discovery.ErrNoRecord, "no record"},
}

// errorKind returns the kind of err for the log, or "" for nil.
func errorKind(err error) string { return kind(err, errorKinds) }

// kind returns the name of the first of kinds that err wraps, "other" when
// none does, and "" for nil.
func kind(err error, kinds []errKind) string {
	if err == nil {
		return ""
	}

	for _, k := range kinds {
		if errors.Is(err, k.err) {
			return k.kind
		}
	}

	return "other"
}

type errKind struct {
	err  error
	kind string
}

// claimKinds name the errors of package provider, from a Registry or a
// driver.
var claimKinds = []errKind{
	{provider.ErrInvalidInput, "invalid input"},
	{provider.ErrNoClaim, "no claim"},
	{provider.ErrLookup, "lookup failed"},
	{provider.ErrUnauthorized, "unauthorized"},
	{provider.ErrZoneNotFound, "zone not found"},
	{provider.ErrRateLimited, "rate limited"},
	{provider.ErrAPI, "API failed"},
}

func claimKind(err error) string { return kind(err, claimKinds) }

// applyKinds name the errors of apply.Template and of reading an apply
// request.
var applyKinds = []errKind{
	{errQuery, "invalid query"},
	{errCritical, "critical parameter"},
	{apply.ErrTemplate, "invalid template"},
	{apply.ErrInvalidData, "invalid data"},
	{apply.ErrMissingParameter, "missing parameter"},
	{apply.ErrHostRequired, "host required"},
	{apply.ErrGroupID, "group id"},
	{apply.ErrConflict, "conflict"},
	{apply.ErrSignature, "signature"},
	{apply.ErrUnsupported, "unsupported"},
}

func applyKind(err error) string { return kind(err, applyKinds) }

// sealKinds name the errors of opening the flow cookie.
var sealKinds = []errKind{
	{seal.ErrExpired, "expired"},
	{seal.ErrOpen, "does not open"},
}

func sealKind(err error) string { return kind(err, sealKinds) }
