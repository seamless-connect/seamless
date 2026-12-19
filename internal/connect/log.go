package connect

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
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
// not logged: they hold the domain. Health checks are logged at debug
// level.
func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		line := &logLine{}
		ctx := context.WithValue(r.Context(), logKey{}, line)
		req := r.WithContext(ctx) // the mux sets req.Pattern
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

		next.ServeHTTP(rec, req)

		level := slog.LevelInfo
		if req.Pattern == healthRoute {
			level = slog.LevelDebug
		}

		attrs := append([]slog.Attr{
			slog.String("route", req.Pattern),
			slog.Int("status", rec.status),
			slog.Int64("durationMs", time.Since(start).Milliseconds()),
		}, line.attrs...)
		s.log.LogAttrs(ctx, level, "request", attrs...)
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

// errorKinds name the errors of Discover and Supported for the log. Their
// messages are not logged: they hold the domain.
var errorKinds = []struct {
	err  error
	kind string
}{
	{discovery.ErrInvalidInput, "invalid input"},
	{discovery.ErrUnsupported, "critical property not understood"},
	{discovery.ErrBlocked, "blocked"},
	{discovery.ErrLookup, "lookup failed"},
	{discovery.ErrEndpoint, "end-point failed"},
	{discovery.ErrZoneNotFound, "zone not found"},
	{discovery.ErrNoRecord, "no record"},
}

// errorKind returns the kind of err for the log, or "" for nil.
func errorKind(err error) string {
	if err == nil {
		return ""
	}

	for _, k := range errorKinds {
		if errors.Is(err, k.err) {
			return k.kind
		}
	}

	return "other"
}
