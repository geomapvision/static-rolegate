package main

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const (
	tokenHeader = "X-Auth-Request-Access-Token"
	uriHeader   = "X-Forwarded-Uri"
)

// logPath is the normalised request path for the deny log: no query string or
// fragment, at most 256 characters, and never the token.
func logPath(uri string) string {
	p, ok := NormalizePath(uri)
	if !ok {
		if i := strings.IndexAny(uri, "?#"); i >= 0 {
			uri = uri[:i]
		}
		p = uri
	}
	if len(p) > 256 {
		p = p[:256]
	}
	return p
}

// Handler is the ForwardAuth endpoint: 200 allows, 401 or 403 denies.
type Handler struct {
	Rules     *Rules
	Verifier  Verifier
	ProjectID string

	tracer   trace.Tracer
	requests metric.Int64Counter
	duration metric.Float64Histogram
}

// NewHandler wires telemetry instruments from the global providers.
func NewHandler(r *Rules, v Verifier, projectID string) (*Handler, error) {
	meter := otel.Meter("static-rolegate")
	req, err := meter.Int64Counter("static_rolegate.requests",
		metric.WithDescription("ForwardAuth decisions by outcome and reason"))
	if err != nil {
		return nil, err
	}
	dur, err := meter.Float64Histogram("static_rolegate.duration",
		metric.WithUnit("s"), metric.WithDescription("ForwardAuth decision time"))
	if err != nil {
		return nil, err
	}
	return &Handler{Rules: r, Verifier: v, ProjectID: projectID,
		tracer: otel.Tracer("static-rolegate"), requests: req, duration: dur}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	start := time.Now()
	ctx, span := h.tracer.Start(req.Context(), "static_rolegate.check")
	defer span.End()

	status, reason, role := h.decide(ctx, req)

	outcome := "allow"
	if status != http.StatusOK {
		outcome = "deny"
	}
	attrs := []attribute.KeyValue{
		attribute.String("static_rolegate.outcome", outcome),
		attribute.String("static_rolegate.reason", reason),
	}
	span.SetAttributes(append(attrs,
		attribute.String("static_rolegate.role", role),
		attribute.Int("http.status_code", status),
		attribute.Int("static_rolegate.uri_len", len(req.Header.Get(uriHeader))),
	)...)
	if reason == "token_invalid" {
		span.SetStatus(codes.Error, reason)
	}
	h.requests.Add(ctx, 1, metric.WithAttributes(attrs...))
	h.duration.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(attrs...))

	if status != http.StatusOK {
		// One line per denial (no token contents): why, and which path.
		slog.Info("deny", "status", status, "reason", reason, "uri", logPath(req.Header.Get(uriHeader)))
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

func (h *Handler) decide(ctx context.Context, req *http.Request) (int, string, string) {
	raw := bearer(req.Header.Get(tokenHeader))
	if raw == "" {
		return http.StatusUnauthorized, "no_token", ""
	}
	claims, err := h.Verifier.Verify(ctx, raw)
	if err != nil {
		return http.StatusUnauthorized, "token_invalid", ""
	}
	d := h.Rules.Decide(RolesFromClaims(claims, h.ProjectID), req.Header.Get(uriHeader))
	if !d.Allowed {
		return http.StatusForbidden, d.Reason, ""
	}
	return http.StatusOK, d.Reason, d.Role
}
