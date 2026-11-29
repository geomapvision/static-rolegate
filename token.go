package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const genericRolesClaim = "urn:zitadel:iam:org:project:roles"

// Verifier turns a raw access token into its claims, or fails.
type Verifier interface {
	Verify(ctx context.Context, raw string) (map[string]json.RawMessage, error)
}

// oidcVerifier checks signature (Zitadel JWKS), issuer, expiry, audience and
// authorized party.
type oidcVerifier struct {
	v        *oidc.IDTokenVerifier
	client   *http.Client
	clientID string
}

// NewOIDCVerifier discovers the issuer and verifies JWT access tokens whose
// audience contains the given client id (Zitadel puts both the client id and
// the project id into the aud of a JWT access token).
func NewOIDCVerifier(ctx context.Context, issuer, audience string) (Verifier, error) {
	meter := otel.Meter("static-rolegate")
	dur, err := meter.Float64Histogram("static_rolegate.oidc_fetch.duration",
		metric.WithUnit("s"), metric.WithDescription("Outbound OIDC fetch time"))
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &oidcFetchTransport{
			base:     http.DefaultTransport,
			tracer:   otel.Tracer("static-rolegate"),
			duration: dur,
		},
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery %s: %w", issuer, err)
	}
	return &oidcVerifier{
		v:        p.Verifier(&oidc.Config{ClientID: audience}),
		client:   client,
		clientID: audience,
	}, nil
}

func (o *oidcVerifier) Verify(ctx context.Context, raw string) (map[string]json.RawMessage, error) {
	tok, err := o.v.Verify(oidc.ClientContext(ctx, o.client), raw)
	if err != nil {
		return nil, err
	}
	var claims map[string]json.RawMessage
	if err := tok.Claims(&claims); err != nil {
		return nil, err
	}
	if err := checkAuthorizedParty(claims, o.clientID); err != nil {
		return nil, err
	}
	return claims, nil
}

// checkAuthorizedParty makes sure the token was issued to THIS client, not
// just that the audience contains it (another app of the same project can
// carry the client id or the project id in aud). The first claim present
// decides: azp (OIDC authorized party), then client_id (Zitadel JWT access
// tokens carry client_id and no azp, with aud = [client id, project ids...]).
// With neither, the audience must be exactly the client id.
func checkAuthorizedParty(claims map[string]json.RawMessage, clientID string) error {
	for _, name := range []string{"azp", "client_id"} {
		raw, ok := claims[name]
		if !ok {
			continue
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("%s claim: %w", name, err)
		}
		if v != clientID {
			return fmt.Errorf("%s %q is not the client id", name, v)
		}
		return nil
	}
	var aud string
	if err := json.Unmarshal(claims["aud"], &aud); err == nil {
		if aud != clientID {
			return fmt.Errorf("aud %q is not the client id", aud)
		}
		return nil
	}
	var auds []string
	if err := json.Unmarshal(claims["aud"], &auds); err != nil {
		return fmt.Errorf("aud claim: %w", err)
	}
	if len(auds) != 1 || auds[0] != clientID {
		return fmt.Errorf("aud must be exactly the client id")
	}
	return nil
}

// validateOIDCConfig rejects settings that cannot be safe at startup.
func validateOIDCConfig(issuer, audience, projectID string) error {
	if issuer == "" {
		return fmt.Errorf("OIDC_ISSUER must be set")
	}
	if audience == "" {
		return fmt.Errorf("OIDC_AUDIENCE must be set")
	}
	if projectID != "" && audience == projectID {
		return fmt.Errorf("OIDC_AUDIENCE must not equal ZITADEL_PROJECT_ID")
	}
	return nil
}

// oidcFetchTransport records one span and one duration sample per outbound
// OIDC request (discovery or JWKS).
type oidcFetchTransport struct {
	base     http.RoundTripper
	tracer   trace.Tracer
	duration metric.Float64Histogram
}

func (t *oidcFetchTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, span := t.tracer.Start(req.Context(), "static_rolegate.oidc_fetch")
	defer span.End()
	start := time.Now()

	kind := oidcFetchKind(req.URL.Path)
	status, outcome := "error", "error"
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "error")
	} else {
		status = strconv.Itoa(resp.StatusCode)
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			outcome = "ok"
		} else {
			span.SetStatus(codes.Error, resp.Status)
		}
	}
	attrs := []attribute.KeyValue{
		attribute.String("kind", kind),
		attribute.String("status", status),
		attribute.String("outcome", outcome),
	}
	span.SetAttributes(attrs...)
	t.duration.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(attrs...))
	return resp, err
}

// oidcFetchKind classifies an outbound OIDC request by its URL path.
func oidcFetchKind(p string) string {
	switch {
	case strings.Contains(p, ".well-known/openid-configuration"):
		return "discovery"
	case strings.Contains(p, "jwks"), strings.Contains(p, "keys"):
		return "jwks"
	default:
		return "other"
	}
}

// RolesFromClaims returns the role keys of the Zitadel roles claim. The claim
// is an object: {"role": {"<orgId>": "<org domain>"}}. When projectID is set
// only the project-scoped claim counts; without a project id the generic claim
// (which carries the roles of the token's own project) is used.
func RolesFromClaims(claims map[string]json.RawMessage, projectID string) map[string]bool {
	key := genericRolesClaim
	if projectID != "" {
		key = "urn:zitadel:iam:org:project:" + projectID + ":roles"
	}
	roles := map[string]bool{}
	raw := claims[key]
	if len(raw) == 0 {
		return roles
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return roles
	}
	for k := range obj {
		roles[k] = true
	}
	return roles
}

// bearer extracts the token from the oauth2-proxy header value, accepting an
// optional "Bearer " prefix.
func bearer(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return v
}
