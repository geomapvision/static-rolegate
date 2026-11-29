// static-rolegate is the second Traefik ForwardAuth step of a static site: after
// oauth2-proxy has authenticated the user, it verifies the Zitadel access
// token (JWKS, issuer, audience, expiry) and maps the project roles to the
// path prefixes in rules.yaml. Default deny.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	shutdown, err := setupTelemetry(ctx)
	if err != nil {
		log.Error("telemetry", "err", err)
		os.Exit(1)
	}
	defer shutdown()

	rules, err := LoadRules(env("RULES_FILE", "/etc/static-rolegate/rules.yaml"))
	if err != nil {
		log.Error("rules", "err", err)
		os.Exit(1)
	}
	issuer, audience := os.Getenv("OIDC_ISSUER"), os.Getenv("OIDC_AUDIENCE")
	projectID := os.Getenv("ZITADEL_PROJECT_ID")
	if err := validateOIDCConfig(issuer, audience, projectID); err != nil {
		log.Error("oidc config", "err", err)
		os.Exit(1)
	}
	verifier, err := NewOIDCVerifier(ctx, issuer, audience)
	if err != nil {
		log.Error("oidc", "err", err)
		os.Exit(1)
	}
	h, err := NewHandler(rules, verifier, projectID)
	if err != nil {
		log.Error("handler", "err", err)
		os.Exit(1)
	}

	auth := &http.Server{Addr: env("LISTEN", ":8080"), Handler: h,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	health := &http.Server{Addr: env("HEALTH_LISTEN", ":8081"),
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})}

	for _, s := range []*http.Server{auth, health} {
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("listen", "addr", s.Addr, "err", err)
				stop()
			}
		}(s)
	}
	log.Info("started", "listen", auth.Addr, "health", health.Addr)
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = auth.Shutdown(sctx)
	_ = health.Shutdown(sctx)
}

// setupTelemetry uses the standard OTEL_* environment (OTEL_EXPORTER_OTLP_*,
// OTEL_TRACES_EXPORTER, OTEL_METRICS_EXPORTER); with no endpoint set the
// autoexport default is OTLP to localhost, so set OTEL_*_EXPORTER=none to
// disable.
func setupTelemetry(ctx context.Context) (func(), error) {
	se, err := autoexport.NewSpanExporter(ctx)
	if err != nil {
		return nil, err
	}
	mr, err := autoexport.NewMetricReader(ctx)
	if err != nil {
		return nil, err
	}
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(se))
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(mr))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	return func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tp.Shutdown(c)
		_ = mp.Shutdown(c)
	}, nil
}
