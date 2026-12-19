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

	"github.com/gagarinveles-cloud/gneuro-delivery/internal/auth"
	"github.com/gagarinveles-cloud/gneuro-delivery/internal/config"
	"github.com/gagarinveles-cloud/gneuro-delivery/internal/db"
	"github.com/gagarinveles-cloud/gneuro-delivery/internal/httpapi"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration rejected", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("database connection failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := db.VerifyRuntimeRole(ctx, pool, cfg.ExpectedDBRole); err != nil {
		logger.Error("database role rejected", "error", err)
		os.Exit(1)
	}

	jwks, err := auth.NewJWKS(cfg.JWKSURL, &http.Client{Timeout: 5 * time.Second}, 10*time.Minute)
	if err != nil {
		logger.Error("JWKS verifier initialization failed", "error", err)
		os.Exit(1)
	}
	identity := db.NewIdentityResolver(pool)
	jwtVerifier := auth.NewJWTVerifier(jwks, cfg.JWTIssuer)

	handler := httpapi.New(logger, pool, jwtVerifier, identity)
	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("control API listening", "addr", cfg.HTTPAddr)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("HTTP shutdown failed", "error", err)
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP server stopped", "error", err)
			os.Exit(1)
		}
	}
}
