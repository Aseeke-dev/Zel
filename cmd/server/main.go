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

	"zel/internal/controlplane"
	"zel/internal/middleware"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	// 1. Initialize storage layer (swapped for PostgreSQL in Week 2)
	store := controlplane.NewMemoryStore()

	// 2. Initialize domain service and per-tenant rate limiter
	svc := controlplane.NewService(store)
	rateLimiter := middleware.NewTenantRateLimiter()

	// 3. Compose protection middleware chain: Authenticate Tenant -> Enforce Rate Limit
	authMiddleware := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return authMiddleware(rateLimiter.Middleware(next))
	}

	// 4. Register HTTP routes
	mux := http.NewServeMux()
	handler := controlplane.NewHandler(svc, rateLimiter)
	handler.RegisterRoutes(mux, protect)

	// 5. Wrap entire router with RequestID correlation middleware
	rootHandler := middleware.RequestID(mux)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	srv := &http.Server{
		Addr:         ":" + port,
		Handler:      rootHandler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Run server with graceful shutdown on SIGINT / SIGTERM
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("starting zel control plane server", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down zel control plane server")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
}
