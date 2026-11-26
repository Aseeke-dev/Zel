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
	"zel/internal/database"
	"zel/internal/middleware"
)

const defaultDatabaseURL = "postgres://zel:zel_dev_password@localhost:5433/zel_dev?sslmode=disable"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Connect to PostgreSQL and apply pending embedded SQL migrations
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		databaseURL = defaultDatabaseURL
	}

	pool, err := database.ConnectPool(ctx, databaseURL)
	if err != nil {
		logger.Error("failed to connect to postgres", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := database.RunMigrations(ctx, pool); err != nil {
		logger.Error("failed to run database migrations", "error", err)
		os.Exit(1)
	}
	logger.Info("postgres connected and migrations verified")

	// 2. Initialize PostgreSQL repository, domain service, and per-tenant rate limiter
	store := controlplane.NewPostgresStore(pool)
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
