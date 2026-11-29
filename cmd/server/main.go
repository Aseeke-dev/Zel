package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"zel/internal/controlplane"
	"zel/internal/crypto"
	"zel/internal/database"
	"zel/internal/github"
	"zel/internal/middleware"
	"zel/internal/worker"
)

const (
	defaultDatabaseURL = "postgres://zel:zel_dev_password@localhost:5433/zel_dev?sslmode=disable"
	defaultPort        = "8080"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultDatabaseURL
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}

	ctx := context.Background()
	pool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		logger.Error("failed to connect to postgres", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := database.RunMigrations(ctx, pool); err != nil {
		logger.Error("failed to run database migrations", "error", err)
		os.Exit(1)
	}
	logger.Info("database migrations up to date")

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	rateLimiter := middleware.NewTenantRateLimiter()

	authMiddleware := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return authMiddleware(rateLimiter.Middleware(next))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","service":"zel-control-plane"}` + "\n"))
	})

	cipher, err := crypto.NewCipherFromEnv(os.Getenv("ZEL_ENCRYPTION_KEY"))
	if err != nil {
		logger.Error("invalid ZEL_ENCRYPTION_KEY", "error", err)
		os.Exit(1)
	}

	ghClient := github.NewHTTPClient(
		os.Getenv("ZEL_GITHUB_OAUTH_URL"),
		os.Getenv("ZEL_GITHUB_API_URL"),
	)
	ghStore := github.NewStore(pool)
	ghSvc := github.NewService(ghStore, ghClient, cipher, github.Config{
		ClientID:      os.Getenv("ZEL_GITHUB_CLIENT_ID"),
		ClientSecret:  os.Getenv("ZEL_GITHUB_CLIENT_SECRET"),
		PublicBaseURL: os.Getenv("ZEL_PUBLIC_BASE_URL"),
	})
	ghSvc.SetDeploymentTrigger(svc)

	handler := controlplane.NewHandler(svc, rateLimiter)
	handler.SetGitHubService(ghSvc)
	handler.RegisterRoutes(mux, protect)

	// Start background deployment worker alongside the HTTP server.
	workerCtx, cancelWorker := context.WithCancel(context.Background())
	provisioner := worker.NewSimulatedProvisioner(200 * time.Millisecond)
	deploymentWorker := worker.NewDeploymentWorker(store, provisioner, worker.DefaultConfig(), logger)

	var workerWG sync.WaitGroup
	workerWG.Add(1)
	go func() {
		defer workerWG.Done()
		deploymentWorker.Start(workerCtx)
	}()

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           middleware.RequestID(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("zel control plane listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
			os.Exit(1)
		}
	}()

	stopSig := make(chan os.Signal, 1)
	signal.Notify(stopSig, os.Interrupt, syscall.SIGTERM)
	<-stopSig

	logger.Info("shutdown signal received; draining HTTP requests and background workers")

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http server graceful shutdown error", "error", err)
	}

	// Cancel worker polling loop and wait for any in-flight deployment job to finish cleanly.
	cancelWorker()
	workerWG.Wait()
	logger.Info("zel control plane stopped cleanly")
}
