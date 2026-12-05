package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	mcpadapter "zel/internal/adapter/mcp"
	restadapter "zel/internal/adapter/rest"
	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/gateway"
	"zel/internal/mcpserver"
	"zel/internal/middleware"
	"zel/internal/netguard"
	"zel/internal/policy"
	"zel/internal/registry"
	"zel/internal/vault"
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

	cipher, err := vault.NewCipherFromEnv(os.Getenv("ZEL_ENCRYPTION_KEY"))
	if err != nil {
		logger.Error("invalid ZEL_ENCRYPTION_KEY", "error", err)
		os.Exit(1)
	}

	netOpts := netguard.Options{
		AllowHTTP:            strings.EqualFold(os.Getenv("ZEL_ALLOW_INSECURE_HTTP"), "true"),
		AllowPrivateNetworks: strings.EqualFold(os.Getenv("ZEL_ALLOW_PRIVATE_NETWORKS"), "true"),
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
	vaultSvc := vault.NewService(pool, cipher)
	svc.ConfigureInteroperability(vaultSvc, netOpts)

	rateLimiter := middleware.NewTenantRateLimiter()

	authMiddleware := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return authMiddleware(rateLimiter.Middleware(next))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		dbOK := pool != nil && pool.Ping(ctx) == nil
		vaultOK := vaultSvc != nil && vaultSvc.IsReady()
		w.Header().Set("Content-Type", "application/json")
		if !dbOK || !vaultOK {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "not_ready", "database": dbOK, "vault": vaultOK})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ready", "database": true, "vault": true})
	})

	handler := controlplane.NewHandler(svc, rateLimiter)
	handler.RegisterRoutes(mux, protect)
	handler.RegisterPolicyRoutes(mux, protect)

	registrySvc := registry.NewService(pool)
	registryHandler := registry.NewHandler(registrySvc)
	registryHandler.RegisterRoutes(mux, protect)

	gwLimiter := gateway.NewExecutionLimiter(gateway.DefaultWorkspaceExecutionRPM)
	gwRouter := gateway.NewRouter()
	authInjector := gateway.NewAuthInjector()
	gwRouter.RegisterProtocolAdapter(gateway.ProtocolREST, restadapter.NewAdapter(authInjector))
	gwRouter.RegisterProtocolAdapter(gateway.ProtocolMCP, mcpadapter.NewExecutor(authInjector))
	gwEngine := gateway.NewEngineFull(
		pool,
		gwLimiter,
		gwRouter,
		vaultSvc,
		policy.NewEngine(pool),
		gateway.NewPGAuditRecorder(pool),
	)
	gwHandler := gateway.NewHandler(gwEngine)
	mcpHandler := mcpserver.NewHandler(pool, gwEngine)
	handler.SetOnAgentRevoked(mcpHandler.InvalidateActorSessions)
	handler.SetOnCredentialRevoked(func(workspaceID, credentialID string) {
		vaultSvc.InvalidateCredential(workspaceID, credentialID)
		authInjector.InvalidateOAuthToken(workspaceID, credentialID)
	})
	handler.SetOnApplicationRevoked(func(workspaceID, applicationID string) {
		vaultSvc.InvalidateApplication(workspaceID, applicationID)
		mcpHandler.InvalidateWorkspaceSessions(workspaceID)
	})
	handler.RegisterAgentRoutes(mux, protect)
	handler.RegisterObservabilityRoutes(mux)

	agentAuth := middleware.NewPGAgentAuthenticator(pool)
	agentAndDeveloperAuth := middleware.AgentOrDeveloperAuth(agentAuth, protect)
	agentAndDeveloperProtect := func(next http.Handler) http.Handler {
		return agentAndDeveloperAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, isAgent := middleware.AgentFromContext(r.Context()); isAgent {
				rateLimiter.Middleware(next).ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
	gwHandler.RegisterRoutes(mux, agentAndDeveloperProtect)
	mcpHandler.RegisterRoutes(mux, agentAndDeveloperProtect)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           middleware.RequestID(middleware.StructuredAccessLogger(os.Stdout)(mux)),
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

	logger.Info("shutdown signal received; draining HTTP requests")

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http server graceful shutdown error", "error", err)
	}

	logger.Info("zel control plane stopped cleanly")
}
