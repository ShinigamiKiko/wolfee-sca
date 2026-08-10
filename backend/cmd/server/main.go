package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"sca-go/api"
	"sca-go/internal/auth"
	"sca-go/internal/config"
	httphandler "sca-go/internal/http"
	"sca-go/internal/modules"
	"sca-go/internal/modules/localdata"
	"sca-go/internal/notify"
	"sca-go/internal/repository"
	"sca-go/internal/service"
	"sca-go/internal/worker"
)

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags)
	cfg := loadStartupConfig(logger)
	grypeEnabled := os.Getenv("WOLFEE_GRYPE_HELPER")
	grypeBin := os.Getenv("WOLFEE_GRYPE_BIN")
	grypeDB := os.Getenv("WOLFEE_GRYPE_DB_DIR")
	if grypeBin == "" {
		grypeBin = "/usr/local/bin/grype"
	}
	if grypeDB == "" {
		grypeDB = "/data/grype/db"
	}
	logger.Printf("[grype] helper=%q bin=%q db_dir=%q", grypeEnabled, grypeBin, grypeDB)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	stores, cleanup, err := buildStores(ctx, cfg, logger)
	if err != nil {
		logger.Fatalf("[main] storage init failed: %v", err)
	}
	defer cleanup()

	scanAdapter := service.NewScannerAdapter()
	rulesAdapter := service.NewRulesEngineAdapter()
	svc := service.New(stores, scanAdapter, rulesAdapter)
	svc.SetBackgroundContext(ctx)
	svc.SetBOMRetention(cfg.BOMRetentionCount)
	if cfg.WebhookURL != "" {
		svc.SetNotifier(notify.New(notify.Config{
			URL:            cfg.WebhookURL,
			Kind:           notify.Kind(cfg.WebhookKind),
			OnlyActionable: cfg.WebhookOnlyActionable,
			BaseURL:        cfg.WebhookBaseURL,
		}, logger))
		logger.Printf("[notify] scan reports → %s webhook enabled", cfg.WebhookKind)
	}

	if err := auth.EnsureAdmin(ctx, stores.Users, stores.Teams, cfg.AdminPassword, logger); err != nil {
		logger.Fatalf("[main] auth bootstrap failed: %v", err)
	}
	jwtSecret, err := auth.EnsureJWTSecret(ctx, stores.Secrets, cfg.JWTSecret, logger)
	if err != nil {
		logger.Fatalf("[main] jwt secret init failed: %v", err)
	}
	issuer := auth.NewTokenIssuer(jwtSecret, cfg.JWTTTL)
	var ldapClient auth.LDAPAuthenticator
	if cfg.LDAPEnabled {
		ldapClient = auth.NewLDAPClient(auth.LDAPConfig{
			Enabled:            true,
			URL:                cfg.LDAPURL,
			StartTLS:           cfg.LDAPStartTLS,
			InsecureSkipVerify: cfg.LDAPInsecureSkipVerify,
			BindDN:             cfg.LDAPBindDN,
			BindPassword:       cfg.LDAPBindPassword,
			BaseDN:             cfg.LDAPBaseDN,
			UserFilter:         cfg.LDAPUserFilter,
			AttrMail:           cfg.LDAPAttrMail,
			AttrFullname:       cfg.LDAPAttrFullname,
		})
		logger.Printf("[auth] LDAP enabled url=%s base_dn=%s", cfg.LDAPURL, cfg.LDAPBaseDN)
	}
	svc.SetAuth(issuer, ldapClient, cfg.APIKey)
	if cfg.APIKey != "" {
		logger.Printf("[auth] DEPRECATED: global API_KEY is set; it acts as a superuser key. Create team API keys in the admin UI and remove it.")
	}

	api.SetRulesGetter(svc)

	prewarmDone := make(chan struct{})
	go func() {
		defer close(prewarmDone)
		logger.Println("[server] pre-loading local vuln data...")
		start := time.Now()
		var wg sync.WaitGroup
		wg.Add(7)
		go func() { defer wg.Done(); _ = localdata.KEVSet() }()
		go func() { defer wg.Done(); _ = localdata.EPSSMap() }()
		go func() { defer wg.Done(); _ = localdata.ToxicList() }()
		go func() { defer wg.Done(); _ = localdata.PoCIndex() }()
		go func() { defer wg.Done(); _ = localdata.MalwareIndex() }()
		go func() { defer wg.Done(); _ = modules.WarmOSVIndex() }()
		go func() { defer wg.Done(); _ = localdata.NVDIndex() }()
		wg.Wait()
		logger.Printf("[server] local vuln data ready (took %s)", time.Since(start).Round(time.Millisecond))
	}()

	api.SetReadyFunc(func() bool {
		select {
		case <-prewarmDone:
			return true
		default:
			return false
		}
	})

	if cfg.WorkerEnabled {
		if n, err := stores.Jobs.ResetStuckJobs(ctx); err != nil {
			logger.Printf("[worker] warn: failed to reset stuck jobs: %v", err)
		} else if n > 0 {
			logger.Printf("[worker] reset %d stuck PROCESSING jobs → PENDING", n)
			httphandler.RecordJobsResetAtStartup(n)
		}
		for i := 1; i <= cfg.WorkerConcurrency; i++ {
			w := worker.New(svc, logger)
			go func(workerID int) {
				select {
				case <-prewarmDone:
				case <-ctx.Done():
					return
				}
				logger.Printf("[worker-%d] started", workerID)
				w.Run(ctx)
			}(i)
		}
		go func() {
			select {
			case <-prewarmDone:
			case <-ctx.Done():
				return
			}
			worker.New(svc, logger).RunScheduler(ctx)
		}()
		logger.Printf("[worker] queued %d workers (will start after prewarm; poll interval: %s; max concurrency: 4)", cfg.WorkerConcurrency, cfg.WorkerPollInterval)

		go func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					n, err := stores.Jobs.ReclaimStuckJobs(ctx, cfg.WorkerStuckJobTimeout)
					if err != nil {
						logger.Printf("[worker] reaper: reclaim failed: %v", err)
					} else if n > 0 {
						logger.Printf("[worker] reaper: reclaimed %d stuck PROCESSING jobs (idle > %s) → PENDING", n, cfg.WorkerStuckJobTimeout)
					}
				}
			}
		}()
	}

	go func() {
		cleanup := func() {
			deleted, err := svc.PruneInactiveBranches(ctx, time.Now().UTC())
			if err != nil {
				logger.Printf("[branches] cleanup failed: %v", err)
				return
			}
			for _, branch := range deleted {
				logger.Printf("[branches] deleted inactive branch project=%s branch=%s last_activity=%s", branch.ProjectUUID, branch.Name, branch.LastActivityAt.Format(time.RFC3339))
			}
		}
		cleanup()
		t := time.NewTicker(1 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				modules.PruneAllPersistentCaches(ctx)
				cleanup()
			}
		}
	}()

	mux := http.NewServeMux()

	h := httphandler.NewWithAuthenticator(svc)
	h.SetReadyFunc(func() bool {
		select {
		case <-prewarmDone:
			return true
		default:
			return false
		}
	})
	h.RegisterRoutes(mux)

	mux.HandleFunc("/api/scan", h.WrapAuth(auth.ViewVulnerability, api.ScanHandler))

	handler := corsMiddleware(mux)
	handler = httphandler.LoggingMiddleware(logger, handler)

	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 320 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		logger.Printf("[server] listening on :%s  storage=%s", cfg.Port, storageMode(cfg))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatalf("[server] fatal: %v", err)
		}
	}()

	<-ctx.Done()
	logger.Println("[server] shutting down...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		logger.Printf("[server] shutdown error (forcing close): %v", err)
		_ = srv.Close()
	}
	if !svc.DrainBackground(8 * time.Second) {
		logger.Println("[server] proceeding with shutdown; some background tasks were cancelled mid-flight")
	}
	logger.Println("[server] stopped")
}

func buildStores(ctx context.Context, cfg config.Config, logger *log.Logger) (service.Stores, func(), error) {
	if !cfg.UsePostgres() {
		logger.Println("[store] no DATABASE_URL — using in-memory storage (data lost on restart)")
		memUsers, memTeams := repository.NewMemAuthStores()
		return service.Stores{
			Projects:      repository.NewMemProjectRepo(),
			Branches:      repository.NewMemProjectBranchRepo(),
			BOMs:          repository.NewMemBOMRepo(),
			Components:    repository.NewMemComponentRepo(),
			Edges:         repository.NewMemComponentEdgeRepo(),
			Findings:      repository.NewMemFindingRepo(),
			AnalysisAudit: repository.NewMemAnalysisAuditRepo(),
			Jobs:          repository.NewMemJobRepo(),
			Rules:         repository.NewMemRulesRepo(),
			ImageScans:    repository.NewMemImageScanRepo(),
			Users:         memUsers,
			Teams:         memTeams,
			APIKeys:       repository.NewMemAPIKeyRepo(),
			ACL:           repository.NewMemACLRepo(),
			Secrets:       repository.NewMemSecretsRepo(),
		}, func() {}, nil
	}

	logger.Println("[store] connecting to PostgreSQL...")
	pool, err := repository.NewPool(
		ctx, cfg.DatabaseURL,
		cfg.DBMaxOpenConns, cfg.DBMaxIdleConns, cfg.DBConnMaxLife,
	)
	if err != nil {
		return service.Stores{}, nil, fmt.Errorf("db connect: %w", err)
	}

	logger.Println("[store] running migrations...")
	if err := repository.Migrate(ctx, pool, logger); err != nil {
		pool.Close()
		return service.Stores{}, nil, fmt.Errorf("migrate: %w", err)
	}

	modules.AttachPersistence(pool)

	logger.Println("[store] PostgreSQL ready ✓")
	return service.Stores{
		Projects:      repository.NewPgProjectRepo(pool),
		Branches:      repository.NewPgProjectBranchRepo(pool),
		BOMs:          repository.NewPgBOMRepo(pool),
		Components:    repository.NewPgComponentRepo(pool),
		Edges:         repository.NewPgComponentEdgeRepo(pool),
		Findings:      repository.NewPgFindingRepo(pool),
		AnalysisAudit: repository.NewPgAnalysisAuditRepo(pool),
		Jobs:          repository.NewPgJobRepo(pool),
		Rules:         repository.NewPgRulesRepo(pool),
		ImageScans:    repository.NewPgImageScanRepo(pool),
		PortfolioGate: repository.NewPgPortfolioGateRepo(pool),
		Users:         repository.NewPgUserRepo(pool),
		Teams:         repository.NewPgTeamRepo(pool),
		APIKeys:       repository.NewPgAPIKeyRepo(pool),
		ACL:           repository.NewPgACLRepo(pool),
		Secrets:       repository.NewPgSecretsRepo(pool),
	}, func() { pool.Close() }, nil
}

func loadStartupConfig(logger *log.Logger) config.Config {
	allowMemory, _ := strconv.ParseBool(os.Getenv("WOLFEE_ALLOW_MEMORY_STORE"))
	cfg, err := config.Load()
	if err == nil {
		return cfg
	}
	if !allowMemory {
		logger.Fatalf("[main] %v\n"+
			"        Set DATABASE_URL, or pass WOLFEE_ALLOW_MEMORY_STORE=true\n"+
			"        for ephemeral in-memory storage (development only).", err)
	}
	logger.Println("[main] WARNING: starting in IN-MEMORY mode — all data is lost on restart")
	logger.Println("[main] WARNING: WOLFEE_ALLOW_MEMORY_STORE=true is set; remove it for production")
	return config.LoadWithMemoryFallback()
}

func storageMode(cfg config.Config) string {
	if cfg.UsePostgres() {
		return "postgres"
	}
	return "in-memory"
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if allowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Api-Key, X-CSRF-Token")
		}
		if r.Method == http.MethodOptions {
			if origin == "" || !allowedOrigin(origin) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func allowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	for _, candidate := range strings.Split(os.Getenv("WOLFEE_CORS_ORIGINS"), ",") {
		if strings.TrimSpace(candidate) == origin {
			return true
		}
	}
	return false
}
