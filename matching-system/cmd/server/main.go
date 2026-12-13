package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/hasegawa/matching-system/internal/api"
	"github.com/hasegawa/matching-system/internal/config"
	"github.com/hasegawa/matching-system/internal/engine"
	"github.com/hasegawa/matching-system/internal/queue"
	"github.com/hasegawa/matching-system/internal/security"
	"github.com/hasegawa/matching-system/internal/store"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	keyring, err := security.NewKeyRing(cfg.MasterKey)
	if err != nil {
		log.Fatalf("keyring init error: %v", err)
	}

	storage, err := security.NewSafeStorage(cfg.AvatarDir)
	if err != nil {
		log.Fatalf("safe storage init error: %v", err)
	}
	defer storage.Close()

	var backend queue.Backend
	var st store.Store

	if cfg.StandaloneMode {
		log.Printf("[boot] running in STANDALONE_MODE (in-memory Queue/PubSub + encrypted memory store)")
		backend = queue.NewMemoryBackend()
		st = store.NewMemoryStore(keyring)
	} else {
		var vkTLS *tls.Config
		if cfg.ValkeyTLSEnabled {
			vkTLS, err = config.BuildClientTLSConfig(cfg.ValkeyTLSCAFile)
			if err != nil {
				log.Fatalf("valkey tls error: %v", err)
			}
		}
		vk, err := queue.NewValkeyBackend(cfg.ValkeyAddr, cfg.ValkeyPassword, vkTLS)
		if err != nil {
			log.Fatalf("valkey connect error: %v", err)
		}
		backend = vk

		var sqlTLS *tls.Config
		if cfg.MySQLTLSEnabled {
			sqlTLS, err = config.BuildClientTLSConfig(cfg.MySQLTLSCAFile)
			if err != nil {
				log.Fatalf("mysql tls error: %v", err)
			}
		}
		ms, err := store.NewMySQLStore(cfg.MySQLDSN, sqlTLS, keyring)
		if err != nil {
			log.Fatalf("mysql connect error: %v", err)
		}
		st = ms
		log.Printf("[boot] connected to MySQL and Valkey (TLS mysql=%v valkey=%v)", cfg.MySQLTLSEnabled, cfg.ValkeyTLSEnabled)
	}
	defer backend.Close()
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := backend.EnsureGroups(ctx); err != nil {
		log.Fatalf("ensure stream groups error: %v", err)
	}

	matcher := engine.NewMatcher(backend, cfg.MatcherWorkers, cfg.BaseRatingWindow, cfg.MaxRatingWindow)
	persister := engine.NewPersister(backend, st, cfg.PersisterWorkers)

	var workerWG sync.WaitGroup
	workerWG.Add(2)
	go func() {
		defer workerWG.Done()
		matcher.Run(ctx)
	}()
	go func() {
		defer workerWG.Done()
		persister.Run(ctx)
	}()

	apiServer, err := api.NewServer(cfg, keyring, storage, backend, st)
	if err != nil {
		log.Fatalf("api server init error: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.TLSEnabled {
		tlsCfg, err := config.BuildServerTLSConfig(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Fatalf("server tls config error: %v", err)
		}
		httpSrv.TLSConfig = tlsCfg
	}

	go func() {
		log.Printf("[boot] listening on %s (tls=%v)", cfg.ListenAddr, cfg.TLSEnabled)
		var serveErr error
		if cfg.TLSEnabled {
			serveErr = httpSrv.ListenAndServeTLS("", "")
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", serveErr)
		}
	}()

	<-ctx.Done()
	log.Printf("[shutdown] draining server and workers...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)

	workerWG.Wait()
	log.Printf("[shutdown] clean exit")
}
