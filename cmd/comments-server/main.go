package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ondrej-li/comments/internal/config"
	ccrypto "github.com/ondrej-li/comments/internal/crypto"
	"github.com/ondrej-li/comments/internal/mailer"
	"github.com/ondrej-li/comments/internal/server"
	"github.com/ondrej-li/comments/internal/store"
)

// version is the build stamp CI injects with -ldflags "-X main.version=<sha>".
// It is logged at startup so "what is running here?" has an answer without
// guessing from file mtimes.
var version = "dev"

func main() {
	cfgPath := flag.String("config", "/etc/comments/sites.toml", "path to TOML configuration file")
	showVersion := flag.Bool("version", false, "print the build version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Error("load config failed", "path", *cfgPath, "err", err)
		os.Exit(1)
	}

	magicPriv, err := ccrypto.LoadPrivateKey(cfg.Server.MagicKeyFile)
	if err != nil {
		logger.Error("load magic private key failed", "path", cfg.Server.MagicKeyFile, "err", err)
		os.Exit(1)
	}

	st, err := store.Open(cfg.Server.DBPath)
	if err != nil {
		logger.Error("open sqlite database failed", "path", cfg.Server.DBPath, "err", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	sender := &mailer.SMTPSender{
		Addr:     cfg.SMTP.Addr,
		Username: cfg.SMTP.Username,
		Password: cfg.SMTP.Password,
		StartTLS: cfg.SMTP.StartTLS,
		Timeout:  10 * time.Second,
		Helo:     cfg.SMTP.Helo,
	}

	srv := server.New(cfg, st, sender, magicPriv, server.Options{Logger: logger})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv.StartCleanup(ctx, time.Hour)

	httpServer := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("comments-server listening", "addr", cfg.Server.Listen, "sites", len(cfg.Sites), "version", version)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down comments-server")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown error", "err", err)
	}
}
