package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"intelsy-opa-auth/internal/app"
	"intelsy-opa-auth/internal/config"

	"go.uber.org/zap"
)

func Main() {
	logger, err := zap.NewProduction()
	if err != nil {
		if _, writeErr := fmt.Fprintf(os.Stderr, "build logger: %v\n", err); writeErr != nil {
			panic(writeErr)
		}
		os.Exit(1)
	}
	undoGlobals := zap.ReplaceGlobals(logger)
	defer undoGlobals()
	defer syncLogger(logger)

	cfg := config.FromEnv()
	srv, err := app.NewServer(cfg, logger)
	if err != nil {
		logger.Error("build server", zap.Error(err))
		exit(logger, 1)
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		logger.Info("http server started", zap.String("addr", cfg.HTTPAddr))
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listen and serve", zap.Error(err))
			exit(logger, 1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("shutdown server", zap.Error(err))
		exit(logger, 1)
	}
}

func exit(logger *zap.Logger, code int) {
	syncLogger(logger)
	os.Exit(code)
}

func syncLogger(logger *zap.Logger) {
	if err := logger.Sync(); err != nil {
		if _, writeErr := fmt.Fprintf(os.Stderr, "sync logger: %v\n", err); writeErr != nil {
			panic(writeErr)
		}
	}
}
