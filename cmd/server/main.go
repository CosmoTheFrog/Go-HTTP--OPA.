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
	if err := Run(); err != nil {
		if writeErr := writeStderr(fmt.Errorf("server failed: %w", err)); writeErr != nil {
			os.Exit(1)
		}
		os.Exit(1)
	}
}

func Run() (runErr error) {
	logger, err := zap.NewProduction()
	if err != nil {
		return fmt.Errorf("build logger: %w", err)
	}
	undoGlobals := zap.ReplaceGlobals(logger)
	defer undoGlobals()
	defer func() {
		if err := syncLogger(logger); err != nil {
			if runErr != nil {
				runErr = errors.Join(runErr, err)
				return
			}
			runErr = err
		}
	}()

	cfg := config.FromEnv()
	srv, err := app.NewServer(cfg, logger)
	if err != nil {
		logger.Error("build server", zap.Error(err))
		return fmt.Errorf("build server: %w", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("http server started", zap.String("addr", cfg.HTTPAddr))
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("listen and serve", zap.Error(err))
			serverErr <- fmt.Errorf("listen and serve: %w", err)
			return
		}
		serverErr <- nil
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)

	select {
	case <-stop:
	case err := <-serverErr:
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(ctx); err != nil {
		logger.Error("shutdown server", zap.Error(err))
		return fmt.Errorf("shutdown server: %w", err)
	}

	if err := <-serverErr; err != nil {
		return err
	}
	return nil
}

func syncLogger(logger *zap.Logger) error {
	if err := logger.Sync(); err != nil {
		return fmt.Errorf("sync logger: %w", err)
	}
	return nil
}

func writeStderr(err error) error {
	if _, writeErr := fmt.Fprintf(os.Stderr, "%v\n", err); writeErr != nil {
		return fmt.Errorf("write stderr: %w", writeErr)
	}
	return nil
}
