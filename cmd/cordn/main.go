package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	cordnruntime "github.com/bitkarrot/cordn-go/runtime"
)

func main() {
	if err := run(); err != nil {
		slog.Error("cordn server stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	if err := cordnruntime.LoadDotEnvFiles(".env", ".env.local"); err != nil {
		return err
	}
	config, err := cordnruntime.LoadConfigFromEnv()
	if err != nil {
		return fmt.Errorf("read Cordn configuration: %w", err)
	}
	runtime, err := cordnruntime.New(config)
	if err != nil {
		return err
	}
	defer runtime.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runtime.StartAndWaitReady(ctx); err != nil {
		return fmt.Errorf("start Cordn runtime: %w", err)
	}
	slog.Info("Cordn coordinator ready",
		"server_pubkey", runtime.PublicKey(),
		"ready_relays", runtime.RelayStats().ReadyRelays,
		"persistent_identity", config.ServerPrivateKey != "",
	)
	<-ctx.Done()
	return runtime.Close()
}
