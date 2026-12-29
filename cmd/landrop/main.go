package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/dea1j/landrop/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	// Allow a second Ctrl+C to force immediate exit if graceful shutdown stalls.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stop()
		<-sigCh
		os.Exit(130)
	}()

	err := cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	signal.Stop(sigCh)

	if err != nil {
		if _, writeErr := fmt.Fprintf(os.Stderr, "error: %v\n", err); writeErr != nil {
			os.Exit(cli.ExitCode(err))
		}
		os.Exit(cli.ExitCode(err))
	}
}
