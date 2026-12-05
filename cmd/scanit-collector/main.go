// Command scanit-collector runs where something is visible: it drives the
// collection engines, normalises what they see into observations and pushes
// them to a scanit server. It only ever dials out.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"scanit.local/scanit/internal/collector/cli"
)

func main() {
	if code, ran := runService(os.Args[1:]); ran {
		os.Exit(code)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Main(ctx, os.Args[1:], cli.Env{})
	stop()
	os.Exit(code)
}
