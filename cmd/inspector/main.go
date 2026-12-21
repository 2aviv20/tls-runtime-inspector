package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func run() error {
	pid := flag.Int("pid", 0, "Target process ID")
	libraryPath := flag.String(
		"lib",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"Path to OpenSSL library",
	)
	flag.Parse()

	if *pid <= 0 {
		return fmt.Errorf("a valid target PID is required")
	}

	inspector, err := NewInspector(*pid, *libraryPath)
	if err != nil {
		return err
	}
	defer inspector.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return inspector.Run(ctx)
}

// main is the only place that exits the process: log.Fatal skips deferred
// calls, so all cleanup must complete inside run.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
