package main

import (
	"context"
	"flag"
	"os/signal"
	"syscall"

	wigglenet "github.com/tibordp/wigglenet/internal"
	"github.com/tibordp/wigglenet/internal/config"
	"k8s.io/klog/v2"
)

func main() {
	klog.InitFlags(nil)
	defer klog.Flush()

	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Create logger and add to context
	logger := klog.NewKlogr()
	ctx = klog.NewContext(ctx, logger)

	if err := config.Validate(); err != nil {
		klog.Fatal(err)
	}

	wigglenet, err := wigglenet.New(ctx)
	if err != nil {
		klog.Fatal(err)
	}

	wigglenet.Run(ctx)
	logger.Info("gracefully terminated")
}
