package main

import (
	"fmt"
	"os"

	"github.com/sovereign-edge/sovereign-edge/gateway/pkg/boundary"
)

func main() {
	reg := os.Getenv("SOVEREIGN_REGION")
	if reg == "" {
		reg = "eu-central"
	}
	cfg, err := boundary.NewConfig(reg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway config error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("sovereign-gateway region=%s min_tls=1.3 max_frame_bytes=%d\n", cfg.Region, cfg.MaxDecompressedPayloadBytes)
}
