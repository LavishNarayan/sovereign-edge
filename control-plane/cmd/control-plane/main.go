package main

import (
	"fmt"
	"os"

	"github.com/sovereign-edge/sovereign-edge/control-plane/pkg/region"
)

func main() {
	reg := os.Getenv("SOVEREIGN_CONTROL_NODE_ID")
	if reg == "" {
		reg = "cp-node-1"
	}
	fmt.Printf("sovereign-control-plane node=%s regions=%v\n", reg, region.SupportedRegions())
}
