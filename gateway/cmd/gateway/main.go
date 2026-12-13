package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/boundary"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/server"
)

func main() {
	reg := flag.String("region", envOrDefault("SOVEREIGN_REGION", "eu-central"), "Sovereign boundary region")
	gwID := flag.String("gateway-id", envOrDefault("SOVEREIGN_GATEWAY_ID", ""), "Gateway instance ID")
	grpcAddr := flag.String("grpc-addr", envOrDefault("SOVEREIGN_GATEWAY_GRPC_ADDR", "127.0.0.1:19443"), "TLS 1.3 mTLS gRPC bind address")
	healthAddr := flag.String("health-addr", envOrDefault("SOVEREIGN_GATEWAY_HEALTH_ADDR", "127.0.0.1:19080"), "HTTP /healthz & /readyz bind address")
	cpAddr := flag.String("control-plane-addr", envOrDefault("SOVEREIGN_CONTROL_PLANE_ADDR", ""), "Control Plane gRPC endpoint")
	checkCfg := flag.Bool("check-config", false, "Validate TLS 1.3 boundary & KMS config and exit")
	flag.Parse()

	bCfg, err := boundary.NewConfig(*reg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid gateway config: %v\n", err)
		os.Exit(1)
	}
	if *checkCfg {
		fmt.Printf("sovereign-gateway config OK region=%s min_tls=1.3 max_decompressed_bytes=%d\n",
			bCfg.Region, bCfg.MaxDecompressedPayloadBytes)
		return
	}

	// Self-contained standalone bootstrap when external PEM paths are not supplied
	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap PKI failed: %v\n", err)
		os.Exit(1)
	}
	icaPEM, err := auth.RegionalIntermediatePEM(*reg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "get intermediate CA failed: %v\n", err)
		os.Exit(1)
	}
	id := *gwID
	if id == "" {
		id = "gw-" + *reg
	}
	srvCert, srvKey, _, err := auth.IssueGatewayServerCertificate(*reg, id, nil, nil, 1*time.Hour, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "issue gateway server TLS cert failed: %v\n", err)
		os.Exit(1)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		fmt.Fprintf(os.Stderr, "init policy signer failed: %v\n", err)
		os.Exit(1)
	}
	initBundle, err := polSigner.BuildAndSignBundle(1, "default-v1", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	if err != nil {
		fmt.Fprintf(os.Stderr, "build default policy bundle failed: %v\n", err)
		os.Exit(1)
	}
	regKMS, err := kms.NewRegionalKMS(kms.Config{Region: *reg, GatewayID: id})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init regional KMS failed: %v\n", err)
		os.Exit(1)
	}
	defer regKMS.Close()

	gw, err := server.New(server.Config{
		Region:                  *reg,
		GatewayID:               id,
		GRPCListenAddr:          *grpcAddr,
		HealthListenAddr:        *healthAddr,
		ControlPlaneAddr:        *cpAddr,
		RootCAPEM:               auth.RootPEM,
		RegionalIntermediatePEM: icaPEM,
		ServerCertPEM:           srvCert,
		ServerKeyPEM:            srvKey,
		PolicyVerifyKey:         polSigner.PublicKey,
		InitialPolicyBundle:     initBundle,
		GeoVerifyKey:            auth.GeoVerifyKey,
		RegionalKMS:             regKMS,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "start gateway server failed: %v\n", err)
		os.Exit(1)
	}
	defer gw.Close()

	fmt.Printf("sovereign-gateway listening region=%s id=%s grpc_mtls=%s health=%s\n",
		*reg, id, gw.Addr(), gw.HealthAddr())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}

func envOrDefault(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
