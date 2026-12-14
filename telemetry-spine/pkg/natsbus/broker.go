// Package natsbus implements the Region-Isolated NATS JetStream Telemetry Backbone,
// enforcing strict per-region NATS Accounts (EU_CENTRAL, IN_WEST, US_EAST, plus SYS)
// with zero cross-account exports/imports and JetStream Msg-Id deduplication.
package natsbus

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

var (
	ErrUnknownRegionalAccount    = errors.New("unknown sovereign region for NATS account")
	ErrRegionalBoundaryViolation = errors.New("cross-region NATS publish blocked by sovereign boundary guard")
)

// AccountCredentials stores isolated per-account authentication credentials.
type AccountCredentials struct {
	AccountName string
	Username    string
	Password    string
}

// EmbeddedBroker runs an in-process multi-account NATS JetStream broker with strict account isolation.
type EmbeddedBroker struct {
	srv       *natsserver.Server
	clientURL string
	creds     map[string]AccountCredentials // region -> isolated account credentials
	sysCreds  AccountCredentials
	confPath  string
	closeOnce sync.Once
}

// RegionAccountName maps a canonical region identifier to its isolated NATS Account name.
func RegionAccountName(reg string) (string, error) {
	switch reg {
	case region.EUCentral:
		return "EU_CENTRAL", nil
	case region.INWest:
		return "IN_WEST", nil
	case region.USEast:
		return "US_EAST", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnknownRegionalAccount, reg)
	}
}

// RegionStreamName returns the canonical isolated JetStream stream name for a sovereign region.
func RegionStreamName(reg string) (string, error) {
	acc, err := RegionAccountName(reg)
	if err != nil {
		return "", err
	}
	return "SOVEREIGN_" + acc, nil
}

// StartEmbeddedMultiAccountBroker boots a real embedded NATS JetStream server configured with
// SYS, EU_CENTRAL, IN_WEST, and US_EAST accounts having ZERO cross-account exports or imports.
func StartEmbeddedMultiAccountBroker(storeDir string) (*EmbeddedBroker, error) {
	if storeDir == "" {
		return nil, errors.New("JetStream storeDir is required")
	}
	jsDir := filepath.Join(storeDir, "jetstream")
	if err := os.MkdirAll(jsDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir jetstream store: %w", err)
	}

	sysCreds := AccountCredentials{AccountName: "SYS", Username: "sys-admin", Password: randomHexToken(16)}
	regCreds := make(map[string]AccountCredentials, 3)
	for _, r := range region.SupportedRegions() {
		accName, _ := RegionAccountName(r)
		regCreds[r] = AccountCredentials{
			AccountName: accName,
			Username:    r + "-svc",
			Password:    randomHexToken(16),
		}
	}

	// Use forward slashes in store_dir so Windows paths never trigger backslash escapes in NATS config parser
	slashStoreDir := filepath.ToSlash(jsDir)
	euC := regCreds[region.EUCentral]
	inC := regCreds[region.INWest]
	usC := regCreds[region.USEast]

	confContent := fmt.Sprintf(`
host: "127.0.0.1"
port: -1
max_payload: 2097152

jetstream {
  store_dir: "%s"
  max_mem: 134217728
  max_file: 1073741824
}

system_account: SYS

accounts {
  SYS {
    users: [ { user: "%s", password: "%s" } ]
  }
  EU_CENTRAL {
    jetstream: enabled
    users: [ { user: "%s", password: "%s" } ]
  }
  IN_WEST {
    jetstream: enabled
    users: [ { user: "%s", password: "%s" } ]
  }
  US_EAST {
    jetstream: enabled
    users: [ { user: "%s", password: "%s" } ]
  }
}
`, slashStoreDir,
		sysCreds.Username, sysCreds.Password,
		euC.Username, euC.Password,
		inC.Username, inC.Password,
		usC.Username, usC.Password,
	)

	confPath := filepath.Join(storeDir, "nats-embedded.conf")
	if err := os.WriteFile(confPath, []byte(strings.TrimSpace(confContent)), 0o600); err != nil {
		return nil, fmt.Errorf("write embedded nats config: %w", err)
	}

	opts, err := natsserver.ProcessConfigFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("parse embedded nats config: %w", err)
	}
	opts.NoLog = true
	opts.NoSigs = true

	srv, err := natsserver.NewServer(opts)
	if err != nil {
		return nil, fmt.Errorf("init embedded nats server: %w", err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(5 * time.Second) {
		srv.Shutdown()
		return nil, errors.New("embedded NATS JetStream broker failed to become ready within 5s")
	}

	return &EmbeddedBroker{
		srv:       srv,
		clientURL: srv.ClientURL(),
		creds:     regCreds,
		sysCreds:  sysCreds,
		confPath:  confPath,
	}, nil
}

// ClientURL returns the bound NATS TCP URL (e.g., "nats://127.0.0.1:54321").
func (b *EmbeddedBroker) ClientURL() string { return b.clientURL }

// ConnectRegion opens a NATS connection strictly authenticated into reg's isolated NATS Account.
func (b *EmbeddedBroker) ConnectRegion(reg, clientName string) (*nats.Conn, error) {
	c, ok := b.creds[reg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownRegionalAccount, reg)
	}
	return nats.Connect(
		b.clientURL,
		nats.UserInfo(c.Username, c.Password),
		nats.Name(clientName),
		nats.Timeout(3*time.Second),
	)
}

// Close shuts down the embedded NATS JetStream broker and waits until all file handles are released.
func (b *EmbeddedBroker) Close() {
	b.closeOnce.Do(func() {
		if b.srv != nil {
			b.srv.Shutdown()
			b.srv.WaitForShutdown()
		}
	})
}

func randomHexToken(byteLen int) string {
	buf := make([]byte, byteLen)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
