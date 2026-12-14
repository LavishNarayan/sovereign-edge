package natsbus_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/natsbus"
	"github.com/nats-io/nats.go"
)

func TestNATSJetStreamMultiAccountRegionalIsolationAndDeduplication(t *testing.T) {
	storeDir := t.TempDir()
	broker, err := natsbus.StartEmbeddedMultiAccountBroker(storeDir)
	if err != nil {
		t.Fatalf("StartEmbeddedMultiAccountBroker: %v", err)
	}
	defer broker.Close()

	euConn, err := broker.ConnectRegion(region.EUCentral, "eu-gateway-test")
	if err != nil {
		t.Fatalf("ConnectRegion(eu-central): %v", err)
	}
	defer euConn.Close()

	usConn, err := broker.ConnectRegion(region.USEast, "us-subscriber-probe")
	if err != nil {
		t.Fatalf("ConnectRegion(us-east): %v", err)
	}
	defer usConn.Close()

	inConn, err := broker.ConnectRegion(region.INWest, "in-subscriber-probe")
	if err != nil {
		t.Fatalf("ConnectRegion(in-west): %v", err)
	}
	defer inConn.Close()

	// 1. Subscribe aggressive cross-region eavesdroppers inside US_EAST and IN_WEST accounts on ALL sovereign subjects
	usSubAll, err := usConn.SubscribeSync("sovereign.>")
	if err != nil {
		t.Fatalf("US SubscribeSync(sovereign.>): %v", err)
	}
	defer func() { _ = usSubAll.Unsubscribe() }()

	usSubExactEU, err := usConn.SubscribeSync("sovereign.eu-central.telemetry.sovereign_strict")
	if err != nil {
		t.Fatalf("US SubscribeSync(exact EU subject): %v", err)
	}
	defer func() { _ = usSubExactEU.Unsubscribe() }()

	inSubAll, err := inConn.SubscribeSync("sovereign.>")
	if err != nil {
		t.Fatalf("IN SubscribeSync(sovereign.>): %v", err)
	}
	defer func() { _ = inSubAll.Unsubscribe() }()

	_ = usConn.Flush()
	_ = inConn.Flush()

	// 2. Initialize NATSRegionalSink in EU_CENTRAL account
	euSink, err := natsbus.NewNATSRegionalSink(natsbus.RegionalSinkConfig{
		Region:      region.EUCentral,
		Conn:        euConn,
		DedupWindow: 1 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewNATSRegionalSink(eu-central): %v", err)
	}

	// 3. Runtime Sovereign Boundary Guard: attempting to publish a us-east envelope into EU sink MUST fail
	badCrossEnv := &sovereignv1.EncryptedRegionalEnvelope{
		EnvelopeId:     "env-wrong-region",
		Region:         region.USEast,
		TenantId:       "tenant-eu-bank",
		Classification: sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		FirstSeqNo:     1,
		LastSeqNo:      5,
		EventCount:     5,
		Ciphertext:     []byte("ciphertext"),
	}
	if err := euSink.PublishEnvelope(context.Background(), badCrossEnv); !errors.Is(err, natsbus.ErrRegionalBoundaryViolation) {
		t.Fatalf("expected ErrRegionalBoundaryViolation on cross-region publish, got %v", err)
	}

	// 4. Publish valid EU_CENTRAL sovereign envelope AND replay duplicate batch to prove Nats-Msg-Id deduplication
	ctx := context.Background()
	euEnv := &sovereignv1.EncryptedRegionalEnvelope{
		EnvelopeId:     "env-eu-0001",
		Region:         region.EUCentral,
		TenantId:       "tenant-eu-bank",
		Classification: sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		FirstSeqNo:     1,
		LastSeqNo:      10,
		EventCount:     10,
		Ciphertext:     []byte("aes-256-gcm-sealed-eu-telemetry"),
	}
	if err := euSink.PublishEnvelope(ctx, euEnv); err != nil {
		t.Fatalf("first PublishEnvelope(euEnv): %v", err)
	}
	// Replay identical batch (e.g., edge WAL retry after transient ACK loss)
	if err := euSink.PublishEnvelope(ctx, euEnv); err != nil {
		t.Fatalf("duplicate PublishEnvelope(euEnv): %v", err)
	}

	if euSink.PublishedCount() != 1 {
		t.Fatalf("PublishedCount = %d, want 1", euSink.PublishedCount())
	}
	if euSink.DuplicatesCount() != 1 {
		t.Fatalf("DuplicatesCount = %d, want 1 (JetStream Nats-Msg-Id deduplication)", euSink.DuplicatesCount())
	}

	euJS, err := euConn.JetStream()
	if err != nil {
		t.Fatalf("euConn.JetStream: %v", err)
	}
	euInfo, err := euJS.StreamInfo(euSink.StreamName())
	if err != nil {
		t.Fatalf("euJS.StreamInfo: %v", err)
	}
	if euInfo.State.Msgs != 1 {
		t.Fatalf("EU JetStream stored Msgs = %d, want 1 after deduplication", euInfo.State.Msgs)
	}

	// 5. Prove US_EAST and IN_WEST wildcard & exact-subject subscribers received ZERO messages from EU_CENTRAL
	if msg, err := usSubAll.NextMsg(120 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
		t.Fatalf("CRITICAL CROSS-REGION LEAK: US_EAST wildcard received EU message: %+v (err=%v)", msg, err)
	}
	if msg, err := usSubExactEU.NextMsg(80 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
		t.Fatalf("CRITICAL CROSS-REGION LEAK: US_EAST exact subscriber received EU message: %+v (err=%v)", msg, err)
	}
	if msg, err := inSubAll.NextMsg(80 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
		t.Fatalf("CRITICAL CROSS-REGION LEAK: IN_WEST wildcard received EU message: %+v (err=%v)", msg, err)
	}

	// 6. Prove US_EAST cannot inspect or mirror EU_CENTRAL's JetStream stream across isolated accounts
	usJS, err := usConn.JetStream()
	if err != nil {
		t.Fatalf("usConn.JetStream: %v", err)
	}
	if _, err := usJS.StreamInfo(euSink.StreamName()); err == nil {
		t.Fatal("CRITICAL: US_EAST account was able to query EU_CENTRAL JetStream StreamInfo!")
	}

	// Attempt unauthorized cross-account JetStream stream mirror inside US_EAST targeting SOVEREIGN_EU_CENTRAL
	mirrorStream, mirrorErr := usJS.AddStream(&nats.StreamConfig{
		Name:   "UNAUTHORIZED_EU_MIRROR_IN_US",
		Mirror: &nats.StreamSource{Name: euSink.StreamName()},
	})
	if mirrorErr == nil && mirrorStream != nil {
		time.Sleep(120 * time.Millisecond)
		mInfo, iErr := usJS.StreamInfo("UNAUTHORIZED_EU_MIRROR_IN_US")
		if iErr == nil && mInfo.State.Msgs > 0 {
			t.Fatalf("CRITICAL: US_EAST JetStream mirror replicated %d messages from EU_CENTRAL!", mInfo.State.Msgs)
		}
	}

	t.Logf("Multi-account NATS JetStream isolation verified: EU_CENTRAL msgs=%d dedup=%d US_EAST_leaked=0 IN_WEST_leaked=0",
		euInfo.State.Msgs, euSink.DuplicatesCount())
}
