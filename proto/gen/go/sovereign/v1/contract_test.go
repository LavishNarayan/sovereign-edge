package sovereignv1_test

import (
	"testing"

	sovereignv1 "github.com/sovereign-edge/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

func TestProtobufContractsRoundTrip(t *testing.T) {
	t.Parallel()

	batch := &sovereignv1.TelemetryBatch{
		BatchId:           "batch-phase0",
		NodeId:            "eu-node-01",
		SpiffeId:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-node-01",
		SourceRegion:      "eu-central",
		TargetRegion:      "eu-central",
		TenantId:          "tenant-01",
		FirstSeqNo:        1,
		LastSeqNo:         1,
		EventCount:        1,
		MaxClassification: sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		Codec:             sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
	}

	raw, err := proto.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal TelemetryBatch: %v", err)
	}
	var decoded sovereignv1.TelemetryBatch
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal TelemetryBatch: %v", err)
	}
	if decoded.GetSpiffeId() != batch.GetSpiffeId() || decoded.GetMaxClassification() != batch.GetMaxClassification() {
		t.Fatalf("roundtrip mismatch: got %+v", &decoded)
	}

	bundle := &sovereignv1.PolicyBundle{
		Version:  1,
		BundleId: "bundle-v1",
		Rules: []*sovereignv1.JurisdictionRule{
			{
				RuleId:            "eu-gdpr-strict",
				SourceRegion:      "eu-central",
				DestinationRegion: "eu-central",
				Classifications:   []sovereignv1.DataClassification{sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT},
				Regime:            sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
				Effect:            sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			},
		},
	}
	bRaw, err := proto.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal PolicyBundle: %v", err)
	}
	var bDecoded sovereignv1.PolicyBundle
	if err := proto.Unmarshal(bRaw, &bDecoded); err != nil {
		t.Fatalf("unmarshal PolicyBundle: %v", err)
	}
	if len(bDecoded.GetRules()) != 1 || bDecoded.GetRules()[0].GetRuleId() != "eu-gdpr-strict" {
		t.Fatalf("unexpected decoded bundle: %+v", &bDecoded)
	}
}
