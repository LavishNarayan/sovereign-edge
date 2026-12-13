package policy_test

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

func TestSignedPolicyBundleTamperAndRollbackRejection(t *testing.T) {
	t.Parallel()

	signer, err := policy.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	rogueSigner, err := policy.NewSigner()
	if err != nil {
		t.Fatal(err)
	}

	engine, err := policy.NewEngine(signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	b1, err := signer.BuildAndSignBundle(1, "bundle-v1", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	if err != nil {
		t.Fatalf("BuildAndSignBundle v1: %v", err)
	}
	if err := engine.VerifyAndReload(b1); err != nil {
		t.Fatalf("VerifyAndReload v1 failed: %v", err)
	}

	// 1. Tamper rule effect without re-signing -> SHA-256 digest mismatch
	tamperedRule := proto.Clone(b1).(*sovereignv1.PolicyBundle)
	tamperedRule.Version = 2
	tamperedRule.Rules[0].Effect = sovereignv1.PolicyEffect_POLICY_EFFECT_DENY
	if err := engine.VerifyAndReload(tamperedRule); !errors.Is(err, policy.ErrBundleDigestMismatch) {
		t.Fatalf("expected ErrBundleDigestMismatch on tampered rule, got: %v", err)
	}

	// 2. Flip 1 bit in Ed25519 signature -> signature verification failure
	b2, err := signer.BuildAndSignBundle(2, "bundle-v2", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	if err != nil {
		t.Fatal(err)
	}
	badSig := proto.Clone(b2).(*sovereignv1.PolicyBundle)
	badSig.SignatureEd25519[11] ^= 0x04
	if err := engine.VerifyAndReload(badSig); !errors.Is(err, policy.ErrInvalidBundleSignature) {
		t.Fatalf("expected ErrInvalidBundleSignature on flipped signature bit, got: %v", err)
	}

	// 3. Bundle signed by untrusted rogue signer -> rejected
	rogueBundle, err := rogueSigner.BuildAndSignBundle(2, "bundle-rogue", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.VerifyAndReload(rogueBundle); !errors.Is(err, policy.ErrInvalidBundleSignature) {
		t.Fatalf("expected ErrInvalidBundleSignature for rogue signer, got: %v", err)
	}

	// 4. Load valid v2, then reject duplicate v2 and rollback v1
	if err := engine.VerifyAndReload(b2); err != nil {
		t.Fatalf("VerifyAndReload v2 failed: %v", err)
	}
	if err := engine.VerifyAndReload(b2); !errors.Is(err, policy.ErrPolicyVersionRollback) {
		t.Fatalf("expected duplicate version rejection, got: %v", err)
	}
	if err := engine.VerifyAndReload(b1); !errors.Is(err, policy.ErrPolicyVersionRollback) {
		t.Fatalf("expected rollback v1 rejection, got: %v", err)
	}
	if engine.ActiveVersion() != 2 {
		t.Fatalf("expected active version 2, got %d", engine.ActiveVersion())
	}
}

func TestComplianceRegimesMatrixGDPRDPDPAndFedRAMP(t *testing.T) {
	t.Parallel()

	signer, _ := policy.NewSigner()
	engine, _ := policy.NewEngine(signer.PublicKey)
	bundle, err := signer.BuildAndSignBundle(1, "prod-v1", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.VerifyAndReload(bundle); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		in         policy.EvalInput
		wantEffect sovereignv1.PolicyEffect
		wantRegime sovereignv1.ComplianceRegime
		wantReason string
	}{
		{
			name: "GDPR_EU intra-region SOVEREIGN_STRICT allowed",
			in: policy.EvalInput{
				SourceRegion:      region.EUCentral,
				DestinationRegion: region.EUCentral,
				SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			wantReason: policy.ReasonAllowedRuleMatch,
		},
		{
			name: "GDPR_EU cross-border EU->US RESTRICTED_PII blocked and quarantined",
			in: policy.EvalInput{
				SourceRegion:      region.EUCentral,
				DestinationRegion: region.USEast,
				SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			wantReason: policy.ReasonGDPRCrossBorderProhibited,
		},
		{
			name: "GDPR_EU cross-border EU->US PUBLIC allowed",
			in: policy.EvalInput{
				SourceRegion:      region.EUCentral,
				DestinationRegion: region.USEast,
				SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			wantReason: policy.ReasonAllowedRuleMatch,
		},
		{
			name: "DPDP_IN general consumer RESTRICTED_PII to non-negative-list EU allowed (Sec 16)",
			in: policy.EvalInput{
				SourceRegion:      region.INWest,
				DestinationRegion: region.EUCentral,
				SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				EgressTarget:      "analytics-eu",
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			wantReason: policy.ReasonAllowedRuleMatch,
		},
		{
			name: "DPDP_IN RBI Payment Sectoral Localization overrides Sec 16 even to EU",
			in: policy.EvalInput{
				SourceRegion:      region.INWest,
				DestinationRegion: region.EUCentral,
				SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				EgressTarget:      policy.SectorPaymentRBI,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			wantReason: policy.ReasonDPDPRBISectoralLocalization,
		},
		{
			name: "DPDP_IN RBI Payment data allowed domestically inside in-west",
			in: policy.EvalInput{
				SourceRegion:      region.INWest,
				DestinationRegion: region.INWest,
				SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
				EgressTarget:      policy.SectorPaymentRBI,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			wantReason: policy.ReasonAllowedRuleMatch,
		},
		{
			name: "DPDP_IN Section 16 negative-list destination cn-north blocked",
			in: policy.EvalInput{
				SourceRegion:      region.INWest,
				DestinationRegion: "cn-north",
				SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			wantReason: policy.ReasonDPDPSec16NegativeList,
		},
		{
			name: "DPDP_IN SOVEREIGN_STRICT cross-border blocked even to non-negative-list",
			in: policy.EvalInput{
				SourceRegion:      region.INWest,
				DestinationRegion: region.EUCentral,
				SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			wantReason: policy.ReasonDPDPSovereignStrictLocalized,
		},
		{
			name: "FEDRAMP_US intra-region SOVEREIGN_STRICT allowed",
			in: policy.EvalInput{
				SourceRegion:      region.USEast,
				DestinationRegion: region.USEast,
				SPIFFEID:          "spiffe://sovereign-edge/region/us-east/cluster/c1/node/us-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP,
			wantReason: policy.ReasonAllowedRuleMatch,
		},
		{
			name: "FEDRAMP_US cross-border US->EU SOVEREIGN_STRICT blocked",
			in: policy.EvalInput{
				SourceRegion:      region.USEast,
				DestinationRegion: region.EUCentral,
				SPIFFEID:          "spiffe://sovereign-edge/region/us-east/cluster/c1/node/us-1",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP,
			wantReason: policy.ReasonFedRAMPBoundaryIsolation,
		},
		{
			name: "SPIFFE workload region spoofing (US SPIFFE claiming EU source) quarantined",
			in: policy.EvalInput{
				SourceRegion:      region.EUCentral,
				DestinationRegion: region.EUCentral,
				SPIFFEID:          "spiffe://sovereign-edge/region/us-east/cluster/c1/node/rogue",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
			},
			wantEffect: sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			wantRegime: sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			wantReason: policy.ReasonSPIFFERegionSpoof,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := engine.Evaluate(tc.in)
			if dec.Effect != tc.wantEffect {
				t.Fatalf("got effect %v, want %v (reason=%s rule=%s)", dec.Effect, tc.wantEffect, dec.DenialReason, dec.MatchedRuleID)
			}
			if dec.Regime != tc.wantRegime {
				t.Fatalf("got regime %v, want %v", dec.Regime, tc.wantRegime)
			}
			if dec.DenialReason != tc.wantReason {
				t.Fatalf("got reason %q, want %q", dec.DenialReason, tc.wantReason)
			}
		})
	}
}

func TestConcurrentHotReloadAndCIDRTimeWindowRules(t *testing.T) {
	t.Parallel()

	signer, _ := policy.NewSigner()
	engine, _ := policy.NewEngine(signer.PublicKey)

	// Initial v1 rule requiring CIDR 10.42.0.0/16 and 08:00-18:00 UTC window
	rules := []*sovereignv1.JurisdictionRule{
		{
			RuleId:            "eu-cidr-window-allow",
			SourceRegion:      region.EUCentral,
			DestinationRegion: region.EUCentral,
			Classifications:   []sovereignv1.DataClassification{sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII},
			AllowedCidrs:      []string{"10.42.0.0/16"},
			ActiveWindow: &sovereignv1.TimeWindowUtc{
				StartHourUtc: 8,
				EndHourUtc:   18,
			},
			Regime:   sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			Effect:   sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority: 100,
		},
	}
	b1, err := signer.BuildAndSignBundle(1, "v1", time.Now().UTC().UnixNano(), rules)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.VerifyAndReload(b1); err != nil {
		t.Fatal(err)
	}

	noonUTC := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC).UnixNano()
	midnightUTC := time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC).UnixNano()

	// Valid CIDR + valid UTC window -> ALLOW
	d1 := engine.Evaluate(policy.EvalInput{
		SourceRegion:        region.EUCentral,
		DestinationRegion:   region.EUCentral,
		Classification:      sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		ClientIP:            "10.42.9.15",
		EvalTimestampUnixNs: noonUTC,
	})
	if d1.Effect != sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW {
		t.Fatalf("expected ALLOW inside CIDR & UTC window, got %+v", d1)
	}

	// Outside UTC window -> DEFAULT_DENY
	d2 := engine.Evaluate(policy.EvalInput{
		SourceRegion:        region.EUCentral,
		DestinationRegion:   region.EUCentral,
		Classification:      sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		ClientIP:            "10.42.9.15",
		EvalTimestampUnixNs: midnightUTC,
	})
	if d2.Effect != sovereignv1.PolicyEffect_POLICY_EFFECT_DENY || d2.MatchedRuleID != policy.MatchedRuleDefault {
		t.Fatalf("expected DEFAULT_DENY outside UTC window, got %+v", d2)
	}

	// Concurrent lock-free hot-reload stress: 16 reader goroutines + 1 writer publishing v2..v25
	var stopReaders atomic.Bool
	var wg sync.WaitGroup
	for r := 0; r < 16; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var lastVer uint64 = 1
			for !stopReaders.Load() {
				dec := engine.Evaluate(policy.EvalInput{
					SourceRegion:        region.EUCentral,
					DestinationRegion:   region.EUCentral,
					SPIFFEID:            "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1",
					Classification:      sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
					ClientIP:            "10.42.1.1",
					EvalTimestampUnixNs: noonUTC,
				})
				if dec.PolicyVersion < lastVer {
					t.Errorf("observed non-monotonic policy version %d < %d", dec.PolicyVersion, lastVer)
					return
				}
				lastVer = dec.PolicyVersion
			}
		}()
	}

	for v := uint64(2); v <= 25; v++ {
		bv, err := signer.BuildAndSignBundle(v, fmt.Sprintf("v%d", v), time.Now().UTC().UnixNano(), rules)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.VerifyAndReload(bv); err != nil {
			t.Fatalf("hot-reload v%d failed: %v", v, err)
		}
	}
	stopReaders.Store(true)
	wg.Wait()

	if engine.ActiveVersion() != 25 {
		t.Fatalf("expected final version 25, got %d", engine.ActiveVersion())
	}
}

func TestConcurrentPolicyLatencyPercentiles120k(t *testing.T) {
	signer, _ := policy.NewSigner()
	engine, _ := policy.NewEngine(signer.PublicKey)
	bundle, err := signer.BuildAndSignBundle(1, "bench-v1", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.VerifyAndReload(bundle); err != nil {
		t.Fatal(err)
	}

	inputs := []policy.EvalInput{
		{
			SourceRegion:      region.EUCentral,
			DestinationRegion: region.EUCentral,
			SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-01",
			Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		},
		{
			SourceRegion:      region.EUCentral,
			DestinationRegion: region.USEast,
			SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-02",
			Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		},
		{
			SourceRegion:      region.INWest,
			DestinationRegion: region.EUCentral,
			SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-01",
			Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
			EgressTarget:      policy.SectorPaymentRBI,
		},
		{
			SourceRegion:      region.USEast,
			DestinationRegion: region.USEast,
			SPIFFEID:          "spiffe://sovereign-edge/region/us-east/cluster/c1/node/us-01",
			Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		},
	}

	workers := runtime.GOMAXPROCS(0)
	if workers < 4 {
		workers = 4
	}
	// Measure per-evaluation latency across 120,000 samples (each sample averages a 32-eval
	// micro-quantum = 3,840,000 total evaluations) to resolve sub-100ns latency cleanly above
	// the ~100ns Windows QPC timer tick granularity.
	const quantum = 32
	evalsPerWorker := 120_000 / workers
	totalSamples := workers * evalsPerWorker
	totalEvals := totalSamples * quantum

	samplesNs := make([]uint64, totalSamples)
	var sinkEffects atomic.Uint64
	var wg sync.WaitGroup
	wallStart := time.Now()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			offset := workerIdx * evalsPerWorker
			var localAcc uint64
			for i := 0; i < evalsPerWorker; i++ {
				t0 := time.Now()
				for q := 0; q < quantum; q++ {
					dec := engine.Evaluate(inputs[(workerIdx+i+q)%len(inputs)])
					localAcc += uint64(dec.Effect)
				}
				elapsedNs := uint64(time.Since(t0).Nanoseconds())
				perEval := elapsedNs / quantum
				if perEval == 0 && elapsedNs > 0 {
					perEval = 1
				}
				samplesNs[offset+i] = perEval
			}
			sinkEffects.Add(localAcc)
		}(w)
	}
	wg.Wait()
	wallElapsed := time.Since(wallStart)

	sort.Slice(samplesNs, func(i, j int) bool { return samplesNs[i] < samplesNs[j] })
	p50 := samplesNs[int(float64(totalSamples)*0.50)]
	p95 := samplesNs[int(float64(totalSamples)*0.95)]
	p99 := samplesNs[int(float64(totalSamples)*0.99)]
	throughput := float64(totalEvals) / wallElapsed.Seconds()

	t.Logf("Concurrent Policy Evaluation (%d evals across %d workers): p50=%d ns (%.6f ms) | p95=%d ns (%.6f ms) | p99=%d ns (%.6f ms) | throughput=%.0f evals/sec (sink=%d)",
		totalEvals, workers,
		p50, float64(p50)/1e6,
		p95, float64(p95)/1e6,
		p99, float64(p99)/1e6,
		throughput,
		sinkEffects.Load(),
	)

	const oneMillisecondNs = 1_000_000
	if p99 >= oneMillisecondNs {
		t.Fatalf("policy p99 latency %d ns (%.3f ms) exceeded 1 ms SLO", p99, float64(p99)/1e6)
	}
}

func BenchmarkPolicyEvaluateConcurrent(b *testing.B) {
	signer, _ := policy.NewSigner()
	engine, _ := policy.NewEngine(signer.PublicKey)
	bundle, _ := signer.BuildAndSignBundle(1, "bench-v1", time.Now().UTC().UnixNano(), policy.DefaultSovereignRules())
	_ = engine.VerifyAndReload(bundle)

	in := policy.EvalInput{
		SourceRegion:      region.INWest,
		DestinationRegion: region.EUCentral,
		SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-01",
		Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		EgressTarget:      "analytics-eu",
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = engine.Evaluate(in)
		}
	})
}

// FuzzPolicyBundleAndEvaluate fuzzes Protobuf PolicyBundle decoding, Ed25519 signature verification,
// rule compilation, and fast-path evaluator inputs to guarantee zero panics on adversarial payloads.
func FuzzPolicyBundleAndEvaluate(f *testing.F) {
	signer, err := policy.NewSigner()
	if err != nil {
		f.Fatal(err)
	}
	validBundle, err := signer.BuildAndSignBundle(1, "fuzz-v1", 1_765_000_000_000_000_000, policy.DefaultSovereignRules())
	if err != nil {
		f.Fatal(err)
	}
	validBytes, err := proto.Marshal(validBundle)
	if err != nil {
		f.Fatal(err)
	}

	engine, err := policy.NewEngine(signer.PublicKey)
	if err != nil {
		f.Fatal(err)
	}
	_ = engine.VerifyAndReload(validBundle)

	f.Add(validBytes, "eu-central", "us-east", "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1", "SECTOR_PAYMENT_RBI", "10.0.0.1", int32(2), int64(1_765_000_000_000_000_000))
	f.Add([]byte{0x0a, 0x05, 0xff, 0x00, 0x01}, "in-west", "cn-north", "spiffe://evil/region/in-west/cluster/../node/x", "NEG_LIST:x", "not-an-ip", int32(99), int64(-500))
	f.Add([]byte{}, "", "", "", "", "::1", int32(0), int64(0))

	f.Fuzz(func(t *testing.T, rawBundle []byte, srcReg, dstReg, spiffeID, target, clientIP string, classInt int32, tsNs int64) {
		var candidate sovereignv1.PolicyBundle
		if err := proto.Unmarshal(rawBundle, &candidate); err == nil {
			_ = policy.VerifyBundle(&candidate, signer.PublicKey)
			_, _ = policy.CompileBundle(&candidate)
		}

		dec := engine.Evaluate(policy.EvalInput{
			SourceRegion:        srcReg,
			DestinationRegion:   dstReg,
			SPIFFEID:            spiffeID,
			Classification:      sovereignv1.DataClassification(classInt),
			EgressTarget:        target,
			ClientIP:            clientIP,
			EvalTimestampUnixNs: tsNs,
		})
		if dec.Effect == sovereignv1.PolicyEffect_POLICY_EFFECT_UNSPECIFIED {
			t.Fatal("evaluator must never return UNSPECIFIED policy effect")
		}
	})
}
