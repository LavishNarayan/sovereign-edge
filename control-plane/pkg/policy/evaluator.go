package policy

import (
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

const (
	regionSlotWildcard  = 0
	regionSlotEUCentral = 1
	regionSlotINWest    = 2
	regionSlotUSEast    = 3
	maxRegionSlots      = 4
	maxClassSlots       = 4
)

// DPDP Section 16 / Rule 15 Central Government negative-list restricted destinations.
var dpdpNegativeListRegions = map[string]struct{}{
	"cn-north":        {},
	"ru-central":      {},
	"restricted-zone": {},
	"untrusted-ext":   {},
}

// EvalInput is a stack-allocated zero-heap-escape request descriptor for hot-path policy evaluation.
type EvalInput struct {
	SourceRegion        string
	DestinationRegion   string
	SPIFFEID            string
	TenantID            string
	Classification      sovereignv1.DataClassification
	EgressTarget        string
	ClientIP            string
	EvalTimestampUnixNs int64
}

// EvalDecision is a stack-allocated deterministic policy evaluation outcome.
type EvalDecision struct {
	Effect         sovereignv1.PolicyEffect
	MatchedRuleID  string
	Regime         sovereignv1.ComplianceRegime
	EvalDurationNs uint64
	DenialReason   string
	PolicyVersion  uint64
}

type compiledTimeWindow struct {
	enabled        bool
	startHourUTC   uint32
	endHourUTC     uint32
	daysOfWeekMask uint32
}

type compiledRule struct {
	ruleID          string
	sourceRegion    string
	destRegion      string
	destNegated     bool // e.g., "!in-west" matches any destination != "in-west"
	destWildcard    bool // "*" matches any valid destination
	regime          sovereignv1.ComplianceRegime
	effect          sovereignv1.PolicyEffect
	priority        int32
	egressTargets   []string
	cidrs           []netip.Prefix
	window          compiledTimeWindow
}

// CompiledPolicy is an immutable, cache-friendly compiled rule index swappable via atomic.Pointer.
type CompiledPolicy struct {
	version  uint64
	bundleID string
	raw      *sovereignv1.PolicyBundle
	// 2D lookup table indexed by [sourceRegionSlot][DataClassification] sorted by priority DESC.
	buckets [maxRegionSlots][maxClassSlots][]compiledRule
}

// Version returns the immutable monotonic version of this compiled bundle.
func (c *CompiledPolicy) Version() uint64 { return c.version }

// Bundle returns a deep clone of the signed PolicyBundle backing this CompiledPolicy.
func (c *CompiledPolicy) Bundle() *sovereignv1.PolicyBundle {
	if c == nil || c.raw == nil {
		return nil
	}
	return proto.Clone(c.raw).(*sovereignv1.PolicyBundle)
}

// CompileBundle validates and pre-compiles a verified PolicyBundle into a fast-path index.
func CompileBundle(bundle *sovereignv1.PolicyBundle) (*CompiledPolicy, error) {
	if bundle == nil {
		return nil, ErrNilPolicyBundle
	}
	if bundle.Version == 0 {
		return nil, ErrInvalidPolicyVersion
	}

	cp := &CompiledPolicy{
		version:  bundle.Version,
		bundleID: bundle.BundleId,
		raw:      proto.Clone(bundle).(*sovereignv1.PolicyBundle),
	}

	type indexedRule struct {
		cr      compiledRule
		srcSlot int
		classes []int
	}
	parsedRules := make([]indexedRule, 0, len(bundle.Rules))

	for _, r := range bundle.Rules {
		if r == nil || strings.TrimSpace(r.RuleId) == "" {
			return nil, fmt.Errorf("%w: rule_id must not be empty", ErrInvalidRuleDefinition)
		}
		if r.Effect == sovereignv1.PolicyEffect_POLICY_EFFECT_UNSPECIFIED {
			return nil, fmt.Errorf("%w: rule %s has unspecified effect", ErrInvalidRuleDefinition, r.RuleId)
		}
		srcSlot, ok := regionToSlot(r.SourceRegion, true)
		if !ok {
			return nil, fmt.Errorf("%w: rule %s invalid source_region %q", ErrInvalidRuleDefinition, r.RuleId, r.SourceRegion)
		}

		destReg := r.DestinationRegion
		destWild := destReg == "*"
		destNeg := false
		if strings.HasPrefix(destReg, "!") {
			destNeg = true
			destReg = strings.TrimPrefix(destReg, "!")
			if destReg == "" {
				return nil, fmt.Errorf("%w: rule %s empty negated destination_region", ErrInvalidRuleDefinition, r.RuleId)
			}
		} else if destReg == "" {
			return nil, fmt.Errorf("%w: rule %s empty destination_region", ErrInvalidRuleDefinition, r.RuleId)
		}

		var cidrs []netip.Prefix
		for _, rawCIDR := range r.AllowedCidrs {
			pfx, err := netip.ParsePrefix(rawCIDR)
			if err != nil {
				return nil, fmt.Errorf("%w: rule %s invalid CIDR %q: %v", ErrInvalidRuleDefinition, r.RuleId, rawCIDR, err)
			}
			cidrs = append(cidrs, pfx)
		}

		var win compiledTimeWindow
		if r.ActiveWindow != nil {
			if r.ActiveWindow.StartHourUtc > 23 || r.ActiveWindow.EndHourUtc > 24 {
				return nil, fmt.Errorf("%w: rule %s invalid UTC hour bounds", ErrInvalidRuleDefinition, r.RuleId)
			}
			win = compiledTimeWindow{
				enabled:        true,
				startHourUTC:   r.ActiveWindow.StartHourUtc,
				endHourUTC:     r.ActiveWindow.EndHourUtc,
				daysOfWeekMask: r.ActiveWindow.DaysOfWeekMask,
			}
		}

		var classes []int
		if len(r.Classifications) == 0 {
			classes = []int{1, 2, 3}
		} else {
			for _, cl := range r.Classifications {
				cIdx := int(cl)
				if cIdx <= 0 || cIdx >= maxClassSlots {
					return nil, fmt.Errorf("%w: rule %s invalid classification %v", ErrInvalidRuleDefinition, r.RuleId, cl)
				}
				classes = append(classes, cIdx)
			}
		}

		cr := compiledRule{
			ruleID:        r.RuleId,
			sourceRegion:  r.SourceRegion,
			destRegion:    destReg,
			destNegated:   destNeg,
			destWildcard:  destWild,
			regime:        r.Regime,
			effect:        r.Effect,
			priority:      r.Priority,
			egressTargets: append([]string(nil), r.AllowedEgressTargets...),
			cidrs:         cidrs,
			window:        win,
		}
		parsedRules = append(parsedRules, indexedRule{cr: cr, srcSlot: srcSlot, classes: classes})
	}

	// Sort deterministically by (priority DESC, ruleID ASC)
	sort.Slice(parsedRules, func(i, j int) bool {
		if parsedRules[i].cr.priority != parsedRules[j].cr.priority {
			return parsedRules[i].cr.priority > parsedRules[j].cr.priority
		}
		return parsedRules[i].cr.ruleID < parsedRules[j].cr.ruleID
	})

	// Populate region-specific buckets (merging wildcard source rules into every concrete region slot
	// in exact priority order so runtime lookup only inspects ONE flat slice!).
	for _, ir := range parsedRules {
		targetRegionSlots := []int{ir.srcSlot}
		if ir.srcSlot == regionSlotWildcard {
			targetRegionSlots = []int{regionSlotWildcard, regionSlotEUCentral, regionSlotINWest, regionSlotUSEast}
		}
		for _, rs := range targetRegionSlots {
			for _, cs := range ir.classes {
				cp.buckets[rs][cs] = append(cp.buckets[rs][cs], ir.cr)
			}
		}
	}

	return cp, nil
}

// Engine executes lock-free sub-millisecond geo-fence policy evaluations and verifies Ed25519
// signatures and monotonic version numbers before atomic hot-reload swaps.
type Engine struct {
	trustedPubKey ed25519.PublicKey
	reloadMu      sync.Mutex
	active        atomic.Pointer[CompiledPolicy]
}

// NewEngine creates a policy evaluator pinned to the Control Plane Policy Ed25519 public key.
func NewEngine(trustedPubKey ed25519.PublicKey) (*Engine, error) {
	if len(trustedPubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key size %d", ErrInvalidBundleSignature, len(trustedPubKey))
	}
	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, trustedPubKey)
	return &Engine{trustedPubKey: pubCopy}, nil
}

// VerifyAndReload cryptographically verifies bundle authenticity and monotonic version progression
// before atomically swapping the live compiled rule table with zero reader blocking.
func (e *Engine) VerifyAndReload(bundle *sovereignv1.PolicyBundle) error {
	if err := VerifyBundle(bundle, e.trustedPubKey); err != nil {
		return err
	}
	compiled, err := CompileBundle(bundle)
	if err != nil {
		return err
	}

	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	if cur := e.active.Load(); cur != nil {
		if compiled.version <= cur.version {
			return fmt.Errorf("%w: incoming version %d <= active version %d",
				ErrPolicyVersionRollback, compiled.version, cur.version)
		}
	}
	e.active.Store(compiled)
	return nil
}

// ActiveVersion returns the currently loaded policy bundle version (0 if none loaded).
func (e *Engine) ActiveVersion() uint64 {
	if cur := e.active.Load(); cur != nil {
		return cur.version
	}
	return 0
}

// ActiveBundle returns a cloned copy of the currently active signed PolicyBundle.
func (e *Engine) ActiveBundle() *sovereignv1.PolicyBundle {
	if cur := e.active.Load(); cur != nil {
		return cur.Bundle()
	}
	return nil
}

// Evaluate executes a zero-lock, zero-allocation fast-path jurisdiction and compliance-regime check.
func (e *Engine) Evaluate(in EvalInput) EvalDecision {
	start := time.Now()
	cur := e.active.Load()
	var ver uint64
	if cur != nil {
		ver = cur.version
	}

	regime := regimeForSourceRegion(in.SourceRegion)

	// 1. Validate source region & classification
	srcSlot, srcValid := regionToSlot(in.SourceRegion, false)
	classSlot := int(in.Classification)
	if !srcValid || in.DestinationRegion == "" || classSlot <= 0 || classSlot >= maxClassSlots {
		return EvalDecision{
			Effect:         sovereignv1.PolicyEffect_POLICY_EFFECT_DENY,
			MatchedRuleID:  MatchedRuleDefault,
			Regime:         regime,
			EvalDurationNs: uint64(time.Since(start).Nanoseconds()),
			DenialReason:   ReasonInvalidRegionOrClass,
			PolicyVersion:  ver,
		}
	}

	// 2. Zero-allocation SPIFFE workload URI & source-region binding check (when SPIFFEID provided)
	if in.SPIFFEID != "" && !validateSPIFFESourceRegionFast(in.SPIFFEID, in.SourceRegion) {
		return EvalDecision{
			Effect:         sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			MatchedRuleID:  MatchedRuleGuardrail,
			Regime:         regime,
			EvalDurationNs: uint64(time.Since(start).Nanoseconds()),
			DenialReason:   ReasonSPIFFERegionSpoof,
			PolicyVersion:  ver,
		}
	}

	// 3. Enforce statutory compliance-regime hard guardrails BEFORE rule table lookup
	if blocked, effect, reason := evaluateStatutoryGuardrails(in, regime); blocked {
		return EvalDecision{
			Effect:         effect,
			MatchedRuleID:  MatchedRuleGuardrail,
			Regime:         regime,
			EvalDurationNs: uint64(time.Since(start).Nanoseconds()),
			DenialReason:   reason,
			PolicyVersion:  ver,
		}
	}

	// 4. If no bundle is loaded yet, enforce strict default-deny
	if cur == nil {
		return EvalDecision{
			Effect:         sovereignv1.PolicyEffect_POLICY_EFFECT_DENY,
			MatchedRuleID:  MatchedRuleDefault,
			Regime:         regime,
			EvalDurationNs: uint64(time.Since(start).Nanoseconds()),
			DenialReason:   ReasonDefaultDenyNoMatch,
			PolicyVersion:  0,
		}
	}

	// 5. Parse ClientIP once via zero-alloc netip.ParseAddr only if needed by CIDR rules
	var parsedIP netip.Addr
	var ipParsed, ipValid bool

	rules := cur.buckets[srcSlot][classSlot]
	for i := 0; i < len(rules); i++ {
		r := &rules[i]
		if !matchesDestination(r, in.DestinationRegion) {
			continue
		}
		if len(r.egressTargets) > 0 && !matchesEgressTarget(r.egressTargets, in.EgressTarget) {
			continue
		}
		if len(r.cidrs) > 0 {
			if !ipParsed {
				ipParsed = true
				if in.ClientIP != "" {
					if addr, err := netip.ParseAddr(in.ClientIP); err == nil {
						parsedIP = addr
						ipValid = true
					}
				}
			}
			if !ipValid || !matchesCIDRs(r.cidrs, parsedIP) {
				continue
			}
		}
		if r.window.enabled && !matchesTimeWindow(r.window, in.EvalTimestampUnixNs) {
			continue
		}

		effRegime := r.regime
		if effRegime == sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_UNSPECIFIED {
			effRegime = regime
		}
		reason := ReasonAllowedRuleMatch
		if r.effect != sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW {
			reason = ReasonExplicitRuleDeny
			if r.regime == sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP && isIndiaSectoralTarget(in.EgressTarget) {
				reason = ReasonDPDPRBISectoralLocalization
			}
		}
		return EvalDecision{
			Effect:         r.effect,
			MatchedRuleID:  r.ruleID,
			Regime:         effRegime,
			EvalDurationNs: uint64(time.Since(start).Nanoseconds()),
			DenialReason:   reason,
			PolicyVersion:  ver,
		}
	}

	// 6. Explicit Deny-by-Default fallback with regime-specific diagnostic reason code
	return EvalDecision{
		Effect:         defaultDenyEffectForMiss(in, regime),
		MatchedRuleID:  MatchedRuleDefault,
		Regime:         regime,
		EvalDurationNs: uint64(time.Since(start).Nanoseconds()),
		DenialReason:   defaultDenyReasonForMiss(in, regime),
		PolicyVersion:  ver,
	}
}

// EvaluateProto adapts a Protobuf EvaluatePolicyRequest to the zero-alloc evaluator.
func (e *Engine) EvaluateProto(req *sovereignv1.EvaluatePolicyRequest) *sovereignv1.EvaluatePolicyResponse {
	if req == nil {
		return &sovereignv1.EvaluatePolicyResponse{
			Effect:        sovereignv1.PolicyEffect_POLICY_EFFECT_DENY,
			MatchedRuleId: MatchedRuleDefault,
			DenialReason:  ReasonInvalidRegionOrClass,
		}
	}
	dec := e.Evaluate(EvalInput{
		SourceRegion:        req.GetSourceRegion(),
		DestinationRegion:   req.GetDestinationRegion(),
		SPIFFEID:            req.GetSpiffeId(),
		TenantID:            req.GetTenantId(),
		Classification:      req.GetClassification(),
		EgressTarget:        req.GetEgressTarget(),
		ClientIP:            req.GetClientIp(),
		EvalTimestampUnixNs: req.GetEvalTimestampUnixNs(),
	})
	var denial string
	if dec.Effect != sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW {
		denial = dec.DenialReason
	}
	return &sovereignv1.EvaluatePolicyResponse{
		Effect:         dec.Effect,
		MatchedRuleId:  dec.MatchedRuleID,
		Regime:         dec.Regime,
		EvalDurationNs: dec.EvalDurationNs,
		DenialReason:   denial,
		PolicyVersion:  dec.PolicyVersion,
	}
}

// evaluateStatutoryGuardrails enforces non-overridable jurisdictional invariants:
//   - India DPDP: RBI payment / health sectoral localization strictly to in-west, plus Section 16 negative-list block.
//   - US FedRAMP: SOVEREIGN_STRICT strictly isolated inside us-east.
func evaluateStatutoryGuardrails(in EvalInput, regime sovereignv1.ComplianceRegime) (bool, sovereignv1.PolicyEffect, string) {
	if in.SourceRegion == in.DestinationRegion {
		return false, 0, ""
	}

	switch regime {
	case sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP:
		// Layer 1: RBI Payment System Data Localization / Sectoral hard lock to in-west
		if isIndiaSectoralTarget(in.EgressTarget) {
			return true, sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE, ReasonDPDPRBISectoralLocalization
		}
		// Layer 2: DPDP Section 16 / Rule 15 Central Government Negative-List block
		if _, restricted := dpdpNegativeListRegions[in.DestinationRegion]; restricted || isDPDPNegativeTarget(in.EgressTarget) {
			if in.Classification >= sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII {
				return true, sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE, ReasonDPDPSec16NegativeList
			}
		}
		// Layer 3: SOVEREIGN_STRICT national data never leaves in-west
		if in.Classification == sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT {
			return true, sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE, ReasonDPDPSovereignStrictLocalized
		}

	case sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP:
		// FedRAMP High SOVEREIGN_STRICT workloads never egress outside us-east
		if in.Classification == sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT {
			return true, sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE, ReasonFedRAMPBoundaryIsolation
		}
	}

	return false, 0, ""
}

func defaultDenyEffectForMiss(in EvalInput, regime sovereignv1.ComplianceRegime) sovereignv1.PolicyEffect {
	if in.SourceRegion != in.DestinationRegion &&
		in.Classification >= sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII {
		switch regime {
		case sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP,
			sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP:
			return sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE
		}
	}
	return sovereignv1.PolicyEffect_POLICY_EFFECT_DENY
}

func defaultDenyReasonForMiss(in EvalInput, regime sovereignv1.ComplianceRegime) string {
	if in.SourceRegion != in.DestinationRegion &&
		in.Classification >= sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII {
		switch regime {
		case sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR:
			return ReasonGDPRCrossBorderProhibited
		case sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP:
			return ReasonFedRAMPBoundaryIsolation
		}
	}
	return ReasonDefaultDenyNoMatch
}

func isIndiaSectoralTarget(target string) bool {
	return target == SectorPaymentRBI ||
		target == SectorHealthIndia ||
		strings.HasPrefix(target, "SECTOR_PAYMENT_RBI:") ||
		strings.HasPrefix(target, "SECTOR_HEALTH_IN:")
}

func isDPDPNegativeTarget(target string) bool {
	return strings.HasPrefix(target, "NEG_LIST:")
}

func regimeForSourceRegion(reg string) sovereignv1.ComplianceRegime {
	switch reg {
	case region.EUCentral:
		return sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR
	case region.INWest:
		return sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP
	case region.USEast:
		return sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP
	default:
		return sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_UNSPECIFIED
	}
}

func regionToSlot(reg string, allowWildcard bool) (int, bool) {
	switch reg {
	case region.EUCentral:
		return regionSlotEUCentral, true
	case region.INWest:
		return regionSlotINWest, true
	case region.USEast:
		return regionSlotUSEast, true
	case "*":
		if allowWildcard {
			return regionSlotWildcard, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func matchesDestination(r *compiledRule, dest string) bool {
	if r.destWildcard {
		return region.IsValid(dest)
	}
	if r.destNegated {
		return dest != r.destRegion
	}
	return dest == r.destRegion
}

func matchesEgressTarget(allowed []string, target string) bool {
	for i := 0; i < len(allowed); i++ {
		pat := allowed[i]
		if pat == "*" || pat == target {
			return true
		}
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(target, pat[:len(pat)-1]) {
			return true
		}
	}
	return false
}

func matchesCIDRs(prefixes []netip.Prefix, addr netip.Addr) bool {
	for i := 0; i < len(prefixes); i++ {
		if prefixes[i].Contains(addr) {
			return true
		}
	}
	return false
}

func matchesTimeWindow(w compiledTimeWindow, tsNs int64) bool {
	if tsNs <= 0 {
		tsNs = time.Now().UTC().UnixNano()
	}
	sec := tsNs / 1_000_000_000
	if sec < 0 {
		return false
	}
	hourUTC := uint32((sec / 3600) % 24)
	// Unix epoch 1970-01-01 was Thursday (day 4 where Sunday=0..Saturday=6)
	dayOfWeek := uint32(((sec / 86400) + 4) % 7)

	if w.daysOfWeekMask != 0 && (w.daysOfWeekMask&(1<<dayOfWeek)) == 0 {
		return false
	}
	if w.startHourUTC <= w.endHourUTC {
		return hourUTC >= w.startHourUTC && hourUTC < w.endHourUTC
	}
	// Overnight UTC window (e.g., 22 -> 06)
	return hourUTC >= w.startHourUTC || hourUTC < w.endHourUTC
}

// validateSPIFFESourceRegionFast validates canonical spiffe://sovereign-edge/region/<expectedRegion>/cluster/<c>/node/<n>
// with zero heap allocations on the hot evaluation path.
func validateSPIFFESourceRegionFast(raw, expectedRegion string) bool {
	const prefix = "spiffe://sovereign-edge/region/"
	if len(raw) <= len(prefix) || len(raw) > 512 || !strings.HasPrefix(raw, prefix) {
		return false
	}
	rest := raw[len(prefix):]
	if !strings.HasPrefix(rest, expectedRegion) {
		return false
	}
	rest = rest[len(expectedRegion):]
	const clusterMarker = "/cluster/"
	if !strings.HasPrefix(rest, clusterMarker) {
		return false
	}
	rest = rest[len(clusterMarker):]
	const nodeMarker = "/node/"
	nodeIdx := strings.Index(rest, nodeMarker)
	if nodeIdx <= 0 {
		return false
	}
	clusterSeg := rest[:nodeIdx]
	nodeSeg := rest[nodeIdx+len(nodeMarker):]
	return isCleanFastSegment(clusterSeg) && isCleanFastSegment(nodeSeg)
}

func isCleanFastSegment(s string) bool {
	if len(s) == 0 || len(s) > region.MaxIdentifierSize || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}
