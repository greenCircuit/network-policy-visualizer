package policy

import "alatyr/internal/models"

// ResolveNetworkChain — effective L3/L4 status when Calico enforces k8s
// NetworkPolicies inside its own first-match chain. Tiers run in order; the
// default tier holds k8s NPs at order 1000 between Before and After. Per
// destination class: Allow/Deny decides, Pass jumps to next tier, no match
// falls through, tier defaultAction applies at the end of a selecting tier,
// chain end allows (profile). Catch-all allow badges internet only; LAN needs
// an explicit rule on the path. ns/apiserver keys survive only when the walk
// reaches the k8s slot.
func ResolveNetworkChain(tiers []models.ChainTier, k8s models.PolicyStatus) models.PolicyStatus {
	tiers = withK8sTier(tiers)
	egress := resolveChainDirection(tiers, egressOf, k8sVerdicts(k8s.EgressLocked, k8s.InternetEgress, k8s.LanEgress))
	ingress := resolveChainDirection(tiers, ingressOf, k8sVerdicts(k8s.IngressLocked, k8s.InternetIngress, k8s.LanIngress))
	return models.PolicyStatus{
		EgressLocked:    egress.locked,
		IngressLocked:   ingress.locked,
		InternetEgress:  egress.internet,
		InternetIngress: ingress.internet,
		LanEgress:       egress.lan,
		LanIngress:      ingress.lan,
		// apiserver sits on node IP (LAN side) → follows the LAN walk
		ApiServerEgress: egress.lanReachesK8s && k8s.ApiServerEgress,
		InnerNsEgress:   egress.clusterReachesK8s && k8s.InnerNsEgress,
		InnerNsIngress:  ingress.clusterReachesK8s && k8s.InnerNsIngress,
		CrossNS:         (egress.clusterReachesK8s || ingress.clusterReachesK8s) && k8s.CrossNS,
		HasL7:           k8s.HasL7,
	}
}

type chainOutcome struct {
	locked            bool
	internet          bool
	lan               bool
	lanReachesK8s     bool
	clusterReachesK8s bool
}

// classWalk — result of walking one destination class through the chain.
type classWalk struct {
	verdict    models.Verdict
	explicit   bool // class named by a rule on the path, not only catch-all
	reachedK8s bool
	decided    bool // a layer or tier end decided; false = profile allow
	byK8s      bool // deciding layer was the k8s slot
}

type chainLayer struct {
	verdicts models.DirectionVerdicts
	isK8s    bool
}

type directionPicker func(models.SegmentVerdicts) models.DirectionVerdicts

func egressOf(segment models.SegmentVerdicts) models.DirectionVerdicts  { return segment.Egress }
func ingressOf(segment models.SegmentVerdicts) models.DirectionVerdicts { return segment.Ingress }

func internetClass(layer models.DirectionVerdicts) models.Verdict { return layer.Internet }
func lanClass(layer models.DirectionVerdicts) models.Verdict      { return layer.Lan }
func clusterClass(layer models.DirectionVerdicts) models.Verdict  { return layer.Cluster }

// withK8sTier — no calico chain → implicit default tier, k8s alone.
func withK8sTier(tiers []models.ChainTier) []models.ChainTier {
	for _, tier := range tiers {
		if tier.HoldsK8s {
			return tiers
		}
	}
	implicit := models.ChainTier{Name: "default", HoldsK8s: true, EndAction: models.VerdictDeny}
	return append(append([]models.ChainTier{}, tiers...), implicit)
}

// k8sVerdicts — k8s NPs only allow: matched class = Allow, rest no match.
// Unlocked direction = NPs don't select it.
func k8sVerdicts(locked, internet, lan bool) models.DirectionVerdicts {
	verdicts := models.DirectionVerdicts{Selected: locked}
	if !locked {
		return verdicts
	}
	if internet {
		verdicts.Internet = models.VerdictAllow
	}
	if lan {
		verdicts.Lan = models.VerdictAllow
	}
	return verdicts
}

// resolveChainDirection — locked when any tier selects the direction; access
// flags are pure intent, so an unlocked direction reports none.
func resolveChainDirection(tiers []models.ChainTier, direction directionPicker, k8sLayer models.DirectionVerdicts) chainOutcome {
	var outcome chainOutcome
	selected := selectingTiers(tiers, direction, k8sLayer)
	if len(selected) == 0 {
		return outcome
	}
	outcome.locked = true
	internet := walkChain(selected, classJudge(internetClass))
	lan := walkChain(selected, classJudge(lanClass))
	cluster := walkChain(selected, classJudge(clusterClass))
	outcome.internet = internet.verdict == models.VerdictAllow
	outcome.lan = lan.verdict == models.VerdictAllow && lan.explicit
	outcome.lanReachesK8s = lan.reachedK8s
	outcome.clusterReachesK8s = cluster.reachedK8s
	return outcome
}

// selectedTier — a tier that selects the workload in the walked direction.
type selectedTier struct {
	layers    []chainLayer
	endAction models.Verdict
}

// selectingTiers — tiers with any selecting layer, in order. Unselected tiers
// are skipped by Calico entirely (no defaultAction).
func selectingTiers(tiers []models.ChainTier, direction directionPicker, k8sLayer models.DirectionVerdicts) []selectedTier {
	var selected []selectedTier
	for _, tier := range tiers {
		layers := tierLayers(tier, direction, k8sLayer)
		if anySelected(layers) {
			selected = append(selected, selectedTier{layers: layers, endAction: tier.EndAction})
		}
	}
	return selected
}

func tierLayers(tier models.ChainTier, direction directionPicker, k8sLayer models.DirectionVerdicts) []chainLayer {
	if !tier.HoldsK8s {
		return []chainLayer{{verdicts: direction(tier.Before)}}
	}
	return []chainLayer{
		{verdicts: direction(tier.Before)},
		{verdicts: k8sLayer, isK8s: true},
		{verdicts: direction(tier.After)},
	}
}

func anySelected(layers []chainLayer) bool {
	for _, layer := range layers {
		if layer.verdicts.Selected {
			return true
		}
	}
	return false
}

// k8sSelects — tier holds the k8s slot and k8s NPs select the workload.
func (tier selectedTier) k8sSelects() bool {
	for _, layer := range tier.layers {
		if layer.isK8s && layer.verdicts.Selected {
			return true
		}
	}
	return false
}

// layerJudge — one layer's verdict for whatever is walked (class or peer),
// plus whether the layer named it explicitly.
type layerJudge func(chainLayer) (models.Verdict, bool)

func classJudge(class func(models.DirectionVerdicts) models.Verdict) layerJudge {
	return func(layer chainLayer) (models.Verdict, bool) {
		return layerVerdict(layer.verdicts, class)
	}
}

// peerJudge — first rule covering the peer CIDR. k8s slot carries its
// peer-specific verdict in Internet.
func peerJudge(peerCIDR string) layerJudge {
	return func(layer chainLayer) (models.Verdict, bool) {
		if layer.isK8s {
			return layer.verdicts.Internet, true
		}
		for _, rule := range layer.verdicts.Rules {
			if ruleCovers(rule, peerCIDR) {
				return rule.Verdict, true
			}
		}
		return models.VerdictNoMatch, false
	}
}

// ruleCovers — notNets carve out first; empty nets = any destination.
func ruleCovers(rule models.ChainRule, peerCIDR string) bool {
	for _, excluded := range rule.NotNets {
		if CidrContains(excluded, peerCIDR) {
			return false
		}
	}
	if len(rule.Nets) == 0 {
		return true
	}
	for _, net := range rule.Nets {
		if CidrContains(net, peerCIDR) {
			return true
		}
	}
	return false
}

// walkChain — first-match walk over selecting tiers. Chain end (everything
// passed or fell through to Pass defaults) = profile allow. Tier-end deny with
// k8s selecting is attributed to k8s (its lock).
func walkChain(selected []selectedTier, judge layerJudge) classWalk {
	walk := classWalk{verdict: models.VerdictAllow}
	for _, tier := range selected {
		verdict, byK8s := walk.throughTier(tier.layers, judge)
		if verdict == models.VerdictNoMatch {
			verdict, byK8s = tier.endAction, tier.k8sSelects()
		}
		if verdict == models.VerdictAllow || verdict == models.VerdictDeny {
			walk.verdict, walk.decided, walk.byK8s = verdict, true, byK8s
			return walk
		}
	}
	return walk
}

// throughTier — layers in order; returns Allow/Deny/Pass of the first layer
// with an opinion (+ whether it is the k8s slot), NoMatch when none.
func (walk *classWalk) throughTier(layers []chainLayer, judge layerJudge) (models.Verdict, bool) {
	for _, layer := range layers {
		walk.reachedK8s = walk.reachedK8s || layer.isK8s
		verdict, explicit := judge(layer)
		walk.explicit = walk.explicit || explicit
		if verdict != models.VerdictNoMatch {
			return verdict, layer.isK8s
		}
	}
	return models.VerdictNoMatch, false
}

// layerVerdict — class rule first, else the layer's catch-all.
func layerVerdict(layer models.DirectionVerdicts, class func(models.DirectionVerdicts) models.Verdict) (models.Verdict, bool) {
	if verdict := class(layer); verdict != models.VerdictNoMatch {
		return verdict, true
	}
	return layer.Internet, false
}

// Engines enforced in one Calico first-match chain: resolved together, not
// ANDed. Must match each engine's Name().
const (
	K8sEngine    = "k8s"
	CalicoEngine = "calico"
)

// DecidingEngine — engine name owning the layer that decided.
func (decision ChainDecision) DecidingEngine() string {
	if decision.ByK8s {
		return K8sEngine
	}
	return CalicoEngine
}

// ChainDecision — chain outcome for one concrete peer.
type ChainDecision struct {
	Allowed bool
	Decided bool // a layer or tier end decided; false = unenforced / profile allow
	ByK8s   bool // deciding layer was the k8s NP slot
}

// ResolvePeerChain — first-match outcome for one concrete peer CIDR in one
// direction (workload peers: pass the pod CIDR). k8sSelected/k8sAllows = k8s
// NP verdict for that exact peer (selected = direction locked; allows = a rule
// permits the peer).
func ResolvePeerChain(tiers []models.ChainTier, direction models.Direction, peerCIDR string, k8sSelected, k8sAllows bool) ChainDecision {
	picker := egressOf
	if direction == models.DirectionIngress {
		picker = ingressOf
	}
	k8sLayer := models.DirectionVerdicts{Selected: k8sSelected}
	if k8sSelected && k8sAllows {
		k8sLayer.Internet = models.VerdictAllow
	}
	walk := walkChain(selectingTiers(withK8sTier(tiers), picker, k8sLayer), peerJudge(peerCIDR))
	return ChainDecision{
		Allowed: walk.verdict == models.VerdictAllow,
		Decided: walk.decided,
		ByK8s:   walk.byK8s,
	}
}
