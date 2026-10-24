package models

// Verdict — first-match outcome of one policy layer for one destination class.
type Verdict int

const (
	VerdictNoMatch Verdict = iota // layer has no rule for the class → next layer
	VerdictAllow
	VerdictDeny
	VerdictPass // Calico Pass: skip rest of tier, continue at next tier
)

// DirectionVerdicts — one layer's first-match outcome for one direction.
// Internet = 0.0.0.0/0 / empty nets, doubles as catch-all for other classes.
// Lan/Cluster set only by rules naming that class explicitly. Class verdicts
// feed status keys; Rules resolve one concrete peer (reachability, issues).
type DirectionVerdicts struct {
	Selected bool // layer has a policy selecting the workload for this direction
	Internet Verdict
	Lan      Verdict
	Cluster  Verdict // pod/svc CIDRs — gates whether k8s ns rules are reached
	Rules    []ChainRule
}

// ChainRule — one rule in first-match order across the layer's policies.
// Empty Nets = any destination; NotNets carve out.
type ChainRule struct {
	Nets    []string
	NotNets []string
	Verdict Verdict
}

// SegmentVerdicts — both directions of one chain segment.
type SegmentVerdicts struct {
	Egress  DirectionVerdicts
	Ingress DirectionVerdicts
}

// ChainTier — one Calico tier in evaluation order. HoldsK8s marks the default
// tier: k8s NetworkPolicies sit at order 1000 between Before and After.
// Non-default tiers keep everything in Before. EndAction = tier defaultAction,
// applied when the tier selected the workload and nothing matched.
type ChainTier struct {
	Name      string
	Before    SegmentVerdicts
	After     SegmentVerdicts
	HoldsK8s  bool
	EndAction Verdict
}
