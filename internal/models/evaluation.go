package models

// EvaluationResult is the per-engine output produced by PolicySource.Evaluate.
// Allow + Deny rules render as edges; PolicyStatuses feeds the status-key
// intersection layer for node badges.
type EvaluationResult struct {
	AllowByNs      map[string][]Rule
	DenyByNs       map[string][]Rule
	// saving node polices
	PolicyStatuses map[string]PolicyStatus // workloadID → per-engine PolicyStatus
	NodePolicies   map[string][]PolicyRef  // workloadID → policies that select it
	NodeRules      map[string]NodeRules	   // workloadId → to all policies
	Nodes          map[string]WorkloadNode // CIDR polices will become nodes
	GlobalPolicies map[string]NodeRules    // cluster-scoped policy name → its ingress/egress rules. Catalog of ALL globals (inactive ones keep an empty bucket); per-workload NodeRules shows only active
	Chains         map[string][]ChainTier  // workloadID → tiers in evaluation order, k8s NPs slotted in (calico)

}

type NodeRules struct {
    Ingress DirectionRules
    Egress  DirectionRules
}
type DirectionRules struct {
    Allow []Rule
    Deny  []Rule
}