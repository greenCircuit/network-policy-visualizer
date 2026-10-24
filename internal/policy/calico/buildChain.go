package calico

import (
	"alatyr/internal/models"
	"alatyr/internal/policy"

	networkingv1 "k8s.io/api/networking/v1"
)

const (
	defaultTierName  = "default"
	defaultTierOrder = 1000000 // Calico built-in default tier
	// k8sPolicyOrder — Calico converts k8s NetworkPolicies into the default
	// tier at this order (libcalico-go K8sNetworkPolicyToCalico).
	k8sPolicyOrder = 1000
)

// tierInfo — Tier spec bits the chain needs.
type tierInfo struct {
	order     float64
	endAction models.Verdict // defaultAction: Deny (default) or Pass
}

// netClass — destination class a status key speaks for.
type netClass int

const (
	classInternet netClass = iota
	classLan
	classCluster
)

// buildChain — selecting policies (precedence-sorted) grouped into tiers in
// evaluation order. Default tier always present: it holds the k8s NP slot even
// when no GNP lives there.
func buildChain(selecting []globalPolicy, tiers map[string]tierInfo) []models.ChainTier {
	var chain []models.ChainTier
	defaultInfo := lookupTier(tiers, defaultTierName)
	defaultPlaced := false
	for start := 0; start < len(selecting); {
		end := start
		for end < len(selecting) && selecting[end].tier == selecting[start].tier {
			end++
		}
		tierPolicies := selecting[start:end]
		if !defaultPlaced && tierPolicies[0].tierOrder > defaultInfo.order {
			chain = append(chain, buildTier(defaultTierName, nil, defaultInfo))
			defaultPlaced = true
		}
		name := tierPolicies[0].tier
		chain = append(chain, buildTier(name, tierPolicies, lookupTier(tiers, name)))
		defaultPlaced = defaultPlaced || name == defaultTierName
		start = end
	}
	if !defaultPlaced {
		chain = append(chain, buildTier(defaultTierName, nil, defaultInfo))
	}
	return chain
}

// lookupTier — missing default tier = Calico built-in. Missing other tiers
// can't happen live (Calico rejects the GNP); fixtures get Deny at sort order.
func lookupTier(tiers map[string]tierInfo, name string) tierInfo {
	if info, ok := tiers[name]; ok {
		return info
	}
	if name == defaultTierName {
		return tierInfo{order: defaultTierOrder, endAction: models.VerdictDeny}
	}
	return tierInfo{endAction: models.VerdictDeny}
}

func buildTier(name string, policies []globalPolicy, info tierInfo) models.ChainTier {
	tier := models.ChainTier{Name: name, EndAction: info.endAction}
	if name != defaultTierName {
		tier.Before = segmentVerdicts(policies)
		return tier
	}
	tier.HoldsK8s = true
	split := 0
	for split < len(policies) && policies[split].order < k8sPolicyOrder {
		split++
	}
	tier.Before = segmentVerdicts(policies[:split])
	tier.After = segmentVerdicts(policies[split:])
	return tier
}

func segmentVerdicts(policies []globalPolicy) models.SegmentVerdicts {
	return models.SegmentVerdicts{
		Egress:  directionVerdicts(policies, models.DirectionEgress),
		Ingress: directionVerdicts(policies, models.DirectionIngress),
	}
}

func directionVerdicts(policies []globalPolicy, direction models.Direction) models.DirectionVerdicts {
	var governing []globalPolicy
	for _, gp := range policies {
		if (direction == models.DirectionEgress && gp.doesEgress) || (direction == models.DirectionIngress && gp.doesIngress) {
			governing = append(governing, gp)
		}
	}
	return models.DirectionVerdicts{
		Selected: len(governing) > 0,
		Internet: classVerdict(governing, direction, classInternet),
		Lan:      classVerdict(governing, direction, classLan),
		Cluster:  classVerdict(governing, direction, classCluster),
		Rules:    chainRules(governing, direction),
	}
}

// chainRules — governing policies' rules flattened in first-match order
// (no match in a policy = next policy, so flattening keeps semantics).
// Port-scoped Deny dropped like classVerdict: other ports fall through.
func chainRules(policies []globalPolicy, direction models.Direction) []models.ChainRule {
	var rules []models.ChainRule
	for _, gp := range policies {
		for _, rule := range rulesFor(gp, direction) {
			if rule.action == models.ActionDeny && !rule.isPass && len(rule.ports) > 0 {
				continue
			}
			rules = append(rules, models.ChainRule{Nets: rule.nets, NotNets: rule.notNets, Verdict: ruleVerdict(rule)})
		}
	}
	return rules
}

// classVerdict — first rule across policies (in order) hitting the class.
// Internet = catch-all class. Lan/Cluster report only rules naming the class;
// a catch-all hit first returns NoMatch so the resolver falls back to Internet.
// Port-scoped Deny skipped: other ports still fall through.
func classVerdict(policies []globalPolicy, direction models.Direction, class netClass) models.Verdict {
	for _, gp := range policies {
		for _, rule := range rulesFor(gp, direction) {
			if rule.action == models.ActionDeny && !rule.isPass && len(rule.ports) > 0 {
				continue
			}
			matched, explicit := rule.matchesClass(class)
			if !matched {
				continue
			}
			if class != classInternet && !explicit {
				return models.VerdictNoMatch
			}
			return ruleVerdict(rule)
		}
	}
	return models.VerdictNoMatch
}

func ruleVerdict(rule calicoRule) models.Verdict {
	if rule.isPass {
		return models.VerdictPass
	}
	if rule.action == models.ActionDeny {
		return models.VerdictDeny
	}
	return models.VerdictAllow
}

// matchesClass — explicit when a listed net belongs to the class; catch-all
// (empty nets / 0.0.0.0/0) matches unless a notNet carves the class out.
func (rule calicoRule) matchesClass(class netClass) (matched, explicit bool) {
	catchAll := len(rule.nets) == 0
	for _, net := range rule.nets {
		if net == catchAllCIDR {
			catchAll = true
			continue
		}
		if netInClass(net, class) {
			return true, true
		}
	}
	if !catchAll {
		return false, false
	}
	for _, excluded := range rule.notNets {
		if class != classInternet && netInClass(excluded, class) {
			return false, false
		}
	}
	return true, class == classInternet
}

func netInClass(cidr string, class netClass) bool {
	block := networkingv1.IPBlock{CIDR: cidr}
	switch class {
	case classLan:
		return policy.IsIpBlockLanAccess(block)
	case classCluster:
		return policy.IsIpBlockClusterOverlap(block)
	default:
		return false
	}
}
