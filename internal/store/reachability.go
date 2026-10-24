package store

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"alatyr/internal/config"
	"alatyr/internal/mesh"
	"alatyr/internal/models"
	"alatyr/internal/policy"
)

// Does a rule's CIDR peer speak for the peer we asked about?
// CIDR peer: real subnet containment — pod CIDR does not contain 0.0.0.0/0.
// Workload peer: its IP is in cluster space, so any non-LAN range covers it.
func cidrNodeCoversPeer(cidrID, peerID string, idIndex map[string]models.WorkloadNode) bool {
	cidrNode, ok := idIndex[cidrID]
	if !ok || cidrNode.Type != models.NodeTypeCIDR {
		return false
	}
	if peerNode, ok := idIndex[peerID]; ok && peerNode.Type == models.NodeTypeCIDR {
		return policy.CidrContains(cidrNode.Label, peerNode.Label)
	}
	return cidrNode.CidrType != models.CIDRLan
}

// The policy an operator would edit. No RuleIndex — allow and deny rules of one
// policy must share the key.
func policyIdentityKey(ref models.PolicyRef) string {
	return ref.Source + "|" + ref.Namespace + "|" + ref.Name
}

// Policies that allow the peer by naming it — node ID, its ns node, or a CIDR
// covering it. Blanket allow-all does not count.
// Used so a policy's catch-all deny can't block a peer it allowed elsewhere.
func policiesAllowingPeerSpecifically(
	allowRules []models.Rule,
	direction models.Direction,
	peerID, peerNsID string,
	idIndex map[string]models.WorkloadNode,
) map[string]bool {
	allowing := map[string]bool{}
	for _, rule := range allowRules {
		peer := rule.SrcID
		if direction == models.DirectionEgress {
			peer = rule.DstID
		}
		if peer == peerID || peer == peerNsID || cidrNodeCoversPeer(peer, peerID, idIndex) {
			allowing[policyIdentityKey(rule.Contributor)] = true
		}
	}
	return allowing
}

// Sorts src's egress rules (pod bucket + ns-node bucket) into verdict slices by
// whether they target dst, then stamps the reason. Egress peer = DstID.
func collectToSide(nsNodeRules models.NodeRules, srcNodeRules models.NodeRules, dstNsNodeId string, dstNodeId string, idIndex map[string]models.WorkloadNode) DirectionVerdict {
	var verdict DirectionVerdict
	var allowAllPorts bool
	// keeping only unique ports
	ports := []models.Port{}
	seenPorts := map[string]bool{}

	// built across both buckets first — bucket order must not decide the verdict
	egressAllows := make([]models.Rule, 0, len(nsNodeRules.Egress.Allow)+len(srcNodeRules.Egress.Allow))
	egressAllows = append(egressAllows, nsNodeRules.Egress.Allow...)
	egressAllows = append(egressAllows, srcNodeRules.Egress.Allow...)
	allowingPolicies := policiesAllowingPeerSpecifically(egressAllows, models.DirectionEgress, dstNodeId, dstNsNodeId, idIndex)

	collect := func(nodeRules models.NodeRules) {
		for _, rule := range nodeRules.Egress.Allow {
			switch {
			case rule.Coverage == models.CoverageDenyAll:
				verdict.DenyAllMatches = append(verdict.DenyAllMatches, toNodeRule(rule, idIndex))
			// coverage check, not empty DstID — deny-all markers are empty too
			case rule.DstID == dstNodeId || rule.DstID == dstNsNodeId || rule.Coverage == models.CoverageAllowAll || cidrNodeCoversPeer(rule.DstID, dstNodeId, idIndex):
				verdict.AllowMatches = append(verdict.AllowMatches, toNodeRule(rule, idIndex))
				if rule.AllPorts {
					allowAllPorts = true
				}
				for _, port := range rule.Ports {
					key := fmt.Sprintf("%d/%d/%s", port.Port, port.EndPort, port.Protocol)
					if seenPorts[key] {
						continue
					}
					seenPorts[key] = true
					ports = append(ports, port)
				}
			case rule.Coverage == models.CoverageUnenforced:
				// policy names egress but doesn't constrain it — no opinion, drop
			default:
				verdict.OtherAllowMatches = append(verdict.OtherAllowMatches, toNodeRule(rule, idIndex))
			}
		}
		for _, rule := range nodeRules.Egress.Deny {
			// catch-all deny is a fallback for unnamed peers; a specific allow wins
			if rule.Coverage == models.CoverageDenyAll && allowingPolicies[policyIdentityKey(rule.Contributor)] {
				continue
			}
			// except rules block but name no deny object — own bucket
			if rule.DstID == dstNodeId || rule.DstID == dstNsNodeId || rule.Coverage == models.CoverageDenyAll || cidrNodeCoversPeer(rule.DstID, dstNodeId, idIndex) {
				if rule.Coverage == models.CoverageExcept {
					verdict.CarveOutMatches = append(verdict.CarveOutMatches, toNodeRule(rule, idIndex))
					continue
				}
				verdict.DenyMatches = append(verdict.DenyMatches, toNodeRule(rule, idIndex))
			}
		}
	}

	collect(nsNodeRules)
	collect(srcNodeRules)
	verdict.Reason, verdict.Culprits = decideDirectionVerdict(verdict, dstNodeId, dstNsNodeId)
	verdict.AllPorts = allowAllPorts
	verdict.Ports = ports
	return verdict
}

// Ingress mirror of collectToSide. Ingress peer = SrcID.
func collectFromSide(nsNodeRules models.NodeRules, dstNodeRules models.NodeRules, srcNsNodeId string, srcNodeId string, idIndex map[string]models.WorkloadNode) DirectionVerdict {
	var verdict DirectionVerdict
	var allowAllPorts bool
	ports := []models.Port{}
	// dedup key: port+endPort+protocol — TCP/53 and UDP/53 stay distinct,
	// Name is display-only so named vs unnamed same port don't duplicate
	seenPorts := map[string]bool{}
	ingressAllows := make([]models.Rule, 0, len(nsNodeRules.Ingress.Allow)+len(dstNodeRules.Ingress.Allow))
	ingressAllows = append(ingressAllows, nsNodeRules.Ingress.Allow...)
	ingressAllows = append(ingressAllows, dstNodeRules.Ingress.Allow...)
	allowingPolicies := policiesAllowingPeerSpecifically(ingressAllows, models.DirectionIngress, srcNodeId, srcNsNodeId, idIndex)
	collect := func(nodeRules models.NodeRules) {
		for _, rule := range nodeRules.Ingress.Allow {
			switch {
			case rule.Coverage == models.CoverageDenyAll:
				verdict.DenyAllMatches = append(verdict.DenyAllMatches, toNodeRule(rule, idIndex))
			// Coverage check, not SrcID == "" — unenforced/deny-all markers also
			// carry empty SrcID, and only allow-all means "matches any peer".
			// cidrCoveringInternal mirrors the egress path: ingress from an
			// ipBlock CIDR that covers the pod/svc CIDR admits any internal src.
			case rule.SrcID == srcNodeId || rule.SrcID == srcNsNodeId || rule.Coverage == models.CoverageAllowAll || cidrNodeCoversPeer(rule.SrcID, srcNodeId, idIndex):
				verdict.AllowMatches = append(verdict.AllowMatches, toNodeRule(rule, idIndex))
				if rule.AllPorts {
					allowAllPorts = true
				}
				for _, port := range rule.Ports {
					key := fmt.Sprintf("%d/%d/%s", port.Port, port.EndPort, port.Protocol)
					if seenPorts[key] {
						continue
					}
					seenPorts[key] = true
					ports = append(ports, port)
				}
			case rule.Coverage == models.CoverageUnenforced:
				// policy names ingress but doesn't constrain it — no opinion, drop
			default:
				verdict.OtherAllowMatches = append(verdict.OtherAllowMatches, toNodeRule(rule, idIndex))
			}
		}
		for _, rule := range nodeRules.Ingress.Deny {
			if rule.Coverage == models.CoverageDenyAll && allowingPolicies[policyIdentityKey(rule.Contributor)] {
				continue
			}
			if rule.SrcID == srcNodeId || rule.SrcID == srcNsNodeId || rule.Coverage == models.CoverageDenyAll || cidrNodeCoversPeer(rule.SrcID, srcNodeId, idIndex) {
				if rule.Coverage == models.CoverageExcept {
					verdict.CarveOutMatches = append(verdict.CarveOutMatches, toNodeRule(rule, idIndex))
					continue
				}
				verdict.DenyMatches = append(verdict.DenyMatches, toNodeRule(rule, idIndex))
			}
		}
	}

	collect(nsNodeRules)
	collect(dstNodeRules)
	verdict.AllPorts = allowAllPorts
	verdict.Ports = ports
	verdict.Reason, verdict.Culprits = decideDirectionVerdict(verdict, srcNodeId, srcNsNodeId)
	return verdict
}

// Does an except belong to this allow? Same policy, same ports, and the
// allow's CIDR peer holds the excepted range.
func anyCarveOutTrims(allow models.NodeRule, carveOuts []models.NodeRule) bool {
	allowCIDR, ok := peerCIDR(allow)
	if !ok {
		return false
	}
	for _, carveOut := range carveOuts {
		carvedCIDR, ok := peerCIDR(carveOut)
		if !ok || policyIdentityKey(allow.Contributor) != policyIdentityKey(carveOut.Contributor) {
			continue
		}
		if slices.Equal(allow.Ports, carveOut.Ports) && policy.CidrContains(allowCIDR, carvedCIDR) {
			return true
		}
	}
	return false
}

// The rule's peer as a plain CIDR. Not a CIDR peer -> false.
func peerCIDR(rule models.NodeRule) (string, bool) {
	peer := rule.DstID
	if rule.Direction == models.DirectionIngress {
		peer = rule.SrcID
	}
	if !strings.HasPrefix(peer, models.CIDRIDPrefix) {
		return "", false
	}
	return strings.TrimPrefix(peer, models.CIDRIDPrefix), true
}

func decideDirectionVerdict(verdict DirectionVerdict, peerID, peerNsID string) (DirectionReason, []models.PolicyRef) {
	if len(verdict.DenyMatches) != 0 {
		return ReasonExplicitDeny, dedupContributors(verdict.DenyMatches)
	}

	// An except only removes peers from the allow it sits in. Any allow no
	// except trims still lets traffic through.
	if len(verdict.CarveOutMatches) != 0 {
		for _, allow := range verdict.AllowMatches {
			if !anyCarveOutTrims(allow, verdict.CarveOutMatches) {
				return ReasonPermitted, nil
			}
		}
		return ReasonCarvedOut, dedupContributors(verdict.CarveOutMatches)
	}

	if len(verdict.AllowMatches) != 0 {
		return ReasonPermitted, nil
	}
	if len(verdict.OtherAllowMatches) != 0 {
		return ReasonLockedNoMatch, dedupContributors(verdict.OtherAllowMatches)
	}
	if len(verdict.DenyAllMatches) != 0 {
		return ReasonDefaultDeny, dedupContributors(verdict.DenyAllMatches)
	}
	return ReasonNoOpinion, nil
}

// dedupContributors distills a rule slice to the unique policies that produced
// it — the netpols an operator would edit. Rules repeat a Contributor per
// port/peer, so dedup by PolicyRef (comparable: all string/int fields).
func dedupContributors(rules []models.NodeRule) []models.PolicyRef {
	// Dedup by policy identity, not full PolicyRef — a netpol emits one rule per
	// egress/ingress stanza (distinct RuleIndex), but the operator edits the
	// policy, not a rule line. Keying on RuleIndex would show the same policy twice.
	type policyIdentity struct{ source, name, namespace string }
	seen := map[policyIdentity]bool{}
	var culprits []models.PolicyRef
	for _, rule := range rules {
		policy := rule.Contributor
		identity := policyIdentity{policy.Source, policy.Name, policy.Namespace}
		if !seen[identity] {
			seen[identity] = true
			culprits = append(culprits, policy)
		}
	}
	return culprits
}

// reachabilityProber memoizes fused per-pair verdicts so the discovery sweep
// and layering classification never probe the same pair twice in one request.
// IsNodesReachable is deterministic over the request cache, so the ordered
// pair is a full key.
type reachabilityProber struct {
	// the prober lives for one request, same as the cache it memoizes against,
	// so the request ctx rides on it instead of every probe call site
	ctx         context.Context
	data        *models.Cache
	meshSources []mesh.MeshSource
	memo        map[string]ReachabilityResult
}

func newReachabilityProber(ctx context.Context, data *models.Cache, meshSources []mesh.MeshSource) *reachabilityProber {
	return &reachabilityProber{
		ctx:         ctx,
		data:        data,
		meshSources: meshSources,
		memo:        make(map[string]ReachabilityResult),
	}
}

func (prober *reachabilityProber) probe(srcID, srcNs, dstID, dstNs string) ReachabilityResult {
	memoKey := memoKey(srcID, dstID)
	if cached, ok := prober.memo[memoKey]; ok {
		return cached
	}
	result := PoliciesCanReach(prober.ctx, prober.data, srcID, srcNs, dstID, dstNs)
	prober.memo[memoKey] = result
	return result
}

// "->" not "-" — node IDs carry dashes, "-" lets two pairs share a key
func memoKey(srcID, dstID string) string {
	return srcID + "->" + dstID
}

// IsNodesReachable evaluates src→dst across every policy engine
func PoliciesCanReach(ctx context.Context, data *models.Cache, srcNodeId, srcNodeNs, destNodeId, destNodeNs string) ReachabilityResult {
	// NsIndex entries are missing for external nodes (ns=="") and any ns not
	// fetched yet; NSNode is *WorkloadNode so the zero NSIndex has a nil pointer.
	// Tolerate both — empty matcher just never matches.
	srcNsId := ""
	if idx, ok := data.NsIndex[srcNodeNs]; ok && idx.NSNode != nil {
		srcNsId = idx.NSNode.ID
	}
	dstNsId := ""
	if idx, ok := data.NsIndex[destNodeNs]; ok && idx.NSNode != nil {
		dstNsId = idx.NSNode.ID
	}
	idIndex := data.WorkloadByID

	result := ReachabilityResult{
		Verdict: "allow",
		Engines: map[string]EngineVerdict{},
	}
	for engineName, evaluation := range data.EvaluationResults {
		egressEval := collectToSide(evaluation.NodeRules[srcNsId], evaluation.NodeRules[srcNodeId], dstNsId, destNodeId, idIndex)
		ingressEval := collectFromSide(evaluation.NodeRules[dstNsId], evaluation.NodeRules[destNodeId], srcNsId, srcNodeId, idIndex)

		engineVerdict := EngineVerdict{
			Egress:      egressEval,
			Ingress:     ingressEval,
			SrcPolicies: evaluation.NodePolicies[srcNodeId],
			DstPolicies: evaluation.NodePolicies[destNodeId],
		}

		engineVerdict.Status = engineStatus(egressEval.Reason, ingressEval.Reason)
		result.Engines[engineName] = engineVerdict
	}
	applyCalicoChain(data, result.Engines, srcNodeId, destNodeId)

	// Verdict here is the policy-layer answer. Mesh (transport) verdicts are
	// separate — callers combine via MeshReachabilityUsingNodes.
	if blockedBy := blockingEngines(result.Engines); blockedBy != "" {
		result.Verdict = "deny"
		result.Reason = "blocked by: " + blockedBy
	} else {
		result.Reason = "all engines permit"
	}
	return result
}

// engineStatus — a direction permits when it explicitly allows this peer or no
// policy governs it; every block reason (explicit-deny, carved-out,
// locked-no-match, default-deny) does not. Both sides must permit.
func engineStatus(egress, ingress DirectionReason) string {
	permits := func(reason DirectionReason) bool {
		return reason == ReasonPermitted || reason == ReasonNoOpinion
	}
	switch {
	case egress == ReasonNoOpinion && ingress == ReasonNoOpinion:
		return "not enforced"
	case permits(egress) && permits(ingress):
		return "allow"
	default:
		return "deny"
	}
}

// blockingEngines — sorted, comma-joined names of engines denying the pair.
func blockingEngines(engines map[string]EngineVerdict) string {
	var blocking []string
	for engineName, verdict := range engines {
		if verdict.Status == "deny" {
			blocking = append(blocking, engineName)
		}
	}
	slices.Sort(blocking)
	return strings.Join(blocking, ", ")
}

// applyCalicoChain — Calico enforces k8s NPs in its own first-match chain, so
// k8s + calico are one layer, not two ANDed engines. Re-stamps both statuses:
// only the layer that decided a deny blocks; a layer passed over or overridden
// stops blocking. No-op without calico or when calico selects neither end
// (no chain → per-engine verdicts already exact).
func applyCalicoChain(data *models.Cache, engines map[string]EngineVerdict, srcID, dstID string) {
	calicoEval := data.EvaluationResults[policy.CalicoEngine]
	srcChain, srcOk := calicoEval.Chains[srcID]
	dstChain, dstOk := calicoEval.Chains[dstID]
	if !srcOk && !dstOk {
		return
	}
	k8sVerdict := engines[policy.K8sEngine]
	egress := chainDecision(srcChain, models.DirectionEgress, data.WorkloadByID[dstID], k8sVerdict.Egress.Reason)
	ingress := chainDecision(dstChain, models.DirectionIngress, data.WorkloadByID[srcID], k8sVerdict.Ingress.Reason)
	for _, engineName := range []string{policy.K8sEngine, policy.CalicoEngine} {
		verdict, ok := engines[engineName]
		if !ok {
			continue
		}
		verdict.Status = chainEngineStatus(engineName, verdict.Status, egress, ingress)
		engines[engineName] = verdict
	}
}

// chainDecision — chain outcome toward one peer. k8s reason maps onto the k8s
// slot: no opinion = not selected, permitted = allow, any block = no match
// (Calico falls through, not deny).
func chainDecision(chain []models.ChainTier, direction models.Direction, peer models.WorkloadNode, k8sReason DirectionReason) policy.ChainDecision {
	k8sSelected := k8sReason != ReasonNoOpinion && k8sReason != ""
	return policy.ResolvePeerChain(chain, direction, peerRangeOf(peer), k8sSelected, k8sReason == ReasonPermitted)
}

// peerRangeOf — CIDR node = its range; workloads and ns nodes live in pod space.
func peerRangeOf(peer models.WorkloadNode) string {
	if peer.Type == models.NodeTypeCIDR {
		return strings.TrimPrefix(peer.ID, models.CIDRIDPrefix)
	}
	return config.Get().PodCIDR
}

// chainEngineStatus — deny only when this engine decided a deny in some
// direction; otherwise allow, keeping "not enforced" for engines with no say.
func chainEngineStatus(engineName, current string, decisions ...policy.ChainDecision) string {
	for _, decision := range decisions {
		if !decision.Allowed && decision.DecidingEngine() == engineName {
			return "deny"
		}
	}
	if current == "not enforced" {
		return current
	}
	return "allow"
}

// IsEndpointsReachable is the endpoint-facing answer: policy-layer verdict
// fused with the mesh transport verdict. Mesh runs only for workload
// endpoints — membership is per-workload, and the zero membership would
// false-positive a namespace node as "not in mesh".
func IsEndpointsReachable(ctx context.Context, data *models.Cache, meshSource mesh.MeshSource, srcNodeId, srcNodeNs, destNodeId, destNodeNs string) ReachabilityResult {
	result := PoliciesCanReach(ctx, data, srcNodeId, srcNodeNs, destNodeId, destNodeNs)
	if meshSource == nil {
		return result
	}
	srcNode, srcOk := data.WorkloadByID[srcNodeId]
	dstNode, dstOk := data.WorkloadByID[destNodeId]
	if !srcOk || !dstOk || srcNode.Type == models.NodeTypeNamespace || dstNode.Type == models.NodeTypeNamespace {
		return result
	}
	meshReach := MeshReachabilityUsingNodes(data, meshSource, srcNode, dstNode)
	result.Mesh = map[string]models.MeshVerdict{meshSource.Name(): meshReach}
	if meshReach.Verdict == "deny" {
		result.Verdict = "deny"
		result.Reason = "blocked by mesh: " + meshReach.Reason
	}
	return result
}

// MeshReachabilityUsingNodes resolves both memberships from cache and returns
// the mesh source's transport-layer verdict. Missing cache entries decode as
// the zero MeshMembership (InMesh=false) — exactly the plaintext-src input
// CanReach needs. port=0 = any port (workload-level verdict).
func MeshReachabilityUsingNodes(data *models.Cache, meshSource mesh.MeshSource, srcNode models.WorkloadNode, dstNode models.WorkloadNode) models.MeshVerdict {
	srcMesh := data.MeshMembership[srcNode.ID]
	dstMesh := data.MeshMembership[dstNode.ID]
	return meshSource.CanReach(srcMesh, dstMesh, 0)
}
