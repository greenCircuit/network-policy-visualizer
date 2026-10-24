package policy

import (
	"testing"

	"alatyr/internal/models"
)

// Calico chain: tiers by order; default tier holds k8s NPs at order 1000
// between Before and After. First Allow/Deny decides, Pass jumps to next tier,
// no match falls through, tier defaultAction at tier end, profile allow at
// chain end.

var (
	clusterAndLan = []string{"10.42.0.0/16", "10.43.0.0/16", "192.168.8.0/24"}

	allowAll = models.DirectionVerdicts{
		Selected: true, Internet: models.VerdictAllow,
		Rules: []models.ChainRule{{Verdict: models.VerdictAllow}},
	}
	denyAll = models.DirectionVerdicts{
		Selected: true, Internet: models.VerdictDeny,
		Rules: []models.ChainRule{{Verdict: models.VerdictDeny}},
	}
	passAll = models.DirectionVerdicts{
		Selected: true, Internet: models.VerdictPass,
		Rules: []models.ChainRule{{Verdict: models.VerdictPass}},
	}
	allowLan = models.DirectionVerdicts{
		Selected: true, Lan: models.VerdictAllow,
		Rules: []models.ChainRule{{Nets: []string{"192.168.8.0/24"}, Verdict: models.VerdictAllow}},
	}
	// old live egress-default-deny: allow cluster + LAN, deny rest
	lanThenDeny = models.DirectionVerdicts{
		Selected: true, Lan: models.VerdictAllow, Cluster: models.VerdictAllow, Internet: models.VerdictDeny,
		Rules: []models.ChainRule{
			{Nets: clusterAndLan, Verdict: models.VerdictAllow},
			{Verdict: models.VerdictDeny},
		},
	}
	// egress-guard.egress-default-deny: Pass cluster + LAN, deny rest
	guardFloor = models.DirectionVerdicts{
		Selected: true, Lan: models.VerdictPass, Cluster: models.VerdictPass, Internet: models.VerdictDeny,
		Rules: []models.ChainRule{
			{Nets: clusterAndLan, Verdict: models.VerdictPass},
			{Verdict: models.VerdictDeny},
		},
	}
)

func defaultTier(before, after models.DirectionVerdicts) models.ChainTier {
	return models.ChainTier{
		Name:      "default",
		Before:    models.SegmentVerdicts{Egress: before},
		After:     models.SegmentVerdicts{Egress: after},
		HoldsK8s:  true,
		EndAction: models.VerdictDeny,
	}
}

func beforeK8s(verdicts models.DirectionVerdicts) []models.ChainTier {
	return []models.ChainTier{defaultTier(verdicts, models.DirectionVerdicts{})}
}

func afterK8s(verdicts models.DirectionVerdicts) []models.ChainTier {
	return []models.ChainTier{defaultTier(models.DirectionVerdicts{}, verdicts)}
}

// egress-guard tier (order 5000) ahead of default tier.
func guardTier(egress models.DirectionVerdicts) []models.ChainTier {
	guard := models.ChainTier{
		Name:      "egress-guard",
		Before:    models.SegmentVerdicts{Egress: egress},
		EndAction: models.VerdictDeny,
	}
	return []models.ChainTier{guard, defaultTier(models.DirectionVerdicts{}, models.DirectionVerdicts{})}
}

var (
	k8sOwnNsOnly = models.PolicyStatus{
		EgressLocked: true, IngressLocked: true,
		InnerNsEgress: true, InnerNsIngress: true,
	}
	k8sDenyAll         = models.PolicyStatus{EgressLocked: true, IngressLocked: true}
	k8sInternetEgress  = models.PolicyStatus{EgressLocked: true, IngressLocked: true, InternetEgress: true}
	k8sLanEgressLocked = models.PolicyStatus{EgressLocked: true, LanEgress: true}
)

type chainCase struct {
	name  string
	tiers []models.ChainTier
	k8s   models.PolicyStatus
	want  models.PolicyStatus
}

func TestResolveNetworkChain_DefaultTier(t *testing.T) {
	runChainCases(t, []chainCase{
		{
			name:  "no calico = k8s unchanged",
			tiers: nil,
			k8s:   k8sOwnNsOnly,
			want:  k8sOwnNsOnly,
		},
		{
			name:  "before allow-all decides egress, k8s ns-only never reached",
			tiers: beforeK8s(allowAll),
			k8s:   k8sOwnNsOnly,
			want: models.PolicyStatus{
				EgressLocked: true, IngressLocked: true,
				InternetEgress: true, InnerNsIngress: true,
			},
		},
		{
			name:  "k8s no match falls through to after allow-all",
			tiers: afterK8s(allowAll),
			k8s:   k8sOwnNsOnly,
			want: models.PolicyStatus{
				EgressLocked: true, IngressLocked: true,
				InternetEgress: true, InnerNsEgress: true, InnerNsIngress: true,
			},
		},
		{
			name:  "k8s deny-all falls through to after cluster+LAN allow",
			tiers: afterK8s(lanThenDeny),
			k8s:   k8sDenyAll,
			want:  models.PolicyStatus{EgressLocked: true, IngressLocked: true, LanEgress: true},
		},
		{
			name:  "before partial LAN allow, internet decided by k8s",
			tiers: beforeK8s(allowLan),
			k8s:   k8sInternetEgress,
			want: models.PolicyStatus{
				EgressLocked: true, IngressLocked: true,
				InternetEgress: true, LanEgress: true,
			},
		},
		{
			name:  "before deny-all beats k8s allow",
			tiers: beforeK8s(denyAll),
			k8s:   k8sInternetEgress,
			want:  models.PolicyStatus{EgressLocked: true, IngressLocked: true},
		},
		{
			name:  "k8s 0.0.0.0/0 final, after deny and LAN allow never reached",
			tiers: afterK8s(lanThenDeny),
			k8s:   k8sInternetEgress,
			want:  models.PolicyStatus{EgressLocked: true, IngressLocked: true, InternetEgress: true},
		},
		{
			name:  "before deny-all hides k8s explicit LAN allow",
			tiers: beforeK8s(denyAll),
			k8s:   k8sLanEgressLocked,
			want:  models.PolicyStatus{EgressLocked: true},
		},
		{
			name:  "calico selects, k8s silent, no catch-all → tier end deny",
			tiers: beforeK8s(allowLan),
			k8s:   models.PolicyStatus{},
			want:  models.PolicyStatus{EgressLocked: true, LanEgress: true},
		},
		{
			name: "calico ingress-only segment leaves egress unlocked",
			tiers: []models.ChainTier{{
				Name: "default", HoldsK8s: true, EndAction: models.VerdictDeny,
				Before: models.SegmentVerdicts{Ingress: denyAll},
			}},
			k8s:  models.PolicyStatus{},
			want: models.PolicyStatus{IngressLocked: true},
		},
		{
			// Pass before order 1000 skips k8s NPs and rest of default tier
			name:  "default-tier pass skips k8s, chain end allows",
			tiers: beforeK8s(passAll),
			k8s:   k8sDenyAll,
			want:  models.PolicyStatus{EgressLocked: true, IngressLocked: true, InternetEgress: true},
		},
	})
}

// egress-guard example: tier order 5000, defaultAction Deny, enrollment Pass,
// floor Pass cluster+LAN, deny rest.
func TestResolveNetworkChain_EgressGuardTier(t *testing.T) {
	runChainCases(t, []chainCase{
		{
			name:  "enrolled, no k8s egress NP → open egress",
			tiers: guardTier(passAll),
			k8s:   models.PolicyStatus{},
			want:  models.PolicyStatus{EgressLocked: true, InternetEgress: true},
		},
		{
			name:  "enrolled, k8s ns-only egress scopes it",
			tiers: guardTier(passAll),
			k8s:   k8sOwnNsOnly,
			want:  k8sOwnNsOnly,
		},
		{
			name:  "enrolled, k8s 0.0.0.0/0 → internet",
			tiers: guardTier(passAll),
			k8s:   k8sInternetEgress,
			want:  k8sInternetEgress,
		},
		{
			name:  "floor, no k8s egress NP → cluster+LAN only",
			tiers: guardTier(guardFloor),
			k8s:   models.PolicyStatus{},
			want:  models.PolicyStatus{EgressLocked: true, LanEgress: true},
		},
		{
			name:  "floor denies internet despite k8s 0.0.0.0/0, LAN passes to k8s",
			tiers: guardTier(guardFloor),
			k8s:   k8sInternetEgress,
			want:  models.PolicyStatus{EgressLocked: true, IngressLocked: true, LanEgress: true},
		},
		{
			name:  "floor passes cluster, k8s ns-only decides",
			tiers: guardTier(guardFloor),
			k8s:   k8sOwnNsOnly,
			want:  k8sOwnNsOnly,
		},
		{
			name:  "floor, k8s deny-all → air-gapped",
			tiers: guardTier(guardFloor),
			k8s:   k8sDenyAll,
			want:  k8sDenyAll,
		},
		{
			name:  "tier selected, nothing matches → tier defaultAction deny",
			tiers: guardTier(models.DirectionVerdicts{Selected: true}),
			k8s:   k8sInternetEgress,
			want:  models.PolicyStatus{EgressLocked: true, IngressLocked: true},
		},
	})
}

func runChainCases(t *testing.T, cases []chainCase) {
	t.Helper()
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := ResolveNetworkChain(testCase.tiers, testCase.k8s)
			if got != testCase.want {
				t.Errorf("ResolveNetworkChain()\n got  %+v\n want %+v", got, testCase.want)
			}
		})
	}
}

// Per-peer decision for reachability / issues: verdict + deciding layer.
// Peer = concrete CIDR, first-match by containment like Calico buckets.
func TestResolvePeerChain(t *testing.T) {
	const (
		podCIDR  = "10.42.0.0/16"
		internet = "0.0.0.0/0"
		lanHost  = "192.168.8.10/32"
	)
	corpHostOnly := models.DirectionVerdicts{
		Selected: true, Lan: models.VerdictAllow,
		Rules: []models.ChainRule{
			{Nets: []string{"172.20.5.42/32"}, Verdict: models.VerdictAllow},
			{Nets: []string{"172.20.0.0/16"}, Verdict: models.VerdictDeny},
		},
	}
	cases := []struct {
		name        string
		tiers       []models.ChainTier
		peerCIDR    string
		k8sSelected bool
		k8sAllows   bool
		want        ChainDecision
	}{
		{
			name:  "floor denies internet over k8s allow → calico decides",
			tiers: guardTier(guardFloor), peerCIDR: internet, k8sSelected: true, k8sAllows: true,
			want: ChainDecision{Decided: true},
		},
		{
			name:  "floor passes cluster, k8s no match → default tier end, k8s decides",
			tiers: guardTier(guardFloor), peerCIDR: podCIDR, k8sSelected: true,
			want: ChainDecision{Decided: true, ByK8s: true},
		},
		{
			name:  "floor passes LAN host, k8s allows → k8s decides allow",
			tiers: guardTier(guardFloor), peerCIDR: lanHost, k8sSelected: true, k8sAllows: true,
			want: ChainDecision{Allowed: true, Decided: true, ByK8s: true},
		},
		{
			name:  "enrolled pass, no k8s NP → profile allow, nobody decided",
			tiers: guardTier(passAll), peerCIDR: internet,
			want: ChainDecision{Allowed: true},
		},
		{
			name:  "default-tier allow-all before k8s → calico decides allow",
			tiers: beforeK8s(allowAll), peerCIDR: podCIDR, k8sSelected: true,
			want: ChainDecision{Allowed: true, Decided: true},
		},
		{
			name:  "no calico, k8s allows → k8s",
			tiers: nil, peerCIDR: podCIDR, k8sSelected: true, k8sAllows: true,
			want: ChainDecision{Allowed: true, Decided: true, ByK8s: true},
		},
		{
			name:  "no calico, k8s not selecting → unenforced allow",
			tiers: nil, peerCIDR: podCIDR,
			want: ChainDecision{Allowed: true},
		},
		{
			name:  "k8s no match falls to after cluster allow → calico",
			tiers: afterK8s(lanThenDeny), peerCIDR: podCIDR, k8sSelected: true,
			want: ChainDecision{Allowed: true, Decided: true},
		},
		{
			// class view says "LAN allowed"; the /16 peer itself hits the deny
			name:  "narrow calico allow does not speak for wider peer",
			tiers: beforeK8s(corpHostOnly), peerCIDR: "172.20.0.0/16", k8sSelected: true, k8sAllows: true,
			want: ChainDecision{Decided: true},
		},
		{
			name:  "peer inside allowed host range → calico allow",
			tiers: beforeK8s(corpHostOnly), peerCIDR: "172.20.5.42/32", k8sSelected: true,
			want: ChainDecision{Allowed: true, Decided: true},
		},
		{
			name: "notNets carve peer out of catch-all → falls to k8s",
			tiers: beforeK8s(models.DirectionVerdicts{Selected: true, Rules: []models.ChainRule{
				{NotNets: []string{"192.168.0.0/16"}, Verdict: models.VerdictDeny},
			}}),
			peerCIDR: lanHost, k8sSelected: true, k8sAllows: true,
			want: ChainDecision{Allowed: true, Decided: true, ByK8s: true},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := ResolvePeerChain(testCase.tiers, models.DirectionEgress, testCase.peerCIDR, testCase.k8sSelected, testCase.k8sAllows)
			if got != testCase.want {
				t.Errorf("ResolvePeerChain()\n got  %+v\n want %+v", got, testCase.want)
			}
		})
	}
}
