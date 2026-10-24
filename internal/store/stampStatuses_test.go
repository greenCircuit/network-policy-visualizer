package store

import (
	"log/slog"
	"testing"
	"testing/fstest"

	"alatyr/internal/config"
	"alatyr/internal/k8s"
	"alatyr/internal/models"
)

// Effective status keys when Calico is the CNI. Calico enforces k8s NPs in
// its default tier at order 1000, first-match with GNPs: Allow/Deny final,
// no matching rule → next policy by order. Istio stays an AND layer on top.
// Driven through PopulateCache so the tests survive engine refactors.

const statusTestNamespace = "ns-a"

const statusTestWorkload = `
apiVersion: v1
kind: Namespace
metadata:
  name: ns-a
  labels:
    kubernetes.io/metadata.name: ns-a
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
  namespace: ns-a
spec:
  selector:
    matchLabels:
      app: app
  template:
    metadata:
      labels:
        app: app
---
`

// k8s NP: ingress + egress restricted to own namespace.
const k8sOwnNamespaceOnly = `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: own-ns-only
  namespace: ns-a
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ns-a
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ns-a
---
`

// k8s NP: both directions locked, no rules.
const k8sDenyAll = `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
  namespace: ns-a
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
`

// k8s NP: egress 0.0.0.0/0, ingress locked.
const k8sInternetEgress = `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: internet-egress
  namespace: ns-a
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
---
`

func calicoEgressAllowAll(order string) string {
	return `
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: egress-allow-all
spec:
  order: ` + order + `
  tier: default
  selector: all()
  types: [Egress]
  egress:
    - action: Allow
      source: {}
      destination: {}
---
`
}

const calicoEgressDenyAllPre = `
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: egress-deny-all
spec:
  order: 500
  tier: default
  selector: all()
  types: [Egress]
  egress:
    - action: Deny
      source: {}
      destination: {}
---
`

// order 500: allow LAN only, no catch-all → everything else falls through.
const calicoEgressAllowLanPre = `
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: egress-allow-lan
spec:
  order: 500
  tier: default
  selector: all()
  types: [Egress]
  egress:
    - action: Allow
      source: {}
      destination:
        nets: [192.168.8.0/24]
---
`

// order 2000: allow cluster + LAN, deny rest. Live cluster egress-default-deny.
const calicoEgressDefaultDenyPost = `
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: egress-default-deny
spec:
  order: 2000
  tier: default
  selector: all()
  types: [Egress]
  egress:
    - action: Allow
      source: {}
      destination:
        nets: [10.42.0.0/16, 10.43.0.0/16, 192.168.8.0/24]
    - action: Deny
      source: {}
      destination: {}
---
`

const istioAllowOwnNamespace = `
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: allow-own-ns
  namespace: ns-a
spec:
  selector:
    matchLabels:
      app: app
  action: ALLOW
  rules:
    - from:
        - source:
            namespaces: [ns-a]
---
`

// egress-guard tier (user cluster): order 5000 ahead of default tier,
// enrollment Pass, floor Pass cluster+LAN, deny rest.
const calicoEgressGuardTier = `
apiVersion: projectcalico.org/v3
kind: Tier
metadata:
  name: egress-guard
spec:
  order: 5000
  defaultAction: Deny
---
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: egress-guard.egress-default-deny
spec:
  tier: egress-guard
  order: 2000
  selector: all()
  types: [Egress]
  egress:
    - action: Pass
      destination:
        nets: [10.42.0.0/16, 10.43.0.0/16, 192.168.8.0/24]
    - action: Deny
---
`

const calicoEgressGuardEnrollNamespace = `
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: egress-guard.egress-enroll-namespaces
spec:
  tier: egress-guard
  order: 500
  namespaceSelector: kubernetes.io/metadata.name in {"ns-a"}
  selector: all()
  types: [Egress]
  egress:
    - action: Pass
---
`

type effectiveStatusCase struct {
	name      string
	manifests string
	include   []models.StatusKey
	exclude   []models.StatusKey
}

func TestStampStatuses_CalicoK8sFirstMatch(t *testing.T) {
	cases := []effectiveStatusCase{
		{
			// pre-1000 Allow final → k8s egress restriction never evaluated
			name:      "calico allow-all before k8s wins",
			manifests: k8sOwnNamespaceOnly + calicoEgressAllowAll("500"),
			include:   []models.StatusKey{models.StatusInternetEgress, models.StatusNamespaceIngress},
			exclude:   []models.StatusKey{models.StatusIsolated},
		},
		{
			// k8s ns egress allow reached first; rest falls through to post-1000 allow
			name:      "calico allow-all after k8s reached on fall-through",
			manifests: k8sOwnNamespaceOnly + calicoEgressAllowAll("2000"),
			include:   []models.StatusKey{models.StatusInternetEgress, models.StatusNamespaceFull},
			exclude:   []models.StatusKey{models.StatusIsolated},
		},
		{
			name:      "k8s no egress rules falls through to calico cluster+LAN allow",
			manifests: k8sDenyAll + calicoEgressDefaultDenyPost,
			include:   []models.StatusKey{models.StatusLanEgress},
			exclude:   []models.StatusKey{models.StatusIsolated, models.StatusInternetEgress},
		},
		{
			// LAN decided at 500; internet no match at 500 → k8s 0.0.0.0/0 allows
			name:      "partial calico allow before k8s only decides what it matches",
			manifests: k8sInternetEgress + calicoEgressAllowLanPre,
			include:   []models.StatusKey{models.StatusInternetEgress, models.StatusLanEgress},
			exclude:   []models.StatusKey{models.StatusIsolated},
		},
		{
			name:      "calico deny before k8s beats k8s allow",
			manifests: k8sInternetEgress + calicoEgressDenyAllPre,
			include:   []models.StatusKey{models.StatusIsolated},
			exclude:   []models.StatusKey{models.StatusInternetEgress},
		},
		{
			// post-1000 deny never reached: k8s 0.0.0.0/0 Allow at 1000 is final
			name:      "k8s allow beats calico deny after k8s",
			manifests: k8sInternetEgress + calicoEgressDefaultDenyPost,
			include:   []models.StatusKey{models.StatusInternetEgress},
			exclude:   []models.StatusKey{models.StatusIsolated},
		},
	}
	runEffectiveStatusCases(t, cases)
}

// Istio enforces after L3/L4 → stays AND. Guards the calico fix from
// loosening istio restrictions.
func TestStampStatuses_IstioStaysAndLayer(t *testing.T) {
	cases := []effectiveStatusCase{
		{
			name:      "istio restricts ingress k8s leaves open",
			manifests: istioAllowOwnNamespace,
			include:   []models.StatusKey{models.StatusNamespaceIngress},
			exclude:   []models.StatusKey{models.StatusInternetIngress, models.StatusInternetFull},
		},
		{
			name:      "istio restricts ingress calico allow-all egress leaves open",
			manifests: istioAllowOwnNamespace + calicoEgressAllowAll("500"),
			include:   []models.StatusKey{models.StatusInternetEgress, models.StatusNamespaceIngress},
			exclude:   []models.StatusKey{models.StatusInternetIngress, models.StatusInternetFull},
		},
	}
	runEffectiveStatusCases(t, cases)
}

// Tier + Pass: guard tier decides first, Pass hands class to default tier
// where k8s NPs decide.
func TestStampStatuses_CalicoTierPass(t *testing.T) {
	prev := config.Get()
	config.Set(config.Config{PodCIDR: "10.42.0.0/16", SvcCIDR: "10.43.0.0/16"})
	t.Cleanup(func() { config.Set(prev) })

	cases := []effectiveStatusCase{
		{
			name:      "floor, no k8s NP: cluster+LAN only",
			manifests: calicoEgressGuardTier,
			include:   []models.StatusKey{models.StatusLanEgress},
			exclude:   []models.StatusKey{models.StatusInternetEgress, models.StatusIsolated},
		},
		{
			name:      "floor denies internet despite k8s 0.0.0.0/0",
			manifests: calicoEgressGuardTier + k8sInternetEgress,
			include:   []models.StatusKey{models.StatusLanEgress},
			exclude:   []models.StatusKey{models.StatusInternetEgress, models.StatusIsolated},
		},
		{
			name:      "floor passes cluster, k8s ns-only decides",
			manifests: calicoEgressGuardTier + k8sOwnNamespaceOnly,
			include:   []models.StatusKey{models.StatusNamespaceFull},
			exclude:   []models.StatusKey{models.StatusInternetEgress, models.StatusLanEgress},
		},
		{
			name:      "enrolled, no k8s NP: open egress",
			manifests: calicoEgressGuardTier + calicoEgressGuardEnrollNamespace,
			include:   []models.StatusKey{models.StatusInternetFull},
			exclude:   []models.StatusKey{models.StatusIsolated},
		},
		{
			name:      "enrolled, k8s 0.0.0.0/0 decides: internet",
			manifests: calicoEgressGuardTier + calicoEgressGuardEnrollNamespace + k8sInternetEgress,
			include:   []models.StatusKey{models.StatusInternetEgress},
			exclude:   []models.StatusKey{models.StatusIsolated, models.StatusLanEgress},
		},
		{
			name:      "enrolled, k8s deny-all decides: air-gapped",
			manifests: calicoEgressGuardTier + calicoEgressGuardEnrollNamespace + k8sDenyAll,
			include:   []models.StatusKey{models.StatusIsolated},
			exclude:   []models.StatusKey{models.StatusInternetEgress},
		},
	}
	runEffectiveStatusCases(t, cases)
}

func runEffectiveStatusCases(t *testing.T, cases []effectiveStatusCase) {
	t.Helper()
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := effectiveStatuses(t, statusTestWorkload+testCase.manifests)
			assertStatusKeys(t, got, testCase.include...)
			for _, notWanted := range testCase.exclude {
				assertNoStatusKey(t, got, notWanted)
			}
		})
	}
}

// effectiveStatuses loads manifests through DemoClient, runs every engine via
// PopulateCache, returns the stamped effective keys of ns-a/app.
func effectiveStatuses(t *testing.T, manifests string) []models.StatusKey {
	t.Helper()
	client, err := k8s.NewDemoClient(fstest.MapFS{"cluster.yaml": {Data: []byte(manifests)}}, ".")
	if err != nil {
		t.Fatalf("demo client: %v", err)
	}
	cache := &models.Cache{}
	if _, err := NewBuilder(client, slog.Default()).PopulateCache(cache, []string{statusTestNamespace}); err != nil {
		t.Fatalf("PopulateCache: %v", err)
	}
	return findWorkload(t, cache, statusTestNamespace, "app").Statuses
}

// k8s NP: ingress from anywhere, egress 0.0.0.0/0.
const k8sOpenBothWays = `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-both-ways
  namespace: ns-a
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  ingress:
    - {}
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
---
`

// Tier before default, Pass at end; denies only ingress :22.
const calicoIngressSshDenyTier = `
apiVersion: projectcalico.org/v3
kind: Tier
metadata:
  name: security
spec:
  order: 100
  defaultAction: Pass
---
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: security.block-ssh
spec:
  tier: security
  order: 10
  selector: all()
  types: [Ingress]
  ingress:
    - action: Deny
      protocol: TCP
      destination:
        ports: [22]
---
`

// Ingress port-scoped Deny must not close all ingress: other ports Pass to k8s.
func TestStampStatuses_CalicoIngressPortScopedDeny(t *testing.T) {
	runEffectiveStatusCases(t, []effectiveStatusCase{{
		name:      "deny :22 only, k8s opens rest → internet-full",
		manifests: calicoIngressSshDenyTier + k8sOpenBothWays,
		include:   []models.StatusKey{models.StatusInternetFull},
		exclude:   []models.StatusKey{models.StatusIsolated},
	}})
}
