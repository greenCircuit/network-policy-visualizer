package store

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"alatyr/internal/config"
	"alatyr/internal/k8s"
	"alatyr/internal/models"
)

// Reachability + issues on the Calico chain: k8s NPs and calico GNPs are one
// first-match chain, not ANDed engines. Manifests shared with
// stampStatuses_test.go.

const chainPeerWorkloads = `
apiVersion: v1
kind: Namespace
metadata:
  name: ns-b
  labels:
    kubernetes.io/metadata.name: ns-b
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: db
  namespace: ns-b
spec:
  selector:
    matchLabels:
      app: db
  template:
    metadata:
      labels:
        app: db
---
apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
  labels:
    kubernetes.io/metadata.name: kube-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: coredns
  namespace: kube-system
spec:
  selector:
    matchLabels:
      k8s-app: kube-dns
  template:
    metadata:
      labels:
        k8s-app: kube-dns
---
`

var chainTestNamespaces = []string{statusTestNamespace, "ns-b", "kube-system"}

// k3s CIDRs + coredns as DNS target.
func setChainConfig(t *testing.T) {
	t.Helper()
	prev := config.Get()
	config.Set(config.Config{
		PodCIDR:      "10.42.0.0/16",
		SvcCIDR:      "10.43.0.0/16",
		DNSNamespace: "kube-system",
		DNSLabels:    map[string]string{"k8s-app": "kube-dns"},
	})
	t.Cleanup(func() { config.Set(prev) })
}

func chainCache(t *testing.T, manifests string) *models.Cache {
	t.Helper()
	all := statusTestWorkload + chainPeerWorkloads + manifests
	client, err := k8s.NewDemoClient(fstest.MapFS{"cluster.yaml": {Data: []byte(all)}}, ".")
	if err != nil {
		t.Fatalf("demo client: %v", err)
	}
	cache := &models.Cache{}
	if _, err := NewBuilder(client, slog.Default()).PopulateCache(cache, chainTestNamespaces); err != nil {
		t.Fatalf("PopulateCache: %v", err)
	}
	return cache
}

type chainReachCase struct {
	name      string
	manifests string
	dstID     func(t *testing.T, cache *models.Cache) string
	verdict   string
	blockedBy string // expected Reason suffix when denied
}

func dbWorkload(t *testing.T, cache *models.Cache) string {
	return findWorkload(t, cache, "ns-b", "db").ID
}

func internetNode(*testing.T, *models.Cache) string {
	return models.CIDRIDPrefix + "0.0.0.0/0"
}

func TestPoliciesCanReach_CalicoChain(t *testing.T) {
	setChainConfig(t)
	cases := []chainReachCase{
		{
			name:      "enrolled guard Pass, no k8s NP → allow",
			manifests: calicoEgressGuardTier + calicoEgressGuardEnrollNamespace,
			dstID:     dbWorkload,
			verdict:   "allow",
		},
		{
			name:      "calico allow-all before k8s overrides k8s ns-only → allow",
			manifests: k8sOwnNamespaceOnly + calicoEgressAllowAll("500"),
			dstID:     dbWorkload,
			verdict:   "allow",
		},
		{
			name:      "k8s deny-all falls through to calico cluster allow → allow",
			manifests: k8sDenyAll + calicoEgressDefaultDenyPost,
			dstID:     dbWorkload,
			verdict:   "allow",
		},
		{
			name:      "floor passes cluster, k8s ns-only no match → blocked by k8s only",
			manifests: calicoEgressGuardTier + k8sOwnNamespaceOnly,
			dstID:     dbWorkload,
			verdict:   "deny",
			blockedBy: "blocked by: k8s",
		},
		{
			name:      "floor denies internet over k8s 0.0.0.0/0 → blocked by calico only",
			manifests: calicoEgressGuardTier + k8sInternetEgress,
			dstID:     internetNode,
			verdict:   "deny",
			blockedBy: "blocked by: calico",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cache := chainCache(t, testCase.manifests)
			src := findWorkload(t, cache, statusTestNamespace, "app")
			dstID := testCase.dstID(t, cache)
			dstNs := cache.WorkloadByID[dstID].Namespace

			got := PoliciesCanReach(context.Background(), cache, src.ID, src.Namespace, dstID, dstNs)
			if got.Verdict != testCase.verdict {
				t.Fatalf("verdict: got %q (%s), want %q", got.Verdict, got.Reason, testCase.verdict)
			}
			if testCase.blockedBy != "" && got.Reason != testCase.blockedBy {
				t.Errorf("reason: got %q, want %q", got.Reason, testCase.blockedBy)
			}
		})
	}
}

// Old AND model flagged "k8s blocks a permitted path" for calico allows that
// k8s never decides (no match → falls through to calico after).
func TestPolicyIssues_CalicoChain_NoFalseConflict(t *testing.T) {
	setChainConfig(t)
	cache := chainCache(t, k8sDenyAll+calicoEgressDefaultDenyPost)
	src := findWorkload(t, cache, statusTestNamespace, "app")
	srcNsID := cache.NsIndex[statusTestNamespace].NSNode.ID

	for _, issue := range PolicyIssues(context.Background(), cache, nil) {
		if issue.Src != nil && (issue.Src.ID == src.ID || issue.Src.ID == srcNsID) {
			t.Errorf("unexpected %s issue by %s: %s", issue.Type, issue.Engine, issue.Message)
		}
	}
}

// Real conflict still fires, attributed to the deciding layer only.
func TestPolicyIssues_CalicoChain_FloorBlocksK8sAllow(t *testing.T) {
	setChainConfig(t)
	cache := chainCache(t, calicoEgressGuardTier+k8sInternetEgress)
	// podSelector {} → k8s rule sourced from the ns node
	srcNsID := cache.NsIndex[statusTestNamespace].NSNode.ID

	var engines []string
	for _, issue := range PolicyIssues(context.Background(), cache, nil) {
		if issue.Src != nil && issue.Src.ID == srcNsID && issue.Dst != nil && issue.Dst.ID == internetNode(t, cache) {
			engines = append(engines, issue.Engine)
		}
	}
	if strings.Join(engines, ",") != "calico" {
		t.Errorf("issue engines for app → internet: got %v, want [calico]", engines)
	}
}

func dnsIssueEngines(cache *models.Cache, srcID string) []string {
	var engines []string
	for _, issue := range MissingDns(context.Background(), cache) {
		if issue.Src != nil && issue.Src.ID == srcID {
			engines = append(engines, issue.Engine)
		}
	}
	return engines
}

func TestMissingDns_CalicoChain(t *testing.T) {
	setChainConfig(t)
	cases := []struct {
		name      string
		manifests string
		want      string // comma-joined engines flagging app
	}{
		{
			name:      "k8s deny-all falls through to calico cluster allow → no issue",
			manifests: k8sDenyAll + calicoEgressDefaultDenyPost,
			want:      "",
		},
		{
			name:      "floor passes cluster, k8s ns-only blocks → k8s only",
			manifests: calicoEgressGuardTier + k8sOwnNamespaceOnly,
			want:      "k8s",
		},
		{
			name:      "enrolled Pass, no k8s NP → no issue",
			manifests: calicoEgressGuardTier + calicoEgressGuardEnrollNamespace,
			want:      "",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cache := chainCache(t, testCase.manifests)
			src := findWorkload(t, cache, statusTestNamespace, "app")
			if got := strings.Join(dnsIssueEngines(cache, src.ID), ","); got != testCase.want {
				t.Errorf("DNS issue engines: got %q, want %q", got, testCase.want)
			}
		})
	}
}
