# Audit: Calico first-match chain (`wrong-status-keys`)

Reviewer: backend-sre agent (Opus 5.5). Date: 2026-10-22. Scope: the uncommitted diff on `wrong-status-keys`, covering status keys, reachability and issues on the Calico chain.

State: `go build`, `go vet` and `go test ./...` are clean, and scenarios 01–07 match `expect.yaml`. Probe clusters used to confirm the findings are in the session scratchpad (`probe-{a,b,c,d}/cluster.yaml`).

## Verdict

**Ship with fixes.** The chain walk is sound and fixes the AND bug. But the chain now makes Calico verdicts final over k8s. That turns an older decode bug, for the common port-scoped ingress GNP, into wrong verdicts across the whole cluster. Fix the decode bug and the tier tie-break before merging.

## Findings

### Critical

#### 1. Ingress rule ports read from `source`, not `destination`
- **Where:** `internal/policy/calico/decode.go:85-92`. The bug predates this branch; the chain amplifies it. Confirmed in code.
- **What's wrong:** for ingress, `peer = rule.Source` and ports are taken from `peer.Ports`. In Calico, ingress `destination.ports` are the target pod's ports, and they get dropped. The rule becomes all-ports, so the port-scoped Deny guard (`buildChain.go:120`, `:136`) never fires.
- **Repro (probe-a):**
  - Inputs: tier `security` (order 100, `defaultAction: Pass`), GNP `all()` with `ingress: [{action: Deny, protocol: TCP, destination: {ports: [22]}}]`, plus a k8s NP with `ingress: [{}]` and egress 0/0.
  - Tool: `shop/web` shows `[internet-egress]`; all ingress is denied.
  - Real Calico: only :22 is denied, the rest Passes and k8s allows it, so the badge should be `internet-full`.
- **Inverse case:** `Allow` with `destination.ports: [8080]` becomes an all-ports final Allow. It hides every k8s ingress restriction that the old AND model still enforced.
- **Fix:**
  - Ingress: ports and notPorts from `rule.Destination`, nets and notNets from `rule.Source`.
  - Fail loud on source-side ports, which are source-port matches.
  - Add a store-level ingress chain test; `networkChainReach_test.go` has no ingress cases.

### High

#### 2. `protocol` without ports dropped, so the rule matches everything
- **Where:** `decode.go:92`, `decode.go:147-153`. `convertPorts` returns nil when there are no ports, which loses the protocol. `icmp`, `notProtocol`, `ipVersion` and `http` are ignored too.
- **Failures:**
  - `egress: [{action: Deny, protocol: UDP}]` becomes a catch-all Deny: air-gapped badge, every pair denied.
  - probe-b: `[{Allow, protocol: ICMP}, {Deny}]` shows `internet-full`. Real Calico denies everything except ICMP.
- **Fix:** treat protocol as a port dimension (`models.Port{Protocol: "UDP"}`, Port 0) so the port-scoped handling applies, or fail loud on `icmp`/`notProtocol`/`http`/`ipVersion`.

### Medium

#### 3. Default-tier placement ignores the name tie-break
- **Where:** `internal/policy/calico/buildChain.go:46` (`tierPolicies[0].tierOrder > defaultInfo.order`). `sortByPrecedence` (`utils.go:226`) does tie-break by name.
- **What's wrong:** when no default-tier GNP selects the workload, the default tier is inserted only before tiers with a strictly greater order.
- **Repro (probe-c):** tier `zeta` with order 1000000 (same as default) and deny-all egress, plus k8s 0/0 egress. Tool: egress denied. Calico orders `default` before `zeta`, so k8s allows and the badge should be `internet-full`.
- **When it bites:** old Calico, where the default Tier has a nil order and custom tiers are unset (both MaxFloat64).
- **Fix:** compare the `(order, name)` tuple; add a test.

#### 4. k8s `ipBlock 0/0 + except` treated as a catch-all Allow in the status walk
- **Where:** `internal/policy/networkChain.go:77-89` (`k8sVerdicts`), `:240` (`layerVerdict` falls back to Internet).
- **Repro (probe-d):** k8s egress `0.0.0.0/0 except [192.168.0.0/16]` plus a GNP at order 2000 allowing `192.168.8.0/24`. Tool: `internet-full` with no `lan-egress`. Real: the GNP after k8s allows the LAN.
- The per-peer path is correct (carved-out → NoMatch).
- **Fix:** carry `LanCarved`/`ClusterCarved` on the k8s verdicts, and make the class verdict NoMatch when a class is carved out.

#### 5. MissingDns: the chain picks *who* reports, the stale per-engine verdict decides *whether*
- **Where:** `internal/store/buildIssues.go:83-88`, `:142-151`.
- **What's wrong:** after the gate, emitting still depends on `collectToSide`, which uses the old Pass semantics and no tier `defaultAction`.
- **Failure:** the chain says calico denies DNS (tier-end Deny after a Pass), but calico's per-engine Reason is permitted or no-opinion. The DNS block goes unreported, silently.
- **Fix:** for chain engines, emit when `!decision.Allowed && decision.DecidingEngine() == engineName`; use the per-engine verdict only for culprits.

#### 6. A chain is built from scratch for every workload
- **Where:** `internal/policy/calico/evaluate.go:129` → `buildChain`; `Rules` slices from `buildChain.go:108`/`:115`.
- **Benchmark** (20 `all()` GNPs × 5 rules): 46µs, 67KB and 241 allocs per workload, about 14KB kept.
  - For 5k workloads: about 230ms CPU, about 330MB of allocations and about 70MB kept per refresh, doubled during the cache swap.
  - Chains are identical for every workload with the same selecting set.
- **Fix:**
  - Memoize per Evaluate, keyed by the ordered selecting policy names, and share slices read-only.
  - Pre-parse CIDRs (`netip.Prefix`) at decode; `ruleCovers` re-parses two CIDRs per rule per probe.
  - Per-peer probes are fine (2.3µs, 50 allocs).

#### 7. Startup hangs if the SA can't list/watch tiers
- **Where:** `internal/k8s/informerClient.go:132`, `:158`.
- **What's wrong:** `WaitForCacheSync` has no deadline, so a Forbidden list on tiers retries forever and the pod never gets ready. The chart RBAC covers tiers; bring-your-own ClusterRoles may not.
- **Fix:** probe with a SelfSubjectAccessReview for list/watch on `tiers` and GNPs, or bound the wait and return an error naming the resource.

### Low

#### 8. A missing tier fails the whole build; informer race
- **Where:** `internal/policy/calico/evaluate.go:211`.
- **What's wrong:** the Tier and GNP informers are independent. `kubectl apply` of a new Tier+GNP can cache the GNP first → engine error → `PopulateCache` fails (`buildStore.go:184-190`) → that refresh has no graph. It heals on the next refresh.
- **Fix:** keep fail-loud; consider one retry or a warn log with the tier name.
- **Dead code:** the non-default fallback in `lookupTier` (`buildChain.go:70`) is unreachable outside tests, and its comment is wrong: order 0 sorts first, not "at sort order".

#### 9. LAN explicitness can come from a Pass rule
- **Where:** `networkChain.go:227`.
- In scenario 07, `floored/app` gets `lan-egress`, but the only allow is k8s `0.0.0.0/0`; the explicitness comes from the guard's Pass.
- **Owner's call:** set explicit only from the deciding layer, or document that a Pass naming a range counts as explicit.

#### 10. A GNP at order exactly 1000 always goes after k8s
- **Where:** `buildChain.go:81`.
- Felix breaks equal-order ties by name (`knp.default.*` vs the GNP's backend name). Add a comment; fix only if a customer actually uses order 1000.

#### 11. Repo-rule violations
- **Too many params:**
  - `decidesDnsEgress`: 6 (`buildIssues.go:142`).
  - `ResolvePeerChain`: 5, including two adjacent bools (`networkChain.go:269`).
  - `chainDecision`: 4 (`reachability.go:403`).
  - `applyCalicoChain`: 4 (`reachability.go:380`).
  - Fix: a `PeerQuery{Direction, PeerCIDR, K8sSelected, K8sAllows}` struct.
- **Stale comments:**
  - `calico.go:50` ("nil → built-in default tier only") is never nil from Evaluate.
  - `utils.go:216` still carries "(verify semantics — ADR 0005 q#2)".

#### 12. Test gaps
- No store-level ingress chain case; it would have caught #1.
- None for:
  - the tier tie;
  - the missing-tier error;
  - `GetTiers` error propagation;
  - ns-node chains.
- `TestStampStatuses_CalicoK8sFirstMatch` runs without `config.Set`. It passes for the right reason today, but a future Cluster-class assertion would depend on test order.

#### 13. `.claude/settings.local.json` diff
- Adds in-cluster pod IPs and scratch paths. Don't commit it.

### Older gaps the chain now depends on
- **Namespaced Calico NetworkPolicy:** `projectcalico.org/v3 NetworkPolicy` isn't read. A namespaced Calico Deny at order 100 is invisible, and the chain reports that k8s decided.
- **Calico auto-labels:** `projectcalico.org/namespace` / `projectcalico.org/name` aren't injected, so selectors that rely on them match nothing.
- **CRD detection:** `calicoCRDPresent` (`informerClient.go:183`) checks only the aggregated v3 API. A cluster with only `crd.projectcalico.org/v1` looks Calico-free, with no warning.
- **Host-endpoint GNPs:** `doNotTrack` / `preDNAT` GNPs are treated as workload policy.

## Verified correct
- **Tier skip:** a tier with no policy for the walked direction is skipped and its `defaultAction` isn't applied (`networkChain.go:118`). Matches felix.
- **Pass:** skips the rest of the tier, including the k8s slot and the After segment. `defaultAction: Pass` continues to the next tier. Chain end is profile allow with `Decided=false`.
- **k8s fall-through:** locked-no-match and carved-out map to NoMatch in both the status walk and the peer walk (`reachability.go:403-406`).
- **Default tier split:** order <1000 goes Before; nil order goes After. The default tier is always present and is skipped when nothing selects.
- **Sort order:** `sortByPrecedence` sorts by tier order, then tier name, then policy order, then name.
- **Attribution:** a tier-end deny goes to k8s only when the k8s slot selects (`k8sSelects`); "not enforced" is preserved.
- **No Calico:** `GetTiers` returns `(nil, nil)`, no `Chains` are built, `applyCalicoChain` is a no-op, and `layerStatuses` equals the old AND.
- **Clients and RBAC:** `fakeClient` and `DemoClient` implement `GetTiers`; chart RBAC grants tiers get/list/watch.
- **Istio** stays its own AND layer (`renderEngine.go:286-299`).
- **Other consumers:** the CLI report and metrics read `node.Statuses`/`NodePolicies` and inherit the chain. node-info and neighbors are adjacency only. The UI single-engine count uses per-engine keys. Nothing else ANDs k8s with calico.
- **Stable reason text:** `blockingEngines` sorts the engine names (previously map-ordered).
- **Fixtures:** the fixture 04 rework and the scenario 06/07 expectations match real Calico semantics.

## Recommended next steps
1. Ingress port decode (#1), plus an ingress chain test and `tests/scenarios/08` built from probe-a.
2. Protocol-only rules: treat as port-scoped, or fail loud (#2).
3. `(order, name)` tie-break for default-tier placement, with a test (#3).
4. MissingDns reports from the chain decision (#5).
5. Memoize chains per selecting set; pre-parse CIDRs (#6).
6. Bounded informer sync or an RBAC probe for tiers (#7).
7. k8s `except` in the status walk (#4); decide the Pass-explicit question (#9).
8. Param structs, stale comments, drop the `settings.local.json` noise (#11, #13).
9. Already-known gaps: edge/per-engine Pass semantics, tier `defaultAction` in `buildBucketCandidates`, per-engine Reason vs re-stamped Status.
