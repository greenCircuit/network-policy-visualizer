# Scenarios

YAML clusters run through the real binary (`-f <dir>`), status keys asserted from `/api/graph`. Runner: `test_scenarios.py` (pytest, own rootdir — no kwok cluster, parent `tests/conftest.py` not loaded). CI job: `scenario-test`, reuses `build-binary` artifact.

```bash
cd tests/scenarios
pytest -v                                  # all, builds binary via `go build`
pytest -v -k 05                            # one
ALATYR_BINARY=/path/to/alatyr pytest -v    # prebuilt binary, no build
```

## Layout

```
tests/scenarios/<NN-name>/
  cluster.yaml   # manifests (Namespace, workloads, NetworkPolicy, AuthorizationPolicy, GlobalNetworkPolicy…)
  expect.yaml    # expectations
  config.yaml    # optional, passed as CONFIG_PATH (e.g. k3s CIDRs)
```

## expect.yaml

```yaml
description: what the scenario proves
knownBug: "#1 short cause"        # optional
workloads:
  <namespace>/<workload>:
    statuses: [internet-egress]   # exact set; [] = no badges
    include: [lan-egress]         # must be present
    exclude: [air-gapped]         # must be absent
reachability:                     # optional, probes /api/reachable
  - from: apps/client             # "namespace/workload" or CIDR node id ("cidr:0.0.0.0/0")
    to: flux/controller
    verdict: allow                # fused verdict: allow | deny
    engines: {k8s: allow}         # per-engine status: allow | deny | not enforced
```

Expectations = real enforcement behavior, not current tool output.

`knownBug` set → `xfail(strict=True)`:
- mismatch → xfail
- match → XPASS fails the run: bug fixed, remove the flag

## Scenarios

| Dir | Proves |
|---|---|
| `01-k8s-deny-all` | no-rule Ingress+Egress NP → `air-gapped` |
| `02-k8s-internet-egress` | `0.0.0.0/0` egress → `internet-egress` |
| `03-k8s-empty-peer-allow-all` | rule without `to`/`from` allows every peer |
| `04-calico-deny-before-k8s` | GNP order 500 Deny beats k8s allow |
| `05-calico-allow-before-k8s` | GNP order 500 Allow beats k8s restriction |
| `06-calico-fallthrough-after-k8s` | unmatched k8s egress falls to GNP order 2000 |
| `07-calico-tier-pass` | Tier order + Pass: egress-guard floor denies internet over k8s allow, Pass hands cluster/LAN to k8s |
| `08-calico-ingress-port-deny` | Ingress Deny on `destination.ports: [22]` only blocks :22; rest Passes to k8s → internet-full |
| `09-k8s-catch-all-namespace-selector` | `namespaceSelector: {}` admits every ns (flux allow-scraping shape), lone catch-all policy stays enforced, external CIDRs not covered |
