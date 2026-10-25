"""Declarative scenarios: each dir holds cluster.yaml, expect.yaml and optional
config.yaml. Expectations encode real enforcement behavior, not current output.
knownBug → xfail(strict): mismatch = xfail, match = XPASS fails the run so the
flag gets removed.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import requests
import yaml

SCENARIO_ROOT = Path(__file__).resolve().parent
SKIPPED_NODE_TYPES = {"namespace", "cidr"}


def _load_expectation(scenario_dir: Path) -> dict:
    expectation = yaml.safe_load((scenario_dir / "expect.yaml").read_text())
    if not expectation.get("workloads"):
        raise ValueError(f"{scenario_dir.name}/expect.yaml has no workloads")
    return expectation


def _scenario_params() -> list:
    params = []
    for scenario_dir in sorted(path for path in SCENARIO_ROOT.iterdir() if (path / "expect.yaml").exists()):
        expectation = _load_expectation(scenario_dir)
        marks = []
        if expectation.get("knownBug"):
            marks.append(pytest.mark.xfail(strict=True, reason=expectation["knownBug"]))
        params.append(pytest.param(scenario_dir, expectation, id=scenario_dir.name, marks=marks))
    return params


def _statuses_by_workload(nodes: list[dict]) -> dict[str, list[str]]:
    """Key workload nodes by "namespace/label"; ns + CIDR nodes skipped."""
    return {
        f"{node['namespace']}/{node['label']}": sorted(node.get("statuses") or [])
        for node in nodes
        if node["type"] not in SKIPPED_NODE_TYPES
    }


def _diff_statuses(expected: dict, got: list[str]) -> list[str]:
    """statuses = exact set (absent = unchecked, [] = no badges);
    include / exclude = partial checks."""
    problems = []
    if "statuses" in expected and sorted(expected["statuses"]) != got:
        problems.append(f"statuses want {sorted(expected['statuses'])}")
    problems += [f"missing {status}" for status in expected.get("include", []) if status not in got]
    problems += [f"unexpected {status}" for status in expected.get("exclude", []) if status in got]
    return problems


def _diff_workloads(expected: dict[str, dict], actual: dict[str, list[str]]) -> list[str]:
    mismatches = []
    for workload_key in sorted(expected):
        if workload_key not in actual:
            mismatches.append(f"{workload_key}: workload not in graph")
            continue
        got = actual[workload_key]
        mismatches += [f"{workload_key}: {problem} (got {got})" for problem in _diff_statuses(expected[workload_key], got)]
    return mismatches


def _endpoints_by_key(nodes: list[dict]) -> dict[str, dict]:
    """Probe endpoints: workloads as "namespace/label", CIDR nodes by id ("cidr:…")."""
    endpoints = {}
    for node in nodes:
        if node["type"] == "namespace":
            continue
        endpoint_key = node["id"] if node["type"] == "cidr" else f"{node['namespace']}/{node['label']}"
        endpoints[endpoint_key] = node
    return endpoints


def _fetch_reachability(base_url: str, source: dict, destination: dict) -> dict:
    # handler rejects empty ns params; CIDR nodes have none, any non-ns value resolves to no ns node
    params = {
        "srcId": source["id"],
        "srcNs": source["namespace"] or "-",
        "dstId": destination["id"],
        "dstNs": destination["namespace"] or "-",
    }
    response = requests.get(f"{base_url}/api/reachable", params=params, timeout=10)
    response.raise_for_status()
    return response.json()


def _diff_reachability(base_url: str, expected: list[dict], endpoints: dict[str, dict]) -> list[str]:
    """verdict = fused answer; engines = per-engine status (allow / deny / not enforced)."""
    mismatches = []
    for probe in expected:
        label = f"{probe['from']} -> {probe['to']}"
        missing = [key for key in (probe["from"], probe["to"]) if key not in endpoints]
        if missing:
            mismatches.append(f"{label}: {missing} not in graph")
            continue
        result = _fetch_reachability(base_url, endpoints[probe["from"]], endpoints[probe["to"]])
        if "verdict" in probe and result["verdict"] != probe["verdict"]:
            mismatches.append(f"{label}: verdict want {probe['verdict']}, got {result['verdict']} ({result.get('reason')})")
        engine_results = result.get("engines") or {}
        for engine, want_status in probe.get("engines", {}).items():
            got_status = engine_results.get(engine, {}).get("status")
            if got_status != want_status:
                mismatches.append(f"{label}: {engine} want {want_status}, got {got_status}")
    return mismatches


@pytest.mark.parametrize(("scenario_dir", "expectation"), _scenario_params())
def test_scenario(scenario_dir: Path, expectation: dict, start_server):
    base_url = start_server(scenario_dir)
    response = requests.get(f"{base_url}/api/graph", timeout=10)
    response.raise_for_status()
    nodes = response.json()["nodes"]

    mismatches = _diff_workloads(expectation["workloads"], _statuses_by_workload(nodes))
    mismatches += _diff_reachability(base_url, expectation.get("reachability", []), _endpoints_by_key(nodes))
    assert not mismatches, expectation.get("description", "") + "\n" + "\n".join(mismatches)
