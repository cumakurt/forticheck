"""Estimate the effect of disabling selected policies on paths and exposure."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from forticheck.analysis.attack_path import AttackPathEngine
from forticheck.analysis.engines import EastWestAnalyzer
from forticheck.graph.builder import SecurityGraph
from forticheck.models.canonical import Device
from forticheck.models.findings import AnalysisResult
from forticheck.normalizer.resolver import ObjectResolver


def _pair_count(matrix: dict[str, dict[str, list[str]]]) -> int:
    return sum(1 for destinations in matrix.values() for services in destinations.values() if services)


def _candidate_ids(result: AnalysisResult, limit: int = 12) -> list[str]:
    seen: list[str] = []
    for path in result.attack_paths:
        for hop in path.hops:
            if hop.policy_id and hop.policy_id not in seen:
                seen.append(hop.policy_id)
    for finding in result.findings:
        if finding.severity.value not in {"critical", "high"}:
            continue
        for policy_id in finding.affected_policies:
            if policy_id and policy_id not in seen:
                seen.append(policy_id)
        if len(seen) >= limit:
            break
    return seen[:limit]


def simulate_disable(
    device: Device,
    resolver: ObjectResolver,
    policy_ids: list[str],
) -> dict[str, Any]:
    """Rebuild the graph with the given policies disabled and measure remaining exposure."""
    clone = deepcopy(device)
    wanted = set(policy_ids)
    disabled = []
    for vdom in clone.vdoms:
        for policy in vdom.policies:
            if policy.id in wanted and policy.enabled:
                policy.enabled = False
                disabled.append(policy.id)
    graph = SecurityGraph()
    graph.build_from_device(clone, resolver)
    paths = AttackPathEngine().find_attack_paths(graph)
    _, matrix = EastWestAnalyzer().analyze(graph, clone, resolver)
    return {
        "disabled": disabled,
        "attack_paths": len(paths),
        "exposure_pairs": _pair_count(matrix),
        "remaining_paths": [
            {
                "id": path.id,
                "start_zone": path.start_zone,
                "end_zone": path.end_zone,
                "risk_score": path.risk_score,
            }
            for path in paths[:20]
        ],
    }


def build_what_if(device: Device, resolver: ObjectResolver, result: AnalysisResult) -> list[dict[str, Any]]:
    """Precompute disable scenarios for high-impact policies."""
    baseline_paths = len(result.attack_paths)
    baseline_pairs = _pair_count(result.zone_exposure_matrix)
    scenarios = []
    for policy_id in _candidate_ids(result):
        outcome = simulate_disable(device, resolver, [policy_id])
        scenarios.append(
            {
                "policy_id": policy_id,
                "baseline_paths": baseline_paths,
                "baseline_pairs": baseline_pairs,
                "remaining_paths": outcome["attack_paths"],
                "remaining_pairs": outcome["exposure_pairs"],
                "closed_paths": max(0, baseline_paths - outcome["attack_paths"]),
                "closed_pairs": max(0, baseline_pairs - outcome["exposure_pairs"]),
            }
        )
    scenarios.sort(key=lambda item: (item["closed_paths"], item["closed_pairs"]), reverse=True)
    return scenarios
