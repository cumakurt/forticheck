"""Per-policy complexity scores for audit and reporting."""

from __future__ import annotations

from typing import Any

from forticheck.models.canonical import Device
from forticheck.normalizer.resolver import ObjectResolver


def score_policies(device: Device, resolver: ObjectResolver) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for policy in device.all_policies:
        src = len(policy.source_addresses)
        dst = len(policy.destination_addresses)
        svc = len(policy.services)
        groups = 0
        for name in policy.source_addresses + policy.destination_addresses:
            obj = resolver.network_objects.get(name)
            if obj and obj.members:
                groups += 1
        score = min((src + dst) * 0.3, 2.0) + min(svc * 0.2, 1.5) + min(groups * 0.4, 2.0)
        if policy.schedule and policy.schedule != "always":
            score += 0.5
        if policy.is_any_source or policy.is_any_destination or policy.is_any_service:
            score += 1.0
        rows.append(
            {
                "policy_id": policy.id,
                "policy_name": policy.name,
                "score": round(min(score, 10.0), 2),
                "source_count": src,
                "destination_count": dst,
                "service_count": svc,
                "group_count": groups,
            }
        )
    rows.sort(key=lambda item: item["score"], reverse=True)
    return rows
