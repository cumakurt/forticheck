"""Offline SD-WAN health-check membership, scoped to each VDOM."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


def health_coverage(domains: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    results = []
    for domain, config in sorted(domains.items()):
        members = config.get("members", {})
        enabled = config.get("enabled", False)
        assignments: dict[str, list[str]] = defaultdict(list)
        unresolved = []
        for name, check in config.get("checks", {}).items():
            if check.get("status") == ["disable"]:
                continue
            for member in dict.fromkeys(check.get("members", [])):
                if member == "0" or member in members:
                    assignments[member].append(name)
                else:
                    unresolved.append({"check": name, "member": member})
        rows = []
        for mid, fields in members.items():
            active = enabled and fields.get("status") != ["disable"]
            checks = sorted(set(assignments["0"] + assignments[mid]))
            rows.append(
                {
                    "id": mid,
                    "interface": fields.get("interface", [""])[0],
                    "zone": fields.get("zone", [""])[0],
                    "checks": checks,
                    "status": "disabled" if not active else "assigned" if checks else "unassigned",
                }
            )
        results.append(
            {
                "vdom": domain,
                "enabled": enabled,
                "members": rows,
                "unresolved": unresolved,
                "assigned": sum(m["status"] == "assigned" for m in rows),
                "active": sum(m["status"] != "disabled" for m in rows),
            }
        )
    return results
