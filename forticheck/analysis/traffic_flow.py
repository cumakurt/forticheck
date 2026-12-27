"""Zone connectivity and top talkers derived from allow policies."""

from __future__ import annotations

from collections import Counter
from typing import Any

import networkx as nx

from forticheck.models.canonical import Device, PolicyAction


def analyze_traffic_flows(device: Device) -> dict[str, Any]:
    graph: nx.DiGraph[str] = nx.DiGraph()
    talkers: Counter[str] = Counter()
    unused = [policy.id for policy in device.all_policies if not policy.enabled]
    for policy in device.all_policies:
        if not policy.enabled or policy.action != PolicyAction.ACCEPT:
            continue
        for src in policy.source_zones or ["unknown"]:
            for dst in policy.destination_zones or ["unknown"]:
                if graph.has_edge(src, dst):
                    graph[src][dst]["policies"].append(policy.id)
                    graph[src][dst]["weight"] += 1
                else:
                    graph.add_edge(src, dst, policies=[policy.id], weight=1)
                talkers[src] += 1
    connectivity = [
        {
            "source": src,
            "destination": dst,
            "policies": data.get("policies", []),
            "weight": data.get("weight", 0),
        }
        for src, dst, data in graph.edges(data=True)
    ]
    top = [{"zone": zone, "connections": count} for zone, count in talkers.most_common(10)]
    return {
        "zone_connectivity": connectivity,
        "top_talkers": top,
        "unused_policies": unused,
        "zone_count": graph.number_of_nodes(),
        "flow_count": graph.number_of_edges(),
    }
