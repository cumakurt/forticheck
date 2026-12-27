"""Detect address and service objects that share resolved contents under different names."""

from __future__ import annotations

from collections import defaultdict

from forticheck.models.canonical import Device, NetworkObjectType, ServiceObjectType
from forticheck.models.findings import Finding, FindingCategory, Severity
from forticheck.normalizer.resolver import ObjectResolver


def _network_key(resolver: ObjectResolver, name: str) -> tuple[str, ...]:
    obj = resolver.network_objects.get(name)
    if not obj:
        return (name.casefold(),)
    if obj.type == NetworkObjectType.ALL or name.casefold() == "all":
        return ("0.0.0.0/0", "::/0")
    cidrs = tuple(sorted(set(obj.resolved_cidrs)))
    if cidrs:
        return cidrs
    if obj.value:
        return (str(obj.value),)
    return (name.casefold(),)


def _service_key(resolver: ObjectResolver, name: str) -> tuple[str, ...]:
    obj = resolver.service_objects.get(name)
    if not obj:
        return (name.casefold(),)
    if obj.type == ServiceObjectType.ALL or name.casefold() in {"all", "any"}:
        return ("ALL",)
    ports = tuple(sorted(set(obj.resolved_ports or [])))
    if ports:
        return ports
    if obj.port_range:
        proto = obj.protocol or obj.type.value
        return (f"{proto}/{obj.port_range}",)
    return (name.casefold(),)


def resolve_selector(resolver: ObjectResolver | None, names: list[str], kind: str) -> tuple[str, ...]:
    """Return a comparable content fingerprint for a selector list."""
    if not names:
        return ()
    if resolver is None:
        return tuple(sorted(name.casefold() for name in names))
    keys: list[str] = []
    for name in names:
        parts = _network_key(resolver, name) if kind == "address" else _service_key(resolver, name)
        keys.extend(parts)
    return tuple(sorted(set(keys)))


def analyze_object_overlap(device: Device, resolver: ObjectResolver) -> list[Finding]:
    """Report differently named objects that resolve to the same contents."""
    findings: list[Finding] = []
    networks: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for name, obj in resolver.network_objects.items():
        if obj.type in {NetworkObjectType.ALL, NetworkObjectType.GROUP}:
            continue
        key = _network_key(resolver, name)
        if key and key != (name.casefold(),):
            networks[key].append(name)
    services: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for name, service in resolver.service_objects.items():
        if service.type in {ServiceObjectType.ALL, ServiceObjectType.GROUP}:
            continue
        key = _service_key(resolver, name)
        if key and key != (name.casefold(),):
            services[key].append(name)

    referenced = set()
    for policy in device.all_policies:
        referenced.update(policy.source_addresses)
        referenced.update(policy.destination_addresses)
        referenced.update(policy.services)

    index = 0
    for key, names in sorted(networks.items()):
        unique = sorted(set(names))
        if len(unique) < 2:
            continue
        used = [name for name in unique if name in referenced]
        if len(used) < 2:
            continue
        index += 1
        findings.append(
            Finding(
                id=f"OBJECT-OVERLAP-ADDR-{index:03d}",
                category=FindingCategory.STALE_OBJECT,
                severity=Severity.MEDIUM,
                title="Address objects share the same contents",
                description=(
                    "These address objects resolve to the same networks: "
                    + ", ".join(unique)
                    + ". Name-only comparisons can miss duplicate or shadowed rules."
                ),
                remediation="Reuse one address object or group and update policies that reference the aliases.",
                details={"objects": unique, "contents": list(key), "kind": "address"},
            )
        )
    for key, names in sorted(services.items()):
        unique = sorted(set(names))
        if len(unique) < 2:
            continue
        used = [name for name in unique if name in referenced]
        if len(used) < 2:
            continue
        index += 1
        findings.append(
            Finding(
                id=f"OBJECT-OVERLAP-SVC-{index:03d}",
                category=FindingCategory.STALE_OBJECT,
                severity=Severity.LOW,
                title="Service objects share the same contents",
                description=(
                    "These service objects resolve to the same ports: "
                    + ", ".join(unique)
                    + "."
                ),
                remediation="Reuse one service object and update policies that reference the aliases.",
                details={"objects": unique, "contents": list(key), "kind": "service"},
            )
        )
    return findings
