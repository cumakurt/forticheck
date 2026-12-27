"""Compare configured rule fields within a VDOM, without simulating network traffic."""

from collections import Counter
from typing import Any

SELECTORS = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service")
QUALIFIERS = (
    "groups",
    "users",
    "fsso-groups",
    "internet-service",
    "internet-service-name",
    "internet-service-id",
    "internet-service-src",
    "internet-service-src-name",
    "internet-service-src-id",
    "srcaddr6",
    "dstaddr6",
    "srcaddr6-negate",
    "dstaddr6-negate",
    "match-vip",
    "match-vip-only",
    "ztna-ems-tag",
    "policy-expiry",
    "policy-expiry-date",
    "policy-expiry-date-utc",
)
TREATMENT = (
    "nat",
    "ippool",
    "poolname",
    "logtraffic",
    "utm-status",
    "av-profile",
    "ips-sensor",
    "webfilter-profile",
    "application-list",
    "ssl-ssh-profile",
    "dlp-sensor",
    "profile-type",
    "profile-group",
    "inspection-mode",
)


def _join(values: list[str] | None) -> str:
    return " ".join(values or [])


def _address_contents(domain: str, names: list[str], objects: dict[str, Any] | None) -> tuple[str, ...]:
    if not objects:
        return tuple(names)
    catalog = objects.get(domain) or {}
    resolved: list[str] = []

    def walk(name: str, seen: set[str]) -> None:
        if name in seen:
            return
        seen.add(name)
        if name.casefold() in {"all", "any"}:
            resolved.append("0.0.0.0/0")
            return
        group = (catalog.get("firewall addrgrp") or {}).get(name) or (catalog.get("firewall addrgrp6") or {}).get(name)
        if group:
            for member in group.get("member") or []:
                walk(member, seen)
            return
        address = (catalog.get("firewall address") or {}).get(name)
        address6 = (catalog.get("firewall address6") or {}).get(name)
        if address:
            resolved.append(_join(address.get("subnet") or address.get("start-ip") or address.get("fqdn") or [name]))
            return
        if address6:
            resolved.append(_join(address6.get("ip6") or [name]))
            return
        resolved.append(name)

    for name in names:
        walk(name, set())
    return tuple(sorted(set(resolved)))


def _service_contents(domain: str, names: list[str], objects: dict[str, Any] | None) -> tuple[str, ...]:
    if not objects:
        return tuple(names)
    catalog = objects.get(domain) or {}
    resolved: list[str] = []

    def walk(name: str, seen: set[str]) -> None:
        if name in seen:
            return
        seen.add(name)
        if name.casefold() in {"all", "any"}:
            resolved.append("ALL")
            return
        group = (catalog.get("firewall service group") or {}).get(name)
        if group:
            for member in group.get("member") or []:
                walk(member, seen)
            return
        service = (catalog.get("firewall service custom") or {}).get(name)
        if service:
            resolved.append(
                _join(service.get("tcp-portrange") or [])
                + "/"
                + _join(service.get("udp-portrange") or [])
                or name
            )
            return
        resolved.append(name)

    for name in names:
        walk(name, set())
    return tuple(sorted(set(resolved)))


def audit_rules(
    policies: dict[str, dict[str, Any]],
    inputs: dict[str, dict[str, list[str]]],
    objects: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Index exact and one-field variants. Report one earlier example per relation."""
    rows = []
    totals: Counter[str] = Counter()
    positions: Counter[str] = Counter()
    decisions: dict[tuple[object, ...], tuple[str, str]] = {}
    settings: dict[tuple[object, ...], tuple[str, tuple[object, ...]]] = {}
    duplicates: dict[tuple[object, ...], str] = {}
    variants: dict[tuple[object, ...], tuple[str, tuple[object, ...]]] = {}
    content_matches: dict[tuple[object, ...], str] = {}
    for key, policy in policies.items():
        raw = inputs[key]
        domain, pid = policy["vdom"], policy["id"]
        positions[domain] += 1
        action = raw.get("action", ["deny"])[0]
        selectors = {k: sorted(set(raw.get(k, []))) for k in SELECTORS}
        negated = [k for k in SELECTORS if raw.get(k + "-negate") == ["enable"]]
        wildcards = [
            k
            for k, values in selectors.items()
            if k not in negated
            and any(v.casefold() == ("any" if k.endswith("intf") else "all") for v in values)
        ]
        checks: list[str] = []
        related: list[dict[str, Any]] = []
        row = {
            "vdom": domain,
            "id": pid,
            "name": policy["name"],
            "position": positions[domain],
            "enabled": policy["enabled"],
            "action": action,
            "schedule": policy["schedule"],
            "selectors": selectors,
            "negated": negated,
            "wildcards": wildcards,
            "qualifiers": [field for field in QUALIFIERS if field in raw],
            "logging": raw.get("logtraffic", ["unspecified"])[0],
            "checks": checks,
            "related": related,
        }
        rows.append(row)
        if not policy["enabled"]:
            checks.append("disabled")
        else:
            if action == "accept":
                if wildcards:
                    checks.append(
                        "all-selectors" if len(wildcards) == len(SELECTORS) else "wildcard"
                    )
                if row["logging"] == "disable":
                    checks.append("logging-disabled")
                if raw.get("utm-status") == ["disable"]:
                    checks.append("utm-disabled")
            if not all(selectors.values()):
                checks.append("partial-selectors")
            else:
                # Names are case-sensitive. User/group values participate only in comparisons.
                scope = (
                    domain,
                    policy["schedule"],
                    tuple(negated),
                    tuple(tuple(sorted(raw.get(k, []))) for k in QUALIFIERS),
                )
                values = tuple(tuple(v) for v in selectors.values())
                treatment = tuple(tuple(sorted(raw.get(k, []))) for k in TREATMENT)
                match = (scope, values)
                other, decision = decisions.setdefault(match, (pid, action))
                if decision != action:
                    related.append({"kind": "action-conflict", "policy": other, "field": ""})
                first, original_settings = settings.setdefault((match, action), (pid, treatment))
                if original_settings != treatment:
                    differences = [
                        field
                        for field, before, after in zip(TREATMENT, original_settings, treatment)
                        if before != after
                    ]
                    related.append(
                        {
                            "kind": "settings-differ",
                            "policy": first,
                            "field": "",
                            "differences": differences,
                        }
                    )
                duplicate = duplicates.setdefault((match, action, treatment), pid)
                if duplicate != pid:
                    related.append({"kind": "duplicate", "policy": duplicate, "field": ""})
                for i, field in enumerate(SELECTORS):
                    signature = (scope, action, treatment, i, values[:i] + values[i + 1 :])
                    other, original = variants.setdefault(signature, (pid, values[i]))
                    if values[i] != original:
                        related.append({"kind": "similar", "policy": other, "field": field})
                if objects:
                    contents = (
                        tuple(selectors["srcintf"]),
                        tuple(selectors["dstintf"]),
                        _address_contents(domain, selectors["srcaddr"], objects),
                        _address_contents(domain, selectors["dstaddr"], objects),
                        _service_contents(domain, selectors["service"], objects),
                    )
                    named = (
                        tuple(selectors["srcintf"]),
                        tuple(selectors["dstintf"]),
                        tuple(selectors["srcaddr"]),
                        tuple(selectors["dstaddr"]),
                        tuple(selectors["service"]),
                    )
                    content_key = (scope, contents)
                    earlier = content_matches.setdefault(content_key, pid)
                    if earlier != pid and contents != named:
                        related.append({"kind": "object-overlap", "policy": earlier, "field": ""})
                checks.extend(dict.fromkeys(link["kind"] for link in related))
        totals.update(checks)
    return {"counts": dict(totals), "rules": rows}
