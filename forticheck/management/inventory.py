"""Structural accounting for offline backups. Only allowlisted fields enter snapshots."""

from __future__ import annotations

import hashlib
import json
import shlex
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from forticheck.normalizer.policy import PolicyNormalizer
from forticheck.parsers.export import is_yaml_export, logical_lines

POLICY = "firewall policy"
POLICY6 = "firewall policy6"
ONETIME = "firewall schedule onetime"
SDWAN = "system sdwan"
MEMBERS = "system sdwan members"
HEALTH = "system sdwan health-check"
CERTIFICATES = {
    "vpn certificate local",
    "vpn certificate ca",
    "certificate local",
    "certificate ca",
}
FIELDS = {
    POLICY: "name comments status action schedule srcintf dstintf srcaddr dstaddr service "
    "srcaddr-negate dstaddr-negate nat logtraffic av-profile ips-sensor webfilter-profile "
    "application-list ssl-ssh-profile dlp-sensor utm-status "
    "policy-expiry policy-expiry-date policy-expiry-date-utc service-negate "
    "groups users fsso-groups internet-service internet-service-name internet-service-id "
    "internet-service-src internet-service-src-name internet-service-src-id srcaddr6 dstaddr6 "
    "srcaddr6-negate dstaddr6-negate match-vip match-vip-only ztna-ems-tag "
    "profile-type profile-group inspection-mode ippool poolname",
    ONETIME: "start end start-utc end-utc",
    SDWAN: "status",
    MEMBERS: "interface zone status",
    HEALTH: "members status",
    "system interface": "type role status vdom alias ip interface vlanid",
    "system zone": "interface intrazone",
    "router static": "dst gateway device distance priority status",
    "firewall address": "type subnet start-ip end-ip fqdn",
    "firewall address6": "ip6",
    "firewall addrgrp": "member",
    "firewall addrgrp6": "member",
    "firewall service custom": "protocol tcp-portrange udp-portrange",
    "firewall service group": "member",
    "firewall vip": "type extintf extip mappedip portforward protocol extport mappedport",
    "firewall vipgrp": "interface member",
    "firewall ippool": "type startip endip",
    "system ha": "mode group-id group-name",
}
FIELDS[POLICY6] = FIELDS[POLICY]
ALLOWED = {section: set(fields.split()) for section, fields in FIELDS.items()}
UNORDERED = {
    "srcintf",
    "dstintf",
    "srcaddr",
    "dstaddr",
    "service",
    "member",
    "members",
    "interface",
    "groups",
    "users",
    "fsso-groups",
    "internet-service-name",
    "internet-service-id",
    "internet-service-src-name",
    "internet-service-src-id",
    "srcaddr6",
    "dstaddr6",
    "ztna-ems-tag",
    "poolname",
}


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def identity(*parts: str) -> str:
    return "/".join(quote(part, safe="") for part in parts)


@dataclass
class Block:
    section: str
    domain: str
    name: str | None = None
    values: dict[str, list[str]] = field(default_factory=dict)
    valid: bool = True


@dataclass
class Inventory:
    sha256: str
    hostname: str = ""
    source_format: str = "conf"
    scope: str | None = None
    nested: bool = False
    errors: list[str] = field(default_factory=list)
    counts: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    rule_fields: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    schedules: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    sdwan: dict[str, dict[str, Any]] = field(default_factory=lambda: defaultdict(dict))
    groups: dict[tuple[str, str], dict[str, list[str]]] = field(default_factory=lambda: defaultdict(dict))
    objects: dict[str, dict[str, dict[str, dict[str, list[str]]]]] = field(default_factory=lambda: defaultdict(dict))
    snapshot: dict[str, str] = field(default_factory=dict)
    certificates: list[tuple[str, str, bytes]] = field(default_factory=list)
    sections: set[str] = field(default_factory=set)

    def select_vdom(self, domain: str) -> None:
        if domain not in self.counts or not self.counts[domain]["tables"]:
            raise ValueError("No firewall policy table for the selected VDOM")
        self.scope = domain
        self.counts = {domain: self.counts[domain]}
        self.policies = {k: p for k, p in self.policies.items() if p["vdom"] == domain}
        self.rule_fields = {k: self.rule_fields[k] for k in self.policies}
        self.snapshot = {k: v for k, v in self.snapshot.items() if k.startswith(identity(domain) + "/")}
        self.groups = {k: v for k, v in self.groups.items() if k[0] == domain}
        self.objects = {domain: self.objects.get(domain, {})}
        self.certificates = [c for c in self.certificates if c[0] == domain]
        self.schedules = {k: v for k, v in self.schedules.items() if k[0] == domain}
        self.sdwan = {k: v for k, v in self.sdwan.items() if k == domain}

    def record(self, block: Block, line: int) -> None:
        section, name, fields = block.section, block.name, block.values
        if section == "system global":
            self.hostname = " ".join(fields.get("hostname", [])) or self.hostname
            return
        if name is None and section not in {"system ha", SDWAN}:
            return
        domain = block.domain
        if section == "system interface":
            domain = fields.get("vdom", [domain])[0]
        if section in CERTIFICATES:
            self.certificates.append(
                (domain, name or "", " ".join(fields.get("certificate", [])).encode())
            )
            return
        if section not in ALLOWED or not block.valid:
            return
        key = identity(domain, section, name or "settings")
        if key in self.snapshot:
            self.errors.append(f"Line {line}: duplicate inventory ID {key}")
            return
        if section in {"firewall addrgrp", "firewall addrgrp6", "firewall service group"} and name:
            self.groups[domain, section][name] = fields.get("member", [])
        if section in {
            "firewall address",
            "firewall address6",
            "firewall addrgrp",
            "firewall addrgrp6",
            "firewall service custom",
            "firewall service group",
        } and name:
            self.objects[domain].setdefault(section, {})[name] = fields
        elif section == ONETIME:
            self.schedules[domain, name or ""] = {k: " ".join(v) for k, v in fields.items()}
        elif section == SDWAN:
            self.sdwan[domain]["enabled"] = fields.get("status") == ["enable"]
        elif section in {MEMBERS, HEALTH}:
            table = "members" if section == MEMBERS else "checks"
            self.sdwan[domain].setdefault(table, {})[name] = fields
        elif section in {POLICY, POLICY6}:
            if "policy-expiry-date" in fields:
                fields["policy-expiry-date"] = [" ".join(fields["policy-expiry-date"])]
            if any(len(v) != 1 for k, v in fields.items() if k not in UNORDERED):
                self.errors.append(f"Line {line}: invalid scalar policy field")
                return
            raw = {k: v[0] if len(v) == 1 else v for k, v in fields.items()}
            rules = PolicyNormalizer(None).normalize_policies([{"__name__": name, **raw}])
            if not rules:
                self.errors.append(f"Line {line}: policy normalization failed")
                return
            self.rule_fields[key] = fields
            self.policies[key] = {
                "vdom": domain,
                "id": name,
                "name": rules[0].name,
                "documented": bool(rules[0].comments.strip()),
                "enabled": rules[0].enabled,
                "schedule": rules[0].schedule,
                "policy_expiry": rules[0].policy_expiry,
                "policy_expiry_date": rules[0].policy_expiry_date,
                "policy_expiry_date_utc": rules[0].policy_expiry_date_utc,
            }
        canonical = {k: sorted(v) if k in UNORDERED else v for k, v in fields.items()}
        self.snapshot[key] = digest(json.dumps(canonical, sort_keys=True).encode())
        if section != "system ha":
            self.counts[domain][section] += 1


def inspect_backup(data: bytes) -> Inventory:
    """Track closed records and declared policy edits independently, including repeated VDOMs."""
    result = Inventory(digest(data))
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-8-sig", errors="replace")
        result.errors.append("Invalid UTF-8")
    if "\x00" in text:
        result.errors.append("Binary data in backup")
    stack: list[Block] = []
    result.source_format = "yaml" if is_yaml_export(text) else "conf"
    try:
        lines = enumerate(logical_lines(text), 1)
    except ValueError as exc:
        result.errors.append(str(exc))
        return result
    for number, raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        current = stack[-1] if stack else None
        if line.startswith("config "):
            section = line[7:].strip()
            domain = current.domain if current else "root"
            if current and current.section == "vdom" and current.name:
                domain = current.name
            if section == "member" and current and current.section == "system zone":
                section = "zone member"
            if current and current.section == SDWAN and section in {"members", "health-check"}:
                section = f"{SDWAN} {section}"
            if section == "vdom":
                result.nested = True
            if section in {POLICY, POLICY6}:
                result.counts[domain]["tables"] += 1
            stack.append(Block(section, domain))
            result.sections.add(section)
            continue
        if not current:
            result.errors.append(f"Line {number}: outside configuration")
            continue
        if line == "next" or line == "end":
            if (line == "next") != (current.name is not None):
                result.errors.append(f"Line {number}: unexpected {line}")
                if line == "next":
                    continue
                stack.pop()
                if stack:
                    stack.pop()
                continue
            block = stack.pop()
            if block.section == "zone member" and block.name and len(stack) >= 2:
                stack[-2].values.setdefault("interface", []).extend(
                    block.values.get("interface", block.values.get("interface-name", []))
                )
            else:
                result.record(block, number)
            continue
        if line == "edit" or line.startswith("edit "):
            if current.name is not None:
                result.errors.append(f"Line {number}: missing next")
                stack.pop()
                current = stack[-1]
            if current.section in {POLICY, POLICY6}:
                result.counts[current.domain]["declared"] += 1
            try:
                (name,) = shlex.split(line[5:])
            except ValueError:
                name = ""
            if not name:
                result.errors.append(f"Line {number}: invalid edit ID")
            if current.section == "vdom":
                result.counts[name]["vdom"] += 1
            stack.append(Block(current.section, current.domain, name, valid=bool(name)))
            continue
        command, _, rest = line.partition(" ")
        if command not in {"set", "append", "unset"}:
            result.errors.append(f"Line {number}: unsupported statement")
            current.valid = False
            continue
        key, _, value = rest.strip().partition(" ")
        value = value.strip()
        # Quoted PEM blocks can span lines. Never retain private key material.
        if (
            value.startswith(('"', "'"))
            and value.count(value[0]) % 2
            and key
            in {
                "certificate",
                "private-key",
                "csr",
                "comments",
                "description",
                "message",
                "buffer",
            }
        ):
            chunks = [value]
            for _, continuation in lines:
                chunks.append(continuation.strip())
                if chunks[-1].endswith(value[0]):
                    break
            value = "\n".join(chunks)
        if command == "unset":
            current.values.pop(key, None)
            continue
        try:
            tokens = shlex.split(value)
            if not tokens:
                raise ValueError
        except ValueError:
            result.errors.append(f"Line {number}: incomplete value")
            current.valid = False
            continue
        section = current.section
        if (
            (section == "zone member" and key in {"interface", "interface-name"})
            or key in ALLOWED.get(section, ())
            or (section == "system global" and key == "hostname")
            or (section in CERTIFICATES and key == "certificate")
        ):
            if command == "append":
                current.values.setdefault(key, []).extend(tokens)
            else:
                current.values[key] = tokens
    if stack:
        result.errors.append(f"Unclosed blocks: {len(stack)}")
    if not result.sections:
        result.errors.append("No configuration sections")
    return result


def compare(before: dict[str, str], after: dict[str, str]) -> dict[str, Any]:
    """Compare safe inventory fingerprints. Count moves within retained policies only."""

    def ranks(snapshot: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
        positions = {}
        counters: Counter[str] = Counter()
        for key in snapshot:
            domain, section, _ = key.split("/")
            if key in other and section in {quote(POLICY), quote(POLICY6)}:
                counters[domain] += 1
                positions[key] = counters[domain]
        return positions

    old_rank, new_rank = ranks(before, after), ranks(after, before)
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": sorted(key for key in before.keys() & after.keys() if before[key] != after[key]),
        "reordered": sorted(key for key in old_rank if old_rank[key] != new_rank[key]),
    }
