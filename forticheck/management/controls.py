"""Policy documentation, ownership, exceptions and public certificate dates."""

from __future__ import annotations

import re
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

import yaml
from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from forticheck.analysis.lifecycle import deadlines, review_evidence
from forticheck.analysis.rule_audit import audit_rules
from forticheck.analysis.sdwan import health_coverage
from forticheck.management.inventory import (
    POLICY,
    POLICY6,
    Inventory,
    compare,
    identity,
    inspect_backup,
)


class Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Policy(Metadata):
    vdom: str = "root"
    id: str | int
    owner: str = ""
    approved_by: str = ""
    reviewed_on: date | None = None
    review_due: date | None = None


class ExceptionRecord(Metadata):
    target: str = Field(min_length=1)
    approved_by: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    expires: date


class Register(Metadata):
    policies: list[Policy] = Field(default_factory=list)
    exceptions: list[ExceptionRecord] = Field(default_factory=list)
    name_pattern: str = r"\S.*"
    renewal_days: int = Field(default=30, ge=0, le=3650)
    expiry_warning_days: int = Field(default=30, ge=0, le=3650)


def load_register(path: Path | None) -> Register:
    if path is None:
        return Register()
    try:
        data = Register.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (ValidationError, yaml.YAMLError) as exc:
        raise ValueError("Invalid governance YAML. Check required fields and ISO dates.") from exc
    return validate_register(data)


def validate_register(data: Register) -> Register:
    keys = [(p.vdom, str(p.id)) for p in data.policies]
    targets = [item.target for item in data.exceptions]
    if len(set(keys)) != len(keys) or len(set(targets)) != len(targets):
        raise ValueError("Duplicate policy or exception in register")
    for p in data.policies:
        if p.reviewed_on and p.review_due and p.reviewed_on > p.review_due:
            raise ValueError("Review date must not be later than the due date")
    try:
        re.compile(data.name_pattern)
    except re.error as exc:
        raise ValueError("Invalid name_pattern in register") from exc
    return data


def certificate_dates(domain: str, name: str, data: bytes, today: date, window: int) -> list[dict[str, Any]]:
    public = {"vdom": domain, "name": name}
    if not data:
        return [dict(public, status="missing", expires=None, days=None)]
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            certs = x509.load_pem_x509_certificates(data.replace(b"\\n", b"\n"))
        else:
            certs = [x509.load_der_x509_certificate(data)]
    except ValueError:
        return [dict(public, status="unreadable", expires=None, days=None)]
    rows = []
    for number, cert in enumerate(certs, 1):
        expiry = cert.not_valid_after_utc.date()
        days = (expiry - today).days
        if cert.not_valid_before_utc.date() > today:
            status = "not yet valid"
        elif days < 0:
            status = "expired"
        elif days <= window:
            status = "renew"
        else:
            status = "current"
        rows.append(
            dict(public, status=status, expires=expiry.isoformat(), days=days, index=number)
        )
    return rows


def reference(current: Inventory, source: Path, reliable: bool) -> dict[str, Any]:
    other = inspect_backup(source.read_bytes())
    base = {"file": source.name, "sha256": other.sha256}
    if other.errors or not reliable or not current.snapshot or not other.snapshot:
        return dict(base, status="inconclusive", errors=other.errors)
    delta = compare(other.snapshot, current.snapshot)
    return dict(base, status="different" if any(delta.values()) else "match", drift=delta)


def percentage(count: int, total: int) -> float | None:
    return round(count * 100 / total, 2) if total else None


def assess(
    inv: Inventory,
    register: Register,
    today: date,
    certificates: list[Path],
    expected: str | None,
    baseline: Path | None,
    peers: list[Path],
) -> dict[str, Any]:
    checksum = (
        "unchecked" if not expected else "match" if inv.sha256 == expected.lower() else "mismatch"
    )
    reliable = not inv.errors and checksum != "mismatch"
    entries = {(p.vdom, str(p.id)): p for p in register.policies}
    checks = []
    actions = []
    compliant: Counter[str] = Counter()
    names = Counter((p["vdom"], p["name"].strip().casefold()) for p in inv.policies.values())
    pattern = re.compile(register.name_pattern)
    for policy in inv.policies.values():
        domain, pid = policy["vdom"], policy["id"]
        meta = entries.pop((domain, pid), None) or Policy(vdom=domain, id=pid)
        name = policy["name"].strip()
        missing = []
        if not name:
            missing.append("missing-name")
        elif not pattern.fullmatch(name):
            missing.append("naming-standard")
        if name and names[domain, name.casefold()] > 1:
            missing.append("duplicate-name")
        if not policy["documented"]:
            missing.append("missing-description")
        if not meta.owner:
            missing.append("missing-owner")
        if not meta.approved_by:
            missing.append("approval-pending")
        if not meta.review_due:
            missing.append("review-unscheduled")
        elif meta.review_due < today:
            missing.append("review-overdue")
        if meta.reviewed_on and meta.reviewed_on > today:
            missing.append("future-review-date")
        if not missing:
            compliant[domain] += 1
        for code in missing:
            actions.append(
                {
                    "id": identity("policy", domain, pid, code),
                    "vdom": domain,
                    "item": pid,
                    "check": code,
                    "owner": meta.owner,
                }
            )
        review = review_evidence(meta.reviewed_on, meta.review_due, today)
        if review and not set(review).intersection(missing):
            actions.append(
                {
                    "id": identity("review", domain, pid, review[0]),
                    "vdom": domain,
                    "item": pid,
                    "check": review[0],
                    "owner": meta.owner,
                }
            )
        checks.append(
            {**meta.model_dump(mode="json"), **policy, "checks": missing, "review_checks": review}
        )

    expiry = deadlines(checks, inv.schedules, today, register.expiry_warning_days)
    owners = {(p["vdom"], p["id"]): p["owner"] for p in checks}
    for row in expiry:
        if row["status"] != "later":
            domain, pid = row["vdom"], row["id"]
            code = "deadline-" + row["status"]
            actions.append(
                {
                    "id": identity("deadline", domain, pid, row["source"], code),
                    "vdom": domain,
                    "item": pid,
                    "check": code,
                    "owner": owners[domain, pid],
                }
            )
    sdwan = health_coverage(inv.sdwan)
    for group in sdwan:
        for member in group["members"]:
            if member["status"] == "unassigned":
                actions.append(
                    {
                        "id": identity("sdwan", group["vdom"], member["id"]),
                        "vdom": group["vdom"],
                        "item": member["id"],
                        "check": "sdwan-unassigned",
                        "owner": "",
                    }
                )

    certs = []
    for domain, label, data in inv.certificates:
        certs.extend(certificate_dates(domain, label, data, today, register.renewal_days))
    for path in certificates:
        certs.extend(
            certificate_dates(
                "external", path.name, path.read_bytes(), today, register.renewal_days
            )
        )
    for cert in certs:
        if cert["status"] != "current":
            actions.append(
                {
                    "id": identity(
                        "certificate", cert["vdom"], cert["name"], str(cert.get("index", 1))
                    ),
                    "vdom": cert["vdom"],
                    "item": cert["name"],
                    "check": cert["status"],
                    "owner": "",
                }
            )

    domains = []
    for domain, counts in sorted(inv.counts.items()):
        domains.append(
            {
                "name": domain,
                "declared": counts["declared"],
                "processed": counts[POLICY] + counts[POLICY6],
                "coverage": percentage(counts[POLICY] + counts[POLICY6], counts["declared"]),
                "compliance": percentage(compliant[domain], counts[POLICY] + counts[POLICY6]),
                "interfaces": counts["system interface"],
                "routes": counts["router static"],
                "zones": counts["system zone"],
                "addresses": counts["firewall address"],
                "services": counts["firewall service custom"],
            }
        )
    declared = sum(counts["declared"] for counts in inv.counts.values())
    certs.sort(key=lambda cert: cert["expires"] or "")
    return {
        "device": inv.hostname or "Unknown device",
        "observed": today.isoformat(),
        "backup": {
            "sha256": inv.sha256,
            "checksum": checksum,
            "errors": inv.errors,
            "readable": not inv.errors,
            "reliable": reliable,
        },
        "declared": declared,
        "registered": len(register.policies) - len(entries),
        "processed": len(checks),
        "skipped": declared - len(checks),
        "coverage": percentage(len(checks), declared),
        "compliance": percentage(compliant.total(), len(checks)),
        "domains": domains,
        "policies": checks,
        "rule_audit": audit_rules(inv.policies, inv.rule_fields, inv.objects),
        "deadlines": expiry,
        "expiry_warning_days": register.expiry_warning_days,
        "sdwan": sdwan,
        "actions": actions,
        "unused_metadata": [identity(domain, pid) for domain, pid in entries],
        "certificates": certs,
        "renewal_days": register.renewal_days,
        "baseline": reference(inv, baseline, reliable) if baseline else None,
        "peers": [reference(inv, peer, reliable) for peer in peers],
    }
