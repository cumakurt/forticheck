"""Combine assessment inputs without mutating security findings."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from forticheck.management.controls import Register, assess
from forticheck.management.history import PendingRun, record_run
from forticheck.management.inventory import Inventory, identity
from forticheck.models.findings import AnalysisResult


@dataclass
class Options:
    baseline: Path | None = None
    ha_peer: tuple[Path, ...] = ()
    certificate: tuple[Path, ...] = ()
    expected_sha256: str | None = None
    history: Path | None = None
    device_key: str | None = None
    defer_history: bool = False
    pending: PendingRun | None = None


def build_management(
    inv: Inventory,
    register: Register,
    options: Options,
    today: date,
    result: AnalysisResult | None = None,
) -> dict[str, Any]:
    report = assess(
        inv,
        register,
        today,
        list(options.certificate),
        options.expected_sha256,
        options.baseline,
        list(options.ha_peer),
    )
    report["standalone"] = result is None
    scoped = bool(
        result and (result.analysis_scope.get("only_target") or result.analysis_scope.get("ipv6"))
    )
    if result is not None and not scoped and report["processed"] != result.total_policies:
        report["backup"]["errors"].append("Inventory and analysis policy counts disagree")
        report["backup"]["reliable"] = False
    report["security"] = None
    if result is not None:
        report["security"] = {
            "findings": len(result.findings),
            "cis": round(result.cis_score, 1),
            "risk": round(result.device_risk_score, 1),
            "hardening": round(result.hardening_score, 1),
            "coverage": round(result.coverage_score, 1),
            "network": round(float((result.network_audit or {}).get("score") or 0), 1),
            "nat": round(float((result.nat_audit or {}).get("score") or 0), 1),
            "secrets": round(float((result.secrets_audit or {}).get("score") or 0), 1),
            "vulnerabilities": int((result.vulnerability_audit or {}).get("total") or 0),
        }
        domain = result.analysis_scope.get("vdom") or inv.scope or "root"
        scope = result.analysis_scope.get("task_scope", "")
        for finding in result.findings:
            report["actions"].append(
                {
                    "id": identity(
                        "finding", *([scope] if scope else []), finding.category.value, finding.id
                    ),
                    "item": finding.id,
                    "check": finding.category.value,
                    "vdom": domain,
                    "owner": "",
                }
            )
    ids = Counter(action["id"] for action in report["actions"])
    waived = set()
    report["exceptions"] = []
    for exception in register.exceptions:
        if exception.expires < today:
            status = "expired"
        elif not ids[exception.target]:
            status = "unmatched"
        elif ids[exception.target] > 1:
            status = "ambiguous"
        else:
            status = "active"
            waived.add(exception.target)
        report["exceptions"].append(dict(exception.model_dump(mode="json"), status=status))
    for action in report["actions"]:
        action["status"] = "excepted" if action["id"] in waived else "pending"
    report["pending"] = len(report["actions"]) - len(waived)
    report["history"] = {"status": "disabled"}
    if options.history:
        device = options.device_key or inv.hostname
        if not device:
            raise ValueError("Use --device-key with --history when the hostname is absent")
        # Never close a finding on the basis of an exception or an incomplete backup.
        if not report["backup"]["reliable"] or not any(c["tables"] for c in inv.counts.values()):
            report["history"] = {"status": "skipped: incomplete or unverified inventory"}
        elif any(count > 1 for count in ids.values()):
            report["history"] = {"status": "skipped: ambiguous action IDs"}
        else:
            mode = "analysis" if result else "management"
            metrics = {
                "compliance": report["compliance"],
                "pending": report["pending"],
                "cis": report["security"]["cis"] if result else None,
                "findings": len(result.findings) if result else None,
            }
            key = identity(mode, device)
            if result and result.analysis_scope.get("task_scope"):
                key += "/" + identity(result.analysis_scope["task_scope"])
            args = (options.history, key, today, inv.snapshot, set(ids), metrics)
            if options.defer_history:
                options.pending = PendingRun(*args)
                report["history"] = options.pending.preview()
            else:
                report["history"] = record_run(*args)
    return report
