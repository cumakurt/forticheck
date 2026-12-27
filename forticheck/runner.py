"""Shared analyze, manage and diff pipeline for the CLI and portal."""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from copy import copy
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from forticheck.analysis.targets import filter_policies_by_targets
from forticheck.core import Analyzer
from forticheck.diff import ConfigDiffResult, diff_devices, policy_device
from forticheck.management.controls import Register
from forticheck.management.history import PendingRun
from forticheck.management.inventory import Inventory, digest, inspect_backup
from forticheck.management.report import Options, build_management
from forticheck.models.canonical import Device
from forticheck.models.findings import AnalysisResult, Severity
from forticheck.normalizer.builder import CanonicalModelBuilder
from forticheck.parsers.fortigate import FortiGateParser
from forticheck.reporting.engine import ReportEngine
from forticheck.reporting.html_pdf import html_to_pdf
from forticheck.reporting.summary import export_levels


@dataclass
class Assessment:
    inventory: Inventory
    result: AnalysisResult
    management: dict[str, Any]
    standalone: bool
    minimum: Severity | None
    raw: bytes = b""
    pending: PendingRun | None = None
    evidence: tuple[tuple[str, bytes], ...] = ()


def inventory_only(inventory: Inventory) -> bool:
    """CLI analyze falls back when security scoring cannot run safely."""
    domain = inventory.scope or "root"
    tables = inventory.counts[domain]["tables"] if domain in inventory.counts else 0
    return bool(inventory.errors or tables > 1 or (inventory.nested and not inventory.scope))


def peek_vdom(data: bytes, vdom: str | None = None) -> str:
    parser = FortiGateParser()
    parser.parse_string(data.decode("utf-8-sig"))
    return parser.apply_vdom(vdom)


def load_trust_overrides(
    path: str | Path | None, *, strict: bool = False
) -> tuple[dict[str, int] | None, str | None]:
    """Return zone trust overrides. CLI warns on failure; portal rejects it."""
    if not path:
        return None, None
    try:
        with open(path, encoding="utf-8") as stream:
            data = yaml.safe_load(stream)
        if not data or "zones" not in data:
            if strict:
                raise ValueError("Zone trust YAML must contain a zones mapping")
            return None, None
        overrides = {
            name: value.get("trust_level", 50) if isinstance(value, dict) else value
            for name, value in data["zones"].items()
        }
        return overrides, None
    except (
        yaml.YAMLError,
        OSError,
        UnicodeDecodeError,
        AttributeError,
        TypeError,
        ValueError,
    ) as exc:
        if strict:
            raise ValueError("Invalid zone trust YAML") from exc
        return None, str(exc)


def validate_rules(path: str | Path) -> None:
    """Reject custom-rule files the portal cannot apply."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError("Invalid custom rules YAML") from exc
    if not isinstance(data, dict) or not isinstance(data.get("rules", []), list):
        raise TypeError("Invalid custom rules YAML")


def list_backup_vdoms(data: bytes) -> list[str]:
    parser = FortiGateParser()
    parser.parse_string(data.decode("utf-8-sig"))
    return parser.list_vdoms()


def parsed_backup(data: bytes) -> FortiGateParser:
    parser = FortiGateParser()
    parser.parse_string(data.decode("utf-8-sig"))
    return parser


def summarize_vdoms(
    data: bytes,
    trust_overrides: dict[str, int] | None = None,
    rules: str | Path | None = None,
    *,
    targets: list[str] | None = None,
    only_target: bool = False,
    exceptions: str | Path | None = None,
    parsed: FortiGateParser | None = None,
    existing: AnalysisResult | None = None,
) -> list[dict[str, Any]]:
    summaries = []
    parser = parsed or parsed_backup(data)
    for name in parser.list_vdoms():
        try:
            result = (
                existing
                if existing and existing.analysis_scope.get("vdom") == name
                else analyze_backup(
                    data,
                    trust_overrides,
                    rules,
                    targets=targets,
                    only_target=only_target,
                    exceptions=exceptions,
                    vdom=name,
                    parsed=parser,
                )
            )
        except ValueError:
            continue
        summaries.append(
            {
                "vdom": name,
                "policies": result.total_policies,
                "findings": len(result.findings),
                "risk": result.device_risk_score,
                "cis": result.cis_score,
                "attack_paths": len(result.attack_paths),
            }
        )
    return summaries


def analyze_backup(
    data: bytes,
    trust_overrides: dict[str, int] | None = None,
    rules: str | Path | None = None,
    *,
    targets: list[str] | None = None,
    only_target: bool = False,
    exceptions: str | Path | None = None,
    vdom: str | None = None,
    parsed: FortiGateParser | None = None,
) -> AnalysisResult:
    parser = copy(parsed) if parsed else parsed_backup(data)
    selected = parser.apply_vdom(vdom)
    device, resolver = CanonicalModelBuilder(trust_overrides=trust_overrides).build(parser)
    target_list = list(targets or [])
    if only_target:
        if not target_list:
            raise ValueError("only-target requires at least one target address")
        matched = filter_policies_by_targets(device, target_list, resolver)
        if not matched:
            raise ValueError("No firewall rules match the supplied targets")
        device.default_vdom.policies = matched
    rules_path = str(rules) if rules else None
    exceptions_path = str(exceptions) if exceptions else None
    result = Analyzer(
        device,
        resolver,
        parser,
        custom_rules_path=rules_path,
        targets=target_list,
        exceptions_path=exceptions_path,
        only_target=only_target,
        vdom=selected,
    ).run()
    result.analysis_scope.setdefault("inputs", {})
    result.analysis_scope["inputs"].update(
        {
            "trust_overrides": trust_overrides or {},
            "targets": target_list,
            "only_target": only_target,
            "vdom": selected,
        }
    )
    return result


def assess_backup(
    data: bytes,
    register: Register,
    options: Options,
    today: date,
    *,
    standalone: bool = False,
    trust_overrides: dict[str, int] | None = None,
    rules: str | Path | None = None,
    min_severity: str | None = None,
    targets: list[str] | None = None,
    only_target: bool = False,
    exceptions: str | Path | None = None,
    vdom: str | None = None,
    all_vdoms: bool = False,
    inventory: Inventory | None = None,
) -> Assessment:
    inventory = inventory or inspect_backup(data)
    parsed = parsed_backup(data) if not standalone or inventory.nested else None
    selected = None
    if not standalone:
        assert parsed is not None
        selected = copy(parsed).apply_vdom(vdom)
        if inventory.nested:
            inventory.select_vdom(selected)
    if not standalone and inventory_only(inventory):
        standalone = True
    result = (
        AnalysisResult(device_hostname=inventory.hostname)
        if standalone
        else analyze_backup(
            data,
            trust_overrides,
            rules,
            targets=targets,
            only_target=only_target,
            exceptions=exceptions,
            vdom=selected,
            parsed=parsed,
        )
    )
    if not standalone and all_vdoms:
        result.vdom_summaries = summarize_vdoms(
            data,
            trust_overrides,
            rules,
            targets=targets,
            only_target=only_target,
            exceptions=exceptions,
            parsed=parsed,
            existing=result,
        )
        result.analysis_scope["all_vdoms"] = True
    # A display threshold never changes the identity of the assessment.
    context = {
        "targets": sorted(set(targets or [])),
        "only_target": only_target,
        "exceptions": _read_text(exceptions),
        "rules": _read_text(rules),
        "trust": trust_overrides or {},
    }
    scope = selected or "root"
    if any(context.values()):
        scope += "-" + digest(json.dumps(context, sort_keys=True).encode())[:20]
    result.analysis_scope["task_scope"] = "" if scope == "root" else scope
    options.pending = None
    management = build_management(
        inventory, register, options, today, None if standalone else result
    )
    if standalone and inventory.nested:
        result.vdom_summaries = summarize_vdoms(data, trust_overrides, rules, parsed=parsed)
        management["vdom_summaries"] = result.vdom_summaries
    minimum = Severity(min_severity) if min_severity else None
    result.analysis_scope["inputs"] = _assessment_inputs(
        register,
        options,
        min_severity=min_severity,
        trust_overrides=trust_overrides,
        rules=rules,
        targets=targets,
        only_target=only_target,
        exceptions=exceptions,
        vdom=selected or vdom,
        all_vdoms=all_vdoms,
    )
    evidence = (
        tuple(
            (name, file.read_bytes())
            for name, files in (
                ("baseline", (options.baseline,) if options.baseline else ()),
                ("peers", options.ha_peer),
                ("certificates", options.certificate),
            )
            for file in files
        )
        if options.defer_history
        else ()
    )
    return Assessment(
        inventory, result, management, standalone, minimum, data, options.pending, evidence
    )


def _read_text(path: str | Path | None) -> str:
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError:
        return ""


def _assessment_inputs(
    register: Register,
    options: Options,
    *,
    min_severity: str | None,
    trust_overrides: dict[str, int] | None,
    rules: str | Path | None,
    targets: list[str] | None,
    only_target: bool,
    exceptions: str | Path | None,
    vdom: str | None,
    all_vdoms: bool,
) -> dict[str, Any]:
    return {
        "min_severity": min_severity or "",
        "trust_overrides": trust_overrides or {},
        "rules": _read_text(rules),
        "exceptions": _read_text(exceptions),
        "targets": list(targets or []),
        "only_target": only_target,
        "vdom": vdom or "",
        "all_vdoms": all_vdoms,
        "governance": register.model_dump(mode="json"),
        "checksum": options.expected_sha256 or "",
        "extra_files": {
            "baseline": int(bool(options.baseline)),
            "peers": len(options.ha_peer),
            "certificates": len(options.certificate),
        },
    }


def write_reports(
    assessment: Assessment,
    outputs: dict[str, Path],
) -> None:
    engine = ReportEngine(assessment.minimum, assessment.management)
    html_path = outputs.get("html")
    temporary: Path | None = None
    try:
        if "html" in outputs or "pdf" in outputs:
            if html_path is None:
                with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as handle:
                    temporary = Path(handle.name)
                html_path = temporary
            engine.generate_html(assessment.result, str(html_path))
        if "json" in outputs:
            engine.generate_json(assessment.result, str(outputs["json"]))
        if "pdf" in outputs:
            if html_path is None:
                raise ValueError("PDF export needs Chromium or Google Chrome.")
            html_to_pdf(html_path, outputs["pdf"])
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def assessment_summary(assessment: Assessment) -> dict[str, Any]:
    from forticheck.portal.archive import management_summary

    summary = management_summary(assessment.management)
    if assessment.standalone:
        return summary
    counts = Counter(finding.severity.value for finding in assessment.result.findings)
    summary.update(
        zones=assessment.result.total_zones,
        firmware=assessment.result.firmware_version,
        severity={level.value: counts[level.value] for level in export_levels(assessment.minimum)},
        minimum=assessment.minimum.value if assessment.minimum else None,
    )
    return summary


def compare_backups(
    before: bytes, after: bytes, *, strict: bool = False, vdom: str | None = None
) -> ConfigDiffResult:
    def parse(raw: bytes) -> Device:
        if strict:
            inventory = inspect_backup(raw)
            if inventory.errors or not any(count["tables"] for count in inventory.counts.values()):
                raise ValueError("incomplete")
            text = raw.decode("utf-8-sig")
        else:
            text = raw.decode("utf-8", errors="replace")
        parser = FortiGateParser()
        parser.parse_string(text)
        return policy_device(parser)

    old, new = parse(before), parse(after)
    selected = (vdom or "").strip()
    if selected and not any(d.name == selected for d in old.vdoms + new.vdoms):
        raise ValueError("VDOM not found in either backup")
    result = diff_devices(old, new)
    if not selected:
        return result
    result.added = [item for item in result.added if item.vdom == selected]
    result.removed = [item for item in result.removed if item.vdom == selected]
    result.changed = [item for item in result.changed if item.vdom == selected]
    return result


def diff_payload(result: ConfigDiffResult) -> dict[str, int]:
    from forticheck.portal.archive import diff_summary

    return diff_summary(result)
