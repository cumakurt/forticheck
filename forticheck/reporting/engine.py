"""Report engine — generates professional HTML security reports."""

from __future__ import annotations

import base64
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from forticheck.analysis.mitre import (
    tactic_name,
    tactic_url,
    technique_name,
    technique_url,
)
from forticheck.models.findings import AnalysisResult, Severity
from forticheck.reporting.summary import FindingSummary

logger = logging.getLogger(__name__)

MAX_MATRIX_ZONES = 20
TEMPLATE_DIR = Path(__file__).parent / "templates"


class ReportEngine:
    """Generate professional security analysis reports."""

    def __init__(
        self, minimum: Severity | None = None, management: dict[str, Any] | None = None
    ) -> None:
        self.management = management
        self.minimum = minimum
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        logo = (TEMPLATE_DIR.parent / "forticheck.svg").read_bytes()
        self.env.globals["logo"] = "data:image/svg+xml;base64," + base64.b64encode(logo).decode(
            "ascii"
        )
        self.env.filters["evidence_text"] = lambda value: json.dumps(
            value, ensure_ascii=False, indent=2
        )
        self.env.filters["category_label"] = self._category_label
        self.env.filters["round_score"] = lambda x: round(x, 1)
        self.env.filters["technique_name"] = technique_name
        self.env.filters["technique_url"] = technique_url
        self.env.filters["tactic_name"] = tactic_name
        self.env.filters["tactic_url"] = tactic_url

    def _management_export(self) -> dict[str, Any] | None:
        """Filtered reports share aggregate metrics, never hidden security IDs."""
        if not self.management or not self.minimum:
            return self.management
        data = self.management.copy()
        data["actions"] = [row for row in data["actions"] if not row["id"].startswith("finding/")]
        data["exceptions"] = [
            row for row in data["exceptions"] if not row["target"].startswith("finding/")
        ]
        history = data["history"].copy()
        for key in ("opened", "closed"):
            if key in history:
                history[key] = [item for item in history[key] if not item.startswith("finding/")]
        data["history"] = history
        data["limited"] = True
        return data

    def generate_html(self, result: AnalysisResult, output_path: str) -> str:
        """Generate a self-contained HTML report."""
        if self.management and self.management["standalone"]:
            html = self.env.get_template("management_report.html").render(m=self.management)
        else:
            template = self.env.get_template("report.html")
            html = template.render(**self._build_context(result))

        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html, encoding="utf-8")

        logger.info("Report generated: %s", output_path)
        return str(out.absolute())

    def generate_json(self, result: AnalysisResult, output_path: str) -> str:
        """Export analysis results as JSON. Includes @timestamp for SIEM/log ingestion."""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        summary = FindingSummary(result.findings, self.minimum)
        data = result.model_copy(update={"findings": summary.visible}).model_dump(mode="json")
        data["finding_summary"] = {
            "minimum_severity": self.minimum,
            "unfiltered_counts": summary.full_counts,
            "total": len(result.findings),
            "visible": len(summary.visible),
            "cis_failed": len(summary.cis_findings) + summary.hidden_cis,
            "risk_level": self._build_executive_summary(
                result, summary.full_counts, len(result.attack_paths)
            )["risk_level"],
            "severity_counts": summary.severity_counts,
            "categories": summary.categories,
        }
        if self.management:
            if self.management["standalone"]:
                data = {"analysis_scope": data["analysis_scope"]}
            data["management"] = self._management_export()
        data["@timestamp"] = datetime.now(UTC).isoformat()
        with out.open("w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
        return str(out.absolute())

    def _build_context(self, result: AnalysisResult) -> dict[str, Any]:
        """Build the template context dict."""
        summary = FindingSummary(result.findings, self.minimum)
        zone_matrix = result.zone_exposure_matrix
        zone_names = set(zone_matrix)
        for destinations in zone_matrix.values():
            zone_names.update(destinations)

        executive_summary = self._build_executive_summary(
            result,
            summary.full_counts,
            len(result.attack_paths),
        )
        next_gen_insights = self._build_next_gen_insights(summary.category_counts)

        return {
            "m": self._management_export(),
            "report_title": "FortiCheck Security Analysis Report",
            "device_hostname": result.device_hostname,
            "device_vendor": result.device_vendor,
            "firmware_version": result.firmware_version,
            "analysis_timestamp": result.analysis_timestamp,
            "total_policies": result.total_policies,
            "total_interfaces": result.total_interfaces,
            "total_zones": result.total_zones,
            "total_routes": result.total_routes,
            "device_risk_score": round(result.device_risk_score, 1),
            "total_findings": len(summary.visible),
            "unfiltered_total": len(result.findings),
            "minimum_severity": self.minimum.value if self.minimum else None,
            "severity_counts": summary.severity_counts,
            "findings_by_severity": summary.by_severity,
            "category_stats": summary.categories,
            "attack_paths": result.attack_paths,
            "zone_names": sorted(zone_names),
            "compact_matrix": len(zone_names) > MAX_MATRIX_ZONES,
            "zone_matrix": zone_matrix,
            "now": datetime.now(UTC).isoformat(timespec="seconds"),
            # User & VPN Data
            "total_users": result.total_users,
            "total_vpn_tunnels": result.total_vpn_tunnels,
            "admin_users": result.admin_users,
            "users": result.users,
            "user_groups": result.user_groups,
            "vpn_tunnels": result.vpn_tunnels,
            "cis_score": round(result.cis_score, 1),
            "hardening_score": round(result.hardening_score, 1),
            "hardening": result.hardening or {},
            "coverage_score": round(result.coverage_score, 1),
            "coverage": result.coverage or {},
            "network_audit": result.network_audit or {},
            "nat_audit": result.nat_audit or {},
            "secrets_audit": result.secrets_audit or {},
            "vulnerability_audit": result.vulnerability_audit or {},
            "cis_findings": summary.cis_findings,
            "hidden_cis": summary.hidden_cis,
            "cis_passed": result.cis_score == 100 and not summary.hidden_cis,
            # Extended report sections
            "executive_summary": executive_summary,
            "interfaces": result.interfaces,
            "zones": result.zones,
            # Next-gen
            "next_gen_insights": next_gen_insights,
            "segmentation_effectiveness": result.segmentation_effectiveness,
            "transitive_access_count": len(result.transitive_access_pairs),
            "target_analyses": result.target_analyses,
            "accepted_findings": result.accepted_findings,
            "internet_services": result.internet_services,
            "vip_mappings": result.vip_mappings,
            "traffic_flows": result.traffic_flows,
            "zone_isolation": result.zone_isolation,
            "policy_complexity": result.policy_complexity,
            "remediation_script": result.remediation_script,
            "analysis_scope": result.analysis_scope,
        }

    def _build_next_gen_insights(self, counts: dict[str, int]) -> list[dict[str, Any]]:
        """Build next-gen insight categories from findings."""
        insights: list[dict[str, Any]] = []
        cat_map = {
            "architectural_mismatch": (
                ["intent_behavior_gap", "trust_boundary_mismatch"],
                "Firewall configuration may not align with security intent",
            ),
            "segmentation_ineffective": (
                ["segmentation_drift"],
                "Zone segmentation may be ineffective",
            ),
            "implicit_trust": (
                ["implicit_trust"],
                "Hidden trust relationships detected",
            ),
            "blast_radius_high": (
                ["blast_radius", "lateral_movement"],
                "High attack spread potential from compromise",
            ),
            "transitive_access": (
                ["transitive_access", "behavior_chain"],
                "Hidden transitive access paths exist",
            ),
        }
        for key, (categories, message) in cat_map.items():
            count = sum(counts.get(cat, 0) for cat in categories)
            if count > 0:
                insights.append(
                    {
                        "key": key,
                        "message": message,
                        "count": count,
                        "severity": "high" if count >= 5 else "medium",
                    }
                )
        return insights

    def _build_executive_summary(
        self,
        result: AnalysisResult,
        severity_counts: dict[str, int],
        attack_path_count: int,
    ) -> dict[str, Any]:
        """Build executive summary with key highlights and risk assessment."""
        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        risk_level = "Critical"
        risk_desc = (
            "Immediate attention required. Critical and high-severity findings "
            "pose significant security exposure."
        )
        if not result.findings:
            risk_level = "Unrated"
            risk_desc = (
                "No findings were reported. Check the assessment scope before drawing conclusions."
            )
        elif critical == 0 and high == 0:
            if severity_counts.get("medium", 0) == 0:
                risk_level = "Low"
                risk_desc = (
                    "Configuration demonstrates good security posture. "
                    "Address remaining low-severity items during regular maintenance."
                )
            else:
                risk_level = "Moderate"
                risk_desc = (
                    "Some medium-severity items require review. "
                    "Prioritize remediation to improve security posture."
                )
        elif critical == 0:
            risk_level = "Elevated"
            risk_desc = (
                "High-severity findings require prompt remediation. "
                "Schedule review and implement recommended actions."
            )

        return {
            "risk_level": risk_level,
            "risk_description": risk_desc,
            "critical_count": critical,
            "high_count": high,
            "attack_path_count": attack_path_count,
            "cis_score": round(result.cis_score, 1),
            "device_risk_score": round(result.device_risk_score, 1),
        }

    @staticmethod
    def _category_label(name: str) -> str:
        acronyms = {"Cis", "Mfa", "Vpn", "Pfs"}
        return " ".join(word.upper() if word in acronyms else word for word in name.split())
