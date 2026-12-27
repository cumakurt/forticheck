"""FortiCheck CLI — Command-line interface for firewall analysis."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import sys
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from forticheck import __version__
from forticheck.analysis.accepted_risks import discover_exceptions
from forticheck.analysis.rule_audit import audit_rules
from forticheck.analysis.targets import load_targets
from forticheck.management.controls import load_register
from forticheck.management.inventory import inspect_backup
from forticheck.management.report import Options
from forticheck.models.findings import AnalysisResult, Severity
from forticheck.portal import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, PORTAL_DB
from forticheck.reporting.summary import export_levels
from forticheck.runner import (
    assess_backup,
    assessment_summary,
    compare_backups,
    inventory_only,
    load_trust_overrides,
    write_reports,
)

console = Console()


def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


class PortalGroup(click.Group):
    """Let Click resolve the same options and environment as an explicit serve."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if not args and not ctx.resilient_parsing:
            ctx.meta["open_browser"] = True
            args = ["serve"]
        return super().parse_args(ctx, args)


@click.group(cls=PortalGroup)
@click.version_option(__version__, prog_name="forticheck")
def main() -> None:
    """FortiCheck — run without arguments to open the local web portal."""


@main.command("rules")
@click.option(
    "-c", "--config", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path)
)
@click.option("--vdom", help="Limit results to a VDOM.")
@click.option("--policy", help="Show a policy by ID.")
@click.option(
    "--check",
    type=click.Choice(
        [
            "action-conflict",
            "duplicate",
            "settings-differ",
            "similar",
            "all-selectors",
            "wildcard",
            "logging-disabled",
            "utm-disabled",
            "disabled",
            "partial-selectors",
            "object-overlap",
        ]
    ),
)
@click.option("-f", "--format", "fmt", type=click.Choice(["text", "json"]), default="text")
def rules_command(
    config: Path, vdom: str | None, policy: str | None, check: str | None, fmt: str
) -> None:
    """Review configured rule fields and compare each rule with earlier rules."""
    inv = inspect_backup(config.read_bytes())
    if inv.errors:
        raise click.ClickException("Incomplete backup. " + inv.errors[0])
    audit = audit_rules(inv.policies, inv.rule_fields, inv.objects)
    rows = [
        row
        for row in audit["rules"]
        if (vdom is None or row["vdom"] == vdom)
        and (policy is None or row["id"] == policy)
        and (not check or check in row["checks"])
    ]
    if fmt == "json":
        click.echo(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    click.echo(f"{len(rows)} rules. Configured fields only. Related IDs are earlier examples.")
    for row in rows:
        click.echo(
            f"{row['vdom']} / #{row['id']} · {row['name']} · {row['action']} · {row['schedule']}"
        )
        for field, values in row["selectors"].items():
            prefix = "NOT " if field in row["negated"] else ""
            click.echo(f"  {field} = {prefix}{', '.join(values) or '—'}")
        click.echo(f"  logtraffic = {row['logging']} · {', '.join(row['checks']) or '—'}")
        if row["qualifiers"]:
            click.echo("  Other configured fields · " + ", ".join(row["qualifiers"]))
        for other in row["related"]:
            field = other["field"] or ", ".join(other.get("differences", []))
            click.echo(f"  {other['kind']} · #{other['policy']} {field}".rstrip())


F = TypeVar("F", bound=Callable[..., Any])


def portal_db(func: F) -> F:
    return click.option(
        "--db",
        type=click.Path(path_type=Path, dir_okay=False),
        envvar="FORTICHECK_DB",
        default=PORTAL_DB,
        show_default=True,
    )(func)


def archive_options(func: F) -> F:
    return portal_db(
        click.option("--no-portal", is_flag=True, help="Keep this report out of the local portal.")(
            func
        )
    )


def publish(db: Path, **values: Any) -> None:
    from forticheck.portal.archive import save

    try:
        key = save(db, "cli", origin="cli", **values)
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise click.ClickException(
            f"Local files written, portal save failed ({db}): {exc}"
        ) from exc
    click.echo(f"Portal · Analizler #{key} · {db}")


def management_options(function: F) -> F:
    file = click.Path(exists=True, dir_okay=False, path_type=Path)
    target = click.Path(dir_okay=False, path_type=Path)
    for option in [
        click.option("--baseline", type=file, help="Approved backup for inventory comparison."),
        click.option("--ha-peer", type=file, multiple=True, help="Peer backup, repeat per member."),
        click.option(
            "--certificate", type=file, multiple=True, help="Public PEM/DER file, repeatable."
        ),
        click.option("--governance", type=file, help="Policy register and exceptions YAML."),
        click.option("--expected-sha256", help="Trusted SHA-256 of the input backup."),
        click.option("--history", type=target, help="Opt-in local SQLite history path."),
        click.option("--device-key", help="Stable identity for the device in history."),
        click.option("--executive-pdf", type=target, help="Write a PDF of the HTML report."),
    ]:
        function = option(function)
    return function


@main.command()
@click.option("--config", "-c", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--output", "-o", default=None, help="Management report output path.")
@click.option(
    "--format", "-f", "output_format", type=click.Choice(["html", "json", "both"]), default="html"
)
@management_options
@archive_options
def manage(config: str, output: str | None, output_format: str, **options: Any) -> None:
    """Audit backup inventory and governance, including nested VDOMs."""
    run_report(config, output, output_format, None, None, None, False, True, options)


@main.command()
@click.option(
    "--config",
    "-c",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to FortiGate configuration file (.conf)",
)
@click.option(
    "--output",
    "-o",
    default=None,
    help="Output report file path (default: <config_stem>_<YYYY-MM-DD_HHMMSS>.html)",
)
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["html", "json", "both"]),
    default="html",
    help="Output format (default: html)",
)
@click.option(
    "--zones-trust",
    "-z",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="YAML file with custom zone trust levels",
)
@click.option(
    "--rules",
    "-r",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to YAML file with custom security rules (forbid_service, require_security_profile)",
)
@click.option(
    "--min-severity",
    type=click.Choice([level.value for level in reversed(Severity)]),
    default=None,
    help="Include only findings with this severity or higher in the report",
)
@click.option(
    "--targets",
    "-t",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="File with target IP/CIDR addresses for bidirectional analysis",
)
@click.option(
    "--only-target",
    is_flag=True,
    default=False,
    help="Analyze only rules that explicitly match addresses in --targets",
)
@click.option(
    "--exceptions",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="YAML file of accepted risks to exclude from findings",
)
@click.option(
    "--vdom",
    default=None,
    help="Analyze a single VDOM (default: root when present)",
)
@click.option(
    "--all-vdoms",
    is_flag=True,
    default=False,
    help="Also score every VDOM in a nested backup",
)
@click.option(
    "--remediation",
    is_flag=True,
    default=False,
    help="Write a FortiOS CLI remediation script next to the report",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    default=False,
    help="Enable verbose logging",
)
@management_options
@archive_options
def analyze(
    config: str,
    output: str,
    output_format: str,
    zones_trust: str | None,
    rules: str | None,
    min_severity: str | None,
    targets: str | None,
    only_target: bool,
    exceptions: str | None,
    remediation: bool,
    vdom: str | None,
    all_vdoms: bool,
    verbose: bool,
    **options: Any,
) -> None:
    """Analyze a FortiGate configuration file for security risks."""
    if only_target and not targets:
        raise click.UsageError("--only-target requires --targets")
    options["targets"] = targets
    options["only_target"] = only_target
    options["exceptions"] = exceptions
    options["remediation"] = remediation
    options["vdom"] = vdom
    options["all_vdoms"] = all_vdoms
    run_report(
        config, output, output_format, zones_trust, rules, min_severity, verbose, False, options
    )


def run_report(
    config: str,
    output: str | None,
    output_format: str,
    zones_trust: str | None,
    rules: str | None,
    min_severity: str | None,
    verbose: bool,
    standalone: bool,
    options: dict[str, Any],
) -> None:
    setup_logging(verbose)

    # Default output: config file name + timestamp (e.g. fw_corp_2025-02-13_143022.html)
    if output is None:
        config_stem = Path(config).stem
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        suffix = "_management" if standalone else ""
        output = f"{config_stem}{suffix}_{timestamp}.html"

    register_path = options.pop("governance")
    pdf_path = options.pop("executive_pdf")
    db = options.pop("db")
    no_portal = options.pop("no_portal")
    targets_path = options.pop("targets", None)
    only_target = bool(options.pop("only_target", False))
    exceptions_path = options.pop("exceptions", None)
    write_remediation = bool(options.pop("remediation", False))
    vdom = options.pop("vdom", None)
    all_vdoms = bool(options.pop("all_vdoms", False))
    if not standalone:
        discovered = discover_exceptions(exceptions_path, config)
        if discovered and not exceptions_path:
            console.print(f"[dim]Loaded accepted risks from {discovered}[/]")
        exceptions_path = str(discovered) if discovered else None
    settings = Options(**options)
    if settings.expected_sha256 is not None and not re.fullmatch(
        r"[0-9a-fA-F]{64}", settings.expected_sha256
    ):
        raise click.BadParameter(
            "Expected 64 hexadecimal characters", param_hint="--expected-sha256"
        )
    inputs = [
        config,
        zones_trust,
        rules,
        register_path,
        settings.baseline,
        targets_path,
        exceptions_path,
        *settings.ha_peer,
        *settings.certificate,
    ]
    targets = [pdf_path, settings.history, db] + [
        Path(output).with_suffix("." + fmt)
        for fmt in ("html", "json")
        if output_format in (fmt, "both")
    ]
    paths = [Path(path).resolve() for path in targets if path]
    if len(set(paths)) != len(paths) or set(paths).intersection(
        Path(p).resolve() for p in inputs if p
    ):
        raise click.UsageError("Inputs, report outputs and history must use distinct paths.")
    try:
        data = Path(config).read_bytes()
        inventory = inspect_backup(data)
        register = load_register(register_path)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not standalone:
        try:
            selected = None
            if inventory.nested or vdom:
                from forticheck.runner import peek_vdom

                selected = peek_vdom(data, vdom)
                if inventory.nested:
                    inventory.select_vdom(selected)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        if inventory_only(inventory):
            console.print(
                "[yellow]Repeated policy tables or structural errors. Generating inventory only. "
                "Security scores are unavailable.[/]"
            )
            standalone = True

    console.print(
        Panel.fit(
            f"[bold cyan]FortiCheck v{__version__}[/]\n"
            "[dim]FortiGate Firewall Configuration Security Analyzer[/]",
            border_style="cyan",
        )
    )

    trust_overrides, trust_error = load_trust_overrides(zones_trust)
    if trust_error:
        console.print(
            f"[yellow]Warning: Could not load zone trust file '{zones_trust}': {trust_error}. "
            "Using default zone trust levels.[/]"
        )
    elif trust_overrides is not None:
        console.print(f"[dim]Loaded custom trust levels from {zones_trust}[/]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(
            "Generating inventory report..." if standalone else "Running security analysis...",
            total=None,
        )
        try:
            target_list = load_targets(targets_path) if targets_path else []
            if targets_path and not target_list:
                raise click.ClickException(
                    f"Target file '{targets_path}' contains no valid IP or CIDR addresses."
                )
            assessment = assess_backup(
                data,
                register,
                settings,
                datetime.now(UTC).date(),
                standalone=standalone,
                trust_overrides=trust_overrides,
                rules=rules,
                min_severity=min_severity,
                targets=target_list,
                only_target=only_target,
                exceptions=exceptions_path,
                vdom=vdom,
                all_vdoms=all_vdoms,
            )
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise click.ClickException(str(exc)) from exc
        standalone = assessment.standalone
        result = assessment.result
        management = assessment.management
        minimum = assessment.minimum
        progress.update(task, description="Analysis complete", completed=True)

        task = progress.add_task("Generating report...", total=None)
        outputs: dict[str, Path] = {}
        output_path = Path(output)
        try:
            if output_format in ("html", "both"):
                html_path = (
                    output_path
                    if output_path.suffix == ".html"
                    else output_path.with_suffix(".html")
                )
                outputs["html"] = html_path
            if output_format in ("json", "both"):
                outputs["json"] = output_path.with_suffix(".json")
            if pdf_path:
                outputs["pdf"] = Path(pdf_path)
            write_reports(assessment, outputs)
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise click.ClickException(str(exc)) from exc
        if "html" in outputs:
            console.print(f"[green]HTML report written: {outputs['html']}[/]")
        if "json" in outputs:
            console.print(f"[green]JSON report written: {outputs['json']}[/]")
        if write_remediation and not standalone and result.remediation_script:
            rem_path = Path(output).with_name(Path(output).stem + "_remediation.conf")
            rem_path.write_text(result.remediation_script, encoding="utf-8")
            rem_path.chmod(0o600)
            console.print(f"[green]Remediation script written: {rem_path}[/]")
        progress.update(task, description="Report generated", completed=True)

    # Summary
    console.print()
    if not standalone:
        _print_summary(result, minimum)
    click.echo(
        f"Policy coverage: {management['processed']}/{management['declared']} | "
        f"Pending actions: {management['pending']} | CLI history: {management['history']['status']}"
    )
    counts = management["rule_audit"]["counts"]
    click.echo("Rule checks · " + (", ".join(f"{k} {v}" for k, v in counts.items()) or "—"))
    click.echo(
        f"Policy deadlines: {len(management['deadlines'])} | SD-WAN domains: {len(management['sdwan'])}"
    )
    if not standalone:
        vulnerability = result.vulnerability_audit or {}
        click.echo(
            f"Firmware vulnerabilities: {vulnerability.get('total', 0)} known CVE(s)"
            f" (critical {vulnerability.get('critical', 0)}, high {vulnerability.get('high', 0)},"
            f" KEV {vulnerability.get('kev', 0)})"
        )
    if pdf_path:
        click.echo(f"PDF report: {pdf_path}")
    if not management["backup"]["reliable"]:
        raise click.ClickException(
            "Backup failed structural or checksum verification. Review the report."
        )

    if not no_portal:
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            portal_outputs: dict[str, Path] = {
                fmt: outputs[fmt] for fmt in ("html", "json", "pdf") if fmt in outputs
            }
            missing = {
                fmt: Path(tmp) / f"report.{fmt}"
                for fmt in ("html", "json", "pdf")
                if fmt not in portal_outputs
            }
            if missing:
                bundle = dict(missing)
                if "html" in portal_outputs:
                    bundle["html"] = portal_outputs["html"]
                try:
                    write_reports(assessment, bundle)
                    portal_outputs.update(missing)
                except (OSError, ValueError):
                    portal_outputs.update(
                        {fmt: path for fmt, path in missing.items() if path.exists()}
                    )
            publish(
                db,
                device=settings.device_key or inventory.hostname or Path(config).stem,
                kind="manage" if standalone else "analyze",
                summary=assessment_summary(assessment),
                outputs=portal_outputs or outputs,
            )


def _print_summary(result: AnalysisResult, minimum: Severity | None = None) -> None:
    """Print analysis summary to console."""
    table = Table(title="Analysis Summary", border_style="dim")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white", justify="right")

    table.add_row("Device", result.device_hostname)
    table.add_row("Firmware", result.firmware_version or "N/A")
    table.add_row("Total Policies", str(result.total_policies))
    table.add_row("Total Zones", str(result.total_zones))
    table.add_row("Total Findings", str(len(result.findings)))
    table.add_row("", "")

    sev_colors = {
        "Critical": "red",
        "High": "yellow",
        "Medium": "bright_yellow",
        "Low": "blue",
        "Info": "dim",
    }

    counts = Counter(f.severity for f in result.findings)
    if minimum:
        shown = sum(counts[level] for level in export_levels(minimum))
        table.add_row(f"Exported ({minimum.value}+)", str(shown))
    for level in Severity:
        sev_name = level.value.title()
        color = sev_colors.get(sev_name, "white")
        table.add_row(
            f"[{color}]{sev_name}[/]",
            f"[{color}]{counts[level]}[/]",
        )

    table.add_row("", "")
    risk_color = (
        "red"
        if result.device_risk_score >= 70
        else "yellow"
        if result.device_risk_score >= 40
        else "green"
    )
    table.add_row(
        f"[bold {risk_color}]Device Risk Score[/]",
        f"[bold {risk_color}]{result.device_risk_score:.1f} / 100[/]",
    )
    table.add_row("CIS Score", f"{result.cis_score:.1f} / 100")
    table.add_row("Hardening Score", f"{result.hardening_score:.1f} / 100")
    table.add_row("Coverage Score", f"{result.coverage_score:.1f} / 100")

    console.print(table)

    if result.attack_paths:
        console.print(
            f"\n[bold red]Note: {len(result.attack_paths)} attack path(s) identified. "
            "Review the report for details.[/]"
        )
    if result.target_analyses:
        table = Table(title="Target IP Analysis", border_style="magenta")
        table.add_column("Target")
        table.add_column("Risk")
        table.add_column("Inbound", justify="right")
        table.add_column("Outbound", justify="right")
        table.add_column("Internet")
        for item in result.target_analyses:
            table.add_row(
                item["target"],
                item["highest_risk"],
                str(len(item["inbound"])),
                str(len(item["outbound"])),
                "yes" if item["internet_accessible"] else "no",
            )
        console.print(table)
    if result.accepted_findings:
        click.echo(f"Accepted risks excluded: {len(result.accepted_findings)}")
    if result.internet_services:
        click.echo(f"Internet-facing services: {len(result.internet_services)}")
    violations = (result.zone_isolation or {}).get("violations") or []
    if violations:
        click.echo(f"Zone isolation violations: {len(violations)}")


@main.command()
@click.option(
    "--before",
    "-b",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to older FortiGate configuration file",
)
@click.option(
    "--after",
    "-a",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to newer FortiGate configuration file",
)
@click.option(
    "--output",
    "-o",
    default="forticheck_diff.json",
    help="Output path for diff report (default: forticheck_diff.json)",
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
@click.option("--vdom", default=None, help="Compare only the selected VDOM")
@archive_options
def diff(
    before: str, after: str, output: str, verbose: bool, vdom: str | None, db: Path, no_portal: bool
) -> None:
    """Compare two FortiGate configuration files (policy add/remove/change)."""
    import dataclasses
    import json

    setup_logging(verbose)
    console.print(
        Panel.fit(
            f"[bold cyan]FortiCheck v{__version__}[/]\n[dim]Configuration diff[/]",
            border_style="cyan",
        )
    )

    try:
        diff_result = compare_backups(
            Path(before).read_bytes(), Path(after).read_bytes(), vdom=vdom
        )
    except OSError as e:
        console.print(f"[red]Error parsing config: {e}[/]")
        sys.exit(1)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    out_path = Path(output)
    if out_path.resolve() in {db.resolve(), Path(before).resolve(), Path(after).resolve()}:
        raise click.UsageError("Inputs, output and portal must use distinct paths.")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as stream:
        json.dump(dataclasses.asdict(diff_result), stream, indent=2, ensure_ascii=False)
    console.print(f"[green]Diff report: {out_path}[/]")
    console.print(
        f"  Added: {len(diff_result.added)}, "
        f"Removed: {len(diff_result.removed)}, "
        f"Changed: {len(diff_result.changed)}"
    )

    html_path = out_path.with_suffix(".html")
    pdf_path = out_path.with_suffix(".pdf")
    from forticheck.portal.diff_export import write_html, write_pdf

    write_html(diff_result, html_path)
    portal_outputs = {"json": out_path, "html": html_path}
    try:
        write_pdf(diff_result, pdf_path)
        portal_outputs["pdf"] = pdf_path
        console.print(f"[green]Diff PDF: {pdf_path}[/]")
    except (OSError, ValueError) as exc:
        console.print(f"[yellow]Diff PDF skipped: {exc}[/]")
    console.print(f"[green]Diff HTML: {html_path}[/]")

    if not no_portal:
        from forticheck.portal.archive import diff_summary

        publish(
            db,
            device=diff_result.after_hostname or Path(after).stem,
            kind="diff",
            summary=diff_summary(diff_result),
            outputs=portal_outputs,
        )


@main.command("import-reports")
@portal_db
@click.argument(
    "files", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path)
)
def import_reports(db: Path, files: tuple[Path, ...]) -> None:
    """Archive existing trusted FortiCheck HTML/JSON files without rerunning a backup."""
    from forticheck.portal.legacy import import_files

    try:
        for name, key in import_files(db, files):
            click.echo(f"{name} → Analizler #{key}")
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Portal · {db}")


def _portal_password(password: str | None = None) -> str:
    def check(value: str) -> str | None:
        if len(value) < MIN_PASSWORD_LENGTH:
            return f"Parola en az {MIN_PASSWORD_LENGTH} karakter olmalı."
        if len(value) > MAX_PASSWORD_LENGTH:
            return f"Parola en fazla {MAX_PASSWORD_LENGTH} karakter olabilir."
        return None

    if password is not None:
        error = check(password)
        if error:
            raise click.BadParameter(error)
        return password
    while True:
        value = click.prompt(
            f"Parola ({MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH} karakter)",
            hide_input=True,
        )
        error = check(value)
        if error:
            click.echo(f"Error: {error}", err=True)
            continue
        repeated = click.prompt("Parolayı tekrar girin", hide_input=True)
        if value != repeated:
            click.echo("Error: Girilen parolalar eşleşmiyor.", err=True)
            continue
        return value


@main.command()
@portal_db
@click.option("--name", default="admin", show_default=True)
@click.option("--role", type=click.Choice(["admin", "auditor", "viewer"]), default="admin")
@click.option(
    "--password", hide_input=True, help="Omit to enter a hidden password (12–256 characters)."
)
def account(db: Path, name: str, role: str, password: str | None) -> None:
    """Create a local portal account or reset its password and role."""
    from forticheck.portal.store import account as save_account
    from forticheck.portal.store import connect, initialize

    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}", name):
        raise click.ClickException("Invalid username")
    password = _portal_password(password)
    initialize(db)
    with connect(db, write=True) as conn:
        try:
            save_account(conn, "cli", name, role, password, True)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
    if role == "admin":
        from forticheck.portal.credentials import remember

        remember(db, name, password)
    click.echo(f"Account ready: {name} ({role}) — {db}")


@main.command()
@portal_db
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, type=click.IntRange(1, 65535), show_default=True)
@click.option(
    "--secure-cookie", is_flag=True, envvar="FORTICHECK_HTTPS", help="Use only with HTTPS."
)
@click.pass_context
def serve(ctx: click.Context, db: Path, host: str, port: int, secure_cookie: bool) -> None:
    """Start the SQLite management portal and local report scheduler."""
    from forticheck.portal.launcher import start

    start(db, host, port, secure_cookie, open_browser=ctx.meta.get("open_browser", False))


@main.command("run-due")
@portal_db
def run_due_reports(db: Path) -> None:
    """Run due report schedules once without a web server."""
    from forticheck.portal.reports import run_due
    from forticheck.portal.store import connect, initialize

    initialize(db)
    with connect(db) as conn:
        total = run_due(conn, datetime.now(UTC).date())
    click.echo(f"Reports created: {total}")


if __name__ == "__main__":
    main()
