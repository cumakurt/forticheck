"""Report archive and offline management tools for the local portal."""

import dataclasses
import io
import json
import re
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

import yaml
from fastapi import File, Form, HTTPException, Query, Response, UploadFile
from pydantic import ValidationError

from forticheck.analysis.accepted_risks import DEFAULT_EXCEPTION_FILES, load_exceptions
from forticheck.analysis.targets import load_targets
from forticheck.management.controls import Register, validate_register
from forticheck.management.inventory import inspect_backup
from forticheck.management.report import Options
from forticheck.models.findings import Severity
from forticheck.portal import archive
from forticheck.portal.compliance import control_view
from forticheck.portal.compliance import overview as compliance_overview
from forticheck.portal.detail import analysis_detail
from forticheck.portal.diff_export import write_html, write_pdf
from forticheck.portal.legacy import import_files
from forticheck.portal.reports import run_due
from forticheck.portal.store import audit, connect, ingest, now, observation
from forticheck.runner import (
    assess_backup,
    assessment_summary,
    compare_backups,
    load_trust_overrides,
    validate_rules,
    write_reports,
)

SEVERITIES = {level.value for level in Severity}
before_backup = File()
after_backup = File()
manage_backup = File()
analyze_backup = File()
manage_metadata = File(None)
manage_baseline = File(None)
manage_peers = File(None)
manage_certificates = File(None)
analyze_metadata = File(None)
analyze_baseline = File(None)
analyze_peers = File(None)
analyze_certificates = File(None)
analyze_trust = File(None)
analyze_rules = File(None)
analyze_targets = File(None)
analyze_exceptions = File(None)
import_reports_files = File()
whatif_policy = Form(...)


def read_upload(item, limit=8_000_000):
    if not item or not item.filename:
        raise HTTPException(422, "missing")
    raw = item.file.read(limit + 1)
    if len(raw) > limit:
        raise HTTPException(413, "size")
    if not raw:
        raise HTTPException(422, "incomplete")
    return raw


def read_register(item):
    if not item or not item.filename:
        return Register()
    try:
        content = yaml.safe_load(read_upload(item, 512000).decode("utf-8"))
        if not isinstance(content, dict):
            raise TypeError
        # Custom regular expressions are restricted to trusted local CLI input.
        allowed = (r"\S.*", r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")
        if content.get("name_pattern", r"\S.*") not in allowed:
            raise ValueError
        return validate_register(Register.model_validate(content))
    except (UnicodeDecodeError, yaml.YAMLError, ValidationError, ValueError, TypeError) as exc:
        raise ValueError("incomplete") from exc


def compare_files(before, after, vdom=""):
    return compare_backups(read_upload(before), read_upload(after), strict=True, vdom=vdom or None)


def stage_files(root: Path, files, prefix: str) -> tuple[Path, ...]:
    sources = []
    for index, item in enumerate(files or []):
        if item and item.filename:
            target = root / f"{prefix}-{index + 1}"
            target.write_bytes(read_upload(item))
            sources.append(target)
    return tuple(sources)


def optional_file(root: Path, item, name: str, limit=512000) -> Path | None:
    if not item or not item.filename:
        return None
    target = root / name
    target.write_bytes(read_upload(item, limit))
    return target


def check_checksum(checksum: str) -> str | None:
    if checksum and not re.fullmatch("[a-fA-F0-9]{64}", checksum):
        raise HTTPException(422, "checksum")
    return checksum or None


def assess_upload(
    root: Path,
    backup,
    metadata_file,
    *,
    baseline=None,
    peers=None,
    certificates=None,
    checksum="",
    zones_trust=None,
    rules=None,
    min_severity="",
    standalone=False,
    targets=None,
    targets_text="",
    only_target=False,
    exceptions=None,
    vdom="",
    all_vdoms=False,
    history=None,
    device_key="",
    discover_from=None,
):
    payload = read_upload(backup)
    inventory = inspect_backup(payload)
    if inventory.errors or not any(count["tables"] for count in inventory.counts.values()):
        raise ValueError("incomplete")
    if min_severity and min_severity not in SEVERITIES:
        raise HTTPException(422, "invalid")
    trust_path = optional_file(root, zones_trust, "zones-trust.yaml")
    rules_path = optional_file(root, rules, "custom-rules.yaml")
    targets_path = optional_file(root, targets, "targets.txt")
    exceptions_path = optional_file(root, exceptions, "accepted-risks.yaml")
    if exceptions_path is None and discover_from is not None:
        parent = Path(discover_from).resolve().parent
        exceptions_path = next(
            (parent / name for name in DEFAULT_EXCEPTION_FILES if (parent / name).is_file()),
            None,
        )
    if rules_path:
        validate_rules(rules_path)
    if exceptions_path:
        try:
            load_exceptions(exceptions_path)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError, TypeError) as exc:
            raise HTTPException(422, "invalid") from exc
    try:
        target_list = load_targets(targets_path, targets_text)
    except ValueError as exc:
        raise HTTPException(422, "invalid") from exc
    if only_target and not target_list:
        raise HTTPException(422, "invalid")
    trust_overrides, _ = load_trust_overrides(trust_path, strict=True)
    identity = device_key or inventory.hostname or None
    options = Options(
        expected_sha256=check_checksum(checksum),
        baseline=next(iter(stage_files(root, [baseline], "baseline")), None),
        ha_peer=stage_files(root, peers, "peer"),
        certificate=stage_files(root, certificates, "certificate"),
        history=Path(history) if history and identity else None,
        device_key=identity,
    )
    assessment = assess_backup(
        payload,
        read_register(metadata_file),
        options,
        datetime.now(UTC).date(),
        standalone=standalone,
        trust_overrides=trust_overrides,
        rules=rules_path,
        min_severity=min_severity or None,
        targets=target_list,
        only_target=only_target,
        exceptions=exceptions_path,
        vdom=vdom or None,
        all_vdoms=all_vdoms,
    )
    if not assessment.management["backup"]["reliable"]:
        raise HTTPException(422, "checksum")
    return assessment


def archive_assessment(path, actor, assessment, name, origin="web", retain=False):
    device = name.strip() or assessment.management["device"]
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = {fmt: root / f"report.{fmt}" for fmt in archive.FORMATS}
        try:
            write_reports(assessment, files)
        except ValueError as exc:
            # HTML and JSON are generated before PDF; keep the analysis usable without Chromium.
            if "PDF export" not in str(exc):
                raise HTTPException(422, "incomplete") from exc
            files.pop("pdf", None)
            if not files or not all(item.is_file() for item in files.values()):
                raise HTTPException(422, "pdf") from exc
        key = archive.save(
            path,
            actor,
            kind="manage" if assessment.standalone else "analyze",
            origin=origin,
            device=device,
            summary=assessment_summary(assessment),
            outputs=files,
        )
    metrics, actions = observation(assessment.management, datetime.now(UTC).date())
    metrics["report_id"] = key
    metrics["assessment_date"] = assessment.management["observed"]
    with connect(path, write=True) as db:
        if assessment.standalone:
            device_row = db.execute("SELECT id FROM devices WHERE name=?", (device,)).fetchone()
            if device_row:
                previous = db.execute(
                    """SELECT metrics FROM observations WHERE device=?
                       ORDER BY observed DESC, id DESC LIMIT 1""",
                    (device_row[0],),
                ).fetchone()
                if previous:
                    stored = json.loads(previous["metrics"])
                    for field in ("risk", "cis", "findings"):
                        if metrics.get(field) is None and stored.get(field) is not None:
                            metrics[field] = stored[field]
                metrics["pending"] = (
                    metrics.get("pending", 0)
                    + db.execute(
                        """SELECT count(*) FROM tasks WHERE device=? AND ref LIKE 'finding/%'
                       AND status IN ('open','progress')""",
                        (device_row[0],),
                    ).fetchone()[0]
                )
        ingest(
            db,
            actor,
            device,
            metrics,
            actions,
            now(),
            keep_findings=assessment.standalone,
        )
    if retain and assessment.raw:
        from forticheck.portal.vault import store_backup

        store_backup(path, actor, device, key, assessment.raw)
    return key


def routes(app, path, signed_in, operator, administrator):
    @app.get("/api/analyses")
    def index(
        page: int = Query(1, ge=1, le=10000000),
        q: str = Query("", max_length=100),
        kind: Literal["", "manage", "analyze", "diff"] = "",
        archived: bool = False,
        device: int | None = Query(None, ge=1),
        u=signed_in,
    ):
        with connect(path) as db:
            return archive.listing(
                db, page, q.strip(), kind, archived, u["role"] == "viewer", device=device
            )

    @app.get("/api/compliance")
    def compliance(device: int | None = None, u=signed_in):
        try:
            return compliance_overview(path, device, u["role"] == "viewer")
        except ValueError as exc:
            raise HTTPException(404, "missing_device") from exc

    @app.get("/api/compliance/{control}")
    def compliance_detail(control: str, device: int | None = None, u=signed_in):
        try:
            return control_view(path, control, device, u["role"] == "viewer")
        except KeyError as exc:
            raise HTTPException(404, "missing") from exc
        except ValueError as exc:
            raise HTTPException(404, "missing_device") from exc

    @app.get("/api/analyses/{key}")
    def detail(key: int, u=signed_in):
        record = analysis_detail(path, key, u["role"] == "viewer")
        if record is None:
            raise HTTPException(404, "missing")
        return record

    @app.get("/api/analyses/{key}/files/{fmt}")
    def file(key: int, fmt: Literal["html", "json", "pdf", "xlsx", "docx", "conf"], u=operator):
        with connect(path) as db:
            report = db.execute("SELECT device FROM reports WHERE id=?", (key,)).fetchone()
            row = db.execute(
                "SELECT content FROM report_files WHERE report=? AND format=?", (key, fmt)
            ).fetchone()
            raw_json = db.execute(
                "SELECT content FROM report_files WHERE report=? AND format='json'", (key,)
            ).fetchone()
        if report is None:
            raise HTTPException(404, "missing")
        filename = f"FortiCheck-{key}.{fmt}"
        if fmt in {"xlsx", "docx", "conf"}:
            if raw_json is None:
                raise HTTPException(404, "missing")
            payload = json.loads(zlib.decompress(raw_json[0]))
            if fmt == "conf":
                script = payload.get("remediation_script") or ""
                if not script.strip():
                    raise HTTPException(404, "missing")
                content = script.encode("utf-8")
                filename = f"FortiCheck-{key}_remediation.conf"
            else:
                from forticheck.portal.analysis_export import analysis_docx, analysis_xlsx

                content = (
                    analysis_xlsx(payload, report[0])
                    if fmt == "xlsx"
                    else analysis_docx(payload, report[0])
                )
        else:
            if row is None:
                raise HTTPException(404, "missing")
            content = zlib.decompress(row[0])
        with connect(path, write=True) as db:
            audit(db, u["name"], "report.download", f"{key}/{fmt}")
        return Response(
            content,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/analyses/{key}/bundle")
    def bundle(key: int, u=operator):
        with connect(path) as db:
            report = db.execute("SELECT device,kind FROM reports WHERE id=?", (key,)).fetchone()
            rows = db.execute(
                "SELECT format,content FROM report_files WHERE report=? ORDER BY format", (key,)
            ).fetchall()
        if report is None or not rows:
            raise HTTPException(404, "missing")
        stored = {row["format"]: zlib.decompress(row["content"]) for row in rows}
        files: dict[str, bytes] = dict(stored)
        if "json" in stored and report["kind"] == "analyze":
            from forticheck.portal.analysis_export import analysis_docx, analysis_xlsx

            payload = json.loads(stored["json"])
            files["xlsx"] = analysis_xlsx(payload, report["device"])
            files["docx"] = analysis_docx(payload, report["device"])
        elif "json" in stored and report["kind"] == "manage":
            payload = json.loads(stored["json"])
            management = payload.get("management") or payload
            if isinstance(management, dict) and management.get("standalone"):
                from forticheck.portal.analysis_export import analysis_docx, analysis_xlsx

                files["xlsx"] = analysis_xlsx(management, report["device"])
                files["docx"] = analysis_docx(management, report["device"])
        if "json" in stored:
            payload = json.loads(stored["json"])
            script = payload.get("remediation_script") if isinstance(payload, dict) else None
            if not script and isinstance(payload, dict):
                script = (payload.get("management") or {}).get("remediation_script")
            if isinstance(script, str) and script.strip():
                files["conf"] = script.encode("utf-8")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive_file:
            for fmt, content in sorted(files.items()):
                archive_file.writestr(f"FortiCheck-{key}.{fmt}", content)
        with connect(path, write=True) as db:
            audit(db, u["name"], "report.download", f"{key}/bundle")
        return Response(
            buffer.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="FortiCheck-{key}.zip"'},
        )

    @app.delete("/api/analyses/{key}")
    def drop(key: int, u=operator):
        with connect(path, write=True) as db:
            if not archive.remove(db, key):
                raise HTTPException(404, "missing")
            audit(db, u["name"], "report.deleted", key)
        return {"ok": True}

    @app.post("/api/analyses/{key}/archive")
    def move(key: int, archived: bool, u=administrator):
        with connect(path, write=True) as db:
            if not db.execute("UPDATE reports SET archived=? WHERE id=?", (archived, key)).rowcount:
                raise HTTPException(404, "missing")
            audit(db, u["name"], "report.archived" if archived else "report.restored", key)
        return {"ok": True}

    @app.post("/api/schedules/run-due")
    def run_schedules(u=administrator):
        with connect(path, write=True) as db:
            count = run_due(db, datetime.now(UTC).date())
            audit(db, u["name"], "schedule.run_due", count)
        return {"count": count}

    @app.post("/api/analyses/diff")
    def diff(
        before: UploadFile = before_backup,
        after: UploadFile = after_backup,
        vdom: str = Form(""),
        u=operator,
    ):
        try:
            result = compare_files(before, after, vdom)
        except (ValueError, RecursionError, UnicodeDecodeError) as exc:
            raise HTTPException(422, "incomplete") from exc
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "diff.json"
            out.write_text(
                json.dumps(dataclasses.asdict(result), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            html = Path(tmp) / "diff.html"
            pdf = Path(tmp) / "diff.pdf"
            write_html(result, html)
            outputs = {"json": out, "html": html}
            try:
                write_pdf(result, pdf)
                outputs["pdf"] = pdf
            except ValueError as exc:
                if "PDF export" not in str(exc):
                    raise HTTPException(422, "pdf") from exc
            key = archive.save(
                path,
                u["name"],
                kind="diff",
                origin="web",
                device=result.after_hostname or "—",
                summary=archive.diff_summary(result),
                outputs=outputs,
            )
        return {"id": key}

    @app.post("/api/analyses/import")
    def import_reports(files: list[UploadFile] = import_reports_files, u=operator):
        if not files:
            raise HTTPException(422, "missing")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = []
            for index, item in enumerate(files):
                suffix = Path(item.filename or "").suffix.lower()
                if suffix not in {".html", ".json"}:
                    raise HTTPException(422, "invalid")
                stem = Path(item.filename or f"report-{index + 1}{suffix}").stem
                target = root / f"{stem}{suffix}"
                if target.exists():
                    target = root / f"{stem}-{index + 1}{suffix}"
                target.write_bytes(read_upload(item, 8_000_000))
                paths.append(target)
            try:
                saved = [
                    {"name": name, "id": key} for name, key in import_files(path, paths, u["name"])
                ]
            except (OSError, ValueError) as exc:
                raise HTTPException(422, "incomplete") from exc
        return {"reports": saved}

    def run_report(
        backup,
        name,
        metadata_file,
        baseline,
        peers,
        certificates,
        checksum,
        actor,
        *,
        zones_trust=None,
        rules=None,
        min_severity="",
        standalone=False,
        targets=None,
        targets_text="",
        only_target=False,
        exceptions=None,
        vdom="",
        all_vdoms=False,
        retain=False,
        device_key="",
    ):
        with TemporaryDirectory() as tmp:
            try:
                assessment = assess_upload(
                    Path(tmp),
                    backup,
                    metadata_file,
                    baseline=baseline,
                    peers=peers,
                    certificates=certificates,
                    checksum=checksum,
                    zones_trust=zones_trust,
                    rules=rules,
                    min_severity=min_severity,
                    standalone=standalone,
                    targets=targets,
                    targets_text=targets_text,
                    only_target=only_target,
                    exceptions=exceptions,
                    vdom=vdom,
                    all_vdoms=all_vdoms,
                    history=path.with_name(path.stem + ".history.sqlite"),
                    device_key=device_key or name,
                    discover_from=path,
                )
            except HTTPException:
                raise
            except (TypeError, ValueError, yaml.YAMLError, RecursionError) as exc:
                raise HTTPException(422, "incomplete") from exc
            try:
                return {"id": archive_assessment(path, actor, assessment, name, retain=retain)}
            except ValueError as exc:
                raise HTTPException(422, "incomplete") from exc

    @app.post("/api/analyses/manage")
    def manage(
        backup: UploadFile = manage_backup,
        name: str = Form("", max_length=80),
        metadata_file: UploadFile | None = manage_metadata,
        baseline: UploadFile | None = manage_baseline,
        peers: list[UploadFile] | None = manage_peers,
        certificates: list[UploadFile] | None = manage_certificates,
        checksum: str = Form("", max_length=64),
        u=operator,
    ):
        return run_report(
            backup,
            name,
            metadata_file,
            baseline,
            peers,
            certificates,
            checksum,
            u["name"],
            standalone=True,
        )

    @app.post("/api/analyses/analyze")
    def analyze(
        backup: UploadFile = analyze_backup,
        name: str = Form("", max_length=80),
        metadata_file: UploadFile | None = analyze_metadata,
        baseline: UploadFile | None = analyze_baseline,
        peers: list[UploadFile] | None = analyze_peers,
        certificates: list[UploadFile] | None = analyze_certificates,
        checksum: str = Form("", max_length=64),
        zones_trust: UploadFile | None = analyze_trust,
        rules: UploadFile | None = analyze_rules,
        min_severity: str = Form(""),
        targets: UploadFile | None = analyze_targets,
        exceptions: UploadFile | None = analyze_exceptions,
        targets_text: str = Form(""),
        only_target: bool = Form(False),
        vdom: str = Form(""),
        all_vdoms: bool = Form(False),
        retain_backup: bool = Form(False),
        u=operator,
    ):
        return run_report(
            backup,
            name,
            metadata_file,
            baseline,
            peers,
            certificates,
            checksum,
            u["name"],
            zones_trust=zones_trust,
            rules=rules,
            min_severity=min_severity,
            targets=targets,
            targets_text=targets_text,
            only_target=only_target,
            exceptions=exceptions,
            vdom=vdom,
            all_vdoms=all_vdoms,
            retain=retain_backup,
        )

    @app.post("/api/analyses/rules")
    def review_rules(
        backup: UploadFile = analyze_backup,
        vdom: str = Form(""),
        u=operator,
    ):
        raw = read_upload(backup)
        inventory = inspect_backup(raw)
        if inventory.errors:
            raise HTTPException(422, "incomplete")
        if vdom:
            try:
                inventory.select_vdom(vdom)
            except ValueError as exc:
                raise HTTPException(422, "incomplete") from exc
        from forticheck.analysis.rule_audit import audit_rules

        return audit_rules(inventory.policies, inventory.rule_fields, inventory.objects)

    @app.post("/api/analyses/{key}/what-if")
    def what_if(key: int, policy_id: list[str] = whatif_policy, u=operator):
        from forticheck.analysis.what_if import simulate_disable
        from forticheck.portal.vault import load_backup
        from forticheck.runner import analyze_backup as run_analysis

        selected = [item.strip() for item in policy_id if item.strip()]
        if not selected or len(selected) > 50 or any(len(item) > 80 for item in selected):
            raise HTTPException(422, "invalid")
        raw = load_backup(path, key)
        if raw is None:
            raise HTTPException(404, "missing")
        record = analysis_detail(path, key, False)
        vdom = ((record or {}).get("payload") or {}).get("analysis_scope", {}).get("vdom")
        parser_result = run_analysis(raw, vdom=vdom)
        from forticheck.normalizer.builder import CanonicalModelBuilder
        from forticheck.parsers.fortigate import FortiGateParser

        parser = FortiGateParser()
        parser.parse_string(raw.decode("utf-8-sig"))
        parser.apply_vdom(vdom)
        device, resolver = CanonicalModelBuilder().build(parser)
        outcome = simulate_disable(device, resolver, list(dict.fromkeys(selected)))
        outcome["baseline_paths"] = len(parser_result.attack_paths)
        outcome["baseline_pairs"] = sum(
            1
            for destinations in parser_result.zone_exposure_matrix.values()
            for services in destinations.values()
            if services
        )
        return outcome

    @app.post("/api/analyses/{key}/rerun")
    def rerun(key: int, u=operator):
        from forticheck.portal.vault import load_backup

        raw = load_backup(path, key)
        record = analysis_detail(path, key, False)
        if raw is None or record is None:
            raise HTTPException(404, "missing")
        payload_scope = (record.get("payload") or {}).get("analysis_scope") or {}
        inputs = payload_scope.get("inputs") or {}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules_path = None
            exceptions_path = None
            if inputs.get("rules"):
                rules_path = root / "custom-rules.yaml"
                rules_path.write_text(str(inputs["rules"]), encoding="utf-8")
            if inputs.get("exceptions"):
                exceptions_path = root / "accepted-risks.yaml"
                exceptions_path.write_text(str(inputs["exceptions"]), encoding="utf-8")
            try:
                register = Register.model_validate(inputs.get("governance") or {})
            except ValidationError:
                register = Register()
            assessment = assess_backup(
                raw,
                register,
                Options(
                    expected_sha256=inputs.get("checksum") or None,
                    history=path.with_name(path.stem + ".history.sqlite"),
                    device_key=record["device"],
                ),
                datetime.now(UTC).date(),
                trust_overrides=inputs.get("trust_overrides") or None,
                rules=rules_path,
                min_severity=inputs.get("min_severity") or None,
                targets=inputs.get("targets") or payload_scope.get("targets") or [],
                only_target=bool(inputs.get("only_target", payload_scope.get("only_target"))),
                exceptions=exceptions_path,
                vdom=inputs.get("vdom") or payload_scope.get("vdom"),
                all_vdoms=bool(inputs.get("all_vdoms", payload_scope.get("all_vdoms"))),
            )
        return {"id": archive_assessment(path, u["name"], assessment, record["device"], retain=True)}

    @app.delete("/api/analyses/{key}/backup")
    def drop_stored_backup(key: int, u=operator):
        from forticheck.portal.vault import drop_backup

        if not drop_backup(path, u["name"], key):
            raise HTTPException(404, "missing")
        return {"ok": True}
