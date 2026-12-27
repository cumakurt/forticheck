"""Same-origin, authenticated local management API and React application."""

from __future__ import annotations

import asyncio
import base64
import binascii
import io
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager, suppress
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

import yaml
from argon2.exceptions import VerificationError
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from forticheck import __version__
from forticheck.management.inventory import digest
from forticheck.portal import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, totp
from forticheck.portal.reports import CONTROLS, MIME, render, run_due
from forticheck.portal.store import (
    HASHER,
    account,
    audit,
    backup_database,
    connect,
    dashboard,
    initialize,
    now,
    remove_device,
    reset_all,
    restore_database,
)
from forticheck.portal.workspace import (
    archive_assessment,
    assess_upload,
    routes,
)

STATIC = Path(__file__).parent / "static"
COOKIE = "fc_session"
Format = Literal["html", "docx", "xlsx", "pdf"]
Lang = Literal["tr", "en"]
Audience = Literal["technical", "executive"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,48}$")
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    code: str | None = Field(None, max_length=16)


class Account(Login):
    role: Literal["admin", "auditor", "viewer"]
    enabled: bool = True
    password: str | None = Field(
        None, min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH
    )


class Assignment(Input):
    owner: str = Field(max_length=100)
    due: date | None
    status: Literal["open", "progress", "closed"]
    version: int


class Lifecycle(Input):
    asset: str = Field(max_length=100)
    license_until: date | None
    support_until: date | None


class ResetData(Input):
    confirm: str = Field(min_length=1, max_length=64)


class PasswordChange(Input):
    current: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    new: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)


class TotpEnable(Input):
    secret: str = Field(min_length=16, max_length=64)
    code: str = Field(min_length=6, max_length=6)


class TotpDisable(Input):
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    code: str | None = Field(None, max_length=16)


class Schedule(Input):
    device: int | None = Field(None, gt=0)
    interval_days: int = Field(ge=1, le=365)
    next_run: date
    format: Format
    lang: Lang
    audience: Audience


def normalize_logo(data: bytes) -> str:
    try:
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as img:
            if img.width * img.height > 4000000:
                raise ValueError
            img.thumbnail((480, 160))
            out = io.BytesIO()
            img.convert("RGBA").save(out, format="PNG")
            return base64.b64encode(out.getvalue()).decode()
    except (OSError, ValueError, Image.DecompressionBombError, UnidentifiedImageError) as exc:
        raise HTTPException(422, "logo") from exc


def tick(path):
    with connect(path, write=True) as db:
        run_due(db, datetime.now(UTC).date())


def create_app(path: Path, *, secure=False, scheduler=True) -> FastAPI:
    initialize(path)

    async def timer():
        while True:
            try:
                await run_in_threadpool(tick, path)
            except Exception:
                logging.getLogger(__name__).exception("Scheduled report run failed")
            await asyncio.sleep(60)

    @asynccontextmanager
    async def lifespan(app):
        task = asyncio.create_task(timer()) if scheduler else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(title="FortiCheck Management", lifespan=lifespan, docs_url=None, redoc_url=None)
    hosts = os.getenv("FORTICHECK_HOSTS", "127.0.0.1,localhost,[::1]").split(",")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[host.strip() for host in hosts])
    dummy = HASHER.hash(secrets.token_hex(32))

    @app.middleware("http")
    async def protect(request, call_next):
        if request.method not in ("GET", "HEAD"):
            if request.headers.get("x-forticheck") != "1":
                return JSONResponse({"detail": "origin"}, 403)
            length = request.headers.get("content-length", "")
            if request.method == "DELETE" and not length:
                length = "0"
            limit = (
                128
                if request.url.path == "/api/restore"
                else 32
                if request.url.path
                in (
                    "/api/analyses/manage",
                    "/api/analyses/analyze",
                    "/api/analyses/diff",
                    "/api/analyses/import",
                    "/api/analyses/rules",
                    "/api/import",
                )
                else 10
            )
            if not length.isdecimal() or len(length) > 9 or int(length) > limit * 1024 * 1024:
                return JSONResponse({"detail": "size"}, 413)
        response = await call_next(request)
        response.headers.update(
            {
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
            }
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def validation(request, exc):
        return JSONResponse({"detail": "invalid"}, 422)

    @app.get("/api/health")
    def health():
        try:
            with connect(path) as db:
                db.execute("SELECT 1").fetchone()
            database = True
        except Exception:
            logging.getLogger(__name__).exception("Portal database health check failed")
            database = False
        return {
            "status": "ok" if database else "degraded",
            "version": __version__,
            "database": database,
            "scheduler": scheduler,
            "time": now(),
        }

    def session_key(request):
        return digest(request.cookies.get(COOKIE, "").encode())

    def user(request: Request):
        with connect(path) as db:
            row = db.execute(
                """SELECT a.name,a.role,a.totp_secret FROM sessions s
                JOIN accounts a ON a.name=s.account
                WHERE digest=? AND expires>? AND enabled=1""",
                (session_key(request), time.time()),
            ).fetchone()
        if not row:
            raise HTTPException(401, "login")
        return {"name": row["name"], "role": row["role"], "totp": bool(row["totp_secret"])}

    signed_in = Depends(user)

    def editor(u=signed_in):
        if u["role"] == "viewer":
            raise HTTPException(403, "role")
        return u

    def admin(u=signed_in):
        if u["role"] != "admin":
            raise HTTPException(403, "role")
        return u

    operator = Depends(editor)
    administrator = Depends(admin)
    required_file = File()
    restore_file = File()

    @app.post("/api/login")
    def login(credentials: Login, response: Response):
        with connect(path) as db:
            since = (datetime.now(UTC) - timedelta(minutes=5)).isoformat(timespec="seconds")
            failures = db.execute(
                "SELECT count(*) FROM audit WHERE actor=? AND event='login.failed' AND occurred>?",
                (credentials.name, since),
            ).fetchone()[0]
            if failures >= 8:
                raise HTTPException(429, "wait")
            row = db.execute(
                "SELECT * FROM accounts WHERE name=? AND enabled", (credentials.name,)
            ).fetchone()
        try:
            success = HASHER.verify(row["password"] if row else dummy, credentials.password)
        except VerificationError:
            success = False
        if success and row and row["totp_secret"]:
            success = bool(credentials.code) and totp.verify(row["totp_secret"], credentials.code)
        if not success or not row:
            with connect(path, write=True) as db:
                audit(db, credentials.name, "login.failed")
            raise HTTPException(401, "login")
        token = secrets.token_urlsafe(40)
        with connect(path, write=True) as db:
            if not db.execute(
                "SELECT 1 FROM accounts WHERE name=? AND password=? AND enabled",
                (row["name"], row["password"]),
            ).fetchone():
                raise HTTPException(401, "login")
            db.execute("DELETE FROM sessions WHERE expires<=?", (int(time.time()),))
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?)",
                (digest(token.encode()), row["name"], int(time.time()) + 28800),
            )
            audit(db, row["name"], "login")
        response.set_cookie(
            COOKIE, token, httponly=True, secure=secure, samesite="strict", max_age=28800
        )
        return {"name": row["name"], "role": row["role"]}

    @app.post("/api/logout")
    def logout(request: Request, response: Response, u=signed_in):
        with connect(path, write=True) as db:
            db.execute("DELETE FROM sessions WHERE digest=?", (session_key(request),))
            audit(db, u["name"], "logout")
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @app.get("/api/dashboard")
    def overview(request: Request, device: int | None = None, u=signed_in):
        with connect(path) as db:
            try:
                data = dashboard(db, device, u["role"] == "viewer")
            except ValueError as exc:
                raise HTTPException(404, "missing_device") from exc
            data.update(user=u, controls=CONTROLS, version=__version__)
            data["picker"] = [
                {"id": r["id"], "name": f"FW-{r['id']:03}" if data["masked"] else r["name"]}
                for r in db.execute("SELECT id,name FROM devices ORDER BY id")
            ]
            data["files"] = [
                dict(r)
                for r in db.execute(
                    "SELECT id,schedule,created,format FROM artifacts ORDER BY id DESC LIMIT 100"
                )
            ]
            if u["role"] == "admin":
                data["schedules"] = [
                    dict(r)
                    for r in db.execute(
                        """SELECT s.*, d.name AS device_name FROM schedules s
                           LEFT JOIN devices d ON d.id=s.device ORDER BY s.id DESC"""
                    )
                ]
                data["accounts"] = [
                    dict(r)
                    for r in db.execute("SELECT name,role,enabled FROM accounts ORDER BY name")
                ]
                current = session_key(request)
                data["sessions"] = [
                    {
                        "account": row["account"],
                        "expires": row["expires"],
                        "current": row["digest"] == current,
                    }
                    for row in db.execute(
                        "SELECT digest,account,expires FROM sessions WHERE expires>? ORDER BY expires",
                        (int(time.time()),),
                    )
                ]
                data["audit"] = [
                    dict(r)
                    for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 250")
                ]
            return data

    @app.post("/api/account/totp/setup")
    def totp_setup(u=signed_in):
        secret = totp.new_secret()
        return {"secret": secret, "uri": totp.provisioning_uri(u["name"], secret)}

    @app.put("/api/account/totp")
    def totp_enable(values: TotpEnable, u=signed_in):
        secret = values.secret.replace(" ", "").replace("-", "").upper()
        try:
            base64.b32decode(secret + "=" * (-len(secret) % 8))
        except (ValueError, binascii.Error) as exc:
            raise HTTPException(422, "invalid") from exc
        if not totp.verify(secret, values.code):
            raise HTTPException(422, "invalid")
        with connect(path, write=True) as db:
            db.execute("UPDATE accounts SET totp_secret=? WHERE name=?", (secret, u["name"]))
            audit(db, u["name"], "account.totp_enabled")
        return {"ok": True}

    @app.post("/api/account/totp/disable")
    def totp_disable(values: TotpDisable, u=signed_in):
        with connect(path) as db:
            row = db.execute(
                "SELECT password,totp_secret FROM accounts WHERE name=?", (u["name"],)
            ).fetchone()
        try:
            valid = bool(row) and HASHER.verify(row["password"], values.password)
        except VerificationError:
            valid = False
        if not valid:
            raise HTTPException(422, "password_current")
        if row["totp_secret"] and not (values.code and totp.verify(row["totp_secret"], values.code)):
            raise HTTPException(422, "invalid")
        with connect(path, write=True) as db:
            db.execute("UPDATE accounts SET totp_secret=NULL WHERE name=?", (u["name"],))
            audit(db, u["name"], "account.totp_disabled")
        return {"ok": True}

    @app.post("/api/password")
    def change_password(values: PasswordChange, request: Request, response: Response, u=signed_in):
        with connect(path) as db:
            row = db.execute("SELECT password FROM accounts WHERE name=?", (u["name"],)).fetchone()
        try:
            valid = bool(row) and HASHER.verify(row["password"], values.current)
        except VerificationError:
            valid = False
        if not valid:
            raise HTTPException(422, "password_current")
        encoded = HASHER.hash(values.new)
        with connect(path, write=True) as db:
            db.execute("UPDATE accounts SET password=? WHERE name=?", (encoded, u["name"]))
            db.execute("DELETE FROM sessions WHERE account=? AND digest<>?", (u["name"], session_key(request)))
            audit(db, u["name"], "password.changed")
        return {"ok": True}

    @app.delete("/api/accounts/{name}/sessions")
    def revoke_sessions(name: str, request: Request, u=administrator):
        with connect(path, write=True) as db:
            if not db.execute("SELECT 1 FROM accounts WHERE name=?", (name,)).fetchone():
                raise HTTPException(404, "missing")
            count = db.execute(
                "DELETE FROM sessions WHERE account=? AND digest<>?", (name, session_key(request))
            ).rowcount
            audit(db, u["name"], "account.sessions_revoked", f"{name} / {count}")
        return {"revoked": count}

    @app.get("/api/audit")
    def audit_log(
        actor: str = "",
        event: str = "",
        q: str = "",
        start: date | None = None,
        end: date | None = None,
        offset: int = 0,
        limit: int = 100,
        u=administrator,
    ):
        if offset < 0 or limit < 1 or limit > 500:
            raise HTTPException(422, "invalid")
        where = ["1=1"]
        params: list[object] = []
        if actor:
            where.append("actor=?")
            params.append(actor)
        if event:
            where.append("event=?")
            params.append(event)
        if q:
            where.append("(instr(lower(actor),lower(?)) OR instr(lower(event),lower(?)) OR instr(lower(target),lower(?)))")
            params.extend([q, q, q])
        if start:
            where.append("occurred>=?")
            params.append(start.isoformat())
        if end:
            where.append("occurred<?")
            params.append(date.fromordinal(end.toordinal() + 1).isoformat())
        clause = " WHERE " + " AND ".join(where)
        with connect(path) as db:
            total = db.execute("SELECT count(*) FROM audit" + clause, params).fetchone()[0]
            rows = [
                dict(row)
                for row in db.execute(
                    "SELECT * FROM audit" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                    (*params, limit, offset),
                )
            ]
        return {"total": total, "rows": rows}

    @app.get("/api/backup")
    def export_backup(u=administrator):
        content = backup_database(path)
        with connect(path, write=True) as db:
            audit(db, u["name"], "data.exported")
        return Response(
            content,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="FortiCheck-portal-{now()[:10]}.sqlite"'
            },
        )

    @app.post("/api/restore")
    def import_backup(file: UploadFile = restore_file, u=administrator):
        limit = 128 * 1024 * 1024
        raw = file.file.read(limit + 1)
        if len(raw) > limit:
            raise HTTPException(413, "size")
        if not raw:
            raise HTTPException(422, "incomplete")
        try:
            restore_database(path, raw)
        except ValueError as exc:
            raise HTTPException(422, "incomplete") from exc
        with connect(path, write=True) as db:
            audit(db, u["name"], "data.restored")
        return {"ok": True}

    @app.post("/api/import")
    def upload(
        name: str = Form(min_length=1, max_length=80),
        backup: UploadFile = required_file,
        metadata_file: Annotated[UploadFile | None, File()] = None,
        zones_trust: Annotated[UploadFile | None, File()] = None,
        rules: Annotated[UploadFile | None, File()] = None,
        baseline: Annotated[UploadFile | None, File()] = None,
        peers: Annotated[list[UploadFile] | None, File()] = None,
        certificates: Annotated[list[UploadFile] | None, File()] = None,
        checksum: str = Form("", max_length=64),
        min_severity: str = Form(""),
        targets: Annotated[UploadFile | None, File()] = None,
        exceptions: Annotated[UploadFile | None, File()] = None,
        targets_text: str = Form(""),
        only_target: bool = Form(False),
        vdom: str = Form(""),
        all_vdoms: bool = Form(False),
        retain_backup: bool = Form(False),
        u=operator,
    ):
        name = name.strip()
        if not name or not name.isprintable():
            raise HTTPException(422, "invalid")
        if checksum and not re.fullmatch("[a-fA-F0-9]{64}", checksum):
            raise HTTPException(422, "checksum")
        try:
            with TemporaryDirectory() as tmp:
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
                    targets=targets,
                    targets_text=targets_text,
                    only_target=only_target,
                    exceptions=exceptions,
                    vdom=vdom,
                    all_vdoms=all_vdoms,
                    history=path.with_name(path.stem + ".history.sqlite"),
                    device_key=name or None,
                    discover_from=path,
                )
                key = archive_assessment(path, u["name"], assessment, name, retain=retain_backup)
                with connect(path) as db:
                    device = db.execute("SELECT id FROM devices WHERE name=?", (name,)).fetchone()[0]
        except HTTPException:
            raise
        except (TypeError, ValueError, yaml.YAMLError, RecursionError) as exc:
            detail = "checksum" if str(exc) == "checksum" else "incomplete"
            raise HTTPException(422, detail) from exc
        return {"device": device, "id": key}

    @app.put("/api/devices/{key}")
    def update_device(key: int, values: Lifecycle, u=operator):
        with connect(path, write=True) as db:
            if not db.execute(
                "UPDATE devices SET asset=:asset,license_until=:license_until,support_until=:support_until WHERE id=:id",
                dict(values.model_dump(mode="json"), id=key),
            ).rowcount:
                raise HTTPException(404, "missing_device")
            audit(db, u["name"], "device.updated", key)
        return {"ok": True}

    @app.delete("/api/devices/{key}")
    def delete_device(key: int, u=operator):
        with connect(path, write=True) as db:
            name = remove_device(db, key)
            if name is None:
                raise HTTPException(404, "missing_device")
            audit(db, u["name"], "device.deleted", name)
        return {"ok": True}

    @app.put("/api/tasks/{key}")
    def assign(key: int, values: Assignment, u=operator):
        with connect(path, write=True) as db:
            stamp = now()
            if not db.execute(
                """UPDATE tasks SET owner=?,due=?,status=?,version=version+1,
                opened=CASE WHEN closed IS NOT NULL AND ?!='closed' THEN ? ELSE opened END,
                closed=CASE WHEN ?='closed' THEN coalesce(closed,?) ELSE NULL END
                WHERE id=? AND version=? AND status!='absent'""",
                (
                    values.owner,
                    values.due.isoformat() if values.due else None,
                    values.status,
                    values.status,
                    stamp,
                    values.status,
                    stamp,
                    key,
                    values.version,
                ),
            ).rowcount:
                raise HTTPException(409, "conflict")
            audit(db, u["name"], "task." + values.status, key)
        return {"ok": True}

    @app.put("/api/accounts")
    def save_account(values: Account, u=administrator):
        try:
            with connect(path, write=True) as db:
                account(db, u["name"], values.name, values.role, values.password, values.enabled)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if values.password and values.role == "admin":
            from forticheck.portal.credentials import remember

            remember(path, values.name, values.password)
        return {"ok": True}

    @app.post("/api/reset")
    def reset(values: ResetData, request: Request, u=administrator):
        if values.confirm != "RESET_ALL_DATA":
            raise HTTPException(422, "confirm")
        with connect(path, write=True) as db:
            reset_all(db, u["name"], session_key(request))
        for extra in (
            path.with_suffix(path.suffix + ".key"),
            path.with_name(path.stem + ".history.sqlite"),
            path.with_name(path.stem + ".history.sqlite-wal"),
            path.with_name(path.stem + ".history.sqlite-shm"),
        ):
            try:
                extra.unlink(missing_ok=True)
            except OSError:
                logging.getLogger(__name__).warning("Could not remove file during reset: %s", extra)
        return {"ok": True}

    @app.post("/api/theme")
    def theme(
        title: str = Form(min_length=1, max_length=50),
        color: str = Form(pattern=r"^#[0-9a-fA-F]{6}$"),
        logo: Annotated[UploadFile | None, File()] = None,
        reset: bool = Form(False),
        u=administrator,
    ):
        if logo and logo.size and logo.size > 2000000:
            raise HTTPException(413, "size")
        encoded = normalize_logo(logo.file.read(2000001)) if logo and logo.filename else None
        with connect(path, write=True) as db:
            db.execute(
                "UPDATE theme SET title=?,color=?,logo=CASE WHEN ? THEN NULL ELSE coalesce(?,logo) END WHERE id=1",
                (title, color, reset, encoded),
            )
            audit(db, u["name"], "theme.updated")
        return {"ok": True}

    @app.post("/api/schedules")
    def schedule(values: Schedule, u=administrator):
        with connect(path, write=True) as db:
            if (
                values.device
                and not db.execute("SELECT 1 FROM devices WHERE id=?", (values.device,)).fetchone()
            ):
                raise HTTPException(404, "missing_device")
            key = db.execute(
                "INSERT INTO schedules(device,interval_days,next_run,format,lang,audience) VALUES(:device,:interval_days,:next_run,:format,:lang,:audience)",
                values.model_dump(mode="json"),
            ).lastrowid
            audit(db, u["name"], "schedule.created", key)
        return {"id": key}

    @app.post("/api/schedules/{key}/toggle")
    def toggle(key: int, u=administrator):
        with connect(path, write=True) as db:
            if not db.execute("UPDATE schedules SET enabled=1-enabled WHERE id=?", (key,)).rowcount:
                raise HTTPException(404, "missing")
            audit(db, u["name"], "schedule.toggled", key)
        return {"ok": True}

    @app.delete("/api/schedules/{key}")
    def cancel_schedule(key: int, u=administrator):
        with connect(path, write=True) as db:
            if not db.execute("SELECT 1 FROM schedules WHERE id=?", (key,)).fetchone():
                raise HTTPException(404, "missing")
            db.execute("DELETE FROM artifacts WHERE schedule=?", (key,))
            db.execute("DELETE FROM schedules WHERE id=?", (key,))
            audit(db, u["name"], "schedule.cancelled", key)
        return {"ok": True}

    def download(content, fmt):
        return Response(
            content,
            media_type=MIME[fmt],
            headers={
                "Content-Disposition": f'attachment; filename="FortiCheck-{now()[:10]}.{fmt}"'
            },
        )

    @app.get("/api/reports/{fmt}")
    def export(
        fmt: Format,
        device: int | None = None,
        lang: Lang = "tr",
        audience: Audience = "executive",
        masked: bool = True,
        u=signed_in,
    ):
        with connect(path) as db:
            try:
                data = dashboard(db, device, masked or u["role"] == "viewer")
            except ValueError as exc:
                raise HTTPException(404, "missing_device") from exc
        try:
            content = render(data, lang, audience, fmt)
        except ValueError as exc:
            raise HTTPException(422, "pdf") from exc
        with connect(path, write=True) as db:
            audit(db, u["name"], "report.export", f"{fmt}/{audience}/masked={data['masked']}")
        return download(content, fmt)

    @app.get("/api/files/{key}")
    def artifact(key: int, u=signed_in):
        with connect(path, write=True) as db:
            row = db.execute("SELECT * FROM artifacts WHERE id=?", (key,)).fetchone()
            if not row:
                raise HTTPException(404, "missing")
            audit(db, u["name"], "report.download", key)
            return download(row["content"], row["format"])

    routes(app, path, signed_in, operator, administrator)

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/logo.svg")
    def logo():
        return FileResponse(STATIC.parent.parent / "reporting" / "forticheck.svg")

    app.mount("/static", StaticFiles(directory=STATIC))
    return app
