"""First-run account setup and optional local browser launch."""

import os
import secrets
import shlex
import socket
import sys
import webbrowser
from pathlib import Path
from threading import Thread

import click
import uvicorn

from forticheck.portal import PORTAL_DB
from forticheck.portal.app import create_app
from forticheck.portal.credentials import remember, reveal
from forticheck.portal.store import account, connect


def terminal_output() -> bool:
    return sys.stdout.isatty()


def ensure_admin(db: Path) -> None:
    # The check and creation must be atomic across competing first launches.
    with connect(db, write=True) as conn:
        if conn.execute("SELECT 1 FROM accounts WHERE role='admin' AND enabled").fetchone():
            return
        if not terminal_output() or conn.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
            command = "forticheck account --name admin"
            if db != Path(PORTAL_DB):
                command += " --db " + shlex.quote(str(db))
            raise click.ClickException(f"Önce yönetici hesabı oluşturun.\n  {command}")
        password = secrets.token_urlsafe(18)
        account(conn, "cli", "admin", "admin", password, True)
    remember(db, "admin", password)


def show_admin(db: Path) -> None:
    name, password = reveal(db)
    click.echo(f"Portal admin\nUsername: {name}\nPassword: {password}")


def launch_browser(url: str) -> None:
    if sys.platform.startswith("linux") and not any(
        os.getenv(key) for key in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER")
    ):
        return
    try:
        if webbrowser.open(url, new=2):
            return
    except (OSError, webbrowser.Error):
        pass
    click.echo(f"Tarayıcı açılamadı. Paneli bu adresten açın: {url}", err=True)


class PortalServer(uvicorn.Server):
    async def startup(self, sockets: list[socket.socket] | None=None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            url = f"http://{self.config.host}:{self.config.port}"
            click.echo(f"FortiCheck • {url}   |   Durdurmak için Ctrl+C")
            Thread(target=launch_browser, args=(url,), daemon=True).start()


def start(db: Path, host: str, port: int, secure_cookie: bool, *, open_browser: bool) -> None:
    app = create_app(db, secure=secure_cookie)
    ensure_admin(db)
    show_admin(db)
    if open_browser:
        config = uvicorn.Config(app, host=host, port=port, proxy_headers=False, log_level="warning")
        PortalServer(config).run()
    else:
        uvicorn.run(app, host=host, port=port, proxy_headers=False)
