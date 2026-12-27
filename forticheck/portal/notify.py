"""Optional delivery of scheduled reports through webhook or SMTP."""

from __future__ import annotations

import base64
import json
import logging
import os
import smtplib
import urllib.request
from email.message import EmailMessage
from typing import Any

logger = logging.getLogger(__name__)


def _webhook(payload: dict[str, Any], url: str) -> bool:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "FortiCheck"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if not 200 <= response.status < 300:
            raise OSError(f"Webhook returned {response.status}")
    return True


def _smtp(subject: str, body: str, filename: str, content: bytes, fmt: str) -> bool:
    host = os.getenv("FORTICHECK_SMTP_HOST", "").strip()
    recipients = [item.strip() for item in os.getenv("FORTICHECK_SMTP_TO", "").split(",") if item.strip()]
    if not host or not recipients:
        return False
    port = int(os.getenv("FORTICHECK_SMTP_PORT", "587"))
    username = os.getenv("FORTICHECK_SMTP_USER", "")
    password = os.getenv("FORTICHECK_SMTP_PASSWORD", "")
    sender = os.getenv("FORTICHECK_SMTP_FROM", "").strip() or username or "forticheck@localhost"
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content(body)
    maintype = "application" if fmt in {"pdf", "docx", "xlsx"} else "text"
    subtype = {"pdf": "pdf", "docx": "vnd.openxmlformats-officedocument.wordprocessingml.document",
               "xlsx": "vnd.openxmlformats-officedocument.spreadsheetml.sheet",
               "html": "html", "md": "markdown"}.get(fmt, "plain")
    message.add_attachment(content, maintype=maintype, subtype=subtype, filename=filename)
    with smtplib.SMTP(host, port, timeout=15) as client:
        if os.getenv("FORTICHECK_SMTP_TLS", "true").strip().lower() not in {"0", "false", "no"}:
            client.starttls()
        if username:
            client.login(username, password)
        client.send_message(message)
    return True


def deliver(
    *,
    schedule: int,
    fmt: str,
    created: str,
    content: bytes,
    lang: str,
    audience: str,
) -> str:
    """Send the generated report when delivery is configured. Never raise to the caller."""
    subject = f"FortiCheck scheduled report #{schedule}"
    body = f"FortiCheck scheduled report #{schedule} ({fmt}, {lang}, {audience}) created at {created}."
    filename = f"FortiCheck-schedule-{schedule}-{created[:10]}.{fmt}"
    delivered = []
    webhook = os.getenv("FORTICHECK_WEBHOOK_URL", "").strip()
    if webhook:
        try:
            payload = {
                "event": "report.created",
                "schedule": schedule,
                "format": fmt,
                "lang": lang,
                "audience": audience,
                "created": created,
                "filename": filename,
                "content_base64": base64.b64encode(content).decode("ascii"),
            }
            _webhook(payload, webhook)
            delivered.append("webhook")
        except Exception:
            logger.exception("Scheduled report webhook delivery failed")
    if os.getenv("FORTICHECK_SMTP_HOST", "").strip():
        try:
            if _smtp(subject, body, filename, content, fmt):
                delivered.append("smtp")
        except Exception:
            logger.exception("Scheduled report SMTP delivery failed")
    return ",".join(delivered) if delivered else "disabled"
