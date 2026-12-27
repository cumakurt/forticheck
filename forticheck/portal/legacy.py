"""Read summary fields from existing FortiCheck exports. Never execute report scripts."""

import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lxml import etree, html

from forticheck.portal.archive import management_summary, save, timestamp


def read_html(path: Path) -> tuple[str, str, str | None, dict[str, Any]]:
    root = html.fromstring(
        path.read_bytes(), parser=html.HTMLParser(encoding="utf-8", no_network=True)
    )

    def field(xpath: str) -> str:
        return str(root.xpath(xpath)[0].text_content()).strip()

    def rate(value: str) -> float | None:
        return None if value == "N/A" else float(value.rstrip("%"))

    title = field("//title")
    if not title.startswith(
        ("FortiCheck Security Analysis Report — ", "FortiCheck · Management · ")
    ):
        raise ValueError
    stats = root.xpath('//*[@id="management"]//div[@class="stat"]//strong')
    if "Verification failed." in field(
        '//*[@id="management"]//div[@class="section-content governance"]/p[1]'
    ):
        raise ValueError
    summary: dict[str, Any] = {
        "coverage": rate(stats[0].text),
        "governance": rate(stats[1].text),
        "reliable": True,
        "pending": int(field('//*[@id="management"]//span[@class="badge"]').split()[0]),
        "policies": int(
            field('//*[@id="management"]//p[contains(text(),"declared policy records")]').split()[0]
        ),
    }
    vulnerability = root.xpath('//*[@id="vulnerabilities"]//span[@class="badge"]')
    if vulnerability:
        try:
            summary["vulnerabilities"] = int(vulnerability[0].text_content().split()[0])
        except (ValueError, IndexError):
            pass
    if title.startswith("FortiCheck · Management"):
        return title.split(" · ", 2)[-1], "manage", None, summary
    metadata = root.xpath('//div[@class="metadata"]/span')
    levels = {
        el.get("class").split()[1]: int(el.findtext("b"))
        for el in root.xpath('//button[starts-with(@class,"severity-card ")]')
    }
    exported = re.search(r"Exported \d+ of (\d+) findings \((\w+) or higher\)", root.text_content())
    summary.update(
        severity=levels,
        findings=int(exported[1]) if exported else sum(levels.values()),
        minimum=exported[2] if exported else None,
        risk=float(field('//div[@class="score-value"]').split()[0]),
        zones=int(field('//div[text()="Security zones"]/strong')),
        cis=rate(field('//*[@id="cis"]//span[@class="badge"]')),
        firmware=metadata[1].text_content().removeprefix("FortiOS ") if len(metadata) == 3 else "",
    )
    return metadata[0].text_content(), "analyze", timestamp(metadata[-1].text_content()), summary


def read_json(path: Path) -> tuple[str, str, str | None, dict[str, Any]]:
    data = json.loads(path.read_bytes())
    if all(k in data for k in ("before_hostname", "after_hostname", "added", "removed", "changed")):
        return (
            data["after_hostname"],
            "diff",
            None,
            {k: len(data[k]) for k in ("added", "removed", "changed")},
        )
    m = data["management"]
    summary = management_summary(m)
    if not summary["reliable"]:
        raise ValueError
    if m["standalone"]:
        return m["device"], "manage", timestamp(data["@timestamp"]), summary
    counts = data["finding_summary"]
    summary.update(
        severity=counts["severity_counts"],
        minimum=counts["minimum_severity"],
        zones=data["total_zones"],
        firmware=data.get("firmware_version"),
    )
    return data["device_hostname"], "analyze", timestamp(data["analysis_timestamp"]), summary


def import_files(db: Path, paths: Iterable[Path], actor: str = "cli") -> Iterator[tuple[Path, int]]:
    groups: dict[Path, dict[str, Path]] = {}
    for path in paths:
        if path.suffix not in (".html", ".json"):
            raise ValueError("Expected FortiCheck HTML or JSON")
        groups.setdefault(path.with_suffix(""), {})[path.suffix[1:]] = path
    for name, files in groups.items():
        try:
            parts = [(read_html if k == "html" else read_json)(v) for k, v in files.items()]
            device, kind, stamp, summary = parts[0]
            for other, mode, date, metrics in parts[1:]:
                if (other, mode, metrics) != (device, kind, summary) or (
                    stamp and date and date != stamp
                ):
                    raise ValueError
                stamp = stamp or date
            if not isinstance(device, str) or not isinstance(summary.get("severity", {}), dict):
                raise TypeError
            json.dumps(summary, allow_nan=False)
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            etree.Error,
            RecursionError,
            OverflowError,
        ) as exc:
            raise ValueError(f"Invalid or inconsistent FortiCheck report: {name.name}") from exc
        observed = stamp or datetime.fromtimestamp(
            next(iter(files.values())).stat().st_mtime, UTC
        ).isoformat(timespec="seconds")
        key = save(
            db,
            actor,
            device=device,
            kind=kind,
            observed=observed,
            summary=summary,
            outputs=files,
            origin="import",
        )
        yield name, key
