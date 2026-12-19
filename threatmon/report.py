"""Stage 4 — report: JSON (full), CSV (threat table) and HTML (for browser viewing)."""

from __future__ import annotations

import html
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Sequence

import pandas as pd

from .models import LEVEL, TYPE, Threat

logger = logging.getLogger(__name__)

CSV_COLUMNS = [
    "id", "type", "indicator", "risk_level", "risk_score", "cvss",
    "vt_malicious", "vt_suspicious", "events", "alerts", "ids_severity", "related_ips",
    "hosts", "cves", "software", "sources", "action", "title", "reasons", "action_details",
]


def _atomic_write(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Writes via temp file: on failure no "half report" is left."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding=encoding)
    os.replace(tmp, path)


def save_json(report: Dict[str, Any], path: Path) -> Path:
    _atomic_write(Path(path), json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return Path(path)


def threats_frame(threats: Sequence[Threat]) -> pd.DataFrame:
    rows: List[Dict[str, Any]] = []
    for t in threats:
        rows.append({
            "id": t.id,
            "type": t.type,
            "indicator": t.indicator,
            "risk_level": t.level,
            "risk_score": t.risk_score,
            "cvss": t.cvss,
            "vt_malicious": t.vt_malicious,
            "vt_suspicious": t.vt_suspicious,
            "events": t.events,
            "alerts": t.alerts,
            "ids_severity": t.ids_severity,
            "related_ips": "; ".join(t.related_ips),
            "hosts": "; ".join(t.hosts),
            "cves": "; ".join(t.cves),
            "software": "; ".join(t.software),
            "sources": "; ".join(t.sources),
            "action": t.action,
            "title": t.title,
            "reasons": "; ".join(t.reasons),
            "action_details": "; ".join(t.action_details),
        })
    frame = pd.DataFrame(rows, columns=CSV_COLUMNS)
    # With gaps pandas stores integers as floats (3 -> 3.0); Int64 keeps them whole.
    for column in ("vt_malicious", "vt_suspicious", "ids_severity"):
        frame[column] = frame[column].astype("Int64")
    return frame


def save_csv(threats: Sequence[Threat], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    # utf-8-sig — so Excel displays national characters correctly
    threats_frame(threats).to_csv(tmp, index=False, encoding="utf-8-sig")
    os.replace(tmp, path)
    return path


def _cell(value: Any) -> str:
    if value is None or value == "" or value == []:
        return "—"
    if isinstance(value, float):
        return f"{value:.1f}"
    if isinstance(value, list):
        return html.escape(", ".join(str(v) for v in value))
    return html.escape(str(value))


def save_html(report: Dict[str, Any], threats: Sequence[Threat], path: Path,
              charts: Sequence[str]) -> Path:
    """Simple HTML report; all log data is escaped (html.escape)."""
    summary = report.get("summary", {})
    sources = report.get("sources", {})
    source_rows = "".join(
        f"<tr><td>{_cell(name)}</td><td>{_cell(info.get('status'))}</td>"
        f"<td>{_cell(info.get('details'))}</td></tr>"
        for name, info in sources.items()
    )
    threat_rows = "".join(
        f"<tr class='lvl-{html.escape(t.risk_level)}'><td>{_cell(t.id)}</td>"
        f"<td><span class='badge'>{_cell(LEVEL.get(t.risk_level, t.risk_level))}</span></td>"
        f"<td class='num'>{t.risk_score:.1f}</td><td>{_cell(TYPE.get(t.type, t.type))}</td>"
        f"<td><code>{_cell(t.indicator)}</code></td><td>{_cell(t.title)}</td>"
        f"<td class='num'>{_cell(t.cvss)}</td><td class='num'>{_cell(t.vt_malicious)}</td>"
        f"<td class='num'>{t.events}</td><td>{_cell(t.action_details)}</td></tr>"
        for t in threats
    ) or "<tr><td colspan='10' class='empty'>No threats detected</td></tr>"
    by_level = summary.get("by_level", {})
    levels_text = ", ".join(f"{LEVEL[k]}: {by_level.get(k, 0)}" for k in ("critical", "high", "medium", "low"))
    images = "".join(f"<img src='{html.escape(name)}' alt='{html.escape(name)}'>" for name in charts)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MANIFEST Threat Monitor — report</title>
<style>
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f9f9f9; color: #191919; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 32px 24px; }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }}
  h2 {{ font-size: 16px; margin: 32px 0 12px; }}
  .muted {{ color: #666; font-size: 13px; }}
  .card {{ background: #fff; border: 1px solid rgba(11,11,11,.1); border-radius: 10px; padding: 16px; overflow-x: auto; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e7e7e7; vertical-align: top; }}
  th {{ color: #666; font-weight: 600; }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; color: #0b0b0b; white-space: nowrap; }}
  td:first-child, code {{ white-space: nowrap; }}
  .badge::before {{ content: "● "; }}
  .lvl-critical .badge {{ background: #dc3c3d; color: #fff; }}
  .lvl-high .badge {{ background: #f18a59; }}
  .lvl-medium .badge {{ background: #fbb315; }}
  .lvl-low .badge {{ background: #0aac23; color: #fff; }}
  .empty {{ color: #666; text-align: center; }}
  img {{ max-width: 100%; border: 1px solid rgba(11,11,11,.1); border-radius: 10px; margin-top: 12px; background: #fff; }}
  code {{ font-size: 12px; }}
</style>
</head>
<body><main>
<h1>MANIFEST Threat Monitor — threat report</h1>
<p class="muted">Generated {_cell(str(report.get('generated_at', '')).replace('T', ' ').replace('Z', ' UTC'))} · events in logs: {_cell(summary.get('events'))} ·
threats: {_cell(summary.get('threats'))} ({html.escape(levels_text)})</p>
<h2>Data sources</h2>
<div class="card"><table><tr><th>Source</th><th>Status</th><th>Details</th></tr>{source_rows}</table></div>
<h2>Threats</h2>
<div class="card"><table>
<tr><th>ID</th><th>Level</th><th>Risk</th><th>Type</th><th>Indicator</th><th>Description</th><th>CVSS</th><th>VT</th><th>Events</th><th>Action</th></tr>
{threat_rows}
</table></div>
<h2>Charts</h2>
{images}
</main></body></html>
"""
    _atomic_write(Path(path), page)
    return Path(path)
