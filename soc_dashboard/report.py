"""Renders alerts as a console table, CSV, or a self-contained HTML
dashboard with embedded matplotlib charts."""

from __future__ import annotations

import base64
import csv
import html
import io
from collections import Counter
from datetime import datetime, timezone

import matplotlib
matplotlib.use("Agg")  # headless backend — no display server needed
import matplotlib.pyplot as plt

from .models import Alert

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
SEVERITY_COLORS = {"high": "#cf222e", "medium": "#9a6700", "low": "#57606a"}


def _sorted(alerts: list[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a.severity, 9), a.first_seen))


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


# ----------------------------------------------------------------- console

def to_console(alerts: list[Alert]) -> str:
    if not alerts:
        return "No suspicious activity detected."

    rows = _sorted(alerts)
    headers = ["Severity", "Category", "Account", "Source IP", "First Seen", "Summary"]
    table = [headers]
    for a in rows:
        table.append([a.severity.upper(), a.category, a.account, a.source_ip or "-",
                      _fmt(a.first_seen), a.summary])

    widths = [max(len(str(row[i])) for row in table) for i in range(len(headers))]
    lines = []
    for i, row in enumerate(table):
        lines.append(" | ".join(str(c).ljust(widths[j]) for j, c in enumerate(row)))
        if i == 0:
            lines.append("-+-".join("-" * w for w in widths))

    counts = Counter(a.severity for a in alerts)
    summary = (f"\n{len(alerts)} alert(s) - {counts.get('high', 0)} high, "
               f"{counts.get('medium', 0)} medium, {counts.get('low', 0)} low")
    return "\n".join(lines) + summary


# --------------------------------------------------------------------- csv

def to_csv(alerts: list[Alert]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "category", "detector", "account", "source_ip",
                     "first_seen", "last_seen", "summary", "evidence"])
    for a in _sorted(alerts):
        writer.writerow([a.severity, a.category, a.detector, a.account, a.source_ip or "",
                         _fmt(a.first_seen), _fmt(a.last_seen), a.summary, a.evidence])
    return buf.getvalue()


# -------------------------------------------------------------------- charts

def _fig_to_data_uri(fig) -> str:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=110)
    plt.close(fig)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def _category_chart(alerts: list[Alert]) -> str | None:
    if not alerts:
        return None
    counts = Counter(a.category for a in alerts)
    categories = sorted(counts, key=lambda c: -counts[c])

    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.barh(categories, [counts[c] for c in categories], color="#0969da")
    ax.set_xlabel("Alert count")
    ax.set_title("Alerts by category")
    ax.invert_yaxis()
    fig.tight_layout()
    return _fig_to_data_uri(fig)


def _timeline_chart(alerts: list[Alert]) -> str | None:
    if not alerts:
        return None
    rows = _sorted(alerts)
    fig, ax = plt.subplots(figsize=(6, 3.2))
    for severity, color in SEVERITY_COLORS.items():
        xs = [a.first_seen for a in rows if a.severity == severity]
        ys = [a.category for a in rows if a.severity == severity]
        if xs:
            ax.scatter(xs, ys, label=severity, color=color, s=60, zorder=3)
    ax.set_title("Alert timeline")
    ax.legend(loc="upper right", fontsize=8)
    ax.grid(axis="x", linestyle=":", alpha=0.5)
    fig.autofmt_xdate()
    fig.tight_layout()
    return _fig_to_data_uri(fig)


def _top_accounts_chart(alerts: list[Alert]) -> str | None:
    if not alerts:
        return None
    counts = Counter(a.account for a in alerts)
    top = counts.most_common(8)
    if not top:
        return None
    accounts, values = zip(*top)

    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.barh(accounts, values, color="#bf3989")
    ax.set_xlabel("Alert count")
    ax.set_title("Most-flagged accounts / sources")
    ax.invert_yaxis()
    fig.tight_layout()
    return _fig_to_data_uri(fig)


# -------------------------------------------------------------------- html

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC Log Analysis Dashboard</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; color: #1b1f23; }}
  h1 {{ margin-bottom: 0.2rem; }}
  h2 {{ margin-top: 2rem; font-size: 1.1rem; color: #57606a; }}
  .meta {{ color: #57606a; margin-bottom: 1.5rem; }}
  .charts {{ display: flex; flex-wrap: wrap; gap: 1rem; }}
  .charts img {{ max-width: 100%; border: 1px solid #d0d7de; border-radius: 6px; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th, td {{ border: 1px solid #d0d7de; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
  th {{ background: #f6f8fa; }}
  tr.high {{ background: #ffeef0; }}
  tr.medium {{ background: #fff8e6; }}
  tr.low {{ background: #f6f8fa; }}
  .badge {{ font-weight: 600; padding: 0.1rem 0.5rem; border-radius: 0.3rem; color: white; }}
  .badge.high {{ background: #cf222e; }}
  .badge.medium {{ background: #9a6700; }}
  .badge.low {{ background: #57606a; }}
  code {{ font-size: 0.85em; }}
</style>
</head>
<body>
  <h1>SOC Log Analysis Dashboard</h1>
  <p class="meta">Source log: <code>{csv_path}</code> &middot; {event_count} events ingested
     &middot; Generated {generated} &middot; {summary}</p>

  <h2>Overview</h2>
  <div class="charts">{charts}</div>

  <h2>Alerts</h2>
  <table>
    <thead>
      <tr><th>Severity</th><th>Category</th><th>Account</th><th>Source IP</th>
          <th>First Seen</th><th>Last Seen</th><th>Summary</th><th>Evidence</th></tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</body>
</html>
"""


def to_html(alerts: list[Alert], csv_path: str = "", event_count: int = 0) -> str:
    rows = _sorted(alerts)
    counts = Counter(a.severity for a in alerts)
    summary = (f"{counts.get('high', 0)} high, {counts.get('medium', 0)} medium, "
               f"{counts.get('low', 0)} low ({len(alerts)} total)") if alerts else "No alerts"

    chart_imgs = [
        ("Alerts by category", _category_chart(alerts)),
        ("Alert timeline", _timeline_chart(alerts)),
        ("Most-flagged accounts / sources", _top_accounts_chart(alerts)),
    ]
    charts_html = "\n".join(
        f'<figure><img src="{uri}" alt="{html.escape(title)}"></figure>'
        for title, uri in chart_imgs if uri
    ) or "<p>No alerts to chart.</p>"

    body_rows = []
    for a in rows:
        evidence = "<br>".join(f"<code>{html.escape(k)}</code>: {html.escape(str(v))}"
                               for k, v in a.evidence.items())
        body_rows.append(
            f'<tr class="{a.severity}">'
            f'<td><span class="badge {a.severity}">{a.severity.upper()}</span></td>'
            f'<td>{html.escape(a.category)}</td>'
            f'<td>{html.escape(a.account)}</td>'
            f'<td>{html.escape(a.source_ip or "-")}</td>'
            f'<td>{_fmt(a.first_seen)}</td>'
            f'<td>{_fmt(a.last_seen)}</td>'
            f'<td>{html.escape(a.summary)}</td>'
            f'<td>{evidence}</td>'
            f'</tr>'
        )
    if not body_rows:
        body_rows.append('<tr><td colspan="8">No suspicious activity detected.</td></tr>')

    return _HTML_TEMPLATE.format(
        csv_path=html.escape(csv_path),
        event_count=event_count,
        generated=datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        summary=summary,
        charts=charts_html,
        rows="\n      ".join(body_rows),
    )
