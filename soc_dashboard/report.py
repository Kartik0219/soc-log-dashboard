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

from . import attack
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
    headers = ["Severity", "Category", "ATT&CK", "Account", "Source IP", "First Seen", "Summary"]
    table = [headers]
    for a in rows:
        table.append([a.severity.upper(), a.category, ", ".join(a.techniques) or "-",
                      a.account, a.source_ip or "-", _fmt(a.first_seen), a.summary])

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
    writer.writerow(["severity", "category", "detector", "attack", "account", "source_ip",
                     "first_seen", "last_seen", "summary", "evidence"])
    for a in _sorted(alerts):
        writer.writerow([a.severity, a.category, a.detector, ";".join(a.techniques),
                         a.account, a.source_ip or "",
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
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Log Analysis Dashboard</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, "Helvetica Neue", Arial, sans-serif;
    background: #f5f5f7;
    margin: 0;
    padding: 2.5rem 1.5rem 5rem;
    color: #1d1d1f;
    -webkit-font-smoothing: antialiased;
  }}
  .container {{ max-width: 1040px; margin: 0 auto; }}
  h1 {{
    font-size: 2.2rem;
    font-weight: 700;
    letter-spacing: -0.025em;
    margin: 0 0 0.4rem;
  }}
  h2 {{
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: #6e6e73;
    margin: 2.5rem 0 0.8rem;
  }}
  .meta {{
    font-size: 0.88rem;
    color: #6e6e73;
    margin: 0 0 0.5rem;
  }}
  .card {{
    background: #fff;
    border-radius: 18px;
    box-shadow: 0 2px 14px rgba(0,0,0,.06);
    overflow: hidden;
    margin-bottom: 1rem;
  }}
  .charts {{ display: flex; flex-wrap: wrap; gap: 1rem; padding: 1.5rem; }}
  .charts img {{ max-width: 100%; border-radius: 10px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 0.88rem; }}
  th {{
    font-size: 0.7rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #6e6e73;
    padding: 0.85rem 1.25rem;
    text-align: left;
    background: #fafafa;
    border-bottom: 1px solid #f0f0f0;
    white-space: nowrap;
  }}
  td {{
    padding: 0.85rem 1.25rem;
    border-bottom: 1px solid #f5f5f7;
    vertical-align: top;
  }}
  tr:last-child td {{ border-bottom: none; }}
  tr.high   {{ background: rgba(255,103,0,.045); }}
  tr.medium {{ background: rgba(255,149,0,.045); }}
  tr.low    {{ background: transparent; }}
  .badge {{
    display: inline-block;
    font-size: 0.7rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    padding: 0.22rem 0.65rem;
    border-radius: 20px;
    color: #fff;
    white-space: nowrap;
  }}
  .badge.high   {{ background: #ff6700; }}
  .badge.medium {{ background: #ff9500; }}
  .badge.low    {{ background: #34c759; }}
  .att {{
    display: inline-block;
    font-size: 0.7rem;
    font-weight: 600;
    text-decoration: none;
    margin: 0 0.15rem 0.15rem 0;
    padding: 0.1rem 0.45rem;
    border-radius: 5px;
    background: #eaf2ff;
    color: #0969da;
    border: 1px solid #d0e2ff;
    white-space: nowrap;
  }}
  .att:hover {{ border-color: #0969da; }}
  code {{
    font-family: "SF Mono", Menlo, Monaco, Consolas, monospace;
    font-size: 0.82em;
    background: #f5f5f7;
    padding: 0.1em 0.4em;
    border-radius: 5px;
  }}
</style>
</head>
<body>
<div class="container">
  <h1>SOC Log Analysis Dashboard</h1>
  <p class="meta">Source log: <code>{csv_path}</code> &middot; {event_count} events ingested
     &middot; Generated {generated} &middot; {summary}</p>

  <h2>Overview</h2>
  <div class="card"><div class="charts">{charts}</div></div>

  <h2>Alerts</h2>
  <div class="card">
    <table>
      <thead>
        <tr><th>Severity</th><th>Category</th><th>ATT&amp;CK</th><th>Account</th><th>Source IP</th>
            <th>First Seen</th><th>Last Seen</th><th>Summary</th><th>Evidence</th></tr>
      </thead>
      <tbody>
        {rows}
      </tbody>
    </table>
  </div>
</div>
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
        att_html = " ".join(
            f'<a class="att" href="{html.escape(attack.url(t))}" target="_blank" '
            f'rel="noopener" title="{html.escape(attack.name(t))}">{html.escape(t)}</a>'
            for t in a.techniques
        ) or "-"
        body_rows.append(
            f'<tr class="{a.severity}">'
            f'<td><span class="badge {a.severity}">{a.severity.upper()}</span></td>'
            f'<td>{html.escape(a.category)}</td>'
            f'<td>{att_html}</td>'
            f'<td>{html.escape(a.account)}</td>'
            f'<td>{html.escape(a.source_ip or "-")}</td>'
            f'<td>{_fmt(a.first_seen)}</td>'
            f'<td>{_fmt(a.last_seen)}</td>'
            f'<td>{html.escape(a.summary)}</td>'
            f'<td>{evidence}</td>'
            f'</tr>'
        )
    if not body_rows:
        body_rows.append('<tr><td colspan="9">No suspicious activity detected.</td></tr>')

    return _HTML_TEMPLATE.format(
        csv_path=html.escape(csv_path),
        event_count=event_count,
        generated=datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        summary=summary,
        charts=charts_html,
        rows="\n      ".join(body_rows),
    )
