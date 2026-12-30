"""Standalone dark-theme interactive HTML dashboard report generator."""

from __future__ import annotations

import html
import json
from pathlib import Path

from satvuln.models import ScanResult


def render_html_report(result: ScanResult) -> str:
    payload = result.to_dict()
    safe_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    score = result.risk_score
    rating = html.escape(result.risk_rating)
    sc = result.severity_counts
    target = html.escape(result.metadata.target_path)
    scan_time = html.escape(result.metadata.scan_time_utc)

    # SVG ring math (r = 52 -> circumference ≈ 326.7)
    circumference = 326.73
    offset = circumference * (1.0 - max(0, min(100, score)) / 100.0)
    ring_color = (
        "#ff4d6a" if score >= 80 else "#ff8c42" if score >= 60 else "#f7c948" if score >= 35 else "#38bdf8" if score >= 12 else "#34d399"
    )

    mission = ""
    if result.metadata.mission_checks:
        records = "".join(
            f"<li>File {row['file']} · {html.escape(row['segment'])} / {html.escape(row['control'])}"
            f" · {html.escape(row['status'])} · {html.escape(row.get('detail', 'Embedded'))}</li>" for row in result.metadata.mission_checks)
        mission = f'<details class="card"><summary>Mission records · supplied evidence only</summary><ul>{records}</ul></details>'
    if rating == "UNASSESSED":
        ring_color = "#9aa9b6"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SatVulnScan Report — {target}</title>
<style>
  :root {{
    --bg: #070b14;
    --panel: #0f1626;
    --panel-2: #141d31;
    --border: #22304d;
    --text: #e6eefc;
    --muted: #8ea0c2;
    --crit: #ff4d6a;
    --high: #ff8c42;
    --med: #f7c948;
    --low: #38bdf8;
    --info: #94a3b8;
    --ok: #34d399;
    --accent: #60a5fa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top right, #111c36 0%, var(--bg) 55%);
    color: var(--text); line-height: 1.5;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; padding: 28px 20px 60px; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px;
  }}
  .brand {{ font-size: 24px; font-weight: 800; letter-spacing: 0.4px; }}
  .brand span {{ color: var(--accent); }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .grid {{ display: grid; grid-template-columns: 280px 1fr; gap: 18px; margin-bottom: 22px; }}
  @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.25);
  }}
  .gauge-box {{ display: flex; flex-direction: column; align-items: center; justify-content: center; }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 16px; }}
  @media (max-width: 640px) {{ .kpis {{ grid-template-columns: repeat(2, 1fr); }} }}
  .kpi {{
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; text-align: center;
  }}
  .kpi .num {{ font-size: 26px; font-weight: 800; }}
  .kpi .lbl {{ font-size: 11px; letter-spacing: 0.8px; color: var(--muted); text-transform: uppercase; }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin: 7px 0; font-size: 13px; }}
  .bar-label {{ width: 210px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .bar-track {{ flex: 1; height: 9px; background: #1a243b; border-radius: 99px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #818cf8); border-radius: 99px; }}
  .controls {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
    margin: 20px 0 14px;
  }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .btn {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    padding: 7px 13px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600;
  }}
  .btn.active {{ border-color: var(--accent); background: #1b2b4b; color: #fff; }}
  input[type="search"] {{
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; min-width: 240px; font-size: 13px;
  }}
  .finding {{
    background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--info);
    border-radius: 10px; margin-bottom: 12px; overflow: hidden;
  }}
  .finding.CRITICAL {{ border-left-color: var(--crit); }}
  .finding.HIGH {{ border-left-color: var(--high); }}
  .finding.MEDIUM {{ border-left-color: var(--med); }}
  .finding.LOW {{ border-left-color: var(--low); }}
  .finding-head {{
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 13px 16px; cursor: pointer;
  }}
  .finding-head:hover {{ background: rgba(255,255,255,0.02); }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px;
    font-weight: 800; letter-spacing: 0.4px; margin-right: 8px;
  }}
  .badge.CRITICAL {{ background: rgba(255,77,106,0.18); color: var(--crit); }}
  .badge.HIGH {{ background: rgba(255,140,66,0.18); color: var(--high); }}
  .badge.MEDIUM {{ background: rgba(247,201,72,0.18); color: var(--med); }}
  .badge.LOW {{ background: rgba(56,189,248,0.18); color: var(--low); }}
  .badge.INFO {{ background: rgba(148,163,184,0.18); color: var(--info); }}
  .finding-body {{ display: none; padding: 0 16px 16px; border-top: 1px solid var(--border); font-size: 13.5px; }}
  .finding.open .finding-body {{ display: block; }}
  .meta-line {{ color: var(--muted); font-size: 12px; margin: 10px 0; }}
  .code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
    background: #0a101d; border: 1px solid var(--border); border-radius: 7px; padding: 8px 10px;
    overflow-x: auto; color: #c7d9f8;
  }}
  .fix {{
    margin-top: 10px; background: rgba(52,211,153,0.08); border: 1px solid rgba(52,211,153,0.28);
    border-radius: 8px; padding: 9px 12px; color: #c8f9e4;
  }}
  .empty {{ text-align: center; padding: 36px; color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="brand">Sat<span>Vuln</span>Scan</div>
      <div class="sub">Defensive Satellite, Protocol, Firmware, RF &amp; Ground-Segment Audit</div>
    </div>
    <div class="sub" style="text-align:right">
      <div>{"Synthetic exercise" if result.metadata.synthetic else "Local assessment"} &bull; Minimum severity {html.escape(result.metadata.min_severity)}</div>
      <div>Hidden findings included in risk · {result.metadata.findings_hidden}</div>
      {'<div role="alert">PARTIAL coverage · risk reflects available evidence only</div>' if result.metadata.files_partial or result.metadata.files_unassessed else ""}
      <div>Skipped {result.metadata.files_skipped} &bull; Partial {result.metadata.files_partial}</div>
      <div><strong>Target:</strong> {target}</div>
      {f'<div role="alert">Incomplete coverage · {result.metadata.captures_unassessed} captures unassessed</div>' if result.metadata.captures_unassessed else ""}
      <div><strong>UTC:</strong> {scan_time} &bull; <strong>Files:</strong> {result.metadata.files_inspected} &bull; <strong>Time:</strong> {result.metadata.duration_ms:.1f} ms</div>
    </div>
  </header>

  <div class="grid">
    <div class="card gauge-box">
      <svg width="136" height="136" viewBox="0 0 136 136">
        <circle cx="68" cy="68" r="52" stroke="#1d2842" stroke-width="12" fill="none" />
        <circle cx="68" cy="68" r="52" stroke="{ring_color}" stroke-width="12" fill="none"
          stroke-dasharray="{circumference:.2f}" stroke-dashoffset="{offset:.2f}"
          stroke-linecap="round" transform="rotate(-90 68 68)" />
        <text x="68" y="66" text-anchor="middle" fill="#fff" font-size="28" font-weight="800">{"—" if rating == "UNASSESSED" else score}</text>
        <text x="68" y="86" text-anchor="middle" fill="{ring_color}" font-size="11" font-weight="700">{rating}</text>
      </svg>
      <div class="sub" style="margin-top:6px">Composite Risk Score (0–100)</div>
    </div>

    <div class="card">
      <div class="kpis">
        <div class="kpi"><div class="num" style="color:var(--crit)">{sc.get('CRITICAL', 0)}</div><div class="lbl">Critical</div></div>
        <div class="kpi"><div class="num" style="color:var(--high)">{sc.get('HIGH', 0)}</div><div class="lbl">High</div></div>
        <div class="kpi"><div class="num" style="color:var(--med)">{sc.get('MEDIUM', 0)}</div><div class="lbl">Medium</div></div>
        <div class="kpi"><div class="num" style="color:var(--low)">{sc.get('LOW', 0)}</div><div class="lbl">Low</div></div>
        <div class="kpi"><div class="num" style="color:var(--info)">{sc.get('INFO', 0)}</div><div class="lbl">Info</div></div>
      </div>
      <div id="category-bars"></div>
    </div>
  </div>

  {mission}
  <div class="controls">
    <div class="filters" id="sev-filters">
      <button class="btn active" data-sev="ALL">ALL ({len(result.findings)})</button>
      <button class="btn" data-sev="CRITICAL">CRITICAL</button>
      <button class="btn" data-sev="HIGH">HIGH</button>
      <button class="btn" data-sev="MEDIUM">MEDIUM</button>
      <button class="btn" data-sev="LOW">LOW</button>
      <button class="btn" data-sev="INFO">INFO</button>
    </div>
    <input id="search" type="search" placeholder="Search findings, CVE, file, standard..." />
  </div>

  <div id="findings-list"></div>
</div>

<script>
const REPORT = {safe_json};
let activeSev = "ALL";
let searchQuery = "";

function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
}}

function renderBars() {{
  const el = document.getElementById("category-bars");
  const cats = Object.entries(REPORT.summary.category_counts || {{}}).slice(0, 5);
  if (!cats.length) {{ el.innerHTML = '<div class="sub">No categorized findings.</div>'; return; }}
  const max = Math.max(...cats.map(([,v]) => v), 1);
  el.innerHTML = cats.map(([k, v]) => `
    <div class="bar-row">
      <div class="bar-label" title="${{esc(k)}}">${{esc(k)}}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${{Math.round(v/max*100)}}%"></div></div>
      <div style="width:24px;text-align:right;font-weight:700">${{v}}</div>
    </div>
  `).join("");
}}

function renderFindings() {{
  const container = document.getElementById("findings-list");
  const items = (REPORT.findings || []).filter(f => {{
    if (activeSev !== "ALL" && f.severity !== activeSev) return false;
    if (searchQuery) {{
      const hay = `${{f.id}} ${{f.title}} ${{f.category}} ${{f.module}} ${{f.target}} ${{f.evidence}} ${{f.standard_ref}}`.toLowerCase();
      if (!hay.includes(searchQuery)) return false;
    }}
    return true;
  }});

  if (!items.length) {{
    container.innerHTML = '<div class="card empty">No findings match the current filter.</div>';
    return;
  }}

  container.innerHTML = items.map((f, i) => `
    <div class="finding ${{esc(f.severity)}} ${{i < 3 ? 'open' : ''}}">
      <div class="finding-head" onclick="this.parentElement.classList.toggle('open')">
        <div>
          <span class="badge ${{esc(f.severity)}}">${{esc(f.severity)}}</span>
          <strong>${{esc(f.id)}}</strong> &mdash; ${{esc(f.title)}}
        </div>
        <div class="sub">${{esc(f.module)}} &bull; ${{esc(f.confidence)}}</div>
      </div>
      <div class="finding-body">
        <div class="meta-line">
          <strong>Target:</strong> ${{esc(f.target)}} ${{f.location ? '(' + esc(f.location) + ')' : ''}} &nbsp;|&nbsp;
          <strong>Priority estimate:</strong> ${{esc(f.cvss_score)}} &nbsp;|&nbsp;
          <strong>SPARTA:</strong> ${{esc(f.sparta_id || 'N/A')}} &nbsp;|&nbsp;
          <strong>Tool:</strong> ${{esc(f.source_tool || 'satvuln-native')}} &nbsp;|&nbsp;
          <strong>Ref:</strong> ${{esc(f.standard_ref || 'N/A')}}
        </div>
        <p>${{esc(f.description)}}</p>
        <div class="code">Evidence: ${{esc(f.evidence)}}</div>
        <div class="fix"><strong>Remediation:</strong> ${{esc(f.remediation)}}</div>
      </div>
    </div>
  `).join("");
}}

document.querySelectorAll("#sev-filters .btn").forEach(btn => {{
  btn.addEventListener("click", () => {{
    document.querySelectorAll("#sev-filters .btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeSev = btn.dataset.sev;
    renderFindings();
  }});
}});

document.getElementById("search").addEventListener("input", e => {{
  searchQuery = e.target.value.trim().toLowerCase();
  renderFindings();
}});

renderBars();
renderFindings();
</script>
</body>
</html>
"""


def write_html_report(result: ScanResult, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(result), encoding="utf-8")
    return output_path
