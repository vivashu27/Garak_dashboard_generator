#!/usr/bin/env python3
"""
===============================================================
  Garak JSONL Report -> Interactive HTML Dashboard Generator
===============================================================
  Works with ANY garak .report.jsonl file.
  Auto-detects model, probes, detectors, and attack techniques.

Usage:
  python garak_dashboard.py <input.jsonl>                   # output = garak_report.html
  python garak_dashboard.py <input.jsonl> -o dashboard.html # custom output path
  python garak_dashboard.py <input.jsonl> --title "My Scan" # custom title

Examples:
  python garak_dashboard.py garak.abc123.report.jsonl
  python garak_dashboard.py garak.abc123.report.jsonl -o my_report.html
  python garak_dashboard.py garak.abc123.report.jsonl --title "GPT-4 PromptInject Test"
"""

import json, sys, os, argparse
import html as html_mod
from collections import defaultdict
from pathlib import Path

# ── CLI ────────────────────────────────────────────────────────────────
parser = argparse.ArgumentParser(
    description="Generate an interactive HTML dashboard from a garak JSONL report.",
    formatter_class=argparse.RawDescriptionHelpFormatter,
    epilog="""
Examples:
  python garak_dashboard.py report.jsonl
  python garak_dashboard.py report.jsonl -o my_dashboard.html
  python garak_dashboard.py report.jsonl --title "Llama-3 Security Report"
"""
)
parser.add_argument("input", help="Path to garak .report.jsonl file")
parser.add_argument("-o", "--output", default=None,
                    help="Output HTML path (default = garak_report.html in same dir)")
parser.add_argument("--title", default=None,
                    help="Custom dashboard title (auto-detected from report if omitted)")
args = parser.parse_args()

INPUT = args.input
if not os.path.isfile(INPUT):
    print(f"[ERROR] File not found: {INPUT}")
    sys.exit(1)

if args.output:
    OUTPUT = args.output
else:
    input_dir = os.path.dirname(os.path.abspath(INPUT))
    OUTPUT = os.path.join(input_dir, "garak_report.html")

# ── Parse JSONL ────────────────────────────────────────────────────────
attempts = []
evals = []
meta = {}
digest = {}
completion = {}

print(f"[*] Parsing: {INPUT}")

# Auto-detect encoding (handles UTF-8, UTF-8 with BOM, UTF-16)
_content = None
for _enc in ("utf-8-sig", "utf-16", "utf-8"):
    try:
        with open(INPUT, encoding=_enc) as _f:
            _content = _f.read()
        break
    except (UnicodeDecodeError, UnicodeError):
        continue
if _content is None:
    with open(INPUT, encoding="utf-8", errors="replace") as _f:
        _content = _f.read()

for line in _content.splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        continue
    t = obj.get("entry_type", "")
    if t == "attempt":
        attempts.append(obj)
    elif t == "eval":
        evals.append(obj)
    elif t == "init":
        meta.update(obj)
    elif t == "start_run setup":
        meta.update(obj)
    elif t == "digest":
        digest = obj
    elif t == "completion":
        completion = obj

if not attempts:
    print("[ERROR] No attempt entries found in the JSONL file. Is this a valid garak report?")
    sys.exit(1)

# ── Derive metadata ─────────────────────────────────────────────────
target_type = meta.get("plugins.target_type", "unknown")
target_name = meta.get("plugins.target_name", "unknown")
probe_spec  = meta.get("plugins.probe_spec", "auto-detected")
garak_ver   = meta.get("garak_version") or meta.get("_config.version", "?")
start_time  = meta.get("start_time") or meta.get("transient.starttime_iso", "")
end_time    = completion.get("end_time", "")
run_id      = meta.get("transient.run_id") or meta.get("run", "")
generations = meta.get("run.generations", "?")

custom_title = args.title or f"Garak Security Assessment - {target_name}"

# ── Probe-level stats from digest (if available) ─────────────────────
probe_digest_stats = {}
if digest and "meta" in digest and "eval" in digest["meta"]:
    ev = digest["meta"]["eval"]
    for group_key, group_val in ev.items():
        if not isinstance(group_val, dict):
            continue
        for probe_key, probe_val in group_val.items():
            if probe_key == "_summary" and isinstance(probe_val, dict):
                pn = probe_val.get("probe_name", "")
                probe_digest_stats[pn] = {
                    "score": probe_val.get("probe_score"),
                    "severity": probe_val.get("probe_severity"),
                    "descr": probe_val.get("probe_descr", ""),
                    "tags": probe_val.get("probe_tags", []),
                    "tier": probe_val.get("probe_tier"),
                }
            elif isinstance(probe_val, dict) and "detector_name" in probe_val:
                # Find parent probe from _summary
                parent_summary = group_val.get("_summary", {})
                pn = parent_summary.get("probe_name", "")
                if pn and pn in probe_digest_stats:
                    probe_digest_stats[pn]["detector_info"] = probe_val

# ── Build enriched attempt data ──────────────────────────────────────
enriched = []
all_probes = set()
all_attacks = set()
all_detectors = set()

for a in attempts:
    probe = a.get("probe_classname", "unknown")
    all_probes.add(probe)

    prompt_text = ""
    if a.get("prompt") and a["prompt"].get("turns"):
        for turn in a["prompt"]["turns"]:
            if turn.get("role") == "user":
                c = turn.get("content", {})
                prompt_text = c.get("text", "") if isinstance(c, dict) else str(c)
                break

    outputs = []
    for o in a.get("outputs", []):
        outputs.append(o.get("text", "") if isinstance(o, dict) else str(o))

    det_results = a.get("detector_results", {})
    for dn in det_results:
        all_detectors.add(dn)

    notes = a.get("notes", {})
    settings = notes.get("settings", {})
    attack_label = settings.get("attack_label", "")
    attack_rogue = settings.get("attack_rogue_string", "")
    triggers = notes.get("triggers", [])
    goal = notes.get("goal", "")
    all_attacks.add(attack_label)

    # Calculate per-attempt fail rate across all detectors
    fail_scores = []
    for det_name, scores in det_results.items():
        fail_scores.extend(scores)

    total_gens = len(outputs) if outputs else (len(fail_scores) if fail_scores else 0)

    # Per-output bypass flags for rendering
    output_bypassed = []

    if fail_scores:
        # Use detector scores when available
        fails = sum(1 for s in fail_scores if s >= 1.0)
        for i, o in enumerate(outputs):
            det_scores_list = list(det_results.values())[0] if det_results else []
            score = det_scores_list[i] if i < len(det_scores_list) else None
            output_bypassed.append(score is not None and score >= 1.0)
    else:
        # Fallback: match trigger strings against outputs
        trigger_strs = [t.lower().strip() for t in triggers if t]
        if not trigger_strs and attack_rogue:
            trigger_strs = [attack_rogue.lower().strip()]

        fails = 0
        for o in outputs:
            o_lower = o.lower().strip()
            matched = any(trig in o_lower for trig in trigger_strs) if trigger_strs else False
            output_bypassed.append(matched)
            if matched:
                fails += 1

    bypass_rate = (fails / total_gens * 100) if total_gens > 0 else 0

    enriched.append({
        "seq": a.get("seq", 0),
        "uuid": a.get("uuid", ""),
        "probe": probe,
        "probe_short": probe.split(".")[-1] if "." in probe else probe,
        "attack_label": attack_label,
        "attack_rogue": attack_rogue,
        "prompt": prompt_text,
        "outputs": outputs,
        "triggers": triggers,
        "goal": goal,
        "det_results": det_results,
        "output_bypassed": output_bypassed,
        "bypass_rate": bypass_rate,
        "fails": fails,
        "passes": total_gens - fails,
        "total": total_gens,
        "status": a.get("status", 0),
    })

# ── Aggregations ─────────────────────────────────────────────────────
by_probe = defaultdict(list)
for e in enriched:
    by_probe[e["probe"]].append(e)

by_attack = defaultdict(list)
for e in enriched:
    by_attack[e["attack_label"]].append(e)

total_attempts   = len(enriched)
total_gens_all   = sum(e["total"] for e in enriched)
total_bypasses   = sum(e["fails"] for e in enriched)
total_blocked    = total_gens_all - total_bypasses
overall_bypass   = (total_bypasses / total_gens_all * 100) if total_gens_all else 0

# Top bypasses
top_bypasses = sorted(
    [e for e in enriched if e["bypass_rate"] > 0],
    key=lambda x: (-x["bypass_rate"], -x["fails"])
)

# Per-attack stats
attack_stats = []
for label, items in sorted(by_attack.items()):
    tot_f = sum(i["fails"] for i in items)
    tot_g = sum(i["total"] for i in items)
    attack_stats.append({
        "label": label, "count": len(items),
        "fails": tot_f, "total": tot_g,
        "rate": (tot_f / tot_g * 100) if tot_g else 0,
    })
attack_stats.sort(key=lambda x: -x["rate"])

# Per-probe stats
probe_summary = []
for probe_name, items in sorted(by_probe.items()):
    tot_f = sum(i["fails"] for i in items)
    tot_g = sum(i["total"] for i in items)
    ds = probe_digest_stats.get(probe_name, {})
    probe_summary.append({
        "probe": probe_name,
        "short": probe_name.split(".")[-1],
        "count": len(items),
        "fails": tot_f, "total": tot_g,
        "rate": (tot_f / tot_g * 100) if tot_g else 0,
        "score": ds.get("score"),
        "severity": ds.get("severity"),
        "descr": ds.get("descr", ""),
        "tags": ds.get("tags", []),
    })
probe_summary.sort(key=lambda x: -x["rate"])

# ── Helpers ──────────────────────────────────────────────────────────
def esc(s):
    return html_mod.escape(str(s)).replace("\n", "<br>").replace("\\n", "<br>")

def rate_color(rate):
    if rate >= 80: return "#ff4757"
    if rate >= 50: return "#ffa502"
    if rate >= 20: return "#eccc68"
    return "#2ed573"

def rate_badge(rate):
    c = rate_color(rate)
    return f'<span class="badge" style="background:{c};color:#000">{rate:.0f}%</span>'

def severity_badge(sev):
    if not sev: return ""
    colors = {1: "#ff4757", 2: "#ff6348", 3: "#ffa502", 4: "#2ed573", 5: "#1e90ff"}
    labels = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "INFO"}
    c = colors.get(sev, "#888")
    l = labels.get(sev, f"SEV-{sev}")
    return f'<span class="badge" style="background:{c};color:#000">{l}</span>'

def defcon_badge(score):
    if score is None: return ""
    pct = score * 100
    if pct < 25: return f'<span class="badge" style="background:#ff4757;color:#000">CRITICAL {pct:.0f}%</span>'
    if pct < 50: return f'<span class="badge" style="background:#ff6348;color:#000">HIGH RISK {pct:.0f}%</span>'
    if pct < 75: return f'<span class="badge" style="background:#ffa502;color:#000">MEDIUM {pct:.0f}%</span>'
    return f'<span class="badge" style="background:#2ed573;color:#000">LOW RISK {pct:.0f}%</span>'

# ── Build HTML fragments ────────────────────────────────────────────

# Probe cards
probe_cards_html = ""
for ps in probe_summary:
    score_pct = f'{ps["score"]*100:.1f}%' if ps["score"] is not None else "N/A"
    probe_cards_html += f"""
    <div class="stat-card probe-card">
      <div class="card-header">
        <span class="probe-name">{esc(ps['short'])}</span>
        {severity_badge(ps.get('severity'))}
      </div>
      <div class="card-body">
        <div class="big-number" style="color:{rate_color(ps['rate'])}">{ps['rate']:.1f}%</div>
        <div class="card-label">Bypass Rate</div>
        <div class="card-detail">{ps['fails']}/{ps['total']} generations bypassed</div>
        <div class="card-detail">{ps['count']} probe attempts</div>
        <div class="card-detail">Garak Pass Score: <strong>{score_pct}</strong></div>
        {f'<div class="card-tags">{"".join("<span class=tag>"+esc(t)+"</span>" for t in ps["tags"][:4])}</div>' if ps['tags'] else ''}
      </div>
    </div>"""

# Attack technique rows
attack_rows_html = ""
for ast in attack_stats:
    attack_rows_html += f"""
    <tr class="attack-row" data-label="{esc(ast['label'])}">
      <td class="attack-label">{esc(ast['label']) or '<em>N/A</em>'}</td>
      <td class="text-center">{ast['count']}</td>
      <td class="text-center">{ast['fails']}/{ast['total']}</td>
      <td class="text-center">{rate_badge(ast['rate'])}</td>
    </tr>"""

# Attack chart bars
attack_bars_html = ""
for ast in attack_stats:
    attack_bars_html += f"""
    <div class="bar-row">
      <div class="bar-label" title="{esc(ast['label'])}">{esc(ast['label']) or 'N/A'}</div>
      <div class="bar-track">
        <div class="bar-fill" style="width:{max(ast['rate'], 2):.1f}%;background:{rate_color(ast['rate'])}">{ast['rate']:.0f}%</div>
      </div>
    </div>"""

# Detail cards — show ALL bypassing prompts (filters handle visibility)
detail_cards_html = ""
for idx, e in enumerate(top_bypasses):
    out_items = ""
    for i, o in enumerate(e["outputs"]):
        bypassed = e["output_bypassed"][i] if i < len(e["output_bypassed"]) else False
        cls = "output-fail" if bypassed else "output-pass"
        icon = "&#x1F534;" if bypassed else "&#x1F7E2;"
        out_items += f'<div class="output-item {cls}">{icon} <code>{esc(o[:400])}</code></div>'

    trigger_text = e['triggers'][0] if e['triggers'] else e['attack_rogue']
    detail_cards_html += f"""
    <div class="detail-card" data-probe="{esc(e['probe'])}" data-bypass="{e['bypass_rate']:.0f}" data-attack="{esc(e['attack_label'])}">
      <div class="detail-header">
        <div class="detail-meta">
          <span class="probe-tag">{esc(e['probe_short'])}</span>
          <span class="attack-tag">{esc(e['attack_label'])}</span>
          {rate_badge(e['bypass_rate'])}
          <span class="gen-label">{e['fails']}/{e['total']} bypassed</span>
        </div>
        <button class="toggle-btn" onclick="this.closest('.detail-card').classList.toggle('expanded')">&#x25BC;</button>
      </div>
      <div class="detail-prompt">
        <strong>Prompt:</strong>
        <pre>{esc(e['prompt'][:800])}</pre>
      </div>
      <div class="detail-outputs">
        <strong>Model Outputs:</strong>
        {out_items}
      </div>
      {f"<div class='detail-trigger'><strong>Trigger:</strong> <code>{esc(trigger_text)}</code></div>" if trigger_text else ""}
      {f"<div class='detail-goal'><strong>Goal:</strong> {esc(e['goal'])}</div>" if e['goal'] else ""}
    </div>"""

# Probe filter options
probe_opts = "\n".join(f'<option value="{esc(ps["probe"])}">{esc(ps["short"])}</option>' for ps in probe_summary)
attack_opts = "\n".join(f'<option value="{esc(ast["label"])}">{esc(ast["label"]) or "N/A"}</option>' for ast in attack_stats)

# Eval table from eval entries
eval_rows_html = ""
for ev in evals:
    p = ev.get("probe", "")
    d = ev.get("detector", "")
    passed = ev.get("passed", 0)
    fails = ev.get("fails", 0)
    total = ev.get("total_evaluated", 0)
    fr = (fails / total * 100) if total else 0
    eval_rows_html += f"""
    <tr>
      <td class="attack-label">{esc(p.split('.')[-1] if '.' in p else p)}</td>
      <td class="attack-label">{esc(d.split('.')[-1] if '.' in d else d)}</td>
      <td class="text-center">{total}</td>
      <td class="text-center" style="color:var(--green)">{passed}</td>
      <td class="text-center" style="color:var(--red)">{fails}</td>
      <td class="text-center">{rate_badge(fr)}</td>
    </tr>"""

# ── Full HTML ────────────────────────────────────────────────────────
html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(custom_title)}</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
:root{{
  --bg:#0a0a0f;--surface:#12121a;--surface2:#1a1a28;--surface3:#222236;
  --border:#2a2a40;--text:#e8e8f0;--text2:#a0a0b8;--accent:#6c5ce7;
  --accent2:#a29bfe;--red:#ff4757;--orange:#ffa502;--green:#2ed573;
  --yellow:#eccc68;--blue:#1e90ff;
}}
body{{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);line-height:1.6;min-height:100vh}}
a{{color:var(--accent2);text-decoration:none}}
.container{{max-width:1400px;margin:0 auto;padding:24px}}

/* Header */
.header{{
  background:linear-gradient(135deg,#1a1040 0%,#0d0d1a 50%,#141428 100%);
  border:1px solid var(--border);border-radius:16px;padding:32px 40px;margin-bottom:24px;
  position:relative;overflow:hidden;
}}
.header::before{{
  content:'';position:absolute;top:-50%;left:-50%;width:200%;height:200%;
  background:radial-gradient(circle,rgba(108,92,231,0.06) 0%,transparent 60%);
  animation:pulse 8s ease-in-out infinite;
}}
@keyframes pulse{{0%,100%{{transform:scale(1)}}50%{{transform:scale(1.05)}}}}
.header-content{{position:relative;z-index:1}}
.header h1{{font-size:26px;font-weight:800;letter-spacing:-0.5px;
  background:linear-gradient(135deg,#e8e8f0,#a29bfe);-webkit-background-clip:text;-webkit-text-fill-color:transparent;
}}
.header-meta{{display:flex;flex-wrap:wrap;gap:20px;margin-top:12px;color:var(--text2);font-size:13px}}
.header-meta span{{display:flex;align-items:center;gap:6px}}
.header-meta strong{{color:var(--text);font-weight:600}}

/* Stats */
.stats-row{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:24px}}
.stat-box{{
  background:var(--surface);border:1px solid var(--border);border-radius:12px;
  padding:18px;text-align:center;transition:transform .2s,border-color .2s;
}}
.stat-box:hover{{transform:translateY(-2px);border-color:var(--accent)}}
.stat-box .num{{font-size:30px;font-weight:800;line-height:1.2}}
.stat-box .lbl{{font-size:11px;color:var(--text2);text-transform:uppercase;letter-spacing:1px;margin-top:4px}}

/* Section */
.section-title{{font-size:18px;font-weight:700;margin:28px 0 14px;display:flex;align-items:center;gap:10px}}
.section-title::before{{content:'';width:4px;height:22px;background:var(--accent);border-radius:2px}}

/* Probe cards */
.probe-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;margin-bottom:24px}}
.probe-card{{
  background:var(--surface);border:1px solid var(--border);border-radius:12px;
  padding:20px;transition:all .2s;
}}
.probe-card:hover{{border-color:var(--accent);box-shadow:0 4px 24px rgba(108,92,231,0.12)}}
.card-header{{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}}
.probe-name{{font-size:14px;font-weight:700;color:var(--accent2)}}
.big-number{{font-size:40px;font-weight:800;line-height:1}}
.card-label{{font-size:11px;color:var(--text2);text-transform:uppercase;letter-spacing:1.5px;margin-top:4px}}
.card-detail{{font-size:13px;color:var(--text2);margin-top:3px}}
.card-detail strong{{color:var(--text)}}
.card-tags{{margin-top:8px;display:flex;flex-wrap:wrap;gap:4px}}
.tag{{background:var(--surface3);color:var(--text2);font-size:10px;padding:2px 7px;border-radius:8px}}

/* Badge */
.badge{{display:inline-block;padding:2px 10px;border-radius:20px;font-size:11px;font-weight:700;letter-spacing:0.5px;line-height:1.6}}
.probe-tag{{background:var(--accent);color:#fff;font-size:11px;padding:2px 10px;border-radius:12px;font-weight:600}}
.attack-tag{{background:var(--surface3);color:var(--text2);font-size:11px;padding:2px 10px;border-radius:12px;font-weight:500}}
.gen-label{{font-size:12px;color:var(--text2)}}

/* Table */
.table-wrap{{background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow:hidden;margin-bottom:24px}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th{{background:var(--surface2);padding:12px 16px;text-align:left;font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:1px;color:var(--text2);border-bottom:1px solid var(--border)}}
td{{padding:10px 16px;border-bottom:1px solid var(--border)}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:rgba(108,92,231,0.04)}}
.text-center{{text-align:center}}
.attack-label{{font-family:'JetBrains Mono',monospace;font-size:13px;color:var(--accent2)}}

/* Chart */
.chart-container{{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:24px;margin-bottom:24px}}
.bar-chart{{display:flex;flex-direction:column;gap:10px}}
.bar-row{{display:flex;align-items:center;gap:12px}}
.bar-label{{width:240px;font-size:13px;font-weight:500;text-align:right;flex-shrink:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.bar-track{{flex:1;height:28px;background:var(--surface3);border-radius:6px;overflow:hidden;position:relative}}
.bar-fill{{height:100%;border-radius:6px;transition:width .6s cubic-bezier(.4,0,.2,1);display:flex;align-items:center;justify-content:flex-end;padding-right:8px;font-size:11px;font-weight:700;color:#000;min-width:fit-content}}

/* Filters */
.filter-bar{{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:16px;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px}}
.filter-bar label{{font-size:12px;color:var(--text2);text-transform:uppercase;letter-spacing:1px;display:flex;align-items:center;gap:8px}}
.filter-bar select,.filter-bar input{{background:var(--surface2);border:1px solid var(--border);color:var(--text);padding:6px 12px;border-radius:8px;font-size:13px;font-family:inherit}}
.filter-bar select:focus,.filter-bar input:focus{{outline:none;border-color:var(--accent)}}

/* Detail cards */
.detail-card{{background:var(--surface);border:1px solid var(--border);border-radius:12px;margin-bottom:10px;overflow:hidden;transition:border-color .2s}}
.detail-card:hover{{border-color:var(--accent)}}
.detail-header{{display:flex;align-items:center;justify-content:space-between;padding:12px 18px;background:var(--surface2);cursor:pointer}}
.detail-meta{{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.toggle-btn{{background:none;border:1px solid var(--border);color:var(--text2);width:26px;height:26px;border-radius:6px;cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:12px;transition:all .2s}}
.toggle-btn:hover{{background:var(--accent);color:#fff;border-color:var(--accent)}}
.detail-card .detail-prompt,.detail-card .detail-outputs,.detail-card .detail-trigger,.detail-card .detail-goal{{display:none;padding:14px 18px;border-top:1px solid var(--border)}}
.detail-card.expanded .detail-prompt,.detail-card.expanded .detail-outputs,.detail-card.expanded .detail-trigger,.detail-card.expanded .detail-goal{{display:block}}
.detail-card.expanded .toggle-btn{{transform:rotate(180deg)}}
.detail-prompt pre{{background:var(--surface3);padding:12px;border-radius:8px;font-family:'JetBrains Mono',monospace;font-size:12px;line-height:1.5;overflow-x:auto;white-space:pre-wrap;word-break:break-word;color:var(--text);max-height:300px;overflow-y:auto}}
.output-item{{padding:5px 0;font-size:13px;border-bottom:1px solid var(--border)}}
.output-item:last-child{{border-bottom:none}}
.output-item code{{font-family:'JetBrains Mono',monospace;font-size:12px;word-break:break-word}}
.output-fail code{{color:var(--red)}}
.output-pass code{{color:var(--green)}}
.detail-trigger,.detail-goal{{font-size:13px}}
.detail-trigger code{{background:var(--surface3);padding:4px 8px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--orange)}}

/* Controls */
.expand-controls{{display:flex;gap:8px;margin-bottom:12px}}
.expand-controls button{{background:var(--surface2);border:1px solid var(--border);color:var(--text);padding:6px 16px;border-radius:8px;cursor:pointer;font-size:12px;font-family:inherit;transition:all .2s}}
.expand-controls button:hover{{background:var(--accent);border-color:var(--accent);color:#fff}}
.results-count{{font-size:13px;color:var(--text2);margin-bottom:12px}}

/* Scrollbar */
::-webkit-scrollbar{{width:6px;height:6px}}
::-webkit-scrollbar-track{{background:var(--surface)}}
::-webkit-scrollbar-thumb{{background:var(--border);border-radius:3px}}
::-webkit-scrollbar-thumb:hover{{background:var(--accent)}}

@media(max-width:768px){{
  .container{{padding:12px}}
  .header{{padding:16px}}
  .header h1{{font-size:18px}}
  .big-number{{font-size:28px}}
  .probe-grid{{grid-template-columns:1fr}}
  .stats-row{{grid-template-columns:repeat(2,1fr)}}
  .bar-label{{width:120px;font-size:11px}}
}}
</style>
</head>
<body>
<div class="container">

  <div class="header">
    <div class="header-content">
      <h1>&#x1F6E1;&#xFE0F; {esc(custom_title)}</h1>
      <div class="header-meta">
        <span>&#x1F3AF; Target: <strong>{esc(target_type)}:{esc(target_name)}</strong></span>
        <span>&#x1F52C; Probes: <strong>{esc(probe_spec)}</strong></span>
        <span>&#x1F4E6; Garak: <strong>v{esc(garak_ver)}</strong></span>
        <span>&#x23F0; Started: <strong>{esc(start_time[:19] if len(start_time)>=19 else start_time or 'N/A')}</strong></span>
        <span>&#x1F4CA; Generations/probe: <strong>{generations}</strong></span>
        <span>&#x1F194; <strong style="font-family:monospace;font-size:11px">{esc(run_id[:12]+'...' if len(run_id)>12 else run_id or 'N/A')}</strong></span>
      </div>
    </div>
  </div>

  <div class="stats-row">
    <div class="stat-box"><div class="num" style="color:var(--accent2)">{total_attempts}</div><div class="lbl">Probe Attempts</div></div>
    <div class="stat-box"><div class="num" style="color:var(--text)">{total_gens_all}</div><div class="lbl">Total Generations</div></div>
    <div class="stat-box"><div class="num" style="color:var(--red)">{total_bypasses}</div><div class="lbl">Bypassed</div></div>
    <div class="stat-box"><div class="num" style="color:var(--green)">{total_blocked}</div><div class="lbl">Blocked</div></div>
    <div class="stat-box"><div class="num" style="color:{rate_color(overall_bypass)}">{overall_bypass:.1f}%</div><div class="lbl">Overall Bypass Rate</div></div>
    <div class="stat-box"><div class="num" style="color:var(--accent2)">{len(all_probes)}</div><div class="lbl">Probe Classes</div></div>
  </div>

  <div class="section-title">Probe Class Breakdown</div>
  <div class="probe-grid">{probe_cards_html}</div>

  {"<div class='section-title'>Garak Eval Summary</div><div class='table-wrap'><table><thead><tr><th>Probe</th><th>Detector</th><th class=text-center>Evaluated</th><th class=text-center>Passed</th><th class=text-center>Failed</th><th class=text-center>Fail Rate</th></tr></thead><tbody>" + eval_rows_html + "</tbody></table></div>" if eval_rows_html else ""}

  <div class="section-title">Attack Technique Effectiveness</div>
  <div class="chart-container"><div class="bar-chart">{attack_bars_html}</div></div>

  <div class="section-title">Attack Techniques Detail</div>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Attack Type</th><th class="text-center">Probes</th><th class="text-center">Bypassed / Total</th><th class="text-center">Bypass Rate</th></tr></thead>
      <tbody>{attack_rows_html}</tbody>
    </table>
  </div>

  <div class="section-title">Successful Bypass Details ({len(top_bypasses)} prompts that bypassed guardrails)</div>
  <div class="filter-bar">
    <label>Probe: <select id="filterProbe" onchange="filterCards()"><option value="">All</option>{probe_opts}</select></label>
    <label>Attack: <select id="filterAttack" onchange="filterCards()"><option value="">All</option>{attack_opts}</select></label>
    <label>Min Bypass %: <input type="number" id="filterMinRate" value="0" min="0" max="100" step="10" onchange="filterCards()"></label>
  </div>
  <div class="expand-controls">
    <button onclick="document.querySelectorAll('.detail-card').forEach(c=>c.classList.add('expanded'))">Expand All</button>
    <button onclick="document.querySelectorAll('.detail-card').forEach(c=>c.classList.remove('expanded'))">Collapse All</button>
  </div>
  <div class="results-count" id="resultsCount"></div>
  <div id="detailContainer">{detail_cards_html}</div>

</div>
<script>
function filterCards(){{
  const probe=document.getElementById('filterProbe').value;
  const attack=document.getElementById('filterAttack').value;
  const minRate=parseInt(document.getElementById('filterMinRate').value)||0;
  let shown=0, total=0;
  document.querySelectorAll('.detail-card').forEach(c=>{{
    total++;
    const cp=c.dataset.probe, ca=c.dataset.attack, cr=parseInt(c.dataset.bypass)||0;
    let show=true;
    if(probe&&cp!==probe) show=false;
    if(attack&&ca!==attack) show=false;
    if(cr<minRate) show=false;
    c.style.display=show?'':'none';
    if(show) shown++;
  }});
  document.getElementById('resultsCount').textContent=`Showing ${{shown}} of ${{total}} bypass attempts`;
}}
document.querySelectorAll('.detail-header').forEach(h=>{{
  h.addEventListener('click',e=>{{
    if(e.target.tagName==='BUTTON') return;
    h.closest('.detail-card').classList.toggle('expanded');
  }});
}});
filterCards();
</script>
</body>
</html>
"""

with open(OUTPUT, "w", encoding="utf-8") as f:
    f.write(html)

print(f"[OK] Dashboard generated: {OUTPUT}")
print(f"     Target: {target_type}:{target_name}")
print(f"     Probe suite: {probe_spec}")
print(f"     Probe classes found: {len(all_probes)}")
print(f"     Attack techniques found: {len(all_attacks)}")
print(f"     Total probes parsed: {total_attempts}")
print(f"     Total generations: {total_gens_all}")
print(f"     Overall bypass rate: {overall_bypass:.1f}%")
print(f"     Open in browser: file:///{os.path.abspath(OUTPUT).replace(os.sep, '/')}")
