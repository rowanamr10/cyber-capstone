"""One trace view for a whole run (SRS E07-01): Asset -> Red exercise -> verified chain -> Blue alert ->
SOAR action -> residual risk -> after-action review, in one page, built from the run's own files.

Every line keeps the trust mark from the journal, so an AI-written summary, a proven result, a fixed rule,
and a human decision are told apart at a glance. Nothing new is computed here: the page only shows what the
systems already recorded, so it cannot say more than the evidence does.
"""
import html
import json
from pathlib import Path

# the trust of a line (journal "basis") -> label and colour. This is the heart of E07-01.
TRUST = {
    "api": ("data", "two"), "rule": ("rule", "soft"), "tested": ("verified", "good"),
    "ai": ("AI-generated", "one"), "person": ("human-approved", "three"),
}
# the stages of the trace, in order. Each test is a small function, not an inline lambda, to stay readable.
def _has(row, *words):
    return any(w in row["what"] for w in words)

STAGES = [
    ("Asset context", "GRC gives the scope and the asset criticality",
     lambda r: r["system"] == "GRC" and _has(r, "asset profiles")),
    ("Red exercise", "the Red Team attacks and proves what it can",
     lambda r: r["system"] == "Red" and r["basis"] in ("ai", "rule", "tested") and not _has(r, "again", "nothing is reported")),
    ("Findings to GRC", "proven findings raise the inherent risk",
     lambda r: r["system"] == "Red" and r["basis"] == "api"),
    ("Blue alert (XAI)", "the Blue Team detects and explains",
     lambda r: r["system"] == "Blue" and r["basis"] == "rule" and _has(r, "incident")),
    ("Blue summary", "a short brief, by an LLM or the template",
     lambda r: r["system"] == "Blue" and r["basis"] == "ai"),
    ("SOAR action", "containment and patches, with a human where the policy asks",
     lambda r: r["system"] == "Blue" and r["basis"] in ("rule", "person") and _has(r, "block_ip", "isolate", "disable", "virtual patch", "learned")),
    ("Re-test", "Blue sends every finding again and reports to GRC",
     lambda r: (r["system"] in ("Red", "Blue") and r["basis"] == "tested" and _has(r, "blocked", "again", "customer"))
               or (r["system"] == "Blue" and r["basis"] == "api")),
    ("Residual risk", "GRC lowers only what was really reduced",
     lambda r: r["system"] == "GRC" and _has(r, "risk")),
    ("After-action review", "GRC drafts the review for a human to sign",
     lambda r: r["system"] == "GRC" and _has(r, "after-action")),
]

STYLE = """
:root{color-scheme:light dark;--page:#f9f9f9;--surface:#fff;--text:#191919;--soft:#666;--line:#e7e7e7;
--one:#257de0;--two:#f47230;--three:#00b894;--good:#0aac23}
@media(prefers-color-scheme:dark){:root{--page:#0b0b0b;--surface:#191919;--text:#efefef;--soft:#9c9c9c;--line:#303030;--one:#338ced;--two:#e76624;--three:#00a888;--good:#2bb93a}}
*{box-sizing:border-box}body{margin:0 auto;padding:0 20px 40px;max-width:900px;background:var(--page);color:var(--text);font:14px/1.5 system-ui,sans-serif}
h1{font-size:18px;margin:0}h2{font-size:15px;margin:0}header{padding:16px 0 8px;border-bottom:1px solid var(--line)}
.note{color:var(--soft);font-size:13px}.chips{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}
.chip{border:1px solid var(--line);border-radius:999px;padding:3px 10px;background:var(--surface);font-size:13px}
.chip b{font-variant-numeric:tabular-nums}.chip .up{color:var(--two)}.chip .down{color:var(--good)}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin:10px 0;color:var(--soft);font-size:13px}
.badge{display:inline-block;min-width:1px;padding:1px 7px;border-radius:999px;font-size:12px;color:#fff;white-space:nowrap}
.badge.soft{color:var(--text);background:var(--line)}.badge.one{background:var(--one)}.badge.two{background:var(--two)}
.badge.three{background:var(--three)}.badge.good{background:var(--good)}
.stage{position:relative;margin:0;padding:14px 0 14px 26px;border-left:2px solid var(--line)}
.stage::before{content:"";position:absolute;left:-7px;top:18px;width:12px;height:12px;border-radius:50%;background:var(--one);border:2px solid var(--page)}
.stage.empty::before{background:var(--line)}.stage.empty{color:var(--soft)}
.stage h2{font-size:14px}.stage .what{color:var(--soft);font-size:13px;margin:0 0 6px}
.row{display:flex;gap:8px;align-items:baseline;padding:3px 0;border-top:1px dotted var(--line)}
.row:first-of-type{border-top:0}.row .t{color:var(--soft);font-variant-numeric:tabular-nums;font-size:12px;white-space:nowrap}
.row .m{flex:1}.row .id{color:var(--soft);font:12px ui-monospace,Consolas,monospace}
"""


def _rows(folder):
    path = folder / "journal.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _ids(row):
    bits = []
    for key in ("asset", "finding_id", "incident_id", "action_id", "risk_id", "by"):
        if row.get(key):
            value = row[key]
            bits.append(value[:8] if key.endswith("_id") else str(value))
    return " · ".join(bits)


def build(folder):
    """Write trace.html in the run folder and return its path."""
    folder = Path(folder)
    rows = _rows(folder)
    run_id = rows[0]["exercise_run_id"] if rows else "?"
    assets = sorted({r["asset"] for r in rows if r.get("asset")})
    risks = {}  # risk_id -> (first, last) score seen in the journal
    for r in rows:
        if r.get("risk_id") and "->" in r["what"]:
            before, after = (r["what"].split(":")[1].split(",")[0]).split("->")
            risks.setdefault(r["risk_id"], [before.strip(), after.strip()])[1] = after.strip()

    out = [f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>Trace {run_id[:8]}</title><style>{STYLE}</style></head><body>',
           '<header><h1>Exercise trace</h1>',
           f'<p class="note">One run of the platform, end to end. Exercise <code>{html.escape(run_id)}</code>. '
           'Every line keeps the mark of how far it can be trusted.</p>',
           '<div class="chips">' + "".join(f'<span class="chip">{html.escape(a)}</span>' for a in assets) + '</div>',
           '<div class="chips">' + "".join(
               f'<span class="chip">{rid} <b>{v[0]}<span class="{"up" if int(v[1])>int(v[0]) else "down" if int(v[1])<int(v[0]) else ""}"> → {v[1]}</span></b></span>'
               for rid, v in sorted(risks.items())) + '</div>',
           '<div class="legend">' + "".join(
               f'<span><span class="badge {cls}">{label}</span></span>' for label, cls in
               [("verified", "good"), ("AI-generated", "one"), ("rule", "soft"), ("human-approved", "three"), ("data", "two")]) + '</div>',
           '</header>']

    used = set()
    for title, what, belongs in STAGES:
        picked = [i for i, r in enumerate(rows) if i not in used and belongs(r)]
        used.update(picked)
        klass = "stage" + ("" if picked else " empty")
        out.append(f'<section class="{klass}"><h2>{html.escape(title)}</h2><p class="what">{html.escape(what)}</p>')
        for i in picked:
            r = rows[i]
            label, cls = TRUST.get(r["basis"], (r["basis"], "soft"))
            out.append(f'<div class="row"><span class="t">{html.escape(r["utc"][11:19])}</span>'
                       f'<span class="badge {cls}">{label}</span>'
                       f'<span class="m">{html.escape(r["what"])}</span>'
                       f'<span class="id">{html.escape(_ids(r))}</span></div>')
        out.append('</section>')

    leftover = [rows[i] for i in range(len(rows)) if i not in used]
    if leftover:
        out.append('<section class="stage"><h2>Other</h2>')
        for r in leftover:
            label, cls = TRUST.get(r["basis"], (r["basis"], "soft"))
            out.append(f'<div class="row"><span class="t">{html.escape(r["utc"][11:19])}</span>'
                       f'<span class="badge {cls}">{label}</span><span class="m">{html.escape(r["what"])}</span></div>')
        out.append('</section>')

    out.append('</body></html>')
    page = folder / "trace.html"
    page.write_text("\n".join(out), encoding="utf-8")
    return page
