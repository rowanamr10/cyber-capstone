"use strict";
// Shows /api/state. Text only ever goes in with textContent: the records hold attack payloads.
const $ = (id) => document.getElementById(id);
const NAMES = { loop: "Closed loop", round: "Evasion round", ops: "Roles, AI cost and gates", lab_up: "Start the lab",
  lab_red: "Red attacks Juice Shop", lab_blue: "Blue stops the Linux attack", lab_down: "Stop the lab" };
let shownRun = null;
let shownCards = "";

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function numbers(pairs) {
  const box = el("div", undefined, "numbers");
  for (const [value, label] of pairs) {
    const item = el("div");
    item.append(el("b", value), el("span", label));
    box.append(item);
  }
  return box;
}

function table(headers, rows) {
  const box = el("div", undefined, "scroll"), t = el("table"), head = el("tr");
  headers.forEach((h) => head.append(el("th", h)));
  t.append(head);
  for (const row of rows) {
    const line = el("tr");
    row.forEach((c) => line.append(c instanceof Node ? c : el("td", c)));
    t.append(line);
  }
  box.append(t);
  return box;
}

function mark(text, kind) {
  const cell = el("td");
  cell.append(el("span", text, "state " + kind));
  return cell;
}

function link(text, href) {
  const p = el("p"), a = el("a", text);
  a.href = href;
  a.target = "_blank";
  a.rel = "noopener";
  p.append(a);
  return p;
}

function cards(s) {
  const now = JSON.stringify([s.run, s.red, s.blue, s.grc, s.ops]);
  if (now === shownCards) return;
  shownCards = now;
  const blocked = new Map(s.blue.retest.map((r) => [r.finding_id, r.result === "blocked"]));

  $("red").replaceChildren(
    numbers([[s.red.findings.length, "proven attacks"], [new Set(s.red.findings.map((f) => f.target_asset)).size, "assets hit"]]),
    table(["Weakness", "Asset", "Now"], s.red.findings.map((f) => [f.cwe_id, f.target_asset,
      blocked.get(f.finding_id) ? mark("blocked", "good") : mark("open", "critical")])),
    el("p", s.red.alone ? `Alone (last run.py, ${s.red.alone.mode}): ${s.red.alone.findings_exported} verified findings.`
      : "Alone: run.py has not run on this computer yet.", "note"));
  if (s.red.juice_shop) {
    $("red").append(el("p", `Last attack on Juice Shop (Docker): ${s.red.juice_shop.findings_exported} verified ` +
      `(${Object.keys(s.red.juice_shop.by_cwe).join(", ") || "none"}).`, "note"));
  }

  const active = s.blue.actions.filter((a) => a.status === "active").length;
  $("blue").replaceChildren(
    numbers([[s.blue.incidents.length, "incidents"], [active, "containment active"],
      [`${[...blocked.values()].filter(Boolean).length}/${blocked.size}`, "attacks blocked in the re-test"]]),
    table(["Asset", "Technique", "Status"], s.blue.incidents.map((i) => [i.target_asset, i.mitre_technique_id,
      mark(i.residual_status, i.residual_status === "contained" ? "good" : "warning")])),
    el("p", s.blue.alone ? `Alone (evaluate.py): F1 ${s.blue.alone.f1}, ${s.blue.alone.stages_noticed} of ${s.blue.alone.stages_total} attack stages noticed.`
      : "Alone: evaluate.py has not run on this computer yet.", "note"));
  if (s.blue.page) $("blue").append(link("Open the Blue dashboard", "/blue"));

  $("grc").replaceChildren(
    table(["Risk", "Planned", "Attacked", "Now"], s.grc.risks.map((r) => [`${r.risk_id} ${r.title}`,
      r.stages.planned.score, r.stages.inherent.score, r.stages.residual.score])),
    el("p", "Score 0 to 100. Now = after what Blue really reduced.", "note"));
  if (s.ops) {
    $("grc").append(el("p", `Quality gates: ${s.ops.gates.filter((g) => g.pass).length} of ${s.ops.gates.length} passed, release ` +
      `${s.ops.released ? "approved" : "blocked"}. AI cost $${s.ops.total_cost_usd}.`, "note"));
  }
  if (s.grc.url) $("grc").append(link("Open the GRC dashboard", s.grc.url + "/"));
}

function job(s) {
  const j = s.job;
  document.querySelectorAll("[data-job]").forEach((b) => { b.disabled = j.running; });
  if (j.name) $("job").textContent = `${NAMES[j.name]}: ${j.running ? "running ..." : j.failed ? "FAILED" : "finished"}`;
  const log = $("log"), text = j.lines.join("\n");
  if (log.textContent !== text) {
    log.textContent = text;
    log.scrollTop = log.scrollHeight;
  }
  if (j.question && $("question").hidden) {
    $("name").value = "";
    $("question").hidden = false;
    $("name").focus();
  }
  $("question").hidden = !j.question;
  $("ask").textContent = j.question || "";
  const up = (on) => (on ? "running" : "stopped");
  $("lab").textContent = s.lab.docker ? `Docker lab: Juice Shop ${up(s.lab.juice_shop)}, Linux target ${up(s.lab.linux_target)}`
    : "Docker Desktop is not running (only the Docker lab needs it)";
}

async function refresh() {
  try {
    const s = await (await fetch("/api/state")).json();
    job(s);
    cards(s);
    if (s.run && s.run !== shownRun) {
      shownRun = s.run;
      $("run").textContent = `Folder: integration/out/${s.run}`;
      $("trace").hidden = false;
      $("trace").src = "/trace?run=" + encodeURIComponent(s.run);
    }
    $("message").textContent = "";
  } catch (error) {
    $("message").className = "bad";
    $("message").textContent = "The dashboard does not answer. Is run_dashboard.py still running?";
  }
  setTimeout(refresh, 1000);
}

async function post(path, body) {
  const answer = await fetch(path, { method: "POST", headers: { "x-dashboard": "1", "content-type": "application/json" },
    body: JSON.stringify(body || {}) });
  if (!answer.ok) $("job").textContent = (await answer.json()).detail;
}

document.querySelectorAll("[data-job]").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("[data-job]").forEach((x) => { x.disabled = true; });
  post("/api/jobs/" + b.dataset.job);
}));
$("question").addEventListener("submit", (event) => {
  event.preventDefault();
  if ($("name").value.trim()) post("/api/answer", { name: $("name").value });
});
$("refuse").addEventListener("click", () => post("/api/answer", { name: "" }));
refresh();
