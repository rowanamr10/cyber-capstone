// Step 3.11 - the dashboard. It only shows what the API answers and sends actions back; every rule lives in the server.
// All texts are written with textContent (function el), because evidence and log texts can come from an attacker.
"use strict";

const API = "/api/v1/";
const REFRESH_MS = 5000;
const LOST = "No answer from the server. Is serve.py running?";
const WORKSPACES = { ciso: "CISO and risk owner", soc: "SOC analyst", red: "Red operator", admin: "Admin" };
const $ = (selector) => document.querySelector(selector);
let role, drawn = {}, busy = false;

// ---------- small helpers ----------

/** el("button", {class: "x", onclick: f}, "text", otherElement) */
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, "");
    else if (value !== false && value != null) node.setAttribute(key, value);
  }
  node.append(...children.flat(Infinity).filter((c) => c != null).map((c) => (c instanceof Node ? c : String(c))));
  return node;
}

const egp = (n) => Math.round(n).toLocaleString("en") + " EGP";
const time = (utc) => utc.slice(0, 16).replace("T", " ");
const short = (id) => id.slice(0, 8);
const words = (text) => String(text).replaceAll("_", " ");
const duration = (s) => (s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`);
/** A status always has a sign and a word, never only a colour. */
const state = (kind, text) => el("span", { class: `state ${kind}` }, text);
const LEVEL = { high: "critical", medium: "warning", low: "good" };

/** columns: [title, row => cell, css class] */
function table(columns, rows, empty = "Nothing yet.") {
  if (!rows.length) return el("p", { class: "hint" }, empty);
  return el("div", { class: "scroll" }, el("table", {},
    el("thead", {}, el("tr", {}, columns.map(([title, , css]) => el("th", { class: css }, title)))),
    el("tbody", {}, rows.map((r) => el("tr", {}, columns.map(([, cell, css]) => el("td", { class: css }, cell(r))))))));
}

const options = (rows) => rows.map((r) => (Array.isArray(r) ? el("option", { value: r[0] }, r[1]) : el("option", {}, r)));
const field = (label, input, css) => el("label", { class: css }, label, input);

/** A form that sends its fields as an object. The button is locked while the server works. */
function form(button, send, ...fields) {
  const submit = el("button", {}, button);
  return el("form", {
    class: "fields",
    onsubmit: async (event) => {
      event.preventDefault();
      const target = event.target;
      submit.disabled = true;
      const done = await act(() => send(Object.fromEntries(new FormData(target))));
      submit.disabled = false;
      target.querySelectorAll("[type=password]").forEach((p) => { p.value = ""; });
      if (done) target.reset();
    },
  }, fields, submit);
}

function popup(title, ...content) {
  $("dialog h2").textContent = title;
  $("dialog .body").replaceChildren(...content);
  if (!$("dialog").open) $("dialog").showModal();
}

function say(text, bad = false) {
  $("#message").textContent = text;
  $("#message").className = bad ? "bad" : "";
}

// ---------- talking to the server ----------

async function call(path, body) {
  const headers = { "X-Workspace": role, "X-Person": $("#person").value };
  if (body && !(body instanceof FormData)) headers["Content-Type"] = "application/json";
  const answer = await fetch(API + path, body ? { method: "POST", headers, body: body instanceof FormData ? body : JSON.stringify(body) } : {})
    .catch(() => { throw new Error(LOST); });
  const data = await answer.json().catch(() => ({ detail: `the server answered ${answer.status}` }));
  if (answer.ok) return data;
  const detail = data.detail;
  throw new Error(Array.isArray(detail) ? detail.map((d) => `${d.loc.at(-1)}: ${d.msg}`).join("; ") : detail);
}

/** Runs an action, shows its result or the reason for the refusal, then refreshes the numbers. */
async function act(action) {
  try {
    say(await action() || "Done.");
    await refresh();
    return true;
  } catch (error) {
    say(`Refused: ${error.message}`, true);
    refresh().catch(() => {}); // the refusal is in the action log too
    scrollTo({ top: 0 });
    return false;
  }
}

const by = () => $("#person").value;

/** One JSON file: a list is sent item by item, SARIF goes as it is. */
async function sendFile(path, file) {
  let content;
  try { content = JSON.parse(await file.text()); } catch { throw new Error("this is not a JSON file"); }
  const items = Array.isArray(content) ? content : [content];
  let sent = 0;
  for (const item of items) {
    try { await call(path, item); sent += 1; } catch (error) { throw new Error(`item ${sent + 1} of ${items.length}: ${error.message} (${sent} accepted before it)`); }
  }
  return `${sent} accepted from ${file.name}. The risk register is updated.`;
}

// ---------- charts ----------

/** rows: {name, values: [numbers], label, open}. One horizontal bar per series, all on the same scale. */
function bars(series, rows, format) {
  const top = Math.max(1, ...rows.flatMap((r) => r.values));
  const colours = ["one", "two", "three"];
  return el("div", {},
    el("div", { class: "legend" }, series.map((s, i) => el("span", {}, el("i", { class: colours[i] }), s))),
    el("div", { class: "chart" }, rows.flatMap((r) => {
      const group = el("div", { class: "bars", tabindex: 0, role: "img", "aria-label": `${r.name}: ${series.map((s, i) => `${s} ${format(r.values[i])}`).join(", ")}` },
        r.values.map((v, i) => {
          const bar = el("i", { class: colours[i] });
          bar.style.width = `${(v / top) * 78}%`;
          return el("div", {}, bar, i === r.values.length - 1 ? format(v) : null); // the last series is the one to read
        }));
      const show = () => tip(group, r, series, format, colours);
      for (const e of ["pointerenter", "focus"]) group.addEventListener(e, show);
      for (const e of ["pointerleave", "blur"]) group.addEventListener(e, () => { $("#tip").hidden = true; });
      return [r.open ? el("button", { class: "name", onclick: r.open }, r.name) : el("div", { class: "name" }, r.name), group];
    })));
}

function tip(group, row, series, format, colours) {
  const box = group.getBoundingClientRect(), t = $("#tip");
  t.replaceChildren(...series.map((s, i) => el("div", {}, el("i", { class: colours[i] }), el("b", {}, format(row.values[i])), s)));
  t.hidden = false;
  t.style.left = `${Math.min(box.left + 40, innerWidth - 240)}px`;
  t.style.top = `${box.bottom + 80 > innerHeight ? box.top - 80 : box.bottom + 4}px`;
}

// ---------- parts used by more than one workspace ----------

const numbers = (...pairs) => el("div", { class: "numbers" }, pairs.map(([value, label]) => el("div", {}, el("b", {}, value), el("span", {}, label))));

function breachTable(breaches, canSend) {
  if (!breaches.length) return el("p", { class: "hint" }, "No personal data breach is open.");
  return breaches.map((b) => el("div", {},
    el("p", {}, el("b", {}, `${b.breach_id} `), `${b.asset}: ${b.what} (known since ${time(b.aware_utc)} UTC) `,
      el("button", { onclick: () => popup(`Draft notice for ${b.breach_id}`, el("pre", {}, b.draft)) }, "Draft notice")),
    table([
      ["Clause", (c) => c.clause],
      ["Tell", (c) => c.to],
      ["Before (UTC)", (c) => (c.deadline_utc ? time(c.deadline_utc) : c.limit)],
      ["Status", (c) => state({ SENT: "good", OVERDUE: "critical", "SENT LATE": "critical" }[c.status] || "warning",
        `${c.status.toLowerCase()}${c.status === "RUNNING" ? `, ${c.left} left` : c.left ? `: ${c.left}` : ""}`)],
      ...(canSend ? [["", (c) => (c.status.startsWith("SENT") ? "" : el("button", {
        onclick: () => act(async () => { await call(`breaches/${b.breach_id}/sent`, { clause: c.clause, by: by() }); return `${c.clause}: marked as sent.`; }),
      }, "Mark as sent"))]] : []),
    ], b.clock)));
}

// ---------- the four workspaces: each returns [id, title, data it depends on, how to draw it, wide?] ----------

const cards = {
  red: (v) => [
    ["now", "Exercise status", [v.findings, v.threat_count], () => numbers(
      [v.findings.length, "verified findings"], [v.threat_count["proven by the Red Team"] || 0, "STRIDE threats proven"],
      [v.threat_count["not tested yet"] || 0, "threats not tested yet"]), true],
    ["findings", "Verified findings and the answer of the Blue Team", v.findings, () => table([
      ["Asset", (f) => f.asset, "code"], ["Weakness", (f) => f.cwe, "code"], ["What", (f) => f.what + (f.steps > 1 ? ` (chain of ${f.steps} steps)` : "")],
      ["Blue Team", (f) => f.now]], v.findings), true],
    ["send", "Send findings to the register", 0, () => el("div", {},
      el("p", { class: "hint" }, "The Red Team export, JSON or SARIF. Only verified findings are accepted."),
      form("Send", (f) => sendFile("findings", f.file), field("File", el("input", { type: "file", name: "file", accept: ".json,.sarif", required: true }))))],
    ["assets", "Targets, most critical first", v.assets, () => table([
      ["Asset", (a) => a.asset_id, "code"], ["Address", (a) => a.ip_or_url], ["Tier", (a) => a.criticality_tier, "number"]], v.assets)],
    ["threats", "STRIDE threats", v.threats, () => table([
      ["Asset", (t) => t.asset_id, "code"], ["Type", (t) => t.stride], ["Threat", (t) => t.text],
      ["Status", (t) => state({ "proven by the Red Team": "critical", "seen by the Blue Team": "warning", "no control planned": "warning" }[t.status] || "plain", t.status)]], v.threats), true],
  ],

  soc: (v) => [
    ["now", "Response status", [v.incidents, v.breaches.length], () => {
      const missed = v.incidents.filter((i) => i.times.some((t) => t.result === "MISSED")).length;
      const open = v.incidents.filter((i) => i.times.some((t) => !t.finished)).length;
      return numbers([v.incidents.length, "incidents"], [open, "still running"], [missed, "missed a time target"], [v.breaches.length, "personal data breaches"]);
    }, true],
    ["incidents", "Incidents", v.incidents, () => table([
      ["Incident", (i) => short(i.incident_id), "code"], ["Asset", (i) => i.asset, "code"], ["Technique", (i) => i.technique, "code"], ["Status", (i) => words(i.status)],
      ...["MTTD", "MTTC", "MTTR"].map((name) => [name, (i) => {
        const t = i.times.find((x) => x.time === name);
        return t ? state(t.result === "met" ? "good" : t.result === "MISSED" ? "critical" : "warning", `${t.finished ? "" : "at least "}${duration(t.seconds)}, ${t.result.toLowerCase()}`) : "-";
      }]),
      ["Risks", (i) => i.risks.join(", ")],
      ["", (i) => el("button", { onclick: () => showReview(i.incident_id) }, "Review")]], v.incidents), true],
    ["breaches", "Breach notification clocks", v.breaches, () => el("div", {}, breachTable(v.breaches, true)), true],
    ["report", "Report a personal data breach", v.personal_data_assets, () => el("div", {},
      el("p", { class: "hint" }, "A person decides this, the platform never does. The legal clocks start now."),
      form("Start the clock", async (f) => { const b = await call("breaches", { ...f, by: by() }); return `${b.breach_id} is open.`; },
        field("System", el("select", { name: "asset_id" }, options(v.personal_data_assets))),
        field("What happened", el("input", { name: "what", required: true }), "long")))],
    ["send", "Send incidents to the register", 0, () => el("div", {},
      el("p", { class: "hint" }, "The Blue Team export (incidents_api04.json)."),
      form("Send", (f) => sendFile("incidents", f.file), field("File", el("input", { type: "file", name: "file", accept: ".json", required: true }))))],
  ],

  ciso: (v) => [
    ["now", "Today", [v.risks, v.treatments, v.decisions, v.recovery], () => numbers(
      [v.risks.filter((r) => r.stages.residual.level === "high").length, `high risks of ${v.risks.length}`],
      [egp(v.treatments.reduce((sum, t) => sum + t.ale, 0)), "expected loss per year"],
      [v.decisions.filter((d) => d.today === "waiting").length, "decisions waiting for a signature"],
      [v.recovery.filter((r) => !r.possible).length, "recovery plans that cannot meet the MTD"]), true],
    ["risks", "Live risk register", v.risks, () => el("div", {},
      el("p", { class: "hint" }, "Score from 0 to 100. Planned: the controls on paper. Inherent: after the Red Team attacks. Residual: after the Blue Team answers. Choose a risk for its evidence."),
      bars(["Planned", "Inherent", "Residual"], v.risks.map((r) => ({
        name: `${r.risk_id} ${r.title}`, values: ["planned", "inherent", "residual"].map((s) => r.stages[s].score), open: () => showRisk(r) })), String)), true],
    ["riskTable", "Risks in numbers", [v.risks, v.treatments], () => table([
      ["Risk", (r) => r.risk_id, "code"], ["Planned", (r) => r.stages.planned.score, "number"], ["Inherent", (r) => r.stages.inherent.score, "number"], ["Residual", (r) => r.stages.residual.score, "number"],
      ["Level", (r) => state(LEVEL[r.stages.residual.level], r.stages.residual.level)],
      ["Loss per year", (r) => egp(v.treatments.find((t) => t.risk_id === r.risk_id).ale), "number"],
      ["Best answer", (r) => el("button", { onclick: () => showTreatment(r.risk_id) }, v.treatments.find((t) => t.risk_id === r.risk_id).recommended)]], v.risks)],
    ["budget", "Best use of a budget", v.treatments, drawBudget],
    ["decisions", "Decisions", v.decisions, () => table([
      ["Decision", (d) => d.decision_id, "code"], ["What", (d) => [d.kind, d.kind === "review" ? short(d.target) : d.target, d.asset, d.strategy].filter(Boolean).join(" ")],
      ["Why", (d) => `${d.requested_by}: ${d.reason}${d.until ? ` (until ${d.until})` : ""}`], ["State", (d) => words(d.state).toLowerCase()],
      ["Today", (d) => state(d.today === "valid" ? "good" : /^[A-Z]/.test(d.today) ? "critical" : d.today === "waiting" ? "warning" : "plain", d.today)],
      ["", (d) => (d.may_sign.length ? el("button", { onclick: () => signForm(d) }, "Sign") : "")]], v.decisions, "No decisions yet."), true],
    ["ask", "Ask for a decision", [v.risks.map((r) => r.risk_id), v.policies], () => askForm(v)],
    ["recovery", "Recovery plans (minutes)", v.recovery, () => table([
      ["System", (r) => r.name], ["RTO + WRT", (r) => `${r.rto} + ${r.wrt} = ${r.downtime}`, "number"], ["MTD", (r) => r.mtd, "number"],
      ["Plan", (r) => state(r.possible ? "good" : "critical", r.possible ? "fits" : `too slow${Object.keys(r.waits_for).length ? `, waits for ${Object.keys(r.waits_for).join(", ")}` : ""}`)],
      ["Data copy", (r) => state(r.rpo_met ? "good" : "critical", `every ${r.data_copy}, RPO ${r.rpo}`)]], v.recovery)],
    ["compliance", "Compliance by framework", v.compliance, () => table([
      ["Framework", (f) => el("button", { onclick: () => showGaps(f) }, f.framework_id)],
      ...["met", "partly met", "not met", "drift", "check by hand"].map((s) => [s, (f) => f.counts[s] || 0, "number"]), ["clauses", (f) => f.total, "number"]], v.compliance), true],
    ["conflicts", "Conflicts between laws and standards", v.conflicts, () => el("div", {},
      el("p", { class: "hint" }, "These need a legal decision. The platform only shows both sides and possible ways out."),
      table([["First", (c) => c.a], ["Second", (c) => c.b], ["Problem", (c) => c.rule], ["Review", (c) => c.status],
        ["", (c) => el("button", { onclick: () => showConflict(c) }, "Open")]], v.conflicts))],
    ["spof", "Single points of failure", v.single_points_of_failure, () => table([
      ["System", (s) => s.name], ["If it stops, these stop too", (s) => s.stops.join(", ")], ["Value", (s) => egp(s.value_egp), "number"]], v.single_points_of_failure)],
    ["breaches", "Breach notification clocks", v.breaches, () => el("div", {}, breachTable(v.breaches, true)), true],
  ],

  admin: (v) => [
    ["audit", "Action log", v.audit, () => el("div", {},
      el("p", { class: "hint" }, "The last 100 actions, newest first (out/governance/audit.jsonl). Names are given by the user, not proven by a login."),
      table([["Time (UTC)", (a) => a.utc.slice(0, 19).replace("T", " "), "code"], ["From", (a) => a.source], ["Person", (a) => a.person], ["Action", (a) => a.action],
        ["Result", (a) => state(a.result === "ok" || a.result < 400 ? "good" : "critical", a.result === "ok" || a.result < 400 ? "accepted" : `refused${a.result === "refused" ? "" : ` (${a.result})`}`)]], v.audit, "No actions yet.")), true],
    ["frameworks", "Frameworks", v.frameworks, () => el("div", {}, table([
      ["Id", (f) => f.framework_id, "code"], ["Name", (f) => f.name], ["Requirements", (f) => f.requirements, "number"]], v.frameworks),
      form("Upload", async (f) => {
        const body = new FormData();
        for (const [k, x] of Object.entries(f)) body.append(k, x);
        const r = await call("frameworks", body);
        return `${r.name}: ${r.requirement_count} requirements in ${r.clause_count} clauses.`;
      }, field("New regulation (PDF)", el("input", { type: "file", name: "file", accept: ".pdf", required: true })),
      field("Id", el("input", { name: "framework_id", required: true, size: 8 })), field("Name", el("input", { name: "name", required: true, minlength: 2 }))))],
    ["people", "People and roles", v.all_people, () => table([["Id", (p) => p.user_id, "code"], ["Name", (p) => p.name], ["Role", (p) => words(p.role)]], v.all_people)],
    ["assets", "Assets", v.assets, () => table([
      ["Id", (a) => a.asset_id, "code"], ["Name", (a) => a.name], ["Tier", (a) => a.criticality_tier, "number"], ["Owner", (a) => a.owner], ["Value", (a) => egp(a.value_egp), "number"],
      ["Depends on", (a) => a.depends_on.join(", ") || "-"]], v.assets), true],
    ["models", "AI models", v.models, () => table([
      ["Model", (m) => m.name], ["Team", (m) => m.team], ["Checks", (m) => m.checks, "number"],
      ["Gaps", (m) => (m.gaps.length ? state("warning", m.gaps.length) : state("good", "none"))],
      ["", (m) => (m.gaps.length ? el("button", { onclick: () => popup(m.name, el("ul", {}, m.gaps.map((g) => el("li", {}, g)))) }, "Open") : "")]], v.models), true],
  ],
};

// ---------- details and forms ----------

function showRisk(r) {
  popup(`${r.risk_id} ${r.title}`, el("p", { class: "hint" }, `Owner: ${r.owner}. Method: ${r.method_id}.`),
    table([["Team", (e) => e.team], ["What", (e) => e.what], ["Now", (e) => e.now]], r.evidence, "No live evidence. The three scores are equal."));
}

const load = (action) => action().catch((error) => say(`Refused: ${error.message}`, true));

const showTreatment = (id) => load(async () => {
  const t = await call(`treatments/${id}`);
  popup(`${id}: four ways to treat it`, t.warning ? el("p", {}, state("warning", t.warning)) : "",
    table([["Way", (s) => s[0] + (s[0] === t.recommended ? " (recommended)" : "")], ["What", (s) => s[1].what],
      ["Cost", (s) => (s[1].possible ? egp(s[1].cost_egp) : "-"), "number"], ["Loss after", (s) => (s[1].possible ? egp(s[1].loss_after_egp) : "-"), "number"],
      ["Benefit", (s) => (s[1].possible ? egp(s[1].net_benefit_egp) : "not possible"), "number"]], Object.entries(t.strategies)));
});

const showGaps = (f) => load(async () => {
  const rows = await call(`compliance/gaps?framework=${encodeURIComponent(f.framework_id)}`);
  popup(f.name, table([["Clause", (g) => g.req_id], ["Title", (g) => g.title],
    ["Status", (g) => state({ met: "good", "check by hand": "plain", "partly met": "warning" }[g.status] || "critical", g.status)],
    ["Missing", (g) => g.missing.join("; ")], ["Controls", (g) => [...g.controls, ...g.failed_controls.map((c) => `${c} (attack got past)`)].join(", ")]], rows));
});

const showReview = (id) => load(async () => {
  const r = await call(`incidents/${id}/review`);
  popup("After-action review", el("pre", {}, r.markdown), r.signed ? "" : form("Ask for a signature", async (f) => {
    const d = await call("decisions", { kind: "review", target: id, by: by(), ...f });
    $("dialog").close();
    return `${d.decision_id} waits for the CISO.`;
  }, field("Reason", el("input", { name: "reason", required: true }), "long")));
});

function showConflict(c) {
  const side = (title, x) => el("p", {}, el("b", {}, `${title}: `), x.text);
  popup(`${c.a} against ${c.b}`, side(c.citation_a.clause, c.citation_a), side(c.citation_b.clause, c.citation_b), el("p", {}, c.reason),
    el("p", {}, el("b", {}, "Question for the lawyer: "), c.question), el("p", {}, "Possible ways out:"), el("ul", {}, c.options.map((o) => el("li", {}, o))),
    form("Save review", async (f) => {
      await call("reviews", { a: c.a, b: c.b, by: by(), ...f });
      $("dialog").close();
      return "The review is saved.";
    }, field("Decision", el("select", { name: "decision" }, options([["confirmed", "real conflict"], ["rejected", "not a conflict"]]))),
    field("Why", el("input", { name: "note", required: true }), "long")));
}

function signForm(d) {
  popup(`Sign ${d.decision_id}`, el("p", {}, `${d.kind} ${d.target}: ${d.reason}`),
    el("p", { class: "hint" }, `May sign: ${d.may_sign.join(", ")}. The passphrase opens the private key of the signer and is not stored or logged.`),
    form("Sign", async (f) => {
      try {
        await call(`decisions/${d.decision_id}/signature`, { by: f.by, passphrase: f.passphrase, approve: f.answer === "approve", rationale: f.rationale });
      } finally { $("dialog").close(); }
      return `${d.decision_id} is signed by ${f.by}.`;
    }, field("Signer", el("select", { name: "by" }, options(d.may_sign))),
    field("Answer", el("select", { name: "answer" }, options(["approve", "reject"]))),
    field("Rationale", el("input", { name: "rationale", required: true }), "long"),
    field("Passphrase", el("input", { type: "password", name: "passphrase", required: true, autocomplete: "off" }))));
}

function askForm(v) {
  const box = el("div", {});
  const kind = el("select", { onchange: draw }, options([["treat", "Treat a risk"], ["accept", "Accept a risk"], ["policy", "Approve a policy"]]));
  function draw() {
    const risk = field("Risk", el("select", { name: "target" }, options(v.risks.map((r) => r.risk_id))));
    const parts = {
      treat: [risk, field("How", el("select", { name: "strategy" }, options(["mitigate", "transfer", "avoid"])))],
      accept: [risk, field("Until", el("input", { type: "date", name: "until", required: true }))],
      policy: [field("Policy", el("select", { name: "target" }, options(v.policies)))],
    }[kind.value];
    box.replaceChildren(form("Ask", async (f) => {
      const d = await call("decisions", { kind: kind.value, by: by(), ...f });
      return `${d.decision_id}: ${words(d.state).toLowerCase()}.`;
    }, parts, field("Reason", el("input", { name: "reason", required: true }), "long")));
  }
  draw();
  return el("div", {}, el("p", { class: "hint" }, "Asked in the name chosen at the top. Accepting a risk or a policy waits for the CISO."), field("What ", kind), box);
}

function drawBudget() {
  const box = el("div", {});
  const input = el("input", { type: "number", name: "egp", min: 0, step: 10000, value: drawBudget.last || 200000, required: true });
  const show = () => load(async () => {
    drawBudget.last = input.value;
    const p = await call(`budget?egp=${encodeURIComponent(input.value)}`);
    box.replaceChildren(
      numbers([egp(p.cost_egp), "to spend"], [egp(p.loss_before_egp - p.loss_after_egp), "less loss per year"], [`${p.return_percent}%`, "return"]),
      bars(["Loss now", "Loss after"], p.risks.map((r) => ({ name: r.risk_id, values: [r.before_egp, r.after_egp] })), egp),
      table([["Buy", (o) => o.name], ["Cost", (o) => egp(o.cost_egp), "number"]], p.chosen, "Nothing is worth its price inside this budget."));
  });
  show();
  return el("div", {}, el("form", { class: "fields", onsubmit: (e) => { e.preventDefault(); show(); } }, field("Budget in EGP", input), el("button", {}, "Find the best plan")), box);
}

// ---------- drawing ----------

/** Draws only the cards whose data changed, so nobody loses what they are typing. */
async function refresh() {
  const wanted = role;
  const v = await call(`workspaces/${wanted}`);
  if (wanted === "ciso") v.conflicts = await call("conflicts");
  if (wanted !== role) return; // another workspace was opened in the meantime
  if (!drawn.people) {
    drawn.people = true;
    $("#person").replaceChildren(...options(v.people.map((p) => [p.user_id, `${p.name} (${words(p.role)})`])));
  }
  for (const [id, title, data, draw, wide] of cards[role](v)) {
    const now = JSON.stringify(data);
    if (drawn[id] === now) continue;
    const section = el("section", { id: `card-${id}`, class: wide ? "wide" : null }, el("h2", {}, title), draw());
    const old = document.getElementById(section.id);
    if (old) old.replaceWith(section); else $("main").append(section);
    drawn[id] = now;
  }
}

async function open() {
  role = location.hash.slice(1) in WORKSPACES ? location.hash.slice(1) : "ciso";
  drawn = {};
  $("main").replaceChildren();
  $("#tip").hidden = true;
  say("");
  $("nav").replaceChildren(...Object.entries(WORKSPACES).map(([id, name]) => el("a", { href: `#${id}`, "aria-current": id === role ? "page" : null }, name)));
  await load(refresh);
}

addEventListener("hashchange", open);
setInterval(async () => {
  if (busy || document.hidden) return;
  busy = true;
  try { await refresh(); if ($("#message").textContent === LOST) say(""); } catch (error) { say(error.message, true); }
  busy = false;
}, REFRESH_MS);
open();
