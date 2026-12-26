// Overview, and the risk pages: assets and risks, assessment, threat model, history.
import { act, api, area, asset, bars, button, capital, card, closeDialog, dialog, egp, el, empty, facts, field, form, grc, heatmap, input, legend, level, loading,
  moves, note, person, plural, select, session, steps, table, tag, tiles, time, words } from "../ui.js";

const AREAS = ["reputation", "financial", "productivity", "safety", "legal"];
const FIVE = [1, 2, 3, 4, 5].map((n) => [n, `${n} ${["very low", "low", "medium", "high", "very high"][n - 1]}`]);
const worst = (rows) => [...rows].sort((a, b) => b.stages.residual.score - a.stages.residual.score);

/** The register with the live score of every risk. */
export async function allRisks() {
  const [scores, register] = await Promise.all([grc("risks/live"), api("risks")]);
  const about = Object.fromEntries(register.map((r) => [r.risk_id, r]));
  return worst(scores.map((s) => ({ ...about[s.risk_id], ...s })));
}

export function showRisk(r) {
  const s = r.stages;
  dialog(`${r.risk_id} ${r.title}`,
    facts(["Owner", person(r.owner)], ["Assets", r.assets.map((a, i) => [i ? ", " : "", asset(a)])], ["Level now", level(s.residual.level)],
      ["Planned", s.planned.score], ["After the attacks", s.inherent.score], ["Now", s.residual.score], ["Controls", r.controls.join(", ") || "none"]),
    el("h3", {}, "Evidence behind the score"),
    table([["From", (e) => tag(e.team === "Red" ? "Attack test" : "Detection", e.team === "Red" ? "bad" : "info")], ["What was proven", (e) => e.what], ["Now", (e) => words(e.now)]],
      r.evidence, { empty: "No attack or incident has touched this risk, so the score is the planned one." }),
    el("div", { class: "buttons" }, el("a", { class: "button", href: `#/treatment/options?${r.risk_id}`, onclick: closeDialog }, "Treat this risk"),
      el("a", { class: "button", href: `#/risk/assessment?${r.risk_id}`, onclick: closeDialog }, "Assess it again")));
}

function valueFields(risk) {
  return el("div", { class: "fields" }, field("Threat", select("threat", FIVE, risk?.threat ?? 3), "How often it is attempted"),
    field("Weakness", select("weakness", FIVE, risk?.weakness ?? 3), "How easily it would succeed"),
    AREAS.map((a) => field(`Impact: ${a}`, select(`impact_${a}`, FIVE, risk?.impact[a] ?? 2))));
}
const readValues = (f) => ({ threat: +f.threat, weakness: +f.weakness, impact: Object.fromEntries(AREAS.map((a) => [a, +f[`impact_${a}`]])), reason: f.reason });
const checks = (name, rows) => el("fieldset", {}, el("legend", {}, capital(name)), rows.map(([v, t]) => el("label", { class: "check" }, el("input", { type: "checkbox", name, value: v }), t)));

function addRisk(controls, done) {
  dialog("Add a risk", form("Add to the register", "edit_risk", async (f, node) => {
    const picked = (name) => [...node.querySelectorAll(`[name=${name}]:checked`)].map((x) => x.value);
    if (!picked("assets").length) throw new Error("Choose at least one asset.");
    const r = await api("risks", { title: f.title, owner: f.owner, assets: picked("assets"), controls: picked("controls"), ...readValues(f) });
    closeDialog();
    done();
    return `${r.risk_id} is in the register with a score of ${r.stages.residual.score}.`;
  }, field("What could happen", input("title", { minlength: 8, maxlength: 120 }), "For example: Customer list copied by a former employee"),
  checks("assets", Object.values(session.assets).map((a) => [a.asset_id, a.name])),
  field("Owner", select("owner", Object.values(session.people).filter((p) => p.role === "risk_owner").map((p) => [p.user_id, p.name]))),
  valueFields(), el("details", {}, el("summary", {}, "Controls that already reduce it"), checks("controls", controls.map((c) => [c.control_id, `${c.control_id} ${c.name}`]))),
  field("Why these values", area("reason"))));
}

// ---------- overview ----------

async function loadOverview() {
  const [risks, ciso, soc, conflicts, history] = await Promise.all([allRisks(), grc("workspaces/ciso"), grc("workspaces/soc"), grc("conflicts"), grc("risks/history")]);
  return { risks, ciso, soc, conflicts, history };
}

function drawOverview({ risks, ciso, soc, conflicts, history }, page) {
  const high = risks.filter((r) => r.stages.residual.level === "high").length;
  const openFindings = new Set(risks.flatMap((r) => r.evidence.filter((e) => e.team === "Red" && !e.now.startsWith("blocked")).map((e) => e.id))).size;
  const notices = ciso.breaches.flatMap((b) => b.clock).filter((c) => ["RUNNING", "OVERDUE", "NOW"].includes(c.status));
  const waiting = [
    [ciso.decisions.filter((d) => d.today === "waiting").length, "Decisions wait for a signature", "#/treatment/approvals", "warn"],
    [ciso.decisions.filter((d) => /^[A-Z]/.test(d.today)).length, "Approvals no longer count", "#/treatment/approvals", "bad"],
    [soc.incidents.filter((i) => i.status === "pending_approval").length, "Containments wait for an approval", "#/response/incidents", "bad"],
    [notices.filter((c) => c.status === "OVERDUE").length, "Breach notices are overdue", "#/response/breaches", "bad"],
    [notices.filter((c) => c.status !== "OVERDUE").length, "Breach notices are due", "#/response/breaches", "warn"],
    [ciso.recovery.filter((r) => !r.possible || !r.rpo_met).length, "Recovery plans miss a target", "#/continuity/recovery", "warn"],
    [conflicts.filter((c) => !c.review).length, "Legal conflicts need a review", "#/compliance/conflicts", "warn"],
  ].filter(([n]) => n);
  const quiet = !history.length && el("div", { class: "card start" }, el("div", {}, el("h2", {}, "The register has only planned risks so far"),
    el("p", {}, "Run the closed loop to attack the demo shop, detect it, and see the scores move. Or load the records of earlier lab runs.")),
  el("div", { class: "buttons" }, el("a", { class: "button main", href: "#/testing/exercises" }, "Go to the exercises"),
    button("Load earlier records", "exercise", () => act(async () => { await api("jobs/samples", {}); page.watch(); return "Loading the records."; }))));
  return [quiet,
    tiles([`${high} of ${risks.length}`, "risks are high now", "#/risk/register", high ? "bad" : ""], [openFindings, "proven attacks still open", "#/testing/findings", openFindings ? "bad" : ""],
      [soc.incidents.filter((i) => i.status !== "mitigated" && i.status !== "open").length, "incidents contained or waiting", "#/response/incidents"],
      [egp(ciso.treatments.reduce((s, t) => s + t.ale, 0)), "expected loss a year", "#/treatment/budget"]),
    el("div", { class: "two" },
      card("Where the risks are now", heatmap(risks.map((r) => ({ ...r, impact: Math.max(...Object.values(r.impact)), score: r.stages.residual.score,
        likelihood: Math.floor((r.stages.residual.threat + r.stages.residual.weakness) / 2 + 0.5) })), (r) => showRisk(risks.find((x) => x.risk_id === r.risk_id)))),
      card("Needs a person", waiting.length ? el("ul", { class: "todo" }, waiting.map(([n, text, href, kind]) => el("li", {}, el("a", { href }, el("b", { class: kind }, n), text)))) : empty("Nothing waits for a person."))),
    card("How the scores moved", moves(risks, showRisk)),
    card("Latest changes", history.length ? el("ol", { class: "feed" }, history.slice(-6).reverse().map((h) => el("li", {}, el("time", {}, time(h.utc)),
      el("span", {}, el("b", {}, `${{ Red: "Attack proven", Blue: "Detection and response", GRC: "Assessment" }[h.team]}: `), h.what, " on ", asset(h.asset)), changeTags(h)))) : empty("No attack, incident or assessment yet."))];
}

const changeTags = (h) => el("span", { class: "changes" }, h.changes.map((c) => {
  const was = c.before?.residual.score, is = c.after.residual.score;
  return is !== was && tag(was == null ? `${c.risk_id} new: ${is}` : `${c.risk_id} ${was} → ${is}`, is > was ? "bad" : "good");
}));

// ---------- assets and risks ----------

const loadRegister = async () => ({ risks: await allRisks(), controls: await api("controls"), chain: await grc("dependencies") });

function drawRegister({ risks, controls, chain }, page) {
  const alone = new Set(chain.single_points_of_failure.map((s) => s.asset_id));
  return [card("Risks", table([
    ["Risk", (r) => r.risk_id, { css: "code", sort: (r) => r.risk_id }], ["What could happen", (r) => el("button", { class: "link", onclick: () => showRisk(r) }, r.title), { sort: (r) => r.title }],
    ["Assets", (r) => r.assets.map((a, i) => [i ? ", " : "", asset(a)])], ["Owner", (r) => person(r.owner)],
    ["Planned", (r) => r.stages.planned.score, { css: "number", sort: (r) => r.stages.planned.score }], ["Now", (r) => el("b", {}, r.stages.residual.score), { css: "number", sort: (r) => r.stages.residual.score }],
    ["Level", (r) => level(r.stages.residual.level)], ["", (r) => el("a", { class: "button small", href: `#/risk/assessment?${r.risk_id}` }, "Assess")],
  ], risks, { search: (r) => `${r.risk_id} ${r.title} ${r.assets.map((a) => `${a} ${session.assets[a].name}`).join(" ")}`,
    filters: [["Level", (r) => r.stages.residual.level], ["Owner", (r) => person(r.owner)]], actions: button("Add a risk", "edit_risk", () => addRisk(controls, page.reload), "main") }),
  note("The level comes from the NIST SP 800-30 table. The score (0 to 100) uses our own weights, so a risk with a lower score can still have a higher level.")),
  card("Assets", table([
    ["Asset", (a) => el("div", {}, a.name, el("small", {}, `${a.asset_id}, ${a.ip_or_url}`)), { sort: (a) => a.name }], ["Tier", (a) => tag(`Tier ${a.criticality_tier}`, a.criticality_tier === 1 ? "bad" : ""), { sort: (a) => a.criticality_tier }],
    ["Owner", (a) => person(a.owner)], ["Value", (a) => egp(a.value_egp), { css: "number", sort: (a) => a.value_egp }], ["Data", (a) => a.data.join(", ") || "none"],
    ["Needs", (a) => a.depends_on.map((d, i) => [i ? ", " : "", asset(d)])], ["Risks", (a) => risks.filter((r) => r.assets.includes(a.asset_id)).length, { css: "number" }],
    ["", (a) => alone.has(a.asset_id) && tag("single point of failure", "warn")],
  ], Object.values(session.assets), { search: (a) => `${a.name} ${a.asset_id} ${a.data.join(" ")} ${a.applicable_standards.join(" ")}`,
    filters: [["Tier", (a) => a.criticality_tier], ["Type", (a) => a.type]] }))];
}

// ---------- assessment ----------

const loadAssessment = async () => ({ risks: await allRisks(), methods: await api("methods") });

function drawAssessment({ risks, methods }, page) {
  const chosen = risks.find((r) => r.risk_id === page.param) || risks[0], results = el("div");
  const show = (id) => loading(results, () => grc(`risks?method=${id}`), (rows) => table([
    ["Risk", (r) => r.risk_id, { css: "code" }], ["What could happen", (r) => r.title], ["Result", (r) => el("b", {}, r.result)], ["Level", (r) => level(r.level)],
    ["How it was calculated", (r) => el("small", {}, r.steps.slice(0, -1).join("; "))]], rows, { filters: [["Level", (r) => r.level]] }));
  const pick = select("method", methods.methods.map((m) => [m.method_id, m.name]), "NIST", { "aria-label": "Method", onchange: (e) => show(e.target.value) });
  show("NIST");
  const box = el("div");
  const draw = (r) => box.replaceChildren(form("Save the assessment", "edit_risk", async (f) => {
    const now = await api(`risks/${r.risk_id}/assessment`, readValues(f));
    page.reload();
    return `${r.risk_id}: planned score ${now.stages.planned.score}, now ${now.stages.residual.score}.`;
  }, valueFields(r), field("Why", area("reason"), `Only ${person(r.owner)} or the CISO may assess this risk. The reason goes into the history.`)));
  draw(chosen);
  return [card("Assess a risk", el("div", { class: "field wide" }, el("label", { for: "which" }, "Risk"),
    select("which", risks.map((r) => [r.risk_id, `${r.risk_id} ${r.title}`]), chosen.risk_id, { id: "which", onchange: (e) => draw(risks.find((r) => r.risk_id === e.target.value)) })), box),
  card("Score the register with one method", el("div", { class: "tools" }, pick), results, note("These are the planned values, before any attack evidence.")),
  card("Do the methods agree?", table([["Risk", (r) => r.risk_id, { css: "code" }], ["What could happen", (r) => r.title],
    ...methods.methods.map((m) => [m.name.replace(/^(NIST|ISO\/IEC) /, ""), (r) => level(r.levels[m.method_id])]), ["", (r) => (r.agree ? "agree" : tag("differ", "info"))]], methods.rows),
  note("The methods use different scales, so only their levels can be compared."))];
}

// ---------- threat model ----------

const loadThreats = async () => ({ threats: (await Promise.all(Object.keys(session.assets).map((a) => grc(`threats/${a}`)))).flat(), chain: await grc("dependencies") });
const PROOF = { "proven by the Red Team": ["proven by an attack", "bad"], "seen by the Blue Team": ["seen in detection", "warn"], "no control planned": ["no control planned", "warn"] };

function drawThreats({ threats, chain }) {
  const kinds = ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"];
  const status = (t) => PROOF[t.status] || [t.status, ""];
  return [card("STRIDE by asset", el("div", { class: "scroll" }, el("table", { class: "matrix" }, el("thead", {}, el("tr", {}, el("th", {}, "Asset"), kinds.map((k) => el("th", {}, k)))),
    el("tbody", {}, Object.values(session.assets).map((a) => el("tr", {}, el("th", { scope: "row" }, a.name), kinds.map((k) => {
      const mine = threats.filter((t) => t.asset_id === a.asset_id && t.stride === k), proven = mine.filter((t) => PROOF[t.status]?.[1]).length;
      return el("td", {}, mine.length ? el("span", { class: `count ${proven ? (mine.some((t) => status(t)[1] === "bad") ? "bad" : "warn") : ""}` }, proven ? `${proven} of ${mine.length}` : mine.length) : "-");
    })))))), legend(["bad", "proven by an attack"], ["warn", "seen in detection, or no control"], ["plain", "only modelled"])),
  card("Threats", table([["Threat", (t) => t.threat_id, { css: "code" }], ["Asset", (t) => asset(t.asset_id)], ["Type", (t) => t.stride], ["What the attacker does", (t) => t.text],
    ["ATT&CK and CWE", (t) => el("small", {}, [...t.mitre, ...t.cwe].join(", "))], ["Controls", (t) => t.controls.join(", ")], ["Status", (t) => tag(...status(t))]], threats,
  { search: (t) => `${t.threat_id} ${t.text} ${t.mitre.join(" ")} ${t.cwe.join(" ")} ${t.controls.join(" ")}`, filters: [["Asset", (t) => session.assets[t.asset_id].name], ["Type", (t) => t.stride], ["Status", (t) => status(t)[0]]] })),
  card("Single points of failure", bars(chain.single_points_of_failure.map((s) => ({ name: s.name, parts: [[s.value_egp, "one", "value that stops with it"]], text: plural(s.stops.length, "system stops", "systems stop") })), egp),
    note("The bar is the value of the system together with everything that cannot run without it."))];
}

// ---------- history ----------

const loadHistory = async () => ({ risks: await allRisks(), history: await grc("risks/history") });

function drawHistory({ risks, history }, page) {
  if (!history.length) return card("", empty("No attack, incident or assessment has changed a score yet.", el("a", { class: "button main", href: "#/testing/exercises" }, "Go to the exercises")));
  const chart = el("div"), moved = new Set(history.flatMap((h) => h.changes.map((c) => c.risk_id)));
  const draw = (id) => {
    const events = history.map((h) => [h, h.changes.find((c) => c.risk_id === id)]).filter(([, c]) => c);
    const values = (s) => [s.inherent.score, s.residual.score];
    if (!events.length) return chart.replaceChildren(empty("No evidence and no assessment has changed this risk."));
    const start = events[0][1].before;
    return chart.replaceChildren(steps([...(start ? [{ label: "Before", when: "Start", values: values(start) }] : []),
      ...events.map(([h, c]) => ({ label: `${time(h.utc)}: ${h.what.slice(0, 70)}`, when: time(h.utc), values: values(c.after) }))], [["attacked", "Attacks"], ["now", "Now"]]));
  };
  const first = risks.find((r) => r.risk_id === page.param) || risks.find((r) => moved.has(r.risk_id)) || risks[0];
  draw(first.risk_id);
  return [card("One risk over time", el("div", { class: "tools" }, select("risk", risks.map((r) => [r.risk_id, `${r.risk_id} ${r.title}`]), first.risk_id, { "aria-label": "Risk", onchange: (e) => draw(e.target.value) })), chart,
    note("Attacks: the score with everything that was proven. Now: the same, lowered by what the response really stopped. Each step is one event, so the distances are not time.")),
  card("Every change", table([["Time", (h) => time(h.utc), { css: "code", sort: (h) => h.utc }], ["Source", (h) => ({ Red: "Attack test", Blue: "Detection", GRC: `Assessment by ${person(h.by)}` })[h.team]],
    ["Asset", (h) => asset(h.asset)], ["What", (h) => h.what], ["Score", (h) => (h.changes.length ? changeTags(h) : "")]], [...history].reverse(),
  { search: (h) => `${h.what} ${h.id} ${h.asset}`, filters: [["Source", (h) => ({ Red: "Attack test", Blue: "Detection", GRC: "Assessment" })[h.team]], ["Asset", (h) => session.assets[h.asset].name]] }))];
}

export default {
  overview: { title: "Risk overview", intro: "What the company risks today, what changed it, and what waits for a person.", load: loadOverview, draw: drawOverview },
  "risk/register": { title: "Assets and risks", intro: "What the company has, what could happen to it, and who owns it.", load: loadRegister, draw: drawRegister },
  "risk/assessment": { title: "Risk assessment", intro: "Give a risk its values, and score the register with seven methods.", load: loadAssessment, draw: drawAssessment },
  "risk/threats": { title: "Threat model", intro: "STRIDE threats of every asset, and which of them an attack has already proven.", load: loadThreats, draw: drawThreats },
  "risk/history": { title: "Risk history", intro: "Every attack, incident and assessment, and what it did to the score.", load: loadHistory, draw: drawHistory },
};
