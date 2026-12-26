// Compliance (frameworks, conflicts, policies, AI models) and assurance (trace, access and log, AI cost and quality).
import { act, api, asset, button, capital, card, closeDialog, dialog, el, empty, facts, field, form, grc, input, legend, loading, markdown, note, person, roleWords, select, session,
  short, table, tag, tiles, time, words } from "../ui.js";
import { noRuns, runKind, runPicker, save } from "./operations.js";

const me = () => session.me.user_id;

// ---------- frameworks ----------

const loadFrameworks = async () => ({ rows: (await grc("workspaces/ciso")).compliance, drift: await grc("compliance/drift") });
const PARTS = [["met", "met"], ["partly met", "partly"], ["drift", "drift"], ["not met", "unmet"], ["check by hand", "hand"]];
const GAP = { met: "good", "partly met": "warn", "check by hand": "" };

function drawFrameworks({ rows, drift }, page) {
  const box = el("div"), chosen = rows.find((f) => f.framework_id === page.param) || rows[0];
  const show = (id) => loading(box, () => grc(`compliance/gaps?framework=${encodeURIComponent(id)}`), (gaps) => table([["Clause", (g) => el("button", { class: "link", onclick: () => showClause(g.req_id) }, g.req_id)], ["Title", (g) => g.title],
    ["Status", (g) => tag(g.status, GAP[g.status] ?? "bad")], ["Missing", (g) => g.missing.join("; ")], ["Controls", (g) => [...g.controls, ...g.failed_controls.map((c) => `${c} failed`)].join(", ")]], gaps,
  { search: (g) => `${g.req_id} ${g.title} ${g.controls.join(" ")}`, filters: [["Status", (g) => g.status]] }));
  const pick = select("framework", rows.map((f) => [f.framework_id, f.name]), chosen.framework_id, { "aria-label": "Framework", onchange: (e) => show(e.target.value) });
  show(chosen.framework_id);
  return [card("Coverage", legend(...PARTS.map(([text, css]) => [css, text])), el("div", { class: "bars" }, rows.map((f) => el("div", { class: "barrow" }, el("button", { class: "link", onclick: () => { pick.value = f.framework_id; show(f.framework_id); pick.scrollIntoView({ block: "center" }); } }, f.name),
    el("div", { class: "bar", role: "img", "aria-label": PARTS.map(([k]) => `${k} ${f.counts[k] || 0}`).join(", ") }, PARTS.filter(([k]) => f.counts[k]).map(([k, css]) => el("i", { class: css, title: `${k}: ${f.counts[k]}`, style: { width: `${(f.counts[k] / f.total) * 100}%` } }))),
    el("span", { class: "value" }, `${f.counts.met || 0} of ${f.total} met`))))),
  card("Clause by clause", el("div", { class: "tools" }, pick, el("span", { class: "count" }), button("Add a regulation", "review_law", () => dialog("Add a regulation", form("Read it", "review_law", async (_, node) => {
    const r = await grc("frameworks", new FormData(node));
    closeDialog();
    page.reload();
    return `${r.name}: ${r.requirement_count} requirements in ${r.clause_count} clauses.`;
  }, field("Text of the regulation (PDF)", input("file", { type: "file", accept: ".pdf" })), field("Short name", input("framework_id", { pattern: "[A-Z0-9]{2,12}", maxlength: 12, title: "Capital letters and numbers, for example NIS2" }), "For example NIS2"), field("Full name", input("name", { minlength: 2 })))))), box),
  card("Controls that an attack got past", table([["Control", (d) => el("div", {}, d.name, el("small", {}, d.control_id))], ["Proof", (d) => el("ul", { class: "plain" }, d.proof.map((p) => el("li", {}, p.what, el("small", {}, `${words(p.asset)}, ${words(p.now)}`))))], ["Clauses in doubt", (d) => d.clauses.join(", ")]], drift,
    { empty: "No proven attack touches a control." }))];
}

const showClause = (id) => act(async () => {
  const t = await grc(`trace?clause=${encodeURIComponent(id)}`);
  dialog(`${t.req_id} ${t.title}`, el("p", {}, t.text), facts(["Status", tag(t.status, GAP[t.status] ?? "bad")], ["Missing", t.missing.join("; ") || "nothing"]), el("h3", {}, "From the clause to the risk"),
    table([["Control", (c) => el("div", {}, c.name, el("small", {}, c.control_id))], ["Policy", (c) => c.policy.title], ["Evidence", (c) => c.evidence.length || "none yet", { css: "number" }], ["Risks", (c) => c.risks.map((r) => r.risk_id).join(", ") || "none"], ["Gap", (c) => c.missing_links.join("; ")]], t.chain, { empty: "No control is linked to this clause." }));
});

// ---------- conflicts and mappings ----------

const loadConflicts = async () => ({ conflicts: await grc("conflicts"), frameworks: await grc("frameworks") });

function drawConflicts({ conflicts, frameworks }, page) {
  const box = el("div"), names = frameworks.map((f) => [f.framework_id, f.name]);
  const found = el("div");
  return [card("Duties that cannot always be met together", table([["First", (c) => c.a], ["Second", (c) => c.b], ["Problem", (c) => capital(c.rule)], ["Review", (c) => tag(c.status, c.review ? "good" : "warn")], ["", (c) => el("button", { class: "small", onclick: () => showConflict(c, page) }, "Open")]], conflicts,
    { filters: [["Problem", (c) => c.rule], ["Review", (c) => c.status]] }), note("The platform shows both sides. A person decides.")),
  card("Search all clauses", form("Search", "read", async (f) => { loading(found, () => grc(`requirements/search?q=${encodeURIComponent(f.q)}&top=10`), (rows) => table([["Clause", (r) => el("button", { class: "link", onclick: () => showClause(r.req_id) }, r.req_id)], ["Title", (r) => r.title], ["Text", (r) => r.text], ["Found by", (r) => r.found_by.join(" and ")]], rows)); },
    field("What are you looking for", input("q", { minlength: 2, type: "search", placeholder: "encryption of card numbers" }), "By words and by meaning")), found),
  card("Compare two frameworks", form("Compare", "read", async (f) => {
    if (f.source === f.target) throw new Error("Choose two different frameworks.");
    loading(box, () => grc(`mappings?source=${f.source}&target=${f.target}`), ({ rows }) => table([["Clause", (r) => el("div", {}, r.req_id, el("small", {}, r.title))], ["Matches", (r) => (r.matches.length ? el("ul", { class: "plain" }, r.matches.map((m) => el("li", {}, m.b, " ", tag(m.relation, m.relation === "equivalent" ? "good" : m.relation === "conflicting" ? "bad" : "info"), el("small", {}, m.reason)))) : "only in the first framework")]],
      rows, { search: (r) => `${r.req_id} ${r.title} ${r.matches.map((m) => m.b).join(" ")}`, filters: [["Match", (r) => (r.matches.length ? "has a match" : "no match")]] }));
  }, el("div", { class: "fields" }, field("Clauses of", select("source", names, "GDPR")), field("Counterparts in", select("target", names, "ISO27001")))), box)];
}

function showConflict(c, page) {
  const side = (x) => el("div", { class: "option" }, el("h3", {}, x.clause), el("p", {}, x.text));
  dialog(`${c.a} and ${c.b}`, el("div", { class: "options" }, side(c.citation_a), side(c.citation_b)), el("p", {}, c.reason), el("p", {}, el("b", {}, "Question for the lawyer: "), c.question), el("h3", {}, "Possible ways out"), el("ul", {}, c.options.map((o) => el("li", {}, o))),
    c.review && note(`Last review by ${person(c.review.by)}: ${c.review.decision}, ${c.review.note}`),
    form("Save the review", "review_law", async (f) => { await grc("reviews", { a: c.a, b: c.b, by: me(), ...f }); closeDialog(); page.reload(); return "The review is saved."; },
      field("Decision", select("decision", [["confirmed", "This is a real conflict"], ["rejected", "This is not a conflict"]])), field("Why", input("note"))));
}

// ---------- policies ----------

const loadPolicies = () => api("policies");

function drawPolicies(policies, page) {
  const box = el("div"), chosen = policies.find((p) => p.policy_id === page.param) || policies[0];
  let topic = chosen.policy_id, tier = "1";
  const show = () => loading(box, () => grc(`policies/${topic}/${tier}`), (d) => [el("div", { class: "tools" }, tag(d.document_id), d.status === "approved" ? tag("approved", "good") : tag("draft", "warn"),
    d.status !== "approved" && button("Ask for approval", "decide", () => dialog(`Approve ${topic}`, form("Send for a signature", "decide", async (f) => {
      const x = await grc("decisions", { kind: "policy", target: topic, by: me(), ...f });
      closeDialog();
      return `${x.decision_id} waits for a signature.`;
    }, field("Reason", input("reason"))))), el("button", { onclick: () => save(`${d.document_id}.md`, d.markdown) }, "Download")), markdown(d.markdown)]);
  show();
  return card("", el("div", { class: "tools" }, select("topic", policies.map((p) => [p.policy_id, `${p.title}${p.approved ? " (approved)" : ""}`]), topic, { "aria-label": "Policy", onchange: (e) => { topic = e.target.value; show(); } }),
    select("tier", [["1", "Policy"], ["2", "Standard"], ["3", "Procedure"]], "1", { "aria-label": "Document", onchange: (e) => { tier = e.target.value; show(); } })), box);
}

// ---------- AI models ----------

function drawModels(models) {
  const gaps = (m) => m.checks.filter((c) => c.result === "gap");
  return card("AI models in use", table([["Model", (m) => el("button", { class: "link", onclick: () => dialog(m.name, facts(["Purpose", m.purpose], ["Runs", m.hosting], ["Data", m.data.join(", ")], ["Model", m.model]),
    table([["Question", (c) => c.question], ["Result", (c) => tag(c.result, { ok: "good", gap: "bad" }[c.result])], ["Why", (c) => c.reason], ["Clauses", (c) => c.clauses.join(", ")]], m.checks)) }, m.name)], ["Used by", (m) => ({ Red: "Security testing", Blue: "Detection", GRC: "Compliance" })[m.team.replace(" Team", "")] || m.team],
  ["Kind", (m) => m.kind], ["Data", (m) => m.data.join(", ")], ["Checks", (m) => m.checks.length, { css: "number" }], ["Gaps", (m) => (gaps(m).length ? tag(gaps(m).length, "warn") : tag("none", "good"))]], models, { search: (m) => `${m.name} ${m.purpose}`, filters: [["Kind", (m) => m.kind]] }));
}

// ---------- trace ----------

const loadRun = async (page, wanted = () => true) => {
  const runs = (await api("runs")).filter(wanted), name = runs.some((r) => r.name === page.param) ? page.param : runs[0]?.name;
  return { runs, run: name && (await api(`runs/${name}`)) };
};
const TRUST = { tested: ["proven by a test", "good"], person: ["decided by a person", "info"], ai: ["written by AI", "warn"], rule: ["fixed rule", ""], api: ["data exchange", ""] };
const PLACE = { Red: "Attack", Blue: "Defence", GRC: "Risk register" };

function drawTrace({ runs, run }) {
  if (!run) return noRuns();
  const list = el("ol", { class: "trace" });
  let place = "", trust = "";
  const draw = () => {
    const rows = run.journal.filter((r) => (!place || r.system === place) && (!trust || r.basis === trust));
    list.replaceChildren(...rows.map((r) => el("li", { class: r.system.toLowerCase() }, el("time", {}, new Date(r.utc).toLocaleTimeString("en-GB")), el("b", {}, PLACE[r.system] || r.system), el("div", {}, r.what, r.by ? ` (${r.by})` : "",
      el("small", {}, ["asset", "finding_id", "incident_id", "action_id"].filter((k) => r[k]).map((k) => `${words(k.replace("_id", ""))} ${k === "asset" ? r[k] : short(r[k])}`).join(", "))), tag(...TRUST[r.basis]))));
  };
  const menu = (label, rows, set) => el("select", { "aria-label": label, onchange: (e) => { set(e.target.value); draw(); } }, el("option", { value: "" }, `${label}: all`), rows.map(([v, t]) => el("option", { value: v }, t)));
  draw();
  return [el("div", { class: "tools" }, runPicker(runs, run.name, "#/assurance/trace"), menu("Place", Object.entries(PLACE), (v) => { place = v; }), menu("Trust", Object.entries(TRUST).map(([k, [t]]) => [k, capital(t)]), (v) => { trust = v; }),
    el("a", { class: "button", href: `/trace/${run.name}`, target: "_blank", rel: "noopener" }, "One page to print")), card(`${runKind(run)}, ${time(run.utc)}`, list)];
}

// ---------- access and log ----------

const RESULT = { allow: "good", deny: "bad" };

function drawAccess({ rows, intact, problem, table: rules }, page) {
  const roles = [...new Set(Object.values(rules).flat())];
  return [card("The log", el("p", {}, intact ? tag("intact", "good") : tag("changed", "bad"), ` ${intact ? "Every line carries the fingerprint of the line before it, and all of them match." : problem}`, " ", el("button", { class: "small", onclick: page.reload }, "Check again")),
    table([["Time", (r) => time(r.utc), { css: "code", sort: (r) => r.utc }], ["Person", (r) => person(r.person)], ["Role", (r) => roleWords(r.role)], ["Action", (r) => words(r.action)], ["Result", (r) => tag(r.result, RESULT[r.result] || "warn")], ["Request", (r) => el("small", {}, r.what)], ["Fingerprint", (r) => r.hash.slice(0, 10), { css: "code" }]], rows,
      { search: (r) => `${r.person} ${r.action} ${r.what}`, filters: [["Person", (r) => person(r.person)], ["Action", (r) => r.action], ["Result", (r) => r.result]] })),
  card("Who may do what", el("div", { class: "scroll" }, el("table", { class: "matrix" }, el("thead", {}, el("tr", {}, el("th", {}, "Action"), roles.map((r) => el("th", {}, capital(roleWords(r)))))), el("tbody", {}, Object.entries(rules).map(([a, allowed]) => el("tr", {}, el("th", { scope: "row" }, capital(a)), roles.map((r) => el("td", {}, allowed.includes(r) ? "yes" : "-"))))))),
    note("The server checks this table on every request. The buttons only show it."))];
}

// ---------- AI cost and quality ----------

const GATE = { citation_validity: ["Citations", "AI summaries that cite only evidence that exists"], poc_precision: ["Proof", "reported attacks that are really verified"], xai_completeness: ["Explanations", "incidents that explain themselves with evidence and an action"] };

function drawQuality({ runs, run }) {
  if (!run) return card("", empty("No assurance run yet. It measures the AI cost and the quality gates.", el("a", { class: "button main", href: "#/testing/exercises" }, "Go to the exercises")));
  const o = run.ops;
  return [el("div", { class: "tools" }, runPicker(runs, run.name, "#/assurance/quality")),
    tiles([o.released ? "Approved" : "Blocked", "release of the AI parts", null, o.released ? "good" : "bad"], [`$${o.total_cost_usd}`, "estimated cost of this run"], [o.finops.reduce((s, m) => s + m.calls, 0), "AI calls"], [o.ledger_lines, "logged actions in this run"]),
    card("Quality gates", table([["Gate", (g) => el("div", {}, GATE[g.gate][0], el("small", {}, GATE[g.gate][1]))], ["Measured", (g) => `${Math.round(g.value * 100)}%`, { css: "number" }], ["Needed", (g) => `${Math.round(g.threshold * 100)}%`, { css: "number" }], ["Checked", (g) => g.n, { css: "number" }], ["Result", (g) => (g.pass ? tag("passed", "good") : tag("failed", "bad"))]], o.gates)),
    card("AI use", table([["Used for", (m) => words(m.module)], ["Calls", (m) => m.calls, { css: "number" }], ["Tokens", (m) => m.tokens, { css: "number" }], ["Budget", (m) => m.budget_tokens.toLocaleString("en"), { css: "number" }], ["Average time", (m) => `${m.avg_latency_ms} ms`, { css: "number" }], ["Cost", (m) => `$${m.cost_usd}`, { css: "number" }], ["", (m) => (m.over_budget ? tag("over budget", "bad") : tag("inside the budget", "good"))]], o.finops),
      note("The AI provider in this run is a local stand-in, so no key and no internet are needed. The tokens are an estimate."))];
}

export default {
  "compliance/frameworks": { title: "Frameworks and gaps", intro: "Which clauses are met, which are not, and where an attack proved a control wrong.", load: loadFrameworks, draw: drawFrameworks },
  "compliance/conflicts": { title: "Mappings and conflicts", intro: "How the laws and standards overlap, and where they contradict each other.", load: loadConflicts, draw: drawConflicts },
  "compliance/policies": { title: "Policies", intro: "Policies, standards and procedures written from the controls.", load: loadPolicies, draw: drawPolicies },
  "compliance/models": { title: "AI models", intro: "Every model in use, and whether its use follows the rules.", load: () => grc("ai-models"), draw: drawModels },
  "assurance/trace": { title: "Evidence trace", intro: "One exercise from the first request to the new score, and how far each line can be trusted.", load: loadRun, draw: drawTrace },
  "assurance/access": { title: "Access and log", intro: "Who may do what, and a log that shows when somebody changes it.", load: () => api("audit"), draw: drawAccess, needs: "export_audit" },
  "assurance/quality": { title: "AI cost and quality", intro: "What the AI parts cost, and whether they are good enough to release.", load: (page) => loadRun(page, (r) => r.kind === "ops"), draw: drawQuality },
};
