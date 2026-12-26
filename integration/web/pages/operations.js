// Security testing (exercises, findings, live targets) and response (detection, incidents, containment, breaches, reviews).
import { act, api, area, asset, bars, button, capital, card, closeDialog, dialog, el, empty, facts, field, form, grc, input, isRetest, legend, loading, markdown,
  may, note, person, seconds, select, session, short, table, tag, tiles, time, words } from "../ui.js";
import { allRisks } from "./risk.js";

const me = () => session.me.user_id;
const JOBS = { loop: "Closed loop", round: "Evasion round", ops: "Assurance run", samples: "Loading earlier records", lab_up: "Starting the live targets", lab_down: "Stopping the live targets",
  lab_red: "Attack on Juice Shop", lab_blue: "Attack on the Linux server" };
export const jobName = (name) => JOBS[name] || name;
export const runKind = (r) => ({ loop: "Closed loop", round: "Evasion round", ops: "Assurance run", drill: "Failure drill" })[r.kind];

/** One JSON file: a list is sent item by item, SARIF goes as it is. */
async function sendFile(kind, file) {
  let content;
  try { content = JSON.parse(await file.text()); } catch { throw new Error("This is not a JSON file."); }
  const items = Array.isArray(content) ? content : [content];
  for (const [i, item] of items.entries()) {
    try { await grc(kind, item); } catch (error) { throw new Error(`Record ${i + 1} of ${items.length} was refused: ${error.message}`); }
  }
  return `${items.length} records are in the register.`;
}
const importButton = (kind, action, accept, page) => button("Import a file", action, () => dialog(`Import ${kind}`, form("Import", action, async (f) => {
  const done = await sendFile(kind, f.file);
  closeDialog();
  page.reload();
  return done;
}, field("File", input("file", { type: "file", accept }), kind === "findings" ? "The export of the attack agent, JSON or SARIF 2.1.0. Only verified findings are accepted." : "The export of the detection pipeline (incidents_api04.json)."))));

// ---------- the job that runs now ----------

const start = (name, page) => act(async () => { await api(`jobs/${name}`, {}); page.watch(); return `${jobName(name)}: started.`; });

/** The live log of a job, with the question that a person must answer. Redrawn by app.js while the job runs. */
export function jobPanel({ job }) {
  if (!job.name) return empty("Nothing has run since the platform started.");
  const answer = (approve) => act(async () => { await api("answer", { approve }); return approve ? "Approved." : "Refused: the patches stay off."; });
  const log = el("pre", { class: "log", tabindex: 0 }, job.lines.join("\n"));
  requestAnimationFrame(() => { log.scrollTop = log.scrollHeight; });
  return el("div", {}, el("p", {}, el("b", {}, `${jobName(job.name)} `), job.running ? tag(job.question ? "waits for a person" : "running", "info") : job.failed ? tag("failed", "bad") : tag("finished", "good")),
    job.question && el("div", { class: "question" }, el("p", {}, job.question), el("div", { class: "buttons" }, button("Approve", "approve_patch", () => answer(true), "main"), button("Refuse", "approve_patch", () => answer(false))),
      !may("approve_patch") && note("The SOC analyst or the CISO must answer. Switch the person at the top.")), log);
}

const jobCard = () => card("Progress", el("div", { id: "job" }));

// ---------- exercises ----------

const loadExercises = () => api("runs");

function drawExercises(runs, page) {
  const service = (name, title, text, steps) => el("div", { class: "option" }, el("h3", {}, title), el("p", {}, text), el("ol", { class: "how" }, steps.map((s) => el("li", {}, s))),
    button("Start", "exercise", () => start(name, page), "main job"));
  return [el("div", { class: "options" },
    service("loop", "Closed loop", "One attack from the first request to the new risk score.", ["The agent attacks the demo shop and proves what works", "Detection explains each incident and blocks the source", "You approve the virtual patches", "Every attack is tried again and the scores change"]),
    service("round", "Evasion round", "The attacker learns to get past the filter, and the defence learns back.", ["The first injection is blocked", "The agent changes its technique until one gets through", "Detection finds the new pattern and switches it on", "The same trick is blocked now"]),
    service("ops", "Assurance run", "A closed loop that is measured: permissions, AI cost and quality.", ["Every action is checked against the permission table", "A forged sign-in and a changed log line are caught", "The AI calls are counted against a budget", "Three quality gates decide about the release"])),
  jobCard(),
  card("Finished exercises", table([["When", (r) => time(r.utc), { sort: (r) => r.utc }], ["Exercise", runKind], ["", (r) => el("a", { class: "button small", href: `#/assurance/trace?${r.name}` }, "Open the trace")]], runs,
    { filters: [["Exercise", runKind]], empty: "No exercise yet." })), note("The exercises attack a small demo shop inside the platform. Nothing leaves this computer.")];
}

// ---------- findings ----------

const loadFindings = async () => ({ findings: (await api("evidence")).findings, risks: await allRisks() });

function drawFindings({ findings, risks }, page) {
  const proof = Object.fromEntries(risks.flatMap((r) => r.evidence.filter((e) => e.team === "Red").map((e) => [e.id, e.now])));
  const state = (f) => proof[f.finding_id] || "no risk linked", kind = (f) => (state(f).startsWith("blocked") ? "good" : state(f).startsWith("still") ? "bad" : "warn");
  const open = (f) => dialog(f.chain_steps.at(-1).description, facts(["System", asset(f.target_asset)], ["Weakness", f.cwe_id], ["Technique", f.mitre_technique_id], ["STRIDE", f.stride_category], ["Now", tag(state(f), kind(f))],
    ["Proven by", words(f.verified_poc.verification_method)], ["Severity vector", el("small", {}, f.cvss_vector)], ["Finding", short(f.finding_id)]),
  el("h3", {}, "The request"), el("pre", {}, f.verified_poc.request), el("h3", {}, "What proves it"), el("p", {}, f.verified_poc.evidence),
  f.chain_steps.length > 1 && [el("h3", {}, "Attack chain"), el("ol", {}, f.chain_steps.map((s) => el("li", {}, `${s.description} (${s.cwe_id})`, el("small", {}, s.evidence))))]);
  const n = (k) => findings.filter((f) => kind(f) === k).length;
  return [tiles([findings.length, "proven attacks"], [n("bad"), "still open", null, n("bad") ? "bad" : ""], [n("good"), "blocked by a virtual patch"], [n("warn"), "not tested again yet"]),
    card("Findings", table([["Attack", (f) => el("button", { class: "link", onclick: () => open(f) }, f.chain_steps.at(-1).description)], ["System", (f) => asset(f.target_asset)], ["Weakness", (f) => f.cwe_id, { css: "code", sort: (f) => f.cwe_id }],
      ["Technique", (f) => f.mitre_technique_id, { css: "code" }], ["Steps", (f) => f.chain_steps.length, { css: "number", sort: (f) => f.chain_steps.length }], ["Now", (f) => tag(state(f), kind(f))], ["Found", (f) => time(f.timestamp_utc), { css: "code", sort: (f) => f.timestamp_utc }]],
    [...findings].reverse(), { search: (f) => `${f.cwe_id} ${f.mitre_technique_id} ${f.chain_steps.map((s) => s.description).join(" ")} ${f.finding_id}`, filters: [["System", (f) => session.assets[f.target_asset].name], ["Weakness", (f) => f.cwe_id], ["Now", state]],
      empty: "No attack is proven yet. Run the closed loop, or import the export of the attack agent.", actions: importButton("findings", "attack", ".json,.sarif", page) }),
    note("Only attacks that a real test has proven are kept. A virtual patch blocks the request, the code still has to be fixed."))];
}

// ---------- live targets ----------

function drawTargets(state, page) {
  const { lab } = state, box = (title, text, up, name, job, action) => el("div", { class: "option" }, el("h3", {}, title, up ? tag("running", "good") : tag("stopped")), el("p", {}, text), button(job, action, () => start(name, page), "main job"));
  return [!lab.docker && el("div", { class: "failed", role: "alert" }, el("p", {}, "Docker does not answer. Open Docker Desktop and wait until it says that the engine is running.")),
    el("div", { class: "options" },
      box("Juice Shop", "A real vulnerable web shop. The agent attacks it in a browser and with requests, and sends what it proves to the register.", lab.juice_shop, "lab_red", "Attack it", "attack"),
      box("Linux server", "A second container guesses passwords and takes over an account. Detection reads the log live and locks the account.", lab.linux_target, "lab_blue", "Attack it", "contain")),
    !(may("attack") || may("contain")) && note("Juice Shop is attacked by the Red operator, the Linux server by the SOC analyst. Switch the person at the top."),
    card("Containers", el("div", { class: "buttons" }, button("Start both", "lab", () => start("lab_up", page), "job"), button("Stop both", "lab", () => start("lab_down", page), "job")), note("The attacks start what they need. The first start downloads the images, so it takes longer.")),
    jobCard()];
}

// ---------- detection ----------

function drawDetection({ incidents, evaluation }) {
  const percent = (x) => `${(x * 100).toFixed(1)}%`, names = { rules: "Fixed rules", ml: "Machine learning", hybrid: "Both together", confident: "Both, only confident alerts" };
  const open = (i) => dialog(i.title || i.incident_id, facts(["System", asset(i.target_asset)], ["Severity", capital(i.severity)], ["Confidence", capital(i.confidence)], ["From", i.src_ips?.join(", ") || "-"], ["Log lines behind it", i.evidence]),
    el("h3", {}, "Why it was flagged"), el("ul", {}, i.reasons.map((r) => el("li", {}, r))));
  return [evaluation ? card("How well it detects", legend(["now", "found attacks (recall)"]), bars(Object.entries(evaluation).map(([k, m]) => ({ name: names[k] || k, parts: [[m.recall * 100, "now", "Recall"]], text: percent(m.recall) })), (v) => `${v.toFixed(1)}%`),
    table([["Method", ([k]) => names[k] || k], ["Precision", ([, m]) => percent(m.precision), { css: "number" }], ["Recall", ([, m]) => percent(m.recall), { css: "number" }], ["F1", ([, m]) => m.f1.toFixed(3), { css: "number" }], ["False alarms", ([, m]) => m.fp, { css: "number" }],
      ["Attack stages noticed", ([, m]) => `${m.stages_noticed} of ${m.stages_total}`, { css: "number" }]], Object.entries(evaluation)), note("Measured on simulated test days that the models had not seen."))
    : card("How well it detects", empty("No evaluation yet. Run python evaluate.py in fundamentals-of-cybersecurity.")),
  card("Alerts of the detection pipeline", table([["Alert", (i) => el("button", { class: "link", onclick: () => open(i) }, i.title || i.techniques.join(" → "))], ["System", (i) => asset(i.target_asset)], ["Techniques", (i) => i.techniques.join(" → "), { css: "code" }],
    ["Severity", (i) => tag(i.severity, { critical: "bad", high: "bad", medium: "warn" }[i.severity])], ["Confidence", (i) => i.confidence], ["Detected", (i) => time(i.detected_utc), { css: "code", sort: (i) => i.detected_utc }]], incidents,
  { search: (i) => `${i.title} ${i.techniques.join(" ")} ${i.reasons.join(" ")}`, filters: [["Severity", (i) => i.severity], ["Confidence", (i) => i.confidence], ["System", (i) => session.assets[i.target_asset].name]],
    empty: "No alerts yet. Run python triage.py in fundamentals-of-cybersecurity." }), note("From firewall, Windows and Linux logs. Every alert names the values that made the model or the rule decide."))];
}

// ---------- incidents ----------

const loadIncidents = async () => {
  const [soc, evidence] = await Promise.all([grc("workspaces/soc"), api("evidence")]);
  const texts = Object.fromEntries(evidence.incidents.map((i) => [i.incident_id, i]));
  return soc.incidents.map((i) => ({ ...i, explanation: texts[i.incident_id].explanation, retest: isRetest(texts[i.incident_id]) })).reverse();
};
const STATUS = { contained: "good", mitigated: "good", pending_approval: "warn", open: "bad" };
const measured = (i, name) => { const t = i.times.find((x) => x.time === name); return t ? el("span", { class: `measure ${t.result === "met" ? "good" : t.result === "MISSED" ? "bad" : ""}`, title: `Target ${seconds(t.target)}` }, `${t.finished ? "" : "over "}${seconds(t.seconds)}`) : "-"; };

function drawIncidents(all, page) {
  const rows = all.filter((i) => !i.retest), n = (f) => rows.filter(f).length;
  const open = (i) => dialog(`${i.technique} on ${session.assets[i.asset].name}`, facts(["Status", tag(words(i.status), STATUS[i.status])], ["Action", words(i.action)], ["Detected after", measured(i, "MTTD")], ["Contained after", measured(i, "MTTC")], ["Resolved after", measured(i, "MTTR")],
    ["Risks", i.risks.join(", ") || "none"], ["Time", time(i.utc)], ["Incident", short(i.incident_id)]), el("h3", {}, "What happened and why it was flagged"), el("p", {}, i.explanation),
  el("div", { class: "buttons" }, el("a", { class: "button", href: `#/response/reviews?${i.incident_id}`, onclick: closeDialog }, "After-action report")));
  return [tiles([rows.length, "incidents"], [n((i) => i.status === "contained" || i.status === "mitigated"), "contained"], [n((i) => i.status === "pending_approval"), "wait for an approval", null, n((i) => i.status === "pending_approval") ? "bad" : ""],
    [n((i) => i.times.some((t) => t.result === "MISSED")), "missed a time target"]),
  card("Incidents", table([["Incident", (i) => el("button", { class: "link", onclick: () => open(i) }, `${i.technique} on ${session.assets[i.asset].name}`)], ["Status", (i) => tag(words(i.status), STATUS[i.status])], ["Action", (i) => words(i.action)],
    ["Detected", (i) => measured(i, "MTTD"), { css: "number" }], ["Contained", (i) => measured(i, "MTTC"), { css: "number" }], ["Resolved", (i) => measured(i, "MTTR"), { css: "number" }], ["Risks", (i) => i.risks.join(", ")], ["Time", (i) => time(i.utc), { css: "code", sort: (i) => i.utc }]],
  rows, { search: (i) => `${i.technique} ${i.asset} ${i.explanation} ${i.incident_id}`, filters: [["System", (i) => session.assets[i.asset].name], ["Status", (i) => i.status]], empty: "No incident yet. Run the closed loop, or import the export of the detection pipeline.",
    actions: importButton("incidents", "contain", ".json", page) }), note("Hold the pointer over a time to see its target."))];
}

// ---------- containment ----------

const loadContainment = async (page) => {
  const runs = await api("runs"), name = runs.some((r) => r.name === page.param) ? page.param : runs[0]?.name;
  return { runs, run: name && (await api(`runs/${name}`)) };
};
/** Pages that show one finished exercise share this menu. */
export const runPicker = (runs, chosen, path) => select("run", runs.map((r) => [r.name, `${runKind(r)}, ${time(r.utc)}`]), chosen, { "aria-label": "Exercise", onchange: (e) => { location.hash = `${path}?${e.target.value}`; } });
export const noRuns = () => card("", empty("No exercise yet. The first closed loop fills this page.", el("a", { class: "button main", href: "#/testing/exercises" }, "Go to the exercises")));

function drawContainment({ runs, run }) {
  if (!run) return noRuns();
  const approval = run.journal.find((r) => r.basis === "person");
  return [el("div", { class: "tools" }, runPicker(runs, run.name, "#/response/containment")),
    card("Actions", table([["Action", (a) => `${capital(a.intent)} ${a.target}`], ["System", (a) => asset(a.asset)], ["Why", (a) => a.why[0]], ["Decided by", (a) => (a.approved_by === "auto" ? "policy" : a.approved_by || "-")], ["Status", (a) => tag(words(a.status), a.status === "active" ? "good" : "warn")],
      ["Ends", (a) => (a.expires_at ? time(a.expires_at) : "-"), { css: "code" }], ["", (a) => el("button", { class: "small", onclick: () => dialog(`${capital(a.intent)} ${a.target}`, el("h3", {}, "Commands"), a.operations.map((o) => el("div", {}, el("p", {}, el("b", {}, words(o.driver)), " ", tag(o.sent ? "sent" : "prepared, no such device in the lab", o.sent ? "good" : "")), el("pre", {}, o.command)))) }, "Commands")]],
    run.actions, { empty: "This exercise needed no action." })),
    card("Virtual patches against every proven attack", approval && el("p", {}, tag("human decision", "info"), ` ${approval.what}${approval.by ? `, by ${approval.by}` : ""}`),
      table([["System", (r) => asset(r.target_asset)], ["Weakness", (r) => r.cwe_id, { css: "code" }], ["When tried again", (r) => tag(words(r.result), r.result === "blocked" ? "good" : "bad")], ["Patch", (r) => r.rule || "-", { css: "code" }], ["Note", (r) => r.note], ["Detected", (r) => (r.detected ? "yes" : "no")]], run.retest, { empty: "Nothing was tried again." }))];
}

// ---------- breaches ----------

const loadBreaches = async () => (await grc("workspaces/soc"));
const CLOCK = { SENT: "good", "SENT LATE": "bad", OVERDUE: "bad", RUNNING: "warn", NOW: "warn", WAITING: "" };

function drawBreaches({ breaches, personal_data_assets: systems }, page) {
  const left = (c) => (c.status === "RUNNING" ? `${c.left} left` : c.status === "OVERDUE" ? `overdue by ${c.left}` : c.status.startsWith("SENT") ? words(c.status).toLowerCase() : c.left);
  return [breaches.length ? [...breaches].reverse().map((b) => card(`${b.breach_id} ${session.assets[b.asset].name}`, el("p", {}, `${b.what}. Known since ${time(b.aware_utc)}.`), table([["Tell", (c) => capital(c.to)], ["Law", (c) => c.clause], ["Limit", (c) => c.limit],
    ["Before", (c) => (c.deadline_utc ? time(c.deadline_utc) : "-"), { css: "code" }], ["Clock", (c) => tag(left(c), CLOCK[c.status])], ["", (c) => !c.status.startsWith("SENT") && button("Mark as sent", "send_notice", () => act(async () => {
      await grc(`breaches/${b.breach_id}/sent`, { clause: c.clause, by: me() });
      page.reload();
      return `${c.clause}: marked as sent.`;
    }), "small")]], b.clock), el("div", { class: "buttons" }, el("button", { onclick: () => dialog(`Draft notice for ${b.breach_id}`, markdown(b.draft)) }, "Read the draft notice"))))
    : card("", empty("No personal data breach is open.")),
  card("Report a personal data breach", el("p", {}, "The platform never decides this by itself. The legal clocks run from the moment the company became aware."), form("Start the clocks", "report_breach", async (f) => {
    const b = await grc("breaches", { asset_id: f.asset_id, what: f.what, by: me(), high_risk: f.high_risk === "yes", people_affected: f.people ? +f.people : null, aware_utc: f.aware ? `${new Date(f.aware).toISOString().slice(0, 19)}Z` : null });
    page.reload();
    return `${b.breach_id} is open.`;
  }, el("div", { class: "fields" }, field("System", select("asset_id", systems.map((a) => [a, session.assets[a].name])), "Only systems that hold personal data"), field("People affected", input("people", { type: "number", min: 0, step: 1, required: false }), "Leave it empty when nobody knows yet"),
    field("We became aware", input("aware", { type: "datetime-local", required: false }), "Empty means now"), field("Could it seriously harm people?", select("high_risk", [["yes", "Yes, or not sure"], ["no", "No"]]))), field("What happened", area("what", { minlength: 5 }))))];
}

// ---------- after-action reports ----------

const loadReviews = async (page) => ({ incidents: (await loadIncidents()).filter((i) => !i.retest), chosen: page.param });

function drawReviews({ incidents, chosen }, page) {
  if (!incidents.length) return card("", empty("Every incident gets a report. There is no incident yet."));
  const box = el("div"), first = incidents.find((i) => i.incident_id === chosen) || incidents[0];
  const show = (id) => loading(box, () => grc(`incidents/${id}/review`), (r) => [el("div", { class: "tools" }, r.signed ? tag("signed", "good") : tag("draft, not signed", "warn"),
    !r.signed && button("Ask for a signature", "decide", () => dialog("Ask for a signature", form("Send", "decide", async (f) => {
      const d = await grc("decisions", { kind: "review", target: id, by: me(), ...f });
      closeDialog();
      page.reload();
      return `${d.decision_id} waits for a signature.`;
    }, field("Reason", area("reason"))))), el("button", { onclick: () => save(`after-action-${short(id)}.md`, r.markdown) }, "Download")), markdown(r.markdown)]);
  show(first.incident_id);
  return card("", el("div", { class: "tools" }, select("incident", incidents.map((i) => [i.incident_id, `${time(i.utc)}, ${i.technique} on ${session.assets[i.asset].name}`]), first.incident_id, { "aria-label": "Incident", onchange: (e) => show(e.target.value) })), box);
}

export function save(name, text) {
  const link = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export default {
  "testing/exercises": { title: "Exercises", intro: "Attack the company on purpose and watch every step until the risk score changes.", load: loadExercises, draw: drawExercises, live: true },
  "testing/findings": { title: "Findings", intro: "Every attack that worked, with its proof and what stops it now.", load: loadFindings, draw: drawFindings },
  "testing/targets": { title: "Live targets", intro: "Two Docker targets that can be attacked for real, on this computer only.", load: () => api("state"), draw: drawTargets, live: true },
  "response/detection": { title: "Detection", intro: "What the detection pipeline flagged, why, and how often it is right.", load: () => api("detection"), draw: drawDetection },
  "response/incidents": { title: "Incidents", intro: "What was detected, how fast it was contained, and which risks it touched.", load: loadIncidents, draw: drawIncidents },
  "response/containment": { title: "Containment", intro: "What was blocked, by which command, and what still gets through.", load: loadContainment, draw: drawContainment },
  "response/breaches": { title: "Breach notices", intro: "Who must be told about a personal data breach, and how much time is left.", load: loadBreaches, draw: drawBreaches },
  "response/reviews": { title: "After-action reports", intro: "Written from the evidence of each incident, for a person to check and sign.", load: loadReviews, draw: drawReviews },
};
