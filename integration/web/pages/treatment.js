// Treatment (options, budget, approvals) and continuity (business impact, recovery, supplier contracts).
import { api, area, asset, bars, button, capital, card, closeDialog, dialog, egp, el, empty, facts, field, form, grc, input, legend, level, loading,
  minutes, note, person, select, session, short, table, tag, tiles, time, words } from "../ui.js";

const me = () => session.me.user_id;
const inOneYear = () => new Date(Date.now() + 364 * 864e5).toISOString().slice(0, 10);
const tomorrow = () => new Date(Date.now() + 864e5).toISOString().slice(0, 10);

// ---------- options ----------

const loadOptions = async () => (await grc("workspaces/ciso"));

function drawOptions({ treatments, decisions }, page) {
  const rows = [...treatments].sort((a, b) => b.ale - a.ale), chosen = rows.find((t) => t.risk_id === page.param) || rows[0], box = el("div");
  const show = (id) => loading(box, () => grc(`treatments/${id}`), (t) => {
    const today = decisions.filter((d) => ["treat", "accept"].includes(d.kind) && d.target === id).at(-1);
    return [facts(["Owner", person(t.owner)], ["Level now", level(t.level)], ["Loss of one event", egp(t.sle)], ["Events a year", t.aro.toFixed(2)], ["Expected loss a year", egp(t.ale)],
      ["Last decision", today ? `${today.decision_id}: ${today.strategy || "accept"}, ${words(today.today).toLowerCase()}` : "none"]),
    t.warning && el("p", {}, tag(t.warning, "warn")),
    el("div", { class: "options" }, Object.entries(t.strategies).map(([name, s]) => el("div", { class: `option ${name === t.recommended ? "best" : ""}` },
      el("h3", {}, capital(name), name === t.recommended && tag("best value", "good")), el("p", {}, capital(s.what)),
      s.possible ? facts(["Cost", egp(s.cost_egp)], ["Loss after", egp(s.loss_after_egp)], ["Net benefit", egp(s.net_benefit_egp)]) : note("Not possible for this risk."),
      s.possible && button(name === "accept" ? "Ask to accept it" : `Decide to ${name}`, "decide", () => decide(t, name, page)))))];
  });
  const pick = select("risk", rows.map((t) => [t.risk_id, `${t.risk_id} ${t.title}`]), chosen.risk_id, { "aria-label": "Risk", onchange: (e) => show(e.target.value) });
  show(chosen.risk_id);
  return [card("Expected loss a year", bars(rows.map((t) => ({ name: `${t.risk_id} ${t.title}`, parts: [[t.ale, "one", "Expected loss"]], text: egp(t.ale), open: () => { pick.value = t.risk_id; show(t.risk_id); pick.scrollIntoView({ block: "center" }); } })), egp)),
    card("Four ways to treat a risk", el("div", { class: "tools" }, pick), box)];
}

function decide(t, strategy, page) {
  const accept = strategy === "accept";
  dialog(accept ? `Ask to accept ${t.risk_id}` : `${capital(strategy)} ${t.risk_id}`, el("p", {}, t.title), form(accept ? "Send for a signature" : "Save the decision", "decide", async (f) => {
    const d = await grc("decisions", { kind: accept ? "accept" : "treat", target: t.risk_id, by: me(), strategy: accept ? "" : strategy, ...f });
    closeDialog();
    page.reload();
    return accept ? `${d.decision_id} waits for a signature.` : `${d.decision_id} is decided.`;
  }, accept && field("Until", input("until", { type: "date", min: tomorrow(), max: inOneYear() }), "At most one year. Then somebody has to look again."), field("Reason", area("reason"))));
}

// ---------- budget ----------

function drawBudget(first) {
  const box = el("div");
  const draw = (p) => [tiles([egp(p.cost_egp), "to spend"], [egp(p.loss_before_egp - p.loss_after_egp), "less loss a year"], [egp(p.net_benefit_egp), "net benefit"], [`${p.return_percent}%`, "return"]),
    el("div", { class: "two" }, card("Expected loss of every risk", legend(["now", "that stays"], ["saved", "that the plan removes"]),
      bars(p.risks.map((r) => ({ name: r.risk_id, parts: [[r.after_egp, "now", "Stays"], [r.before_egp - r.after_egp, "saved", "Removed"]], text: `${egp(r.before_egp)} → ${egp(r.after_egp)}` })), egp)),
    card("Buy these safeguards", table([["Safeguard", (o) => el("div", {}, o.name, el("small", {}, `${o.option_id}, for ${Object.keys(o.reduces).join(", ")}`))], ["Cost", (o) => egp(o.cost_egp), { css: "number" }], ["Worth", (o) => egp(o.worth_egp), { css: "number" }]],
      p.chosen, { empty: "Nothing is worth its price inside this budget." }), p.not_chosen.length > 0 && note(`Not chosen: ${p.not_chosen.join(", ")}`)))];
  box.replaceChildren(...draw(first));
  return [card("Your budget", form("Find the best plan", "read", async (f) => { box.replaceChildren(...draw(await grc(`budget?egp=${f.egp}`))); },
    field("Budget for one year in EGP", input("egp", { type: "number", min: 0, max: 100000000, step: 1000, value: first.budget_egp }), "Every combination of safeguards is tried, so this is the best plan and not a guess."))), box];
}

// ---------- approvals ----------

const loadApprovals = async () => ({ v: await grc("workspaces/ciso"), signers: await api("signers"), policies: await api("policies"), controls: await api("controls") });
const target = (d) => (d.kind === "review" ? `incident ${short(d.target)}` : [d.target, d.asset].filter(Boolean).join(" on "));
const TODAY = (d) => (d.today === "valid" ? "good" : /^[A-Z]/.test(d.today) ? "bad" : d.today === "waiting" ? "warn" : "");

function drawApprovals({ v, signers, policies, controls }, page) {
  const mayHaveKey = ["ciso", "risk_owner"].includes(session.me.role), waiting = v.decisions.filter((d) => d.today === "waiting");
  const signable = (d) => d.may_sign.includes(me());
  const key = mayHaveKey && !signers.includes(me()) && card("Create your signing key", el("p", {}, "You need a key before you can sign. The passphrase locks it, is never stored, and cannot be recovered."),
    form("Create the key", "sign", async (f) => {
      if (f.passphrase !== f.again) throw new Error("The two passphrases are not the same.");
      await api("signers", { passphrase: f.passphrase });
      page.reload();
      return "Your key is ready.";
    }, el("div", { class: "fields" }, field("New passphrase", input("passphrase", { type: "password", minlength: 8, autocomplete: "new-password" }), "At least 8 characters"),
      field("The same again", input("again", { type: "password", minlength: 8, autocomplete: "new-password" })))));
  return [key, card("Waiting for a signature", waiting.length ? el("div", { class: "options" }, waiting.map((d) => el("div", { class: "option" },
    el("h3", {}, `${capital(d.kind)} ${target(d)}`, tag(d.decision_id)), el("p", {}, d.reason),
    facts(["Asked by", person(d.requested_by)], ["On", time(d.requested_utc)], d.until && ["Until", d.until], ["May sign", d.may_sign.map(person).join(", ") || "nobody: another person must ask"]),
    el("button", { class: "main", disabled: !signable(d), title: signable(d) ? null : d.requested_by === me() ? "Nobody signs their own request." : "You may not sign this one.", onclick: () => sign(d, page) }, "Review and sign")))) : empty("Nothing waits for a signature.")),
  card("All decisions", table([["Decision", (d) => d.decision_id, { css: "code", sort: (d) => d.decision_id }], ["What", (d) => `${capital(d.kind)} ${target(d)}${d.strategy ? `: ${d.strategy}` : ""}`],
    ["Reason", (d) => d.reason], ["Asked by", (d) => person(d.requested_by)], ["Signed by", (d) => (d.signed_by ? el("div", {}, person(d.signed_by), el("small", {}, d.rationale)) : "-")], ["Until", (d) => d.until || "-"], ["Today", (d) => tag(d.today, TODAY(d))]],
  [...v.decisions].reverse(), { search: (d) => `${d.decision_id} ${d.target} ${d.reason}`, filters: [["Kind", (d) => d.kind], ["Today", (d) => d.today]], empty: "No decision yet. Decide how to treat a risk, or ask for an exception.",
    actions: button("Ask for an exception", "decide", () => exception(controls, page)) }), note("A signature covers the whole decision. If one word of it changes later, it shows as tampered."))];
}

function sign(d, page) {
  dialog(`Sign ${d.decision_id}`, facts(["What", `${capital(d.kind)} ${target(d)}`], ["Reason", d.reason], d.until && ["Until", d.until], d.risk_when_asked && ["Score when asked", d.risk_when_asked.score]),
    form("Sign", "sign", async (f) => {
      const done = await grc(`decisions/${d.decision_id}/signature`, { by: me(), passphrase: f.passphrase, approve: f.answer === "approve", rationale: f.rationale });
      closeDialog();
      page.reload();
      return `${d.decision_id} is ${done.state.toLowerCase()}.`;
    }, field("Your answer", select("answer", [["approve", "Approve"], ["reject", "Reject"]])), field("Rationale", area("rationale")),
    field("Your passphrase", input("passphrase", { type: "password", autocomplete: "off" }), "It opens your key for this one signature.")));
}

function exception(controls, page) {
  const where = select("asset", []), fill = (id) => where.replaceChildren(...controls.find((c) => c.control_id === id).assets.map((a) => el("option", { value: a }, session.assets[a].name)));
  fill(controls[0].control_id);
  dialog("Ask for an exception", form("Send for a signature", "decide", async (f) => {
    const d = await grc("decisions", { kind: "exception", by: me(), ...f });
    closeDialog();
    page.reload();
    return `${d.decision_id} waits for a signature.`;
  }, field("Control that will not apply", select("target", controls.map((c) => [c.control_id, `${c.control_id} ${c.name}`]), null, { onchange: (e) => fill(e.target.value) })), field("On this asset", where),
  field("Until", input("until", { type: "date", min: tomorrow(), max: inOneYear() })), field("Reason", area("reason"))));
}

// ---------- business impact ----------

const loadImpact = async () => ({ plans: await grc("recovery"), sites: await grc("recovery/sites"), chain: await grc("dependencies") });

function drawImpact({ plans, sites, chain }) {
  const within = Object.fromEntries(sites.systems.map((s) => [s.asset_id, s])), stops = Object.fromEntries(chain.single_points_of_failure.map((s) => [s.asset_id, s]));
  const rows = plans.map((p) => ({ ...p, ...session.assets[p.asset_id], within: within[p.asset_id], stops: stops[p.asset_id]?.stops || [] }));
  return [card("How long each system may be down", legend(["one", "running again and checked"], ["limit", "the most the business can bear (MTD)"]),
    bars(rows.map((r) => ({ name: r.name, parts: [[r.downtime, "one", "Planned downtime"]], limit: r.mtd, text: `${minutes(r.downtime)} of ${minutes(r.mtd)}` })), minutes)),
  card("Business impact", table([["System", (r) => el("div", {}, r.name, el("small", {}, r.asset_id)), { sort: (r) => r.name }], ["Tier", (r) => r.criticality_tier, { css: "number", sort: (r) => r.criticality_tier }],
    ["Value", (r) => egp(r.value_egp), { css: "number", sort: (r) => r.value_egp }], ["Longest downtime", (r) => minutes(r.mtd), { css: "number", sort: (r) => r.mtd }], ["Data that may be lost", (r) => minutes(r.rpo), { css: "number", sort: (r) => r.rpo }],
    ["Must run again within", (r) => el("div", {}, minutes(r.within.must_run_within), r.within.because_of !== r.asset_id && el("small", {}, `because of ${session.assets[r.within.because_of].name}`))],
    ["Stops with it", (r) => (r.stops.length ? r.stops.map((a, i) => [i ? ", " : "", asset(a)]) : "nothing")]], rows, { search: (r) => `${r.name} ${r.asset_id}`, filters: [["Tier", (r) => r.criticality_tier]] })),
  card("Recovery times that contradict each other", table([["This system", (r) => asset(r.asset_id)], ["may be down for", (r) => minutes(r.mtd_minutes)], ["but it needs", (r) => asset(r.needs)], ["which may be down for", (r) => minutes(r.its_mtd_minutes)]],
    chain.slower_than_needed, { empty: "No contradiction." }))];
}

// ---------- recovery ----------

const loadRecovery = async () => ({ plans: await grc("recovery"), sites: await grc("recovery/sites") });

function drawRecovery({ plans, sites }, page) {
  const box = el("div"), drawSites = (s) => [facts(["Cost of this plan", egp(s.cost_egp)], ["Cost for every system", egp(s.cost_for_all_egp)]),
    table([["System", (r) => asset(r.asset_id)], ["Must run within", (r) => minutes(r.must_run_within), { css: "number" }], ["Site", (r) => (r.site ? el("div", {}, capital(r.site.site), el("small", {}, r.site.what)) : tag("no site is fast enough", "bad"))],
      ["Cost", (r) => (r.site ? egp(r.site.cost_egp) : "-"), { css: "number" }], ["", (r) => (r.covered ? tag("covered", "good") : tag("not covered", "bad"))]], s.systems)];
  box.replaceChildren(...drawSites(sites));
  return [card("Recovery plans", legend(["one", "until it runs again (RTO)"], ["two", "until the work is checked (WRT)"], ["limit", "longest downtime (MTD)"]),
    bars(plans.map((p) => ({ name: p.name, parts: [[p.rto, "one", "RTO"], [p.wrt, "two", "WRT"]], limit: p.mtd, text: `${minutes(p.downtime)} of ${minutes(p.mtd)}` })), minutes),
    table([["System", (p) => p.name], ["Time", (p) => (p.possible ? tag("fits", "good") : tag(`waits for ${Object.keys(p.waits_for).map((a) => session.assets[a].name).join(", ")}`, "bad"))],
      ["Spare", (p) => minutes(p.spare), { css: "number" }], ["Copy of the data", (p) => `every ${minutes(p.data_copy)}`], ["Allowed loss", (p) => minutes(p.rpo), { css: "number" }], ["Data", (p) => (p.rpo_met ? tag("fits", "good") : tag("too much is lost", "bad"))],
      ["", (p) => button("Change", "edit_plan", () => changePlan(p, page), "small")]], plans, { filters: [["Time", (p) => (p.possible ? "fits" : "too slow")], ["Data", (p) => (p.rpo_met ? "fits" : "too much is lost")]] })),
  card("Recovery sites", form("Recommend sites", "read", async (f) => { box.replaceChildren(...drawSites(await grc(`recovery/sites?budget=${f.budget}`))); },
    field("Budget in EGP", input("budget", { type: "number", min: 0, step: 1000, value: sites.cost_egp }), "The most critical systems come first, always together with what they need.")), box)];
}

function changePlan(p, page) {
  const number = (name, value) => input(name, { type: "number", min: name === "rto" ? 1 : 0, step: 1, value });
  dialog(`Recovery plan: ${p.name}`, facts(["Longest downtime", minutes(p.mtd)], ["Allowed data loss", minutes(p.rpo)]), form("Save the plan", "edit_plan", async (f) => {
    const done = await api("plans", { asset_id: p.asset_id, rto: +f.rto, wrt: +f.wrt, data_copy: +f.data_copy, reason: f.reason });
    closeDialog();
    page.reload();
    return `Saved: ${minutes(done.downtime)} of downtime, ${minutes(done.spare)} to spare.`;
  }, el("div", { class: "fields" }, field("Running again after (minutes)", number("rto", p.rto)), field("Checked after another (minutes)", number("wrt", p.wrt)), field("Copy of the data every (minutes)", number("data_copy", p.data_copy))),
  field("Reason", area("reason"), "A plan that is longer than the longest downtime is refused.")));
}

// ---------- contracts ----------

function drawContracts(contracts, page) {
  const kinds = (c) => c.flags.length + c.missing.length + c.uptime.filter((u) => u.fits_mtd === false).length;
  return [card("Check a contract", form("Check and save", "review_contract", async (f, node) => {
    const c = await api("contracts", new FormData(node));
    page.reload();
    showContract(c);
    return `${c.contract_id} is saved.`;
  }, el("div", { class: "fields" }, field("Supplier", input("supplier", { minlength: 2, maxlength: 80 })), field("System that depends on it", select("asset_id", [["", "None"], ...Object.values(session.assets).map((a) => [a.asset_id, a.name])])),
    field("Contract (PDF or text)", input("file", { type: "file", accept: ".pdf,.txt" }), "Two samples are in it-security-risk-management/data/samples: sla_weak.pdf and sla_good.pdf")))),
  card("Contracts", table([["Contract", (c) => c.contract_id, { css: "code" }], ["Supplier", (c) => el("button", { class: "link", onclick: () => showContract(c) }, c.supplier), { sort: (c) => c.supplier }], ["System", (c) => (c.asset ? asset(c.asset) : "-")],
    ["Uptime", (c) => c.uptime.map((u) => `${u.percent}% a ${u.period}`).join(", ") || "no number"], ["Weak terms", (c) => c.flags.length, { css: "number", sort: (c) => c.flags.length }], ["Missing terms", (c) => c.missing.length, { css: "number", sort: (c) => c.missing.length }],
    ["Result", (c) => (kinds(c) ? tag("renegotiate", "bad") : tag("no problem found", "good"))], ["Checked", (c) => `${time(c.utc)}, ${person(c.by)}`]], contracts,
  { search: (c) => `${c.supplier} ${c.file} ${c.contract_id}`, filters: [["Result", (c) => (kinds(c) ? "renegotiate" : "no problem found")]], empty: "No contract yet. Upload the first one above." }))];
}

function showContract(c) {
  dialog(`${c.contract_id} ${c.supplier}`, facts(["File", c.file], ["System", c.asset ? asset(c.asset) : "none"], ...c.uptime.map((u) => [`${u.percent}% a ${u.period}`, el("span", {}, `allows ${minutes(u.allowed_downtime_minutes)} of downtime `,
    u.fits_mtd === false ? tag("longer than the MTD", "bad") : u.fits_mtd && tag("fits the MTD", "good"))])),
  el("h3", {}, "Weak terms"), table([["Page", (f) => f.page, { css: "number" }], ["Sentence", (f) => f.sentence], ["Problem", (f) => el("div", {}, tag(f.problem, "warn"), el("small", {}, f.why))], ["Better", (f) => f.better]], c.flags, { empty: "The rules found no weak term." }),
  el("h3", {}, "Missing terms"), c.missing.length ? el("ul", {}, c.missing.map((m) => el("li", {}, el("b", {}, `${capital(m.subject)}: `), m.should_have))) : note("Nothing is missing."),
  note("Fixed rules, no AI. A flag means that a lawyer should look."));
}

export default {
  "treatment/options": { title: "Risk treatment", intro: "Mitigate, transfer, avoid or accept: what each one costs and what it saves.", load: loadOptions, draw: drawOptions },
  "treatment/budget": { title: "Budget optimization", intro: "The safeguards that save the most for the money you have.", load: () => grc("budget?egp=200000"), draw: drawBudget },
  "treatment/approvals": { title: "Acceptance and approvals", intro: "Decisions that count only after a person signs them.", load: loadApprovals, draw: drawApprovals },
  "continuity/impact": { title: "Business impact", intro: "What stops when a system stops, and how long the business can bear it.", load: loadImpact, draw: drawImpact },
  "continuity/recovery": { title: "Recovery planning", intro: "How fast every system comes back, and which site makes that possible.", load: loadRecovery, draw: drawRecovery },
  "continuity/contracts": { title: "Supplier contracts", intro: "Finds promises in a service contract that protect nobody.", load: () => api("contracts"), draw: drawContracts },
};
