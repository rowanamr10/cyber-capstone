// The building blocks of every page. All texts are written with textContent (function el), because findings, log lines and
// contracts can come from an attacker.

export const $ = (selector) => document.querySelector(selector);
export const session = { me: null, people: {}, assets: {} }; // filled by app.js after the sign-in

/** el("button", {class: "x", onclick: f}, "text", otherElement) */
export function el(tag, props, ...children) {
  const node = tag.startsWith("svg:") ? document.createElementNS("http://www.w3.org/2000/svg", tag.slice(4)) : document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "style") Object.assign(node.style, value);
    else if (value === true) node.setAttribute(key, "");
    else if (value !== false && value != null) node.setAttribute(key, value);
  }
  node.append(...children.flat(Infinity).filter((c) => c != null && c !== false).map((c) => (c instanceof Node ? c : String(c))));
  return node;
}

// ---------- words and numbers ----------

export const egp = (n) => `${Math.round(n).toLocaleString("en")} EGP`;
export const words = (text) => String(text).replaceAll("_", " ");
export const capital = (text) => words(text).replace(/^./, (c) => c.toUpperCase());
export const short = (id) => String(id).slice(0, 8);
export const time = (utc) => new Date(utc).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
export const seconds = (s) => (s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`);
export const minutes = (m) => (m < 60 ? `${m} min` : `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ""}`);
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const person = (id) => session.people[id]?.name.replace("Demo ", "") || id || "-";
export const asset = (id) => (session.assets[id] ? el("span", { title: id }, session.assets[id].name) : id);
export const isRetest = (incident) => incident.explanation.startsWith("Red finding"); // Blue's answer to one finding, not an attack

/** A state always has a word, never only a colour. kind: good, warn, bad, info or nothing */
export const tag = (text, kind = "") => el("span", { class: `tag ${kind}` }, text);
export const level = (l) => tag(l, { high: "bad", medium: "warn", low: "good" }[l]);

// ---------- the server ----------

export class Refused extends Error {}

export async function api(path, body) {
  const file = body instanceof FormData;
  const answer = await fetch(`/api/${path}`, body === undefined ? {} : {
    method: "POST", headers: { "X-Dashboard": "1", ...(file ? {} : { "Content-Type": "application/json" }) }, body: file ? body : JSON.stringify(body),
  }).catch(() => { throw new Error("The platform does not answer. Is run_dashboard.py still running?"); });
  const data = await answer.json().catch(() => ({ detail: `the server answered ${answer.status}` }));
  if (answer.ok) return data;
  if (answer.status === 401 && session.me) location.reload(); // the platform was restarted: sign in again
  const detail = Array.isArray(data.detail) ? data.detail.map((d) => `${d.loc.at(-1)}: ${d.msg}`).join("; ") : data.detail;
  throw new Refused(detail);
}

export const grc = (path, body) => api(`v1/${path}`, body);

let toastTimer;
export function toast(text, bad = false) {
  const t = $("#toast");
  t.textContent = text;
  t.className = bad ? "bad" : "";
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 9000 : 5000);
}

// ---------- permissions ----------

const ROLE_WORDS = { operator: "Red operator", analyst: "SOC analyst", ciso: "CISO", auditor: "admin", owner: "risk owner", officer: "compliance officer" };
export const may = (action) => session.me.may.includes(action);
/** A button that is switched off, with the reason, when this person may not do it. The server checks it again. */
export function button(text, action, onclick, css) {
  const allowed = !action || may(action);
  return el("button", { type: "button", class: css, disabled: !allowed, title: allowed ? null : `Your role (${ROLE_WORDS[session.me.access]}) may not do this. Switch the person at the top.`, onclick }, text);
}
export const roleWords = (role) => ROLE_WORDS[role] || role;

// ---------- layout ----------

export const card = (title, ...content) => el("section", { class: "card" }, title && el("h2", {}, title), content);
export const note = (...text) => el("p", { class: "note" }, text);
export const empty = (text, ...more) => el("div", { class: "empty" }, el("p", {}, text), more);
export const facts = (...pairs) => el("dl", { class: "facts" }, pairs.filter(Boolean).map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))));
/** [number, label, where it leads, kind] */
export const tiles = (...rows) => el("div", { class: "tiles" }, rows.map(([value, label, href, kind]) =>
  el(href ? "a" : "div", { class: `tile ${kind || ""}`, href }, el("b", {}, value), el("span", {}, label))));

export function dialog(title, ...content) {
  $("#dialog-title").textContent = title;
  $("#dialog-body").replaceChildren(...content.flat(Infinity).filter(Boolean));
  if (!$("#dialog").open) $("#dialog").showModal();
}
export const closeDialog = () => $("#dialog").close();

/** Shows that something is loading, then the result, or the error with a button to try again. */
export function loading(box, load, draw) {
  const run = async () => {
    box.replaceChildren(el("div", { class: "loading", role: "status" }, el("i"), el("i"), el("i"), el("span", {}, "Loading")));
    try {
      const data = await load();
      box.replaceChildren(...[draw(data)].flat(Infinity).filter(Boolean));
    } catch (error) {
      if (!(error instanceof Refused)) console.error(error);
      box.replaceChildren(el("div", { class: "failed", role: "alert" }, el("p", {}, error.message), el("button", { onclick: run }, "Try again")));
    }
  };
  run();
  return box;
}

// ---------- tables ----------

/** columns: [title, row => cell, {css, sort: row => value}]
 *  tools: {search: row => text, filters: [[label, row => value]], empty, open: row => ..., actions: node} */
export function table(columns, rows, tools = {}) {
  if (!rows.length) return el("div", {}, tools.actions && el("div", { class: "tools" }, tools.actions), empty(tools.empty || "Nothing here yet."));
  const chosen = {}, body = el("tbody"), count = el("span", { class: "count" });
  let text = "", order = null;
  const draw = () => {
    let shown = rows.filter((r) => !text || tools.search(r).toLowerCase().includes(text))
      .filter((r) => Object.entries(chosen).every(([i, v]) => !v || String(tools.filters[i][1](r)) === v));
    if (order) {
      const value = columns[order.index][2].sort;
      shown = [...shown].sort((a, b) => (value(a) > value(b) ? 1 : value(a) < value(b) ? -1 : 0) * order.way);
    }
    count.textContent = shown.length === rows.length ? "" : `${shown.length} of ${rows.length}`;
    body.replaceChildren(...(shown.length ? shown.map((r) => el("tr", {}, columns.map(([, cell, o]) => el("td", { class: o?.css }, cell(r)))))
      : [el("tr", {}, el("td", { colspan: columns.length }, empty("Nothing matches the search and the filters.")))]));
  };
  const heads = columns.map(([title, , o], index) => {
    const th = el("th", { class: o?.css, scope: "col" }, title);
    if (o?.sort) {
      th.replaceChildren(el("button", { class: "sort", onclick: () => {
        order = { index, way: order?.index === index ? -order.way : 1 };
        heads.forEach((h) => h.removeAttribute("aria-sort"));
        th.setAttribute("aria-sort", order.way > 0 ? "ascending" : "descending");
        draw();
      } }, title));
    }
    return th;
  });
  const controls = [
    tools.search && el("input", { type: "search", placeholder: "Search", "aria-label": "Search this table", oninput: (e) => { text = e.target.value.toLowerCase().trim(); draw(); } }),
    (tools.filters || []).map(([label, value], i) => {
      const values = [...new Set(rows.map((r) => String(value(r))))].sort();
      return values.length > 1 && el("select", { "aria-label": label, onchange: (e) => { chosen[i] = e.target.value; draw(); } },
        el("option", { value: "" }, `${label}: all`), values.map((v) => el("option", { value: v }, capital(v))));
    }), count, tools.actions].flat().filter(Boolean);
  draw();
  return el("div", {}, controls.length > 1 && el("div", { class: "tools" }, controls),
    el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, heads)), body)));
}

// ---------- forms ----------

let fieldNumber = 0;
/** One labelled input with its own error text. hint: shown under it. */
export function field(label, input, hint) {
  const id = `f${fieldNumber += 1}`, error = el("span", { class: "error", id: `${id}-e` });
  input.id = id;
  input.setAttribute("aria-describedby", `${id}-e`);
  input.addEventListener("input", () => { error.textContent = ""; input.removeAttribute("aria-invalid"); });
  return el("div", { class: "field" }, el("label", { for: id }, label), input, hint && el("span", { class: "hint" }, hint), error);
}
export const input = (name, props) => el("input", { name, required: true, ...props });
export const area = (name, props) => el("textarea", { name, required: true, rows: 3, ...props });
/** rows: values or [value, text] */
export const select = (name, rows, chosen, props) => el("select", { name, ...props }, rows.map((r) => {
  const [value, text] = Array.isArray(r) ? r : [r, r];
  return el("option", { value, selected: value === chosen }, text);
}));

/** send(object, form) -> the text to show. The fields are checked here first, and by the rules of the server again. */
export function form(submitText, action, send, ...fields) {
  const submit = button(submitText, action, null, "main"), problem = el("p", { class: "error", role: "alert" });
  submit.type = "submit";
  return el("form", {
    novalidate: true,
    onsubmit: async (event) => {
      event.preventDefault();
      const f = event.target, bad = [...f.elements].filter((x) => x.willValidate && !x.checkValidity());
      for (const x of bad) {
        x.setAttribute("aria-invalid", "true");
        f.querySelector(`#${x.id}-e`).textContent = x.validity.valueMissing ? "This is needed." : x.validationMessage;
      }
      problem.textContent = "";
      if (bad.length) return bad[0].focus();
      submit.disabled = true;
      try {
        const done = await send(Object.fromEntries(new FormData(f)), f);
        if (done) toast(done);
      } catch (error) {
        problem.textContent = capital(error.message);
      }
      submit.disabled = false;
      f.querySelectorAll("[type=password]").forEach((x) => { x.value = ""; });
    },
  }, fields, problem, el("div", { class: "buttons" }, submit));
}

/** An action without fields. */
export async function act(work) {
  try { const done = await work(); if (done) toast(done); return true; } catch (error) { toast(capital(error.message), true); return false; }
}

// ---------- charts ----------

function tip(node, ...content) {
  const show = () => {
    const box = node.getBoundingClientRect(), t = $("#tip");
    t.replaceChildren(...content.map((c) => el("div", {}, c)));
    t.hidden = false;
    t.style.left = `${Math.max(8, Math.min(box.left + box.width / 2 - t.offsetWidth / 2, innerWidth - t.offsetWidth - 8))}px`;
    t.style.top = `${box.top - t.offsetHeight - 8 < 0 ? box.bottom + 8 : box.top - t.offsetHeight - 8}px`;
  };
  for (const e of ["pointerenter", "focus"]) node.addEventListener(e, show);
  for (const e of ["pointerleave", "blur"]) node.addEventListener(e, () => { $("#tip").hidden = true; });
  return node;
}

export const legend = (...rows) => el("div", { class: "legend" }, rows.map(([css, text]) => el("span", {}, el("i", { class: css }), text)));

/** Horizontal bars. rows: {name, parts: [[value, css, label]], limit, text, open}. One scale for all rows. */
export function bars(rows, format) {
  const top = Math.max(1, ...rows.map((r) => Math.max(r.limit || 0, r.parts.reduce((s, p) => s + p[0], 0))));
  return el("div", { class: "bars" }, rows.map((r) => el("div", { class: "barrow" },
    r.open ? el("button", { class: "link", onclick: r.open }, r.name) : el("span", {}, r.name),
    tip(el("div", { class: "bar", tabindex: 0, role: "img", "aria-label": `${r.parts.map((p) => `${p[2]} ${format(p[0])}`).join(", ")}${r.limit ? `, limit ${format(r.limit)}` : ""}` },
      r.parts.filter((p) => p[0] > 0).map(([value, css]) => el("i", { class: css, style: { width: `${(value / top) * 100}%` } })),
      r.limit != null && el("b", { style: { left: `${(r.limit / top) * 100}%` } })),
      ...r.parts.map((p) => `${p[2]}: ${format(p[0])}`), r.limit != null ? `Limit: ${format(r.limit)}` : ""),
    el("span", { class: "value" }, r.text))));
}

/** Every risk on a likelihood x impact grid, five by five. */
export function heatmap(risks, open) {
  const cells = {};
  for (const r of risks) (cells[`${r.likelihood}-${r.impact}`] ||= []).push(r);
  const five = [1, 2, 3, 4, 5], names = ["Very low", "Low", "Medium", "High", "Very high"];
  return el("div", { class: "heat" }, el("span", { class: "ylabel" }, "Likelihood"),
    el("div", { class: "grid" }, [...five].reverse().map((y) => [el("span", { class: "axis" }, names[y - 1]), five.map((x) =>
      el("div", { class: `cell h${Math.min(5, Math.ceil((x * y) / 5))}` }, (cells[`${y}-${x}`] || []).map((r) =>
        tip(el("button", { onclick: () => open(r), "aria-label": `${r.risk_id} ${r.title}, score ${r.score}` }, r.risk_id), el("strong", {}, r.title), `Score ${r.score} of 100`))))]),
    el("span"), five.map((x) => el("span", { class: "axis" }, names[x - 1]))),
    el("span", { class: "xlabel" }, "Impact"));
}

/** Planned, after the attacks and now, on a scale from 0 to 100. */
export function moves(risks, open) {
  return el("div", {}, legend(["ring", "Planned"], ["attacked", "After the attacks"], ["now", "Now"]), risks.map((r) => {
    const [a, b, c] = ["planned", "inherent", "residual"].map((s) => r.stages[s].score), track = el("div", { class: "track", tabindex: 0 },
      el("i", { class: "range", style: { left: `${Math.min(a, b, c)}%`, width: `${Math.max(a, b, c) - Math.min(a, b, c)}%` } }),
      el("i", { class: "ring", style: { left: `${a}%` } }), el("i", { class: "attacked", style: { left: `${b}%` } }), el("i", { class: "now", style: { left: `${c}%` } }));
    return el("div", { class: "move" }, el("button", { class: "link", onclick: () => open(r) }, `${r.risk_id} ${r.title}`),
      tip(track, `Planned ${a}`, `After the attacks ${b}`, `Now ${c}`), el("span", { class: "value" }, a === b && b === c ? a : `${a} → ${b} → ${c}`));
  }));
}

/** A step line per series. points: {label, values: [number, number]}. series: [[css, name]] */
export function steps(points, series) {
  const W = 900, H = 260, left = 34, bottom = 26, x = (i) => left + (i * (W - left - 60)) / Math.max(1, points.length - 1), y = (v) => 10 + ((100 - v) * (H - 10 - bottom)) / 100;
  const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, class: "steps", role: "img", "aria-label": series.map(([, name], s) => `${name}: ${points.map((p) => p.values[s]).join(", ")}`).join(". ") },
    [0, 25, 50, 75, 100].map((v) => [el("svg:line", { x1: left, x2: W - 60, y1: y(v), y2: y(v), class: "gridline" }), el("svg:text", { x: left - 8, y: y(v) + 4, "text-anchor": "end" }, v)]),
    series.map(([css], s) => el("svg:path", { class: `line ${css}`, d: points.map((p, i) => (i ? `H${x(i)}V${y(p.values[s])}` : `M${x(0)} ${y(p.values[s])}`)).join("") })),
    series.map(([css], s) => points.map((p, i) => (i === points.length - 1 || p.values[s] !== points[i - 1]?.values[s]) && el("svg:circle", { class: css, cx: x(i), cy: y(p.values[s]), r: 4.5 }))),
    points.map((p, i) => tip(el("svg:rect", { x: x(i) - 12, y: 0, width: 24, height: H - bottom, class: "hit" }), el("strong", {}, p.label), ...series.map(([, name], s) => `${name}: ${p.values[s]}`))),
    el("svg:text", { x: left, y: H - 6 }, points[0].when), points.length > 1 && el("svg:text", { x: W - 60, y: H - 6, "text-anchor": "end" }, points.at(-1).when),
    series.map(([, name], s) => { // the names at the end of the lines, moved apart when the lines end together
      const end = y(points.at(-1).values[s]), other = s && y(points.at(-1).values[0]);
      return el("svg:text", { x: W - 50, y: s && Math.abs(end - other) < 14 ? other + 18 : end + 4, class: "name" }, name);
    }));
  return svg;
}

// ---------- documents ----------

/** The small part of Markdown that the platform writes: headings, lists, tables and paragraphs. */
export function markdown(text) {
  const box = el("article", { class: "document" });
  for (const block of text.replaceAll("`", "").trim().split(/\n\s*\n/)) {
    const rows = block.split("\n"), heading = /^(#+) (.*)/.exec(rows[0]);
    if (heading) box.append(el(`h${Math.min(4, heading[1].length + 2)}`, {}, heading[2]));
    const rest = heading ? rows.slice(1) : rows;
    if (!rest.length) continue;
    if (rest[0].startsWith("|")) {
      const cells = rest.filter((r) => !/^\|[-|\s]+\|$/.test(r)).map((r) => r.split("|").slice(1, -1).map((c) => c.trim()));
      box.append(el("table", {}, el("thead", {}, el("tr", {}, cells[0].map((c) => el("th", {}, c)))), el("tbody", {}, cells.slice(1).map((r) => el("tr", {}, r.map((c) => el("td", {}, c)))))));
    } else if (rest.every((r) => /^(- |\d+\. |\s)/.test(r))) {
      box.append(el("ul", {}, rest.map((r) => el("li", {}, r.replace(/^(- |\d+\. |\s+)/, "")))));
    } else box.append(el("p", {}, rest.join(" ")));
  }
  return box;
}
