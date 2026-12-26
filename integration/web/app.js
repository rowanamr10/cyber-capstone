// The shell: sign-in, menus, and which page is open. The pages are in pages/. Every rule lives in the server.
import { $, act, api, button, capital, closeDialog, el, empty, loading, may, roleWords, session, toast } from "./ui.js";
import assurance from "./pages/assurance.js";
import operations, { jobName, jobPanel } from "./pages/operations.js";
import risk from "./pages/risk.js";
import treatment from "./pages/treatment.js";

const PAGES = { ...risk, ...treatment, ...operations, ...assurance };
const AREAS = [["overview", "Overview"], ["risk", "Risk"], ["treatment", "Treatment"], ["continuity", "Continuity"], ["testing", "Security testing"], ["response", "Response"], ["compliance", "Compliance"], ["assurance", "Assurance"]];
const pagesOf = (area) => Object.keys(PAGES).filter((id) => id.split("/")[0] === area);
let state = null, timer, wasRunning = false;

// ---------- pages ----------

function route() {
  const [id, param] = location.hash.replace(/^#\//, "").split("?");
  return { id: id in PAGES ? id : "overview", param: param && decodeURIComponent(param) };
}

function open() {
  if (!session.me) return;
  const { id, param } = route(), page = PAGES[id], area = id.split("/")[0], box = el("div", { class: "content" });
  if ($("#dialog").open) closeDialog();
  $("#tip").hidden = true;
  document.title = `${page.title} · Closed Loop`;
  $("#areas").replaceChildren(...AREAS.map(([a, name]) => el("a", { href: `#/${pagesOf(a)[0]}`, "aria-current": a === area ? "page" : null }, name)));
  const pages = pagesOf(area);
  $("#pages").hidden = pages.length < 2;
  $("#pages").replaceChildren(...pages.map((p) => el("a", { href: `#/${p}`, "aria-current": p === id ? "page" : null }, PAGES[p].title)));
  $("#areas [aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" });
  $("#main").replaceChildren(el("div", { class: "head" }, el("h1", {}, page.title), el("p", {}, page.intro)), box);
  if (page.needs && !may(page.needs)) return box.replaceChildren(empty(`Your role (${roleWords(session.me.access)}) may not read this page. The CISO and the admin may.`));
  const tools = { param, watch, reload: () => { draw(); } };
  const draw = () => loading(box, () => page.load(tools), (data) => { const nodes = page.draw(data, tools); setTimeout(showJob); return nodes; });
  draw();
}

// ---------- the job that runs now ----------

function showJob() {
  if (!state) return;
  const { job } = state, panel = $("#job"), now = JSON.stringify([job, session.me.user_id]);
  if (panel && panel.dataset.shown !== now) { panel.dataset.shown = now; panel.replaceChildren(jobPanel(state)); }
  document.querySelectorAll("button.job").forEach((b) => { b.classList.toggle("busy", job.running); });
  $("#running").hidden = !job.running;
  $("#running").textContent = job.question ? `${jobName(job.name)}: a person must answer` : `${jobName(job.name)} is running`;
  $("#running").href = job.name?.startsWith("lab") ? "#/testing/targets" : "#/testing/exercises";
}

/** Asks often while a job runs, and refreshes the open page when it ends. */
async function watch() {
  clearTimeout(timer);
  try {
    state = await api("state");
    showJob();
    if (wasRunning && !state.job.running) {
      toast(state.job.failed ? `${jobName(state.job.name)} failed: ${state.job.lines.at(-1).replace("FAILED: ", "")}` : `${jobName(state.job.name)} is finished.`, state.job.failed);
      open();
    }
    wasRunning = state.job.running;
  } catch (error) {
    if (wasRunning) toast(error.message, true);
  }
  timer = setTimeout(watch, wasRunning ? 1000 : 6000);
}

// ---------- sign-in ----------

const DUTY = { ciso: "Signs decisions, starts exercises, reads the log", risk_owner: "Assesses and treats the risks of their systems", compliance_officer: "Reviews laws and sends breach notices",
  red_operator: "Attacks the targets and reports what is proven", soc_analyst: "Handles incidents and approves patches", admin: "Reads the log, changes nothing" };

async function signIn() {
  const { organization, people } = await api("people");
  $("#top").hidden = $("#foot").hidden = true;
  document.title = "Sign in · Closed Loop";
  $("#main").replaceChildren(el("div", { class: "signin" }, el("div", { class: "welcome" }, el("h1", {}, "Closed Loop"), el("p", {}, "Attack it, detect it, contain it, and see what is left of the risk."), el("p", {}, el("b", {}, organization.name), el("br"), organization.note)),
    el("div", { class: "people" }, el("h2", {}, "Who are you?"), people.map((p) => el("button", { onclick: () => enter(p.user_id) }, el("b", {}, p.name.replace("Demo ", "")), el("span", {}, DUTY[p.role]))),
      el("p", { class: "note" }, "This is a demo sign-in without a password. The server gives a signed session, and every action is checked against the role and logged."))));
}

const enter = (user) => act(async () => { await api("session", { person: user }); await begin(); });

async function begin() {
  session.me = await api("session");
  if (!session.me) return signIn();
  const [{ people, organization }, assets] = await Promise.all([api("people"), api("assets")]);
  session.people = Object.fromEntries(people.map((p) => [p.user_id, p]));
  session.assets = Object.fromEntries(assets.map((a) => [a.asset_id, a]));
  $("#me").replaceChildren(el("span", { class: "demo", title: organization.note }, "Synthetic data"), el("label", {}, el("span", { class: "hidden" }, "Signed in as"),
    el("select", { onchange: (e) => enter(e.target.value) }, people.map((p) => el("option", { value: p.user_id, selected: p.user_id === session.me.user_id }, p.name.replace("Demo ", ""))))),
  button("Sign out", null, () => act(async () => { await api("signout", {}); session.me = null; clearTimeout(timer); signIn(); }), "quiet"));
  $("#foot").textContent = `${organization.name}. ${organization.note}`;
  $("#top").hidden = $("#foot").hidden = false;
  open();
  await watch();
}

addEventListener("hashchange", () => { open(); scrollTo({ top: 0 }); });
$("#dialog-close").addEventListener("click", closeDialog);
$("#dialog").addEventListener("click", (e) => { if (e.target === $("#dialog")) closeDialog(); });
begin().catch((error) => $("#main").replaceChildren(el("div", { class: "failed", role: "alert" }, el("p", {}, capital(error.message)), el("button", { onclick: () => location.reload() }, "Try again"))));
