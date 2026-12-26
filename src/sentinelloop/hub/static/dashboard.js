"use strict";

const byId = (id) => document.getElementById(id);
const TABS = [
  ["tickets", "Tickets"],
  ["agents", "Computers"],
  ["watch", "News & outages"],
  ["issues", "Issue History & Known Fixes"],
  ["runs", "Bug search"],
  ["audit", "Activity"],
];
const STATUS = {
  new: ["New", ""],
  investigating: ["Investigating", ""],
  awaiting_approval: ["Needs approval", "warn"],
  fixing: ["Fixing", ""],
  verifying: ["Verifying", ""],
  resolved: ["Resolved", "good"],
  physical_action: ["Waiting for user", "warn"],
  needs_human: ["Needs a person", "bad"],
  open: ["Open", "warn"],
  running: ["Running", ""],
  passed: ["Stable", "good"],
  stopped: ["Stopped", "bad"],
};
const state = { token: sessionStorage.getItem("sentinelloop-admin") || "", tab: "tickets", ticket: "", issue: "", overview: null };
let socket = null;
let drawing = 0;

// Build elements with text only. Nothing from the server is ever parsed as HTML.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node && typeof value !== "string") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== ""));
  return node;
}
const badge = (status) => el("span", { class: `badge ${STATUS[status]?.[1] || ""}` }, STATUS[status]?.[0] || status);
const when = (iso) => (iso ? new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "–");

async function api(path, options = {}) {
  const response = await fetch(`/api${path}`, {
    ...options,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${state.token}` },
  });
  if (response.status === 401) {
    signOut("That token is not right.");
    throw new Error("Signed out");
  }
  const body = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(typeof body?.detail === "string" ? body.detail : `The Hub answered with error ${response.status}.`);
  }
  return body;
}
const post = (path, body = {}) => api(path, { method: "POST", body: JSON.stringify(body) });

async function attempt(button, work) {
  if (button) button.disabled = true;
  byId("notice").textContent = "";
  try {
    await work();
  } catch (error) {
    byId("notice").textContent = error.message;
  } finally {
    if (button) button.disabled = false;
  }
}
const action = (label, work, primary = false) =>
  el("button", { class: `button${primary ? " primary" : ""}`, type: "button", onclick: (e) => attempt(e.currentTarget, work) }, label);

// ---- tickets ------------------------------------------------------------------

async function ticketsView() {
  const tickets = await api("/tickets");
  if (!tickets.some((t) => t.id === state.ticket)) state.ticket = "";
  const list = tickets.length
    ? el("ul", { class: "list" }, tickets.map((t) =>
        el("li", {}, el("button", {
          class: "item", type: "button", "aria-current": String(t.id === state.ticket),
          onclick: () => { state.ticket = t.id; draw(); },
        },
          el("span", { class: "row spread" }, el("strong", {}, t.host || "No computer linked"), badge(t.status)),
          el("p", {}, t.complaint.replaceAll("\n", ": ")),
          el("span", { class: "small muted" }, `${t.id}, ${when(t.created)}`)))))
    : el("p", { class: "muted" }, "No tickets yet. Requests from the help page show up here.");
  return el("div", { class: "split" },
    el("section", { class: "stack" }, newTicketForm(), el("div", { class: "panel" }, list)),
    state.ticket ? await ticketDetail(state.ticket) : el("p", { class: "muted" }, "Pick a ticket to see what was found."));
}

function hostOptions(agents) {
  const names = [...agents.filter((a) => a.online).map((a) => a.id), ...state.overview.remote_hosts];
  return [...new Set(names)].map((name) => el("option", { value: name }, name));
}

function playbookFields(prefix) {
  const params = el("div", { class: "stack" });
  const select = el("select", { id: `${prefix}-playbook`, onchange: () => {
    const chosen = state.overview.playbooks[select.value];
    params.replaceChildren(...Object.entries(chosen?.params || {}).map(([name, value]) =>
      el("label", {}, name, el("input", { "data-param": name, value: String(value) }))));
  } }, el("option", { value: "" }, "Match automatically"),
    Object.entries(state.overview.playbooks).map(([name, p]) => el("option", { value: name }, `${p.title} (${p.os})`)));
  const read = () => Object.fromEntries(
    [...params.querySelectorAll("[data-param]")].filter((i) => i.value.trim()).map((i) => [i.dataset.param, i.value.trim()]));
  return { nodes: [el("label", {}, "Playbook", select), params], playbook: () => select.value, params: read };
}

let ticketForm = null;
function newTicketForm() {
  // Kept between redraws, so a live update never wipes what someone is typing.
  if (ticketForm) return ticketForm;
  const complaint = el("textarea", { rows: "2", required: true, maxlength: "500" });
  const host = el("select", {});
  const fields = playbookFields("new");
  const refresh = async () => host.replaceChildren(...hostOptions(await api("/agents")), el("option", { value: "*" }, "All connected computers"));
  ticketForm = el("details", { class: "panel", ontoggle: (e) => e.currentTarget.open && attempt(null, refresh) },
    el("summary", {}, "New support request"),
    el("form", { class: "stack", onsubmit: (event) => {
      event.preventDefault();
      attempt(event.submitter, async () => {
        const body = { complaint: complaint.value, playbook: fields.playbook(), params: fields.params() };
        if (host.value === "*") await post("/fleet/triage", body);
        else state.ticket = (await post("/tickets", { ...body, host: host.value })).id;
        complaint.value = "";
        ticketForm.open = false;
        await draw();
      });
    } },
      el("label", {}, "Computer", host),
      el("label", {}, "What did the person report?", complaint),
      ...fields.nodes,
      el("button", { class: "button primary", type: "submit" }, "Investigate")));
  return ticketForm;
}

async function ticketDetail(id) {
  const t = await api(`/tickets/${id}`);
  const parts = [
    el("div", { class: "row spread" }, el("h2", {}, t.host || "No computer linked"), badge(t.status)),
    el("p", {}, t.complaint),
  ];
  if (t.rca.root_cause) parts.push(el("div", {}, el("h3", {}, "Root cause"), el("p", {}, t.rca.root_cause)));
  if (t.rca.five_whys?.length) {
    parts.push(el("details", {}, el("summary", {}, "Five whys"), el("ol", {}, t.rca.five_whys.map((w) => el("li", {}, w)))));
  }
  if (t.proposal) {
    const origin = { playbook: "From a vetted playbook.", memory: `Proven fix from ${t.issue_id}.`, ai: "Written by the AI. Read it carefully before you approve it." };
    parts.push(el("div", { class: "stack" },
      el("h3", {}, t.proposal.description),
      el("pre", {}, t.proposal.command),
      el("p", { class: t.proposal.origin === "ai" ? "error small" : "small muted" }, origin[t.proposal.origin]),
      t.sandbox.status ? el("p", { class: "small muted" }, `Sandbox: ${t.sandbox.status}. ${t.sandbox.detail}`) : null));
    if (t.status === "awaiting_approval") {
      parts.push(el("div", { class: "row" },
        action("Approve and fix", () => post(`/tickets/${id}/approve`).then(draw), true),
        action("Turn down", () => post(`/tickets/${id}/reject`).then(draw))));
    }
  }
  if (t.status === "needs_human") parts.push(await assignForm(t));
  parts.push(
    el("div", {}, el("h3", {}, "What the person sees"), el("p", { class: "muted" }, t.view.message)),
    el("div", {}, el("h3", {}, "Timeline"),
      el("ul", { class: "list small" }, t.events.map((e) => el("li", {}, el("span", { class: "muted" }, `${new Date(e.time).toLocaleTimeString()}  `), e.text)))),
    el("details", {}, el("summary", {}, `Diagnostics (${t.diagnostics.length})`),
      el("div", { class: "stack" }, t.diagnostics.map((d) => el("pre", {}, `$ ${d.command}\n${d.output || "(no output)"}\n(exit ${d.exit_code})`)))));
  return el("section", { class: "panel stack" }, parts);
}

const assignForms = new Map();
async function assignForm(ticket) {
  if (assignForms.has(ticket.id)) return assignForms.get(ticket.id);
  const host = el("select", {}, hostOptions(await api("/agents")));
  if (ticket.host) host.value = ticket.host;
  const fields = playbookFields("assign");
  const form = el("details", {}, el("summary", {}, "Investigate again"),
    el("div", { class: "stack" }, el("label", {}, "Computer", host), ...fields.nodes,
      action("Investigate", async () => {
        await post(`/tickets/${ticket.id}/assign`, { host: host.value, playbook: fields.playbook(), params: fields.params() });
        assignForms.delete(ticket.id);
        await draw();
      }, true)));
  assignForms.set(ticket.id, form);
  return form;
}

// ---- computers ----------------------------------------------------------------

let fleetResults = null;
async function agentsView() {
  const agents = await api("/agents");
  const percent = (value) => (value === undefined ? "–" : `${Math.round(value)}%`);
  const rows = agents.map((a) => {
    const t = a.online ? a.telemetry : {}; // Old readings would look current.
    const disk = Math.max(...(t.disks || []).map((d) => d.used_percent), 0);
    return el("tr", {},
      el("td", {}, el("strong", {}, a.id), el("div", { class: "small muted" }, `${a.os_family}${a.read_only ? ", read-only" : ""}`)),
      el("td", {}, el("span", { class: `badge ${a.online ? "good" : ""}` }, a.online ? "Online" : "Offline"),
        a.online ? null : el("div", { class: "small muted" }, `Last seen ${when(a.last_seen)}`)),
      el("td", { class: "num" }, percent(t.cpu_percent)),
      el("td", { class: "num" }, percent(t.memory_percent)),
      el("td", { class: "num" }, t.disks ? percent(disk) : "–"),
      el("td", {}, el("div", { class: "row" },
        action("Copy help link", () => navigator.clipboard.writeText(new URL(a.help_link, location.origin).href)),
        a.online ? null : action("Remove", async () => {
          if (confirm(`Remove ${a.id}? It can enrol again later.`)) { await api(`/agents/${a.id}`, { method: "DELETE" }); await draw(); }
        }))));
  });
  const results = fleetResults && el("div", { class: "stack" }, Object.entries(fleetResults).map(([id, r]) =>
    el("details", {}, el("summary", {}, `${id}: ${r.ok ? `answered in ${r.seconds}s` : r.error}`),
      r.ok ? el("pre", {}, r.data.recent_errors || "No recent errors.") : null)));
  return el("section", { class: "panel stack" },
    el("div", { class: "row spread" }, el("h2", {}, "Computers"),
      agents.some((a) => a.online) ? action("Check all now", async () => { fleetResults = (await post("/fleet/health")).results; await draw(); }) : null),
    agents.length
      ? el("div", { class: "scroll" }, el("table", {},
          el("thead", {}, el("tr", {}, ["Computer", "Status", "Processor", "Memory", "Fullest disk", ""].map((h) => el("th", { scope: "col" }, h)))),
          el("tbody", {}, rows)))
      : el("p", { class: "muted" }, "No computers yet. Run the install script on a computer with the agent role and this Hub's address."),
    results);
}

// ---- news and outages -----------------------------------------------------------

const KINDS = { windows: "Windows update", outage: "Outage", exploited: "Security" };
function alertCard(a) {
  const loud = !a.dismissed && !a.old && (a.status === "major" || a.status === "critical");
  const names = a.computers.map((c) => el("li", {}, el("strong", {}, c.id), c.detail ? `: ${c.detail}` : ""));
  return el("article", { class: "panel stack" },
    el("div", { class: "row spread" }, el("h3", {}, a.title),
      el("span", { class: `badge ${loud ? "bad" : a.status.startsWith("resolved") ? "good" : "warn"}` }, `${KINDS[a.kind]}: ${a.status}`)),
    el("p", { class: "small muted" }, `${a.subject}${a.since ? `, since ${a.since.replace("T", " ")}` : ""}${a.old ? ". This source has not answered lately, so this may be over." : ""}`),
    el("p", {}, a.advice),
    names.length > 3 ? el("details", {}, el("summary", {}, `${names.length} computers to check for “${a.title}”`), el("ul", {}, names))
      : names.length ? el("ul", {}, names)
      : el("p", { class: "small muted" }, "No computer has its app, but the service is on your list."),
    el("div", { class: "row" },
      a.url.startsWith("https://") ? el("a", { class: "button", href: a.url, target: "_blank", rel: "noopener noreferrer" }, "Read the notice") : null,
      action(a.dismissed ? "Show again" : "Dismiss", () => post("/watch/dismiss", { id: a.id, dismissed: !a.dismissed }).then(draw))));
}

let appsBox = null;
function appsPanel() {
  // Kept between redraws, so a live update never wipes the search.
  if (appsBox) return appsBox;
  const search = el("input", { type: "search", maxlength: "120", placeholder: "Search by name", "aria-label": "Search apps" });
  const count = el("p", { class: "small muted", role: "status" });
  const rows = el("tbody", {});
  let latest = 0;
  const refresh = async () => {
    const mine = ++latest;
    const list = await api(`/watch/apps?search=${encodeURIComponent(search.value)}`);
    if (mine !== latest) return; // A newer search has started.
    const more = list.found > list.apps.length ? `, showing the ${list.apps.length} most common` : "";
    count.textContent = search.value.trim() ? `${list.found} of ${list.total} apps match${more}.` : `${list.total} apps${more}.`;
    rows.replaceChildren(...list.apps.map((a) => el("tr", {}, el("td", {}, a.name), el("td", { class: "num" }, String(a.on)),
      el("td", {}, a.service ? `Yes, ${a.service}` : "No status feed"))));
  };
  let typing = 0;
  search.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => attempt(null, refresh), 250); });
  appsBox = el("details", { class: "panel", ontoggle: (e) => e.currentTarget.open && attempt(null, refresh) },
    el("summary", {}, "All installed apps"),
    el("div", { class: "stack" },
      el("p", { class: "small muted" }, "Every app is compared with the list of security holes under attack. Outages can be watched only where the provider has a status feed."),
      search, count,
      el("div", { class: "scroll" }, el("table", {},
        el("thead", {}, el("tr", {}, ["App", "Computers", "Outages watched"].map((h) => el("th", { scope: "col" }, h)))), rows))));
  return appsBox;
}

async function watchView() {
  const w = await api("/watch");
  if (!w.enabled) {
    return el("section", { class: "panel stack" }, el("h2", {}, "News and outages"),
      el("p", {}, "This is off. Set ", el("code", {}, "watch.enabled: true"), " in the Hub's config to be warned about bad Windows updates, outages, and security holes under attack."),
      el("p", { class: "muted" }, "It only warns. It never changes a computer."));
  }
  const open = w.alerts.filter((a) => !a.dismissed);
  const hidden = w.alerts.filter((a) => a.dismissed);
  const failing = w.sources.filter((s) => s.error);
  const waiting = w.sources.some((s) => !s.worked && !s.error);
  const table = (heads, rows) => el("div", { class: "scroll" }, el("table", {},
    el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col" }, h)))), el("tbody", {}, rows)));
  const quiet = waiting ? "Reading the sources for the first time." : failing.length ? "No alerts from the sources that answered." : "Nothing affects your computers right now.";
  return el("section", { class: "stack" },
    failing.length ? el("p", { class: "error" }, `${failing.length} of ${w.sources.length} sources could not be read, so an alert may be missing. See the list of sources below.`) : null,
    w.collects_apps ? null : el("p", { class: "panel" }, "App lists are off, so only the services you listed are watched. Set ", el("code", {}, "watch.collect_apps: true"), " to match news to your computers."),
    w.computers_without_apps.length ? el("p", { class: "small muted" }, `No app list yet from: ${w.computers_without_apps.join(", ")}. An older agent needs an update to send one.`) : null,
    open.length ? open.map(alertCard) : el("p", { class: "panel" }, quiet),
    hidden.length ? el("details", {}, el("summary", {}, "Dismissed alerts"), el("div", { class: "stack" }, hidden.map(alertCard))) : null,
    w.collects_apps ? appsPanel() : null,
    el("details", { class: "panel", open: failing.length > 0 }, el("summary", {}, "Sources"),
      table(["Source", "Last read", "Problem"], w.sources.map((s) => el("tr", {},
        el("td", {}, el("a", { href: s.page, target: "_blank", rel: "noopener noreferrer" }, s.name)),
        el("td", {}, s.worked ? when(s.worked * 1000) : "Not yet"), el("td", {}, s.error || "None"))))));
}

// ---- known fixes ----------------------------------------------------------------

async function issuesView() {
  const cards = await api("/issues");
  if (!cards.length) return el("p", { class: "muted" }, "Nothing here yet. Each problem SentinelLoop finds is saved with its proven fix.");
  const list = el("div", { class: "panel" }, el("ul", { class: "list" }, cards.map((c) =>
    el("li", {}, el("button", { class: "item", type: "button", "aria-current": String(c.id === state.issue), onclick: () => { state.issue = c.id; draw(); } },
      el("span", { class: "row spread" }, el("strong", {}, c.id), badge(c.status)),
      el("p", {}, c.title),
      el("span", { class: "small muted" }, `Seen ${c.occurrences} time${c.occurrences === 1 ? "" : "s"}, last ${when(c.last_seen)}`))))));
  if (!cards.some((c) => c.id === state.issue)) return el("div", { class: "split" }, list, el("p", { class: "muted" }, "Pick an issue to see its cause and fix."));
  const c = await api(`/issues/${state.issue}`);
  const fact = (label, value) => (value ? el("div", {}, el("h3", {}, label), el("p", {}, value)) : null);
  return el("div", { class: "split" }, list, el("section", { class: "panel stack" },
    el("div", { class: "row spread" }, el("h2", {}, c.title), badge(c.status)),
    fact("Summary", c.summary), fact("Root cause", c.root_cause), fact("Proven fix", c.fix.description),
    c.fix.command ? el("pre", {}, c.fix.command) : null,
    c.fix.files.length ? fact("Changed files", c.fix.files.join(", ")) : null,
    fact("How it was checked", c.verification),
    el("details", {}, el("summary", {}, "Latest log"), el("pre", {}, c.latest_log || "No log saved."))));
}

// ---- bug search -----------------------------------------------------------------

async function runsView() {
  const runs = await api("/runs");
  const projects = state.overview.projects;
  const starter = projects.length
    ? el("div", { class: "row" }, projects.map((p) => action(`Check ${p}`, () => post("/runs", { project: p }).then(draw), true)))
    : el("p", { class: "muted" }, "Add a project under ", el("code", {}, "hub_projects"), " in the Hub's config to check it from here.");
  return el("section", { class: "stack" }, el("div", { class: "panel stack" }, el("h2", {}, "Search a project for bugs"), starter),
    runs.map((r) => el("article", { class: "panel stack" },
      el("div", { class: "row spread" }, el("h2", {}, r.project), badge(r.status)),
      r.summary ? el("p", {}, r.summary.message, r.summary.branch ? ` Changes are on ${r.summary.branch}.` : "") : null,
      r.approval ? el("div", { class: "stack" }, el("h3", {}, r.approval.title),
        r.approval.warning ? el("p", { class: "small muted" }, r.approval.warning) : null,
        el("pre", {}, r.approval.detail),
        el("div", { class: "row" },
          action("Approve change", () => post(`/runs/${r.id}/decision`, { approve: true }).then(draw), true),
          action("Turn down", () => post(`/runs/${r.id}/decision`, { approve: false }).then(draw)))) : null,
      el("details", { open: !r.summary }, el("summary", {}, `Log, started ${when(r.started)}`), el("pre", {}, r.lines.join("\n") || "Starting…")))));
}

// ---- activity -------------------------------------------------------------------

async function auditView() {
  const entries = await api("/audit");
  return el("section", { class: "panel stack" }, el("h2", {}, "Activity"),
    el("div", { class: "scroll" }, el("table", {},
      el("thead", {}, el("tr", {}, ["Time", "Event", "Details"].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, entries.map(({ time, event, ...rest }) => el("tr", {},
        el("td", { class: "num" }, when(time)), el("td", {}, event.replaceAll("_", " ")),
        el("td", {}, el("code", {}, Object.entries(rest).filter(([, v]) => v !== "").map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ")))))))));
}

// ---- shell ----------------------------------------------------------------------

const VIEWS = { tickets: ticketsView, agents: agentsView, watch: watchView, issues: issuesView, runs: runsView, audit: auditView };

async function draw() {
  const turn = ++drawing;
  state.overview = await api("/overview");
  const view = await VIEWS[state.tab]();
  if (turn !== drawing) return; // A newer redraw has started.
  const o = state.overview;
  byId("facts").replaceChildren(...[
    el("span", {}, el("strong", {}, `${o.agents_online} of ${o.agents_total}`), " computers online"),
    el("span", {}, el("strong", {}, String(o.tickets_waiting)), " waiting for approval"),
    el("span", {}, el("strong", {}, String(o.tickets_open)), " open tickets"),
    el("span", {}, el("strong", {}, String(o.known_fixes)), " known fixes"),
    o.alerts ? el("span", {}, el("strong", {}, String(o.alerts)), ` news alert${o.alerts === 1 ? "" : "s"}`) : null,
    el("span", {}, o.ai_problem ? "Local AI is off, using playbook rules" : `Local AI: ${o.model}`)].filter(Boolean));
  const open = [...byId("view").querySelectorAll("details[open] > summary")].map((s) => s.textContent);
  byId("view").replaceChildren(view);
  for (const summary of view.querySelectorAll("details > summary")) {
    if (open.includes(summary.textContent)) summary.parentElement.open = true;
  }
  byId("tabs").replaceChildren(...TABS.map(([key, label]) => el("button", {
    type: "button", role: "tab", "aria-selected": String(key === state.tab),
    onclick: () => { state.tab = key; attempt(null, draw); },
  }, label)));
}

function redraw() {
  // Do not redraw while someone is filling in a form or confirming a choice.
  const active = document.activeElement;
  if (active && active.matches("input, textarea, select")) return;
  attempt(null, draw);
}

let pending = 0;
function listen() {
  socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/dashboard`);
  const mine = socket;
  mine.onopen = () => mine.send(JSON.stringify({ token: state.token }));
  mine.onmessage = (event) => {
    const { topic } = JSON.parse(event.data);
    const wanted = { tickets: ["tickets"], agents: ["agents"], runs: ["runs"], watch: ["watch"] }[topic];
    if (!wanted?.includes(state.tab)) return;
    clearTimeout(pending);
    pending = setTimeout(redraw, 300);
  };
  mine.onclose = () => { if (state.token && mine === socket) setTimeout(listen, 3000); };
}

function signOut(message = "") {
  state.token = "";
  sessionStorage.removeItem("sentinelloop-admin");
  socket?.close();
  byId("app").hidden = true;
  byId("signin").hidden = false;
  byId("signin-error").textContent = message;
}

async function signIn() {
  await api("/overview");
  sessionStorage.setItem("sentinelloop-admin", state.token);
  byId("signin").hidden = true;
  byId("app").hidden = false;
  await draw();
  listen();
}

byId("signin-form").addEventListener("submit", (event) => {
  event.preventDefault();
  state.token = byId("token").value.trim();
  byId("token").value = "";
  byId("signin-error").textContent = "";
  signIn().catch((error) => { if (state.token) byId("signin-error").textContent = error.message; });
});
byId("signout").addEventListener("click", () => signOut());
if (state.token) signIn().catch(() => signOut());
else byId("signin").hidden = false;
