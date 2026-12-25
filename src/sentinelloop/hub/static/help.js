"use strict";

const byId = (id) => document.getElementById(id);
const STORE = "sentinelloop-ticket";
const LABELS = {
  ticket: "Ticket",
  issue: "Issue",
  status: "Status",
  root_cause: "Root cause",
  proposed_fix: "Proposed fix",
  clean_checks: "Clean checks",
};
let current = null;
let timer = 0;

// The enrolment link puts the computer's key after "#", so it never reaches server logs.
function deviceKey() {
  const fromLink = new URLSearchParams(location.hash.slice(1)).get("d");
  if (fromLink) {
    localStorage.setItem("sentinelloop-device", fromLink);
    history.replaceState(null, "", location.pathname);
  }
  return localStorage.getItem("sentinelloop-device") || "";
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (current) headers["X-Ticket-Key"] = current.key;
  const response = await fetch(`/api/portal${path}`, { ...options, headers });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(typeof body.detail === "string" ? body.detail : "That did not work. Please try again.");
    error.status = response.status;
    throw error;
  }
  return body;
}

async function deviceFacts() {
  const facts = {
    browser: navigator.userAgent,
    language: navigator.language,
    online: navigator.onLine,
    screen: `${screen.width}x${screen.height}`,
  };
  if (navigator.connection) facts.connection = navigator.connection.effectiveType;
  if (navigator.deviceMemory) facts.memory_gb = navigator.deviceMemory;
  if (navigator.getBattery) {
    const battery = await navigator.getBattery().catch(() => null);
    if (battery) facts.battery_percent = Math.round(battery.level * 100);
  }
  if (navigator.storage?.estimate) {
    const { usage = 0, quota = 0 } = await navigator.storage.estimate().catch(() => ({}));
    if (quota) facts.browser_storage_used_percent = Math.round((usage / quota) * 100);
  }
  return facts;
}

// Shrink the photo first, so that large phone pictures upload quickly.
async function readPhoto(file) {
  if (!file) return "";
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  return canvas.toDataURL("image/jpeg", 0.85);
}

function render(ticket) {
  const { view, technical } = ticket;
  byId("ask").hidden = true;
  byId("status").hidden = false;
  byId("working").hidden = !["working", "fixing"].includes(view.state);
  if (byId("message").textContent !== view.message) byId("message").textContent = view.message;
  byId("steps").hidden = view.steps.length === 0;
  byId("steps").replaceChildren(
    ...view.steps.map((step) => Object.assign(document.createElement("li"), { textContent: step })),
  );
  byId("action").hidden = !view.button;
  byId("action").disabled = false;
  byId("action").textContent = view.button || "";
  byId("restart").hidden = !ticket.done;
  byId("technical").replaceChildren(
    ...Object.entries(LABELS)
      .filter(([key]) => technical[key])
      .flatMap(([key, label]) => [
        Object.assign(document.createElement("dt"), { textContent: label }),
        Object.assign(document.createElement("dd"), { textContent: technical[key] }),
      ]),
  );
}

function follow() {
  clearTimeout(timer);
  timer = setTimeout(async () => {
    try {
      const ticket = await api(`/tickets/${current.id}`);
      byId("status-error").textContent = "";
      render(ticket);
      if (ticket.view.state !== "fixed") follow();
    } catch (error) {
      if (error.status === 404) return restart();
      byId("status-error").textContent = "We lost the connection. Trying again…";
      follow();
    }
  }, 2000);
}

function restart() {
  clearTimeout(timer);
  sessionStorage.removeItem(STORE);
  current = null;
  byId("form").reset();
  byId("status").hidden = true;
  byId("ask").hidden = false;
}

byId("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button[type=submit]");
  button.disabled = true;
  byId("form-error").textContent = "";
  try {
    const ticket = await api("/tickets", {
      method: "POST",
      body: JSON.stringify({
        symptom: new FormData(event.target).get("symptom"),
        note: byId("note").value,
        device_key: deviceKey(),
        device: await deviceFacts(),
        photo: await readPhoto(byId("photo").files[0]),
      }),
    });
    current = { id: ticket.id, key: ticket.key };
    sessionStorage.setItem(STORE, JSON.stringify(current));
    render(ticket);
    byId("message").focus();
    follow();
  } catch (error) {
    byId("form-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

byId("action").addEventListener("click", async () => {
  const path = byId("action").textContent === "Fix It Now" ? "fix" : "check-again";
  byId("action").disabled = true;
  try {
    render(await api(`/tickets/${current.id}/${path}`, { method: "POST", body: "{}" }));
    byId("action").hidden = true;
  } catch (error) {
    byId("status-error").textContent = error.message;
    byId("action").disabled = false;
  }
  follow();
});

byId("restart").addEventListener("click", restart);

deviceKey();
api("/config")
  .then((config) => { byId("photo-field").hidden = !config.photos; })
  .catch(() => {});
const saved = sessionStorage.getItem(STORE);
if (saved) {
  current = JSON.parse(saved);
  api(`/tickets/${current.id}`).then((ticket) => { render(ticket); follow(); }).catch(restart);
}
