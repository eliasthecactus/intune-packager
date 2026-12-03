"use strict";

const $ = (id) => document.getElementById(id);
const sections = ["login", "new-job", "progress", "result", "failed", "settings"];
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } },
  del(k) { try { localStorage.removeItem(k); } catch { /* ignore */ } },
};

let cfg = null;
let files = []; // {file, path}
let pollTimer = null;
let eventCount = 0;
let allEvents = [];
let mode = store.get("mode") === "remediation" ? "remediation" : "app";

const MODES = {
  app: {
    title: "Package an app for Intune",
    hint: "EXE, MSI, MSIX, ZIP, scripts, config files … (optional)",
    placeholder: 'e.g. "Install for all users, no desktop shortcut, server address is app.example.com"\nor just a product name: "Google Chrome Enterprise x64"\nor extra parameters, license values, how detection should work …',
    submit: "Create package",
    again: "Package another app",
    empty: "Upload files or describe what you need (or both).",
  },
  remediation: {
    title: "Create an Intune Remediation",
    hint: "Existing scripts, logs, .reg exports … (optional)",
    placeholder: 'e.g. "Check that OneDrive Known Folder Move is enabled and turn it on if not"\nor "Clear the Teams cache when it is larger than 1 GB"\nor "Detect devices where BitLocker recovery keys are not backed up to Entra ID and back them up"',
    submit: "Create scripts",
    again: "Create another remediation",
    empty: "Describe what the remediation should check and fix.",
  },
};

// "Test while packaging": the AI tests its package on a runner and fixes what fails
let autotestRunners = [];
async function loadAutotest() {
  try { autotestRunners = await api("/api/test-runners"); } catch { autotestRunners = []; }
  const sel = $("autotest-runner");
  sel.innerHTML = '<option value="">Don\'t test</option>';
  autotestRunners.forEach((r) => {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = `${r.name} · ${r.online ? "online" : r.checked ? "offline" : "not checked"}`;
    sel.appendChild(o);
  });
  const saved = store.get("autotest");
  if (saved && autotestRunners.some((r) => r.id === saved)) sel.value = saved;
  syncAutotestImages();
  $("autotest-hint").textContent = `The AI installs its package on the runner like Intune does, fixes what fails and tests again (max. ${cfg.agent_max_tests} tests, a few minutes each). With several images it can confirm missing runtimes.`;
  $("autotest-wrap").hidden = mode !== "app" || !autotestRunners.length;
}
function syncAutotestImages() {
  const r = autotestRunners.find((x) => x.id === $("autotest-runner").value) || {};
  const images = r.images || [];
  const sel = $("autotest-image");
  sel.innerHTML = "";
  images.forEach((name) => { const o = document.createElement("option"); o.value = name; o.textContent = name; sel.appendChild(o); });
  const saved = store.get("autotestImage");
  if (saved && images.includes(saved)) sel.value = saved;
  else if (r.default_image && images.includes(r.default_image)) sel.value = r.default_image;
  sel.hidden = images.length < 2;
}
$("autotest-runner").addEventListener("change", () => { store.set("autotest", $("autotest-runner").value); syncAutotestImages(); });
$("autotest-image").addEventListener("change", () => store.set("autotestImage", $("autotest-image").value));

function setMode(m) {
  mode = m;
  store.set("mode", m);
  const t = MODES[m];
  document.querySelectorAll(".mode-switch [data-mode]").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.mode === m)));
  $("job-title").textContent = t.title;
  $("job-intro-app").hidden = m !== "app";
  $("job-intro-remediation").hidden = m !== "remediation";
  $("drop-hint").textContent = t.hint;
  $("description").placeholder = t.placeholder;
  $("desc-optional").hidden = m !== "app";
  $("bundle-wrap").hidden = m !== "app";
  $("autotest-wrap").hidden = m !== "app" || !autotestRunners.length;
  $("submit").textContent = t.submit;
  $("form-error").hidden = true;
}
document.querySelectorAll(".mode-switch [data-mode]").forEach((b) => b.addEventListener("click", () => setMode(b.dataset.mode)));
document.querySelector(".mode-switch").addEventListener("keydown", (e) => {
  if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
  e.preventDefault();
  setMode(mode === "app" ? "remediation" : "app");
  document.querySelector(`.mode-switch [data-mode="${mode}"]`).focus();
});
setMode(mode);

// Two tabs: the packager (whichever of its views is current) and the settings. A packager view that changes
// while the settings are open (a job finishes) is remembered and shown when the user comes back.
let activeTab = "packager";
let packagerView = "new-job";
function show(id) {
  if (id === "settings") activeTab = "settings";
  else if (id !== "login") packagerView = id;
  const target = id === "login" ? "login" : activeTab === "settings" ? "settings" : id;
  sections.forEach((s) => { $(s).hidden = s !== target; });
  $("nav").hidden = target === "login";
  document.querySelectorAll(".nav-tab").forEach((a) => {
    if (a.dataset.tab === (target === "settings" ? "settings" : "packager")) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
}

function goPackager() {
  const fromSettings = activeTab === "settings";
  activeTab = "packager";
  show(packagerView);
  if (!fromSettings || !cfg) return;
  loadAutotest(); // runners may have been added or checked
  const jobId = $("download").getAttribute("href")?.match(/jobs\/([0-9a-f]{32})/)?.[1];
  if (packagerView === "result" && jobId && window.renderTests) window.renderTests(jobId);
}

function route() {
  if (!cfg || (cfg.auth_required && !cfg.authenticated)) return;
  if (location.hash === "#settings" && window.openSettings) window.openSettings();
  else goPackager();
}
window.addEventListener("hashchange", route);

function fmtSize(n) {
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${i ? n.toFixed(1) : n} ${u[i]}`;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function api(path, opts = {}) {
  const res = await fetch(path, { credentials: "same-origin", ...opts });
  if (res.status === 401) { show("login"); throw new Error("auth"); }
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try { msg = (await res.json()).detail || msg; } catch { /* ignore */ }
    throw new Error(msg);
  }
  return res.json();
}

// ------------------------------------------------------------------ boot
async function boot() {
  cfg = await (await fetch("/api/config", { credentials: "same-origin" })).json();
  $("provider-text").textContent = cfg.provider;
  $("provider").title = `AI: ${cfg.provider}`;
  $("provider").hidden = false;
  $("logout").hidden = !cfg.auth_required || !cfg.authenticated;
  $("limit-hint").textContent = `Max. upload ${fmtSize(cfg.max_upload_mb * 1024 * 1024)}`;
  if (!cfg.configured) {
    $("config-error").hidden = false;
    $("config-error").textContent = "AI provider not configured: " + cfg.config_errors.join("; ");
  }
  if (cfg.auth_required && !cfg.authenticated) { show("login"); $("login-key").focus(); return; }
  loadAutotest();
  const jobId = store.get("jobId");
  if (jobId) startPolling(jobId);
  else show("new-job");
  if (location.hash === "#settings") route();
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("login-error").hidden = true;
  try {
    const res = await fetch("/api/login", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: $("login-key").value }),
    });
    if (!res.ok) {
      let msg = "Wrong access key";
      try { msg = (await res.json()).detail || msg; } catch { /* ignore */ }
      throw new Error(msg);
    }
    $("login-key").value = "";
    await boot();
  } catch (err) {
    $("login-error").textContent = err.message;
    $("login-error").hidden = false;
  }
});

$("logout").addEventListener("click", async () => {
  await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
  location.reload();
});

// ----------------------------------------------------------------- files
function addFiles(list) {
  for (const { file, path } of list) {
    if (/(^|\/)(\.DS_Store|Thumbs\.db|desktop\.ini)$/.test(path) || path.startsWith("__MACOSX/")) continue;
    if (!files.some((f) => f.path === path)) files.push({ file, path });
  }
  renderFiles();
}

function renderFiles() {
  const ul = $("file-list");
  ul.innerHTML = "";
  files.slice(0, 500).forEach((f, i) => {
    const li = document.createElement("li");
    li.innerHTML = `<span class="name">${esc(f.path)}</span><span><span class="size">${fmtSize(f.file.size)}</span> <button type="button" aria-label="Remove">✕</button></span>`;
    li.querySelector("button").addEventListener("click", () => { files.splice(i, 1); renderFiles(); });
    ul.appendChild(li);
  });
  const total = files.reduce((s, f) => s + f.file.size, 0);
  $("file-summary").textContent = `${files.length} file(s), ${fmtSize(total)}` + (files.length > 500 ? " (showing first 500)" : "");
  $("file-list-wrap").hidden = files.length === 0;
}

$("pick-files").addEventListener("click", () => $("file-input").click());
$("pick-folder").addEventListener("click", () => $("folder-input").click());
$("file-input").addEventListener("change", (e) => { addFiles([...e.target.files].map((f) => ({ file: f, path: f.name }))); e.target.value = ""; });
$("folder-input").addEventListener("change", (e) => { addFiles([...e.target.files].map((f) => ({ file: f, path: f.webkitRelativePath || f.name }))); e.target.value = ""; });
$("clear-files").addEventListener("click", () => { files = []; renderFiles(); });

const dz = $("dropzone");
["dragenter", "dragover"].forEach((t) => dz.addEventListener(t, (e) => { e.preventDefault(); dz.classList.add("drag"); }));
["dragleave", "drop"].forEach((t) => dz.addEventListener(t, (e) => { e.preventDefault(); dz.classList.remove("drag"); }));
dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("file-input").click(); } });
dz.addEventListener("drop", async (e) => {
  const items = [...(e.dataTransfer.items || [])];
  const entries = items.map((it) => it.webkitGetAsEntry && it.webkitGetAsEntry()).filter(Boolean);
  if (!entries.length) { addFiles([...e.dataTransfer.files].map((f) => ({ file: f, path: f.name }))); return; }
  const out = [];
  await Promise.all(entries.map((en) => walk(en, "", out)));
  addFiles(out);
});

function walk(entry, prefix, out) {
  return new Promise((resolve) => {
    if (entry.isFile) {
      entry.file((f) => { out.push({ file: f, path: prefix + f.name }); resolve(); }, () => resolve());
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const all = [];
      const read = () => reader.readEntries(async (batch) => {
        if (!batch.length) {
          await Promise.all(all.map((c) => walk(c, `${prefix}${entry.name}/`, out)));
          resolve();
        } else { all.push(...batch); read(); }
      }, () => resolve());
      read();
    } else resolve();
  });
}

// ---------------------------------------------------------------- submit
$("job-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const description = $("description").value.trim();
  $("form-error").hidden = true;
  if (!description && (mode === "remediation" || !files.length)) {
    $("form-error").textContent = MODES[mode].empty;
    $("form-error").hidden = false;
    return;
  }
  const fd = new FormData();
  fd.append("mode", mode);
  if (mode === "app" && $("bundle-deps").checked) fd.append("bundle_dependencies", "1");
  if (mode === "app" && !$("autotest-wrap").hidden && $("autotest-runner").value) {
    fd.append("test_runner", $("autotest-runner").value);
    if (!$("autotest-image").hidden) fd.append("test_image", $("autotest-image").value);
  }
  fd.append("description", description);
  fd.append("paths", JSON.stringify(files.map((f) => f.path)));
  files.forEach((f) => fd.append("files", f.file, f.file.name));

  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/jobs");
  xhr.withCredentials = true;
  $("submit").disabled = true;
  $("upload-progress").hidden = !files.length;
  xhr.upload.addEventListener("progress", (ev) => {
    if (ev.lengthComputable) $("upload-progress").firstElementChild.style.width = `${(ev.loaded / ev.total) * 100}%`;
  });
  xhr.onload = () => {
    $("submit").disabled = false;
    $("upload-progress").hidden = true;
    let data = {};
    try { data = JSON.parse(xhr.responseText); } catch { /* ignore */ }
    if (xhr.status === 401) { show("login"); return; }
    if (xhr.status >= 400 || !data.id) {
      $("form-error").textContent = data.detail || `Upload failed (HTTP ${xhr.status})`;
      $("form-error").hidden = false;
      return;
    }
    store.set("jobId", data.id);
    startPolling(data.id);
  };
  xhr.onerror = () => {
    $("submit").disabled = false;
    $("upload-progress").hidden = true;
    $("form-error").textContent = "Upload failed (network error or upload too large for a proxy in front of the app).";
    $("form-error").hidden = false;
  };
  xhr.send(fd);
});

// --------------------------------------------------------------- polling
function startPolling(jobId) {
  eventCount = 0;
  allEvents = [];
  $("events").innerHTML = "";
  $("working-live").innerHTML = "";
  $("working-live").hidden = true;
  show("progress");
  clearTimeout(pollTimer);
  poll(jobId);
}

async function poll(jobId) {
  let data;
  try {
    data = await api(`/api/jobs/${jobId}?since=${eventCount}`);
  } catch (err) {
    if (err.message === "auth") return;
    if (/not found/i.test(err.message)) { store.del("jobId"); show("new-job"); return; }
    pollTimer = setTimeout(() => poll(jobId), 4000);
    return;
  }
  data.events.forEach((ev) => { allEvents.push(ev); appendEvent($("events"), ev); });
  eventCount = data.next;
  $("elapsed").textContent = fmtTime(data.elapsed);
  if (data.status === "done") { renderResult(jobId, data); return; }
  if (data.status === "failed") { renderFailed(data); return; }
  if (window.renderWorkingLive) window.renderWorkingLive(jobId);
  pollTimer = setTimeout(() => poll(jobId), 1500);
}

function fmtTime(s) { return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; }

function appendEvent(list, ev) {
  const li = document.createElement("li");
  li.className = ev.type;
  li.innerHTML = `<span class="t">${fmtTime(Math.round(ev.t))}</span><span class="msg">${esc(ev.msg)}</span>`;
  list.appendChild(li);
  if (list.id === "events") li.scrollIntoView({ block: "nearest" });
}

function copyButton(text) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "link copy";
  b.textContent = "Copy";
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1500); } catch { /* ignore */ }
  });
  return b;
}

function quickItem(label, value, code = false) {
  const div = document.createElement("div");
  div.className = "item";
  div.innerHTML = `<div class="k"><span>${esc(label)}</span></div><div class="v${code ? " code" : ""}">${esc(value)}</div>`;
  div.querySelector(".k").appendChild(copyButton(value));
  return div;
}

function detectionText(rule) {
  switch (rule.type) {
    case "msi": return `MSI ${rule.msi_product_code}` + (rule.msi_product_version ? ` (version ${rule.msi_version_operator || "greaterThanOrEqual"} ${rule.msi_product_version})` : "");
    case "file": return `File: ${rule.path}\\${rule.file_or_folder} · ${rule.file_method}` + (rule.value ? ` ${rule.operator} ${rule.value}` : "");
    case "registry": return `Registry: ${rule.key_path}` + (rule.value_name ? ` · ${rule.value_name}` : "") + ` · ${rule.registry_method}` + (rule.value ? ` ${rule.operator} ${rule.value}` : "");
    case "script": return "Custom script (detection/detect.ps1 in the zip)";
    default: return JSON.stringify(rule);
  }
}

function renderResult(jobId, data) {
  store.del("jobId");
  const ui = data.result;
  if (ui.mode === "remediation") { renderRemediation(jobId, data); return; }
  $("restart").textContent = MODES.app.again;
  $("scripts").hidden = true;
  const r = ui.result || {};
  const app = r.app || {};
  $("result-title").textContent = app.name || "Result";
  $("result-sub").textContent = [app.publisher, app.version].filter(Boolean).join(" · ");
  const st = $("result-status");
  st.textContent = ui.feasible ? "Ready to upload" : "Not possible as requested";
  st.className = `status ${ui.feasible ? "ok" : "no"}`;
  const logo = $("result-logo");
  if (ui.logo) { logo.src = `/api/jobs/${jobId}/logo`; logo.hidden = false; } else logo.hidden = true;

  renderDependencies(ui.dependencies || []);
  const quick = $("quick");
  quick.innerHTML = "";
  if (ui.feasible) {
    quick.appendChild(quickItem("Install command", r.install_command || ""));
    quick.appendChild(quickItem("Uninstall command", r.uninstall_command || ""));
    (r.detection_rules || []).forEach((rule, i) => quick.appendChild(quickItem(`Detection rule ${i + 1}`, detectionText(rule))));
  }
  finishResult(jobId, data, ui);
  if (window.renderTests) window.renderTests(jobId);
}

const IMPACT = { install_fails: "Installation fails", app_fails: "App does not start", feature_limited: "Some features break" };
const PROVIDED = { preinstalled: "usually already on Windows", vendor_setup: "installed by the vendor setup", bundled: "bundled in this package" };

function renderDependencies(deps) {
  const box = $("deps");
  box.innerHTML = "";
  const todo = deps.filter((d) => (d.provided_by || "intune_dependency") === "intune_dependency");
  const info = deps.filter((d) => !todo.includes(d));
  box.hidden = !deps.length;
  if (!deps.length) return;
  box.className = `deps ${todo.length ? "warn" : "info"}`;
  const head = document.createElement("p");
  head.className = "deps-head";
  head.textContent = todo.length
    ? `Needs ${todo.length} prerequisite${todo.length > 1 ? "s" : ""} first. Package ${todo.length > 1 ? "each" : "it"} as its own Win32 app and add ${todo.length > 1 ? "them" : "it"} under Dependencies (Automatically install).`
    : "Prerequisites (nothing to deploy separately):";
  box.appendChild(head);
  const ul = document.createElement("ul");
  [...todo, ...info].forEach((d) => {
    const li = document.createElement("li");
    const meta = [d.min_version && `≥ ${d.min_version}`, d.architecture && d.architecture !== "any" && d.architecture].filter(Boolean).join(" · ");
    const tag = todo.includes(d) ? `<span class="impact">${esc(IMPACT[d.impact] || "Required")} without it</span>` : `<span class="muted">${esc(PROVIDED[d.provided_by] || d.provided_by)}</span>`;
    li.innerHTML = `<strong>${esc(d.name)}</strong>${meta ? ` <span class="muted small">${esc(meta)}</span>` : ""} ${tag}` +
      (d.reason ? `<div class="muted small">${esc(d.reason)}</div>` : "");
    if (d.download_url && /^https:\/\//i.test(d.download_url)) {
      const a = document.createElement("a");
      a.href = d.download_url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "small";
      a.textContent = "Official download";
      li.appendChild(a);
    }
    ul.appendChild(li);
  });
  box.appendChild(ul);
}

function renderRemediation(jobId, data) {
  $("deps").hidden = true;
  $("tests").hidden = true;
  const ui = data.result;
  const r = ui.result || {};
  $("result-title").textContent = r.name || "Remediation";
  $("result-sub").textContent = ["Intune Remediation", r.publisher].filter(Boolean).join(" · ");
  const st = $("result-status");
  st.textContent = ui.feasible ? "Ready to upload" : "Not possible as a remediation";
  st.className = `status ${ui.feasible ? "ok" : "no"}`;
  $("result-logo").hidden = true;
  $("restart").textContent = MODES.remediation.again;

  const quick = $("quick");
  quick.innerHTML = "";
  const scripts = $("scripts");
  scripts.innerHTML = "";
  scripts.hidden = !ui.feasible;
  if (ui.feasible) {
    const yn = (v) => (v ? "Yes" : "No");
    quick.appendChild(quickItem("Name", r.name || ""));
    if (r.description) quick.appendChild(quickItem("Description", r.description));
    quick.appendChild(quickItem("Settings",
      `Run this script using the logged-on credentials: ${yn(r.run_as_logged_on_user)}\n` +
      `Enforce script signature check: ${yn(r.enforce_signature_check)}\n` +
      `Run script in 64-bit PowerShell: ${yn(r.run_in_64bit)}`));
    if (ui.schedule) quick.appendChild(quickItem("Schedule (suggestion)", ui.schedule));
    const sc = ui.scripts || {};
    scripts.appendChild(quickItem("detect.ps1", sc["detect.ps1"] || "", true));
    if (sc["remediate.ps1"]) scripts.appendChild(quickItem("remediate.ps1", sc["remediate.ps1"], true));
  }
  finishResult(jobId, data, ui);
}

function finishResult(jobId, data, ui) {
  $("download").href = `/api/jobs/${jobId}/download`;
  $("download").setAttribute("download", ui.zip_name);
  const u = data.usage;
  $("usage").textContent = u ? `${u.requests} AI requests · ${(u.input_tokens / 1000).toFixed(0)}k input / ${(u.output_tokens / 1000).toFixed(0)}k output tokens` + (u.cost_usd ? ` · ~$${u.cost_usd.toFixed(2)}` : "") + ` · ${fmtTime(data.elapsed)} min` : "";
  $("readme").innerHTML = renderMarkdown(ui.readme || "");
  const fin = $("events-final");
  fin.innerHTML = "";
  allEvents.forEach((ev) => appendEvent(fin, ev));
  show("result");
}

function renderFailed(data) {
  store.del("jobId");
  $("failed-msg").textContent = data.error || "Unknown error";
  const list = $("events-failed");
  list.innerHTML = "";
  allEvents.forEach((ev) => appendEvent(list, ev));
  show("failed");
}

function restart() {
  files = [];
  renderFiles();
  $("description").value = "";
  setMode(mode);
  show("new-job");
}
$("restart").addEventListener("click", restart);
$("restart-failed").addEventListener("click", () => show("new-job"));

// ------------------------------------------------------- tiny markdown
function inline(text) {
  let s = esc(text);
  s = s.replace(/``(.+?)``|`([^`]+)`/g, (_, a, b) => `<code>${a ?? b}</code>`);
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  return s;
}

function renderMarkdown(md) {
  const lines = md.split("\n");
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^#{1,3} /.test(line)) {
      const level = line.match(/^#+/)[0].length;
      out.push(`<h${level}>${inline(line.slice(level + 1))}</h${level}>`);
      i++;
    } else if (line.startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) { rows.push(lines[i]); i++; }
      const cells = (r) => r.replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map((c) => inline(c.trim().replace(/\\\|/g, "|")));
      const body = rows.filter((r) => !/^\|(\s*:?-+:?\s*\|)+$/.test(r));
      const head = cells(body.shift() || "");
      const headHtml = head.some((c) => c) ? `<thead><tr>${head.map((c) => `<th>${c}</th>`).join("")}</tr></thead>` : "";
      out.push(`<table>${headHtml}<tbody>${body.map((r) => `<tr>${cells(r).map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`);
    } else if (/^- /.test(line)) {
      const items = [];
      while (i < lines.length && /^- /.test(lines[i])) { items.push(`<li>${inline(lines[i].slice(2))}</li>`); i++; }
      out.push(`<ul>${items.join("")}</ul>`);
    } else if (line.startsWith("> ")) {
      out.push(`<blockquote>${inline(line.slice(2))}</blockquote>`);
      i++;
    } else if (line.trim()) {
      out.push(`<p>${inline(line)}</p>`);
      i++;
    } else i++;
  }
  return out.join("\n");
}

boot().catch((err) => { if (err.message !== "auth") { show("new-job"); } });
