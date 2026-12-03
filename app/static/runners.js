"use strict";
// Test runners: settings page (admin) and "Test on a real Windows" on the result page.
// Uses helpers from app.js: $, esc, api, show, sections, cfg, renderMarkdown, fmtTime, copyButton.

(() => {
  let types = [];
  let runnerCache = [];
  let returnTo = "new-job";
  let testTimer = null;
  const liveOpen = new Set(); // tests whose live view is open

  const json = (method, body) => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  function el(tag, attrs = {}, html = "") {
    const e = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (k === "class") e.className = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v === true ? "" : v);
    });
    if (html) e.innerHTML = html;
    return e;
  }

  function timeAgo(ts) {
    if (!ts) return "";
    const s = Math.round(Date.now() / 1000 - ts);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  }

  // ------------------------------------------------------------ settings
  async function openSettings() {
    const current = sections.find((s) => s !== "settings" && !$(s).hidden);
    if (current) returnTo = current;
    show("settings");
    await loadSettings();
  }

  async function loadSettings() {
    $("settings-error").hidden = true;
    $("runner-editor").hidden = true;
    try {
      [types, runnerCache] = await Promise.all([api("/api/runner-types"), api("/api/runners")]);
    } catch (err) {
      if (/admin key/i.test(err.message)) {
        $("runners-area").hidden = true;
        $("admin-login").hidden = false;
        $("admin-key").focus();
        return;
      }
      if (err.message !== "auth") { $("settings-error").textContent = err.message; $("settings-error").hidden = false; }
      return;
    }
    $("admin-login").hidden = true;
    $("runners-area").hidden = false;
    renderRunnerList();
  }

  $("settings-btn").addEventListener("click", openSettings);
  $("settings-close").addEventListener("click", () => {
    show(returnTo);
    const jobId = $("download").getAttribute("href")?.match(/jobs\/([0-9a-f]{32})/)?.[1];
    if (returnTo === "result" && jobId) window.renderTests(jobId);
  });
  $("runner-add").addEventListener("click", () => renderEditor(null));

  $("admin-login").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("admin-error").hidden = true;
    try {
      await api("/api/admin/login", json("POST", { key: $("admin-key").value }));
      $("admin-key").value = "";
      await loadSettings();
    } catch (err) {
      $("admin-error").textContent = err.message;
      $("admin-error").hidden = false;
    }
  });

  function statusPill(st) {
    if (!st || !st.checked) return '<span class="pill">Not checked</span>';
    return st.online ? '<span class="pill ok">Online</span>' : '<span class="pill err">Offline</span>';
  }

  function renderRunnerList() {
    const list = $("runner-list");
    list.innerHTML = "";
    $("runner-count").textContent = runnerCache.length ? `${runnerCache.length} runner${runnerCache.length > 1 ? "s" : ""}` : "";
    if (!runnerCache.length) {
      list.appendChild(el("li", { class: "empty" },
        "<strong>No runners yet.</strong><br><span class=\"muted\">Add a Windows machine or a Linux VM host to test packages before they reach a pilot device.</span>"));
      return;
    }
    runnerCache.forEach((r) => {
      const st = r.status || {};
      const li = el("li", { class: "runner" });
      const warnings = (st.warnings || []).map((w) => `<li>${esc(w)}</li>`).join("");
      li.innerHTML = `
        <div class="runner-main">
          <div class="runner-title"><strong>${esc(r.name)}</strong> ${statusPill(st)}</div>
          <div class="muted small">${esc(r.type_label)}${r.summary ? " · " + esc(r.summary) : ""}${st.checked ? " · checked " + timeAgo(st.checked) : ""}</div>
          ${st.message ? `<div class="small">${esc(st.message)}</div>` : ""}
          ${warnings ? `<ul class="warn-list small">${warnings}</ul>` : ""}
        </div>`;
      const actions = el("div", { class: "runner-actions" });
      const check = el("button", { type: "button", class: "secondary" }, "Check");
      check.addEventListener("click", async () => {
        check.disabled = true;
        check.textContent = "Checking …";
        try {
          const updated = await api(`/api/runners/${r.id}/check`, json("POST"));
          runnerCache = runnerCache.map((x) => (x.id === r.id ? updated : x));
        } catch (err) { alert(err.message); }
        renderRunnerList();
      });
      actions.append(check, el("button", { type: "button", class: "secondary", onclick: () => renderEditor(r) }, "Edit"));
      actions.append(el("button", {
        type: "button", class: "link danger",
        onclick: async () => {
          if (!confirm(`Delete the runner "${r.name}"? Its key is deleted too; the test machine is not changed.`)) return;
          await api(`/api/runners/${r.id}`, { method: "DELETE" });
          runnerCache = runnerCache.filter((x) => x.id !== r.id);
          $("runner-editor").hidden = true;
          renderRunnerList();
        },
      }, "Delete"));
      li.appendChild(actions);
      list.appendChild(li);
    });
  }

  // ------------------------------------------------------------ editor
  function renderEditor(runner, typeId) {
    const box = $("runner-editor");
    box.hidden = false;
    box.innerHTML = "";
    const type = types.find((t) => t.type === (runner ? runner.type : typeId || (types.length === 1 ? types[0].type : null)));
    box.appendChild(el("h2", {}, runner ? `Edit ${esc(runner.name)}` : "Add runner"));

    if (!runner) {
      const grid = el("div", { class: "type-grid" });
      types.forEach((t) => {
        const card = el("button", { type: "button", class: `type-card${type && t.type === type.type ? " selected" : ""}`, "aria-pressed": String(!!type && t.type === type.type) });
        card.innerHTML = `<strong>${esc(t.label)}</strong><span class="muted small">${esc(t.description)}</span>
          <ul class="small">${t.requirements.map((q) => `<li>${esc(q)}</li>`).join("")}</ul>`;
        card.addEventListener("click", () => renderEditor(null, t.type));
        grid.appendChild(card);
      });
      box.appendChild(grid);
    }
    if (!type) return;

    const form = el("form", { class: "stack runner-form", novalidate: true });
    form.appendChild(field({ name: "__name", label: "Name", kind: "text", required: true, placeholder: "pkg-test-01" }, runner ? runner.name : ""));
    const groups = [];
    type.fields.forEach((f) => { if (!groups.includes(f.group)) groups.push(f.group); });
    groups.forEach((g) => {
      const fs = el("fieldset", {}, g ? `<legend>${esc(g)}</legend>` : "");
      type.fields.filter((f) => f.group === g).forEach((f) => {
        const value = runner ? runner.config[f.name] : f.default;
        fs.appendChild(field(f, value, runner && runner.secrets_set.includes(f.name)));
      });
      form.appendChild(fs);
    });
    const err = el("p", { class: "error-text", hidden: true });
    const row = el("div", { class: "row" });
    row.append(el("button", { type: "submit", class: "primary" }, runner ? "Save" : "Add runner"),
      el("button", { type: "button", class: "secondary", onclick: () => { box.hidden = true; } }, "Cancel"));
    form.append(err, row);
    box.appendChild(form);
    applyShowIf(form, type);
    form.addEventListener("change", () => applyShowIf(form, type));

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      err.hidden = true;
      const values = {};
      type.fields.forEach((f) => {
        const input = form.elements[f.name];
        if (!input) return;
        values[f.name] = f.kind === "checkbox" ? input.checked : input.value;
        const clear = form.elements[`${f.name}__clear`];
        if (clear && clear.checked) values[`${f.name}__clear`] = true;
      });
      const name = form.elements.__name.value.trim();
      try {
        const saved = runner
          ? await api(`/api/runners/${runner.id}`, json("PUT", { name, values }))
          : await api("/api/runners", json("POST", { type: type.type, name, values }));
        runnerCache = runner ? runnerCache.map((x) => (x.id === saved.id ? saved : x)) : [...runnerCache, saved];
        renderRunnerList();
        renderEditor(saved);
        if (!runner) box.querySelector(".key-panel")?.scrollIntoView({ block: "start", behavior: "smooth" });
      } catch (ex) {
        err.textContent = ex.message;
        err.hidden = false;
      }
    });

    if (runner) box.appendChild(keyPanel(runner, type));
  }

  function field(f, value, secretSaved = false) {
    const wrap = el("div", { class: "field", "data-field": f.name });
    const id = `rf-${f.name}`;
    const help = f.help ? `<span class="muted small">${esc(f.help)}</span>` : "";
    if (f.kind === "checkbox") {
      wrap.innerHTML = `<label class="check"><input type="checkbox" id="${id}" name="${esc(f.name)}"${value ? " checked" : ""}><span>${esc(f.label)}<br>${help}</span></label>`;
      return wrap;
    }
    wrap.appendChild(el("label", { for: id, class: "label" }, esc(f.label) + (f.required ? "" : ' <span class="muted">(optional)</span>')));
    let input;
    if (f.kind === "select") {
      input = el("select", { id, name: f.name });
      f.options.forEach(([v, l]) => input.appendChild(el("option", { value: v, selected: String(value ?? f.default) === v }, esc(l))));
    } else if (f.kind === "textarea") {
      input = el("textarea", { id, name: f.name, rows: 3, placeholder: f.placeholder });
      input.value = value ?? "";
    } else {
      input = el("input", {
        id, name: f.name, type: f.kind === "password" ? "password" : f.kind === "number" ? "number" : "text",
        placeholder: secretSaved ? "Saved. Leave empty to keep it." : f.placeholder, autocomplete: f.kind === "password" ? "new-password" : "off",
      });
      if (f.kind !== "password") input.value = value ?? "";
    }
    wrap.appendChild(input);
    if (secretSaved) wrap.appendChild(el("label", { class: "check small" }, `<input type="checkbox" name="${esc(f.name)}__clear"> Remove the saved value`));
    if (help) wrap.appendChild(el("div", {}, help));
    return wrap;
  }

  function applyShowIf(form, type) {
    const val = (name) => {
      const input = form.elements[name];
      if (!input) return "";
      return input.type === "checkbox" ? String(input.checked) : input.value;
    };
    type.fields.forEach((f) => {
      if (!f.show_if) return;
      const visible = Object.entries(f.show_if).every(([k, allowed]) => allowed.includes(val(k)));
      form.querySelector(`[data-field="${f.name}"]`).hidden = !visible;
    });
  }

  function keyPanel(runner, type) {
    const panel = el("div", { class: "key-panel" });
    panel.appendChild(el("h3", {}, "Connect the machine"));
    const setup = (type && type.setup_info) || { intro: "Run the setup script once on the target.", label: "Setup script", ext: "txt" };
    if (runner.public_key || (type && type.has_setup_script)) {
      panel.appendChild(el("p", { class: "small" },
        "1. " + esc(setup.intro).replace("{user}", `<code>${esc(runner.config.username || "")}</code>`)));
      const pk = el("div", { class: "item", hidden: !runner.public_key });
      if (runner.public_key) {
        pk.innerHTML = `<div class="k"><span>Public key · ${esc(runner.key_fingerprint || "")}</span></div><div class="v">${esc(runner.public_key)}</div>`;
        pk.querySelector(".k").appendChild(copyButton(runner.public_key));
      }
      const scriptBox = el("div", { class: "item", hidden: true });
      const actions = el("div", { class: "row wrap" });
      actions.appendChild(el("button", {
        type: "button", class: "secondary",
        onclick: async () => {
          const res = await fetch(`/api/runners/${runner.id}/setup-script`, { credentials: "same-origin" });
          const text = await res.text();
          scriptBox.innerHTML = `<div class="k"><span>${esc(setup.label)}</span></div>`;
          scriptBox.querySelector(".k").appendChild(copyButton(text));
          scriptBox.appendChild(el("pre", { class: "v code" })).textContent = text;
          const a = el("a", { class: "small", download: `setup-${runner.name.replace(/[^\w.-]+/g, "-")}.${setup.ext}` }, `Download as .${setup.ext}`);
          a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
          scriptBox.appendChild(a);
          scriptBox.hidden = false;
        },
      }, "Show setup script"));
      panel.append(pk, actions, scriptBox);
      if (runner.config.reset_mode === "ssh") {
        panel.appendChild(el("p", { class: "small muted" }, "For the reset, add the same public key to the hypervisor user's <code>authorized_keys</code>."));
      }
    }
    panel.appendChild(el("p", { class: "small" }, "2. " + esc((type && type.trust_text) || "Check the connection. On first contact the machine's host key is saved; later connections must present the same key.")));
    const hostKeys = Object.entries(runner.host_keys || {});
    if (hostKeys.length) {
      const hk = el("div", { class: "small muted" }, "Trusted keys: " + hostKeys.map(([h, fp]) => `<code>${esc(h)}</code> ${esc(fp)}`).join(" · "));
      hk.appendChild(el("button", {
        type: "button", class: "link",
        onclick: async () => {
          if (!confirm("Forget the saved host keys and certificates? Do this only after reinstalling the machine or renewing its certificate.")) return;
          const updated = await api(`/api/runners/${runner.id}/forget-host-keys`, json("POST"));
          runnerCache = runnerCache.map((x) => (x.id === updated.id ? updated : x));
          renderEditor(updated);
        },
      }, " Forget"));
      panel.appendChild(hk);
    }
    const out = el("div", { class: "small" });
    const btn = el("button", { type: "button", class: "primary" }, "Test connection");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Connecting …";
      try {
        const updated = await api(`/api/runners/${runner.id}/check`, json("POST"));
        runnerCache = runnerCache.map((x) => (x.id === updated.id ? updated : x));
        renderRunnerList();
        const st = updated.status;
        out.innerHTML = `${statusPill(st)} ${esc(st.message)}` + ((st.warnings || []).length ? `<ul class="warn-list">${st.warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : "");
      } catch (ex) { out.textContent = ex.message; }
      btn.disabled = false;
      btn.textContent = "Test connection";
    });
    panel.append(el("div", { class: "row" }), btn, out);
    return panel;
  }

  // ------------------------------------------------------------- tests
  const STATUS = { queued: ["Queued", ""], running: ["Running", "run"], passed: ["Passed", "ok"], failed: ["Problems found", "warn"], error: ["Could not run", "err"] };

  window.renderTests = async function renderTests(jobId) {
    clearTimeout(testTimer);
    const box = $("tests");
    let data, picks;
    try {
      const watching = [...liveOpen].join(",");
      [data, picks] = await Promise.all([api(`/api/jobs/${jobId}/tests${watching ? `?watch=${encodeURIComponent(watching)}` : ""}`), api("/api/test-runners")]);
    } catch { box.hidden = true; return; }
    if (!data.testable && !data.tests.length) { box.hidden = true; return; }
    box.hidden = false;
    box.innerHTML = '<h2>Test on a real Windows</h2>';

    if (!picks.length) {
      const p = el("p", { class: "muted small" }, "No test runner is set up yet. A runner installs this package on a Windows machine like Intune would and checks the detection rules. ");
      p.appendChild(el("button", { type: "button", class: "link", onclick: openSettings }, "Add a runner in Settings"));
      box.appendChild(p);
    } else if (data.testable) {
      const row = el("div", { class: "row wrap test-start" });
      const select = el("select", { "aria-label": "Runner" });
      picks.forEach((p) => select.appendChild(el("option", { value: p.id }, esc(`${p.name} · ${p.online ? "online" : p.checked ? "offline" : "not checked"} · ${p.message}`))));
      const firstOnline = picks.find((p) => p.online);
      if (firstOnline) select.value = firstOnline.id;
      const imageSelect = el("select", { "aria-label": "Image" });
      const syncImages = () => {
        const p = picks.find((x) => x.id === select.value) || {};
        const images = p.images || [];
        imageSelect.innerHTML = "";
        images.forEach((name) => imageSelect.appendChild(el("option", { value: name }, esc(name))));
        if (p.default_image && images.includes(p.default_image)) imageSelect.value = p.default_image;
        imageSelect.hidden = images.length < 2;
      };
      select.addEventListener("change", syncImages);
      syncImages();
      const go = el("button", { type: "button", class: "primary" }, data.tests.length ? "Test again" : "Run test");
      const err = el("p", { class: "error-text", hidden: true });
      go.addEventListener("click", async () => {
        go.disabled = true;
        err.hidden = true;
        try {
          await api(`/api/jobs/${jobId}/tests`, json("POST", { runner_id: select.value, image: imageSelect.hidden ? null : imageSelect.value }));
          await window.renderTests(jobId);
        } catch (ex) { err.textContent = ex.message; err.hidden = false; go.disabled = false; }
      });
      row.append(select, imageSelect, go);
      box.append(row, err);
    } else if (data.reason) {
      box.appendChild(el("p", { class: "muted small" }, esc(data.reason)));
    }

    [...data.tests].reverse().forEach((t) => box.appendChild(testCard(jobId, t)));
    if (data.tests.some((t) => t.status === "queued" || t.status === "running")) {
      testTimer = setTimeout(() => { if (!$("result").hidden) window.renderTests(jobId); }, 3000);
    }
  };

  // While the AI packages: the live view of the test it is running right now
  let workingLast = 0;
  let workingShown = "";
  window.renderWorkingLive = async function renderWorkingLive(jobId) {
    const box = $("working-live");
    if (!box || Date.now() - workingLast < 2500) return;
    workingLast = Date.now();
    let data;
    try {
      const watching = [...liveOpen].join(",");
      data = await api(`/api/jobs/${jobId}/tests${watching ? `?watch=${encodeURIComponent(watching)}` : ""}`);
    } catch { return; }
    const t = (data.tests || []).find((x) => x.status === "running");
    const key = t ? `${t.id}:${t.screen_time || ""}` : "";
    if (key === workingShown) return;
    workingShown = key;
    box.innerHTML = "";
    box.hidden = !t;
    if (t) box.appendChild(liveView(jobId, t, `Show the screen of test ${t.number} on ${t.runner_name}`));
  };

  // Live view: the runner takes a screenshot about every 10 s while the view is open
  function liveView(jobId, t, title = "Show the screen") {
    const det = el("details", { class: "live" }, `<summary>${esc(title)}</summary>`);
    det.open = liveOpen.has(t.id);
    const body = el("div", { class: "live-body" });
    det.appendChild(body);
    const fill = () => {
      body.innerHTML = "";
      if (t.screen_time) {
        const img = el("img", { alt: "Screen of the test machine", src: `/api/jobs/${jobId}/tests/${t.id}/screen?t=${t.screen_time}` });
        const age = Math.max(0, Math.round(Date.now() / 1000 - t.screen_time));
        body.append(img, el("p", { class: "small muted" }, `Taken ${age} s ago. Updates about every 10 seconds.`));
      } else {
        // the first request tells the runner that someone is watching
        fetch(`/api/jobs/${jobId}/tests/${t.id}/screen`, { credentials: "same-origin" }).catch(() => {});
        body.appendChild(el("p", { class: "small muted" }, "Waiting for the first picture. Windows machines and Proxmox VMs show the desktop of the logged-on user, the VM host shows the VM console."));
      }
    };
    det.addEventListener("toggle", () => {
      if (det.open) { liveOpen.add(t.id); fill(); } else { liveOpen.delete(t.id); body.innerHTML = ""; }
    });
    return det;
  }

  function testCard(jobId, t) {
    const [label, cls] = STATUS[t.status] || [t.status, ""];
    const card = el("div", { class: "test-card" });
    const running = t.status === "queued" || t.status === "running";
    card.innerHTML = `<div class="row between"><strong>Test ${t.number}${t.origin === "agent" ? " by the AI" : ""} on ${esc(t.runner_name)}${t.image ? " · " + esc(t.image) : ""}</strong>
      <span class="pill ${cls}">${running ? '<span class="spinner"></span>' : ""}${label} · ${fmtTime(t.elapsed)}</span></div>`;
    if (running) {
      const ol = el("ol", { class: "events" });
      t.events.slice(-8).forEach((ev) => ol.appendChild(el("li", {}, `<span class="t">${fmtTime(Math.round(ev.t))}</span><span class="msg">${esc(ev.msg)}</span>`)));
      card.appendChild(ol);
      card.appendChild(liveView(jobId, t));
      return card;
    }
    if (t.report) card.appendChild(el("article", { class: "markdown" }, renderMarkdown(t.report.split("\n").slice(1).join("\n"))));
    const links = el("div", { class: "row wrap small" });
    if (t.has_logs) links.appendChild(el("a", { href: `/api/jobs/${jobId}/tests/${t.id}/logs` }, "Download logs"));
    links.appendChild(el("span", { class: "muted" }, "The report is also in the zip under tests/."));
    card.appendChild(links);
    const det = el("details", {}, "<summary>Test log</summary>");
    const ol = el("ol", { class: "events" });
    t.events.forEach((ev) => ol.appendChild(el("li", {}, `<span class="t">${fmtTime(Math.round(ev.t))}</span><span class="msg">${esc(ev.msg)}</span>`)));
    det.appendChild(ol);
    card.appendChild(det);
    return card;
  }
})();
