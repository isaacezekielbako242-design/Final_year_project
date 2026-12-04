// EduVulnScanner dashboard.
// Scan data is always inserted with textContent (never innerHTML): evidence
// deliberately contains injected payload strings.
(function () {
  "use strict";

  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));

  const SEVERITIES = ["High", "Medium", "Low"];
  // Same order the engine runs them in.
  const MODULES = [
    { key: "sqli", name: "SQL Injection", short: "SQL Injection" },
    { key: "xss", name: "Cross-Site Scripting (XSS)", short: "Cross-Site Scripting" },
    { key: "bac", name: "Broken Access Control", short: "Broken Access Control" },
    { key: "csrf", name: "Cross-Site Request Forgery (CSRF)", short: "CSRF" },
    { key: "misconfig", name: "Security Misconfiguration", short: "Misconfiguration" },
  ];
  const SHORT = Object.fromEntries(MODULES.map((m) => [m.name, m.short]));
  const RING = 2 * Math.PI * 52;

  const state = { jobId: null, job: null, poll: null, timer: null, filters: { sev: "", cat: "", q: "" }, evalVersion: "vulnerable" };

  // ---------------------------------------------------------------- helpers
  function el(tag, opts = {}, ...children) {
    const e = document.createElement(tag);
    if (opts.cls) e.className = opts.cls;
    if (opts.text !== undefined && opts.text !== null) e.textContent = String(opts.text);
    if (opts.attrs) Object.entries(opts.attrs).forEach(([k, v]) => e.setAttribute(k, v));
    children.flat().forEach((c) => c && e.append(c));
    return e;
  }
  function icon(name, cls = "ic") {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", cls);
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#i-" + name);
    svg.append(use);
    return svg;
  }
  function badge(text, cls) { return el("span", { cls: "badge " + cls, text }); }
  async function api(url, options) {
    const resp = await fetch(url, options);
    let data = {};
    try { data = await resp.json(); } catch (_) { /* not JSON */ }
    if (!resp.ok) throw new Error(data.error || `Request failed (HTTP ${resp.status})`);
    return data;
  }
  function hostOf(url) { try { const u = new URL(url); return u.host + (u.pathname === "/" ? "" : u.pathname); } catch (_) { return url; } }
  function pathOf(url) { try { return new URL(url).pathname; } catch (_) { return url; } }
  function fmtTime(iso) { return iso ? iso.replace("T", " ").slice(0, 16) : ""; }
  function clock(seconds) { const s = Math.max(0, Math.floor(seconds)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; }
  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toast.t);
    toast.t = setTimeout(() => t.classList.add("hidden"), 1800);
  }
  function copy(text) { navigator.clipboard.writeText(text).then(() => toast("Copied to clipboard")).catch(() => toast("Copy failed")); }
  function showView(id) { $$(".view").forEach((v) => v.classList.toggle("hidden", v.id !== id)); window.scrollTo(0, 0); }

  // ---------------------------------------------------------------- theme
  const savedTheme = (() => { try { return localStorage.getItem("theme"); } catch (_) { return null; } })();
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  $("#theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (_) { /* ignore */ }
  });

  // ---------------------------------------------------------------- history
  async function loadHistory() {
    let jobs = [];
    try { jobs = await api("/api/scans"); } catch (_) { return; }
    const list = $("#history");
    list.replaceChildren();
    $("#history-empty").classList.toggle("hidden", jobs.length > 0);
    jobs.forEach((j) => {
      const dot = j.status === "running" ? "dot-run" : j.status === "failed" ? "dot-high" : "dot-ok";
      let count = null;
      if (j.status === "completed" && j.summary) {
        count = el("span", { cls: "h-count " + (j.summary.total ? "bad" : "good"), text: j.summary.total });
      } else if (j.status === "failed") {
        count = el("span", { cls: "h-count", text: "!" });
      }
      const a = el("a", { attrs: { href: `#/scan/${j.id}` }, cls: j.id === state.jobId ? "active" : "" },
        el("span", { cls: "dot " + dot }),
        el("span", { cls: "h-target", text: hostOf(j.target) }, el("span", { cls: "h-time", text: fmtTime(j.created).slice(11) })),
        count);
      list.append(el("li", {}, a));
    });
  }

  // ---------------------------------------------------------------- new scan form
  const form = $("#scan-form");
  const startBtn = $("#start-btn");

  function updateSummary() {
    const url = form.target_url.value.trim();
    $("#sum-target").textContent = url ? hostOf(url) : "—";
    const accounts = [1, 2].filter((i) => form[`user${i}_username`].value.trim() && form[`user${i}_password`].value).length;
    $("#sum-accounts").textContent = accounts === 0 ? "None" : `${accounts} of 2`;
    const mods = $$("input[name=modules]:checked", form).length;
    $("#sum-modules").textContent = mods;
    $("#module-count").textContent = `${mods} of 5`;
    $("#sum-pages").textContent = `${form.max_pages.value || 0} pages`;
    $$(".preset").forEach((p) => p.classList.toggle("active", p.dataset.target === url));
    startBtn.disabled = !($("#authorized").checked && url && mods);
  }
  form.addEventListener("input", updateSummary);
  form.addEventListener("change", updateSummary);
  $$(".preset").forEach((p) => p.addEventListener("click", () => {
    form.target_url.value = p.dataset.target;
    updateSummary();
  }));
  $("#fill-demo").addEventListener("click", () => {
    form.user1_username.value = "alice"; form.user1_password.value = "alice-pass-123";
    form.user2_username.value = "bob"; form.user2_password.value = "bob-pass-456";
    updateSummary();
  });

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const err = $("#form-error");
    err.textContent = "";
    const payload = {
      target_url: form.target_url.value.trim(),
      authorized: $("#authorized").checked,
      user1_username: form.user1_username.value.trim(), user1_password: form.user1_password.value,
      user2_username: form.user2_username.value.trim(), user2_password: form.user2_password.value,
      login_url: form.login_url.value.trim(), max_pages: form.max_pages.value, delay: form.delay.value,
      modules: $$("input[name=modules]:checked", form).map((c) => c.value),
    };
    startBtn.disabled = true;
    try {
      const data = await api("/api/scans", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
      });
      form.user1_password.value = ""; form.user2_password.value = "";
      $("#authorized").checked = false;
      updateSummary();
      location.hash = `#/scan/${data.job_id}`;
    } catch (e) {
      err.textContent = e.message;
      updateSummary();
    }
  });

  // ---------------------------------------------------------------- running view
  function stepFor(stage, status) {
    if (status === "completed") return "all";
    if (/^Running/.test(stage)) return "detect";
    if (/^Crawling/.test(stage)) return "crawl";
    if (/^Authenticat/.test(stage)) return "auth";
    if (/^Processing|^Completed/.test(stage)) return "report";
    return "validate";
  }

  function renderRunning(job) {
    showView("view-scan");
    $("#run-target").textContent = job.target;
    $("#run-status").textContent = "Scanning";
    $("#run-stage").textContent = job.stage;
    $("#run-pct").textContent = job.percent + "%";
    $("#run-bar").style.width = job.percent + "%";

    const order = ["validate", "auth", "crawl", "detect", "report"];
    const current = stepFor(job.stage, job.status);
    const idx = current === "all" ? order.length : order.indexOf(current);
    $$("#steps li").forEach((li, i) => {
      li.classList.toggle("done", i < idx);
      li.classList.toggle("active", i === idx);
    });

    const live = job.live || {};
    $("#live-requests").textContent = live.requests ?? 0;
    $("#live-pages").textContent = live.pages ?? 0;
    $("#live-params").textContent = (live.parameters ?? 0) + (live.forms ?? 0);
    $("#live-findings").textContent = live.findings ?? 0;

    const enabled = job.modules || MODULES.map((m) => m.key);
    const running = MODULES.findIndex((m) => job.stage === `Running ${m.name} checks`);
    const enabledOrder = MODULES.filter((m) => enabled.includes(m.key));
    const runningPos = running >= 0 ? enabledOrder.indexOf(MODULES[running]) : (idx > 3 ? enabledOrder.length : -1);
    const list = $("#module-status");
    list.replaceChildren();
    MODULES.forEach((m) => {
      let cls = "", label = "Queued";
      const pos = enabledOrder.indexOf(m);
      if (!enabled.includes(m.key)) { cls = "off"; label = "Off"; }
      else if (pos < runningPos) { cls = "done"; label = "Done"; }
      else if (pos === runningPos) { cls = "running"; label = "Running"; }
      list.append(el("li", { cls }, el("span", { cls: "dot " + (cls === "running" ? "dot-run" : cls === "done" ? "dot-ok" : "") }),
        el("span", { text: m.short }), el("span", { cls: "state", text: label })));
    });

    const term = $("#terminal");
    const atBottom = term.scrollTop + term.clientHeight >= term.scrollHeight - 20;
    term.replaceChildren(...(job.log || []).map((line) => el("li", { text: line, attrs: { title: line } })));
    if (atBottom) term.scrollTop = term.scrollHeight;

    clearInterval(state.timer);
    const started = new Date(job.created).getTime();
    const tick = () => { $("#run-elapsed").textContent = clock((Date.now() - started) / 1000); };
    tick();
    state.timer = setInterval(tick, 1000);
  }

  async function poll() {
    clearTimeout(state.poll);
    const id = state.jobId;
    if (!id) return;
    let job;
    try { job = await api(`/api/scans/${id}`); } catch (e) {
      if (id === state.jobId) { showFailed(e.message); }
      return;
    }
    if (id !== state.jobId) return; // user navigated away
    state.job = job;
    if (job.status === "running") {
      renderRunning(job);
      state.poll = setTimeout(poll, 600);
    } else if (job.status === "failed") {
      clearInterval(state.timer);
      showFailed(job.error);
      loadHistory();
    } else {
      clearInterval(state.timer);
      renderResults(job.result);
      loadHistory();
    }
  }

  function showFailed(msg) {
    showView("view-failed");
    $("#failed-msg").textContent = msg || "Unknown error";
  }

  // ---------------------------------------------------------------- results
  function renderResults(r) {
    showView("view-results");
    state.result = r;
    state.filters = { sev: "", cat: "", q: "" };
    $("#search").value = "";
    $$("#sev-filter button").forEach((b) => b.classList.toggle("active", b.dataset.sev === ""));
    selectTab("findings");

    $("#res-target").textContent = r.target;
    $("#res-when").textContent = `Completed ${fmtTime(r.finished_at)}`;
    $("#report-btn").href = `/scans/${state.jobId}/report`;
    $("#json-btn").href = `/scans/${state.jobId}/json`;
    const meta = $("#res-meta");
    meta.replaceChildren(
      el("span", { cls: "chip", text: `${r.duration_seconds}s` }),
      el("span", { cls: "chip", text: `${r.requests_sent} requests` }),
      ...r.sessions.map((s) => el("span", { cls: "chip" }, el("span", { cls: "dot " + (s.authenticated ? "dot-ok" : "dot-high") }),
        document.createTextNode(`${s.label === "user_a" ? "Account A" : s.label === "user_b" ? "Account B" : s.label} · ${s.username}`))),
    );
    if (!r.sessions.length) meta.append(el("span", { cls: "chip", text: "Unauthenticated" }));

    // Score ring
    const s = r.summary;
    const score = s.score ?? 0;
    const arc = $("#score-arc");
    arc.style.stroke = score >= 80 ? "var(--ok)" : score >= 50 ? "var(--medium)" : "var(--high)";
    arc.style.strokeDashoffset = RING;
    requestAnimationFrame(() => requestAnimationFrame(() => { arc.style.strokeDashoffset = RING * (1 - score / 100); }));
    $("#score-value").textContent = score;
    const risk = $("#risk-label");
    risk.textContent = s.risk === "None" ? "Secure" : `${s.risk} risk`;
    risk.style.color = s.risk === "None" ? "var(--ok)" : `var(--${s.risk.toLowerCase()})`;

    // Severity donut
    const donut = $("#donut");
    donut.replaceChildren();
    const NS = "http://www.w3.org/2000/svg";
    const circle = (color, dash, offset) => {
      const c = document.createElementNS(NS, "circle");
      c.setAttribute("cx", "21"); c.setAttribute("cy", "21"); c.setAttribute("r", "15.915");
      c.setAttribute("stroke", color); c.setAttribute("stroke-dasharray", dash); c.setAttribute("stroke-dashoffset", offset);
      return c;
    };
    donut.append(circle("var(--surface-3)", "100 0", 0));
    let offset = 0;
    SEVERITIES.forEach((sev) => {
      const n = s.by_severity[sev];
      if (!n) return;
      const pct = (100 * n) / s.total;
      donut.append(circle(`var(--${sev.toLowerCase()})`, `${Math.max(pct - 1.2, 0.5)} ${100 - Math.max(pct - 1.2, 0.5)}`, -offset));
      offset += pct;
    });
    if (!s.total) donut.append(circle("var(--ok)", "100 0", 0));
    $("#total-findings").textContent = s.total;
    $("#sev-legend").replaceChildren(...SEVERITIES.map((sev) =>
      el("li", {}, el("span", { cls: "dot dot-" + sev.toLowerCase() }), el("span", { text: sev }), el("strong", { text: s.by_severity[sev] }))));

    // Category bars
    const max = Math.max(1, ...Object.values(s.by_category));
    const bars = $("#cat-bars");
    bars.replaceChildren();
    Object.entries(s.by_category).forEach(([cat, n]) => {
      const fill = el("div", { cls: "cat-fill" });
      const li = el("li", { attrs: { title: `Show ${cat} findings` } },
        el("span", { cls: "cat-name", text: SHORT[cat] || cat }), el("div", { cls: "cat-track" }, fill), el("strong", { text: n }));
      li.addEventListener("click", () => { $("#cat-filter").value = cat; state.filters.cat = cat; selectTab("findings"); renderFindings(); });
      bars.append(li);
      requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = (100 * n) / max + "%"; }));
    });

    // Filters
    const catSel = $("#cat-filter");
    catSel.replaceChildren(el("option", { text: "All categories", attrs: { value: "" } }),
      ...Object.keys(s.by_category).map((c) => el("option", { text: SHORT[c] || c, attrs: { value: c } })));
    $$("#sev-filter button").forEach((b) => {
      const n = b.dataset.sev ? s.by_severity[b.dataset.sev] : s.total;
      b.textContent = `${b.dataset.sev || "All"} ${n}`;
    });
    $("#tab-count-findings").textContent = s.total;

    renderFindings();
    renderSurface(r);
    resetEvaluation(r);
  }

  function renderFindings() {
    const r = state.result;
    const { sev, cat, q } = state.filters;
    const query = q.toLowerCase();
    const rows = r.findings.filter((f) => (!sev || f.severity === sev) && (!cat || f.category === cat) &&
      (!query || [f.title, f.url, f.parameter, f.evidence, f.test_input, f.category].join(" ").toLowerCase().includes(query)));
    const list = $("#findings");
    list.replaceChildren(...rows.map(findingCard));
    $("#empty-clean").classList.toggle("hidden", r.findings.length !== 0);
    $("#empty-filter").classList.toggle("hidden", r.findings.length === 0 || rows.length !== 0);
    $(".toolbar").classList.toggle("hidden", r.findings.length === 0);
    if (!r.findings.length) {
      const ran = Object.keys(r.modules).map((m) => SHORT[m] || m).join(", ");
      $("#empty-clean-text").textContent = `Checks completed: ${ran}.`;
    }
  }

  function codeSection(label, text) {
    const btn = el("button", { cls: "copy", attrs: { type: "button" } }, icon("copy"), document.createTextNode("Copy"));
    btn.addEventListener("click", (e) => { e.stopPropagation(); copy(text); });
    return el("div", { cls: "f-section" }, el("div", { cls: "f-label" }, el("span", { text: label }), btn),
      el("pre", { cls: "codeblock", text }));
  }

  function findingCard(f) {
    const head = el("button", { cls: "f-head", attrs: { type: "button", "aria-expanded": "false" } },
      el("span", { cls: "f-bar " + f.severity }),
      badge(f.severity, f.severity),
      el("div", {},
        el("div", { cls: "f-title", text: f.title }),
        el("div", { cls: "f-loc" }, document.createTextNode(pathOf(f.url)),
          f.parameter ? el("b", { text: `  ·  ${f.parameter}` }) : null)),
      el("span", { cls: "f-cat", text: SHORT[f.category] || f.category }),
      icon("chevron", "f-chev"));

    const details = el("dl", { cls: "kv" },
      el("dt", { text: "ID" }), el("dd", { cls: "mono", text: f.finding_id }),
      el("dt", { text: "URL" }), el("dd", { cls: "mono", text: f.url }),
      el("dt", { text: "Method" }), el("dd", { text: f.method }),
      el("dt", { text: "Parameter" }), el("dd", { cls: "mono", text: f.parameter || "—" }),
      el("dt", { text: "Confidence" }), el("dd", { text: f.confidence }));

    const body = el("div", { cls: "f-body" },
      el("div", {},
        el("div", { cls: "f-section" }, el("div", { cls: "f-label", text: "Description" }), el("p", { cls: "f-text", text: f.description })),
        el("div", { cls: "f-section" }, el("div", { cls: "f-label", text: "Remediation" }), el("p", { cls: "remediation", text: f.remediation })),
        el("div", { cls: "f-section" }, el("div", { cls: "f-label", text: "Details" }), details)),
      el("div", {},
        codeSection("Test input", f.test_input || "—"),
        codeSection("Evidence", f.evidence)));

    const card = el("article", { cls: "finding" }, head, body);
    head.addEventListener("click", () => {
      const open = card.classList.toggle("open");
      head.setAttribute("aria-expanded", String(open));
    });
    return card;
  }

  $$("#sev-filter button").forEach((b) => b.addEventListener("click", () => {
    $$("#sev-filter button").forEach((x) => x.classList.toggle("active", x === b));
    state.filters.sev = b.dataset.sev;
    renderFindings();
  }));
  $("#cat-filter").addEventListener("change", (e) => { state.filters.cat = e.target.value; renderFindings(); });
  $("#search").addEventListener("input", (e) => { state.filters.q = e.target.value; renderFindings(); });

  // ---------------------------------------------------------------- tabs
  function selectTab(name) {
    $$(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
    $$(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${name}`));
  }
  $$(".tab").forEach((t) => t.addEventListener("click", () => selectTab(t.dataset.tab)));

  // ---------------------------------------------------------------- attack surface
  function renderSurface(r) {
    const d = r.discovered || { pages: [], forms: [], parameters: [] };
    $("#sf-pages").textContent = d.pages.length;
    $("#sf-forms").textContent = d.forms.length;
    $("#sf-params").textContent = d.parameters.length;
    $("#sf-auth").textContent = d.pages.filter((p) => p.requires_auth).length;

    $("#sf-pages-body").replaceChildren(...d.pages.map((p) => el("tr", {},
      el("td", { cls: "mono", text: pathOf(p.url) + (p.url.includes("?") ? "?" + p.url.split("?")[1] : "") }),
      el("td", {}, badge(p.status, p.status < 300 ? "ok" : p.status < 500 ? "Medium" : "High")),
      el("td", {}, p.requires_auth ? icon("lock") : el("span", { cls: "muted", text: "—" })))));
    $("#sf-forms-body").replaceChildren(...d.forms.map((f) => el("tr", {},
      el("td", {}, badge(f.method, f.method === "POST" ? "Medium" : "neutral")),
      el("td", { cls: "mono", text: pathOf(f.action) }),
      el("td", { cls: "mono", text: f.fields.join(", ") || "—" }))));
    $("#sf-params-body").replaceChildren(...d.parameters.map((p) => el("tr", {},
      el("td", { cls: "mono", text: pathOf(p.url) }), el("td", { cls: "mono", text: p.parameter }), el("td", { text: p.source }))));
    $("#notes").replaceChildren(...(r.notes.length ? r.notes : ["No notes"]).map((n) => el("li", { text: n })));
  }

  // ---------------------------------------------------------------- evaluation
  function resetEvaluation(r) {
    $("#eval-output").classList.add("hidden");
    const guess = /:5002\b/.test(r.target) ? "patched" : "vulnerable";
    setEvalVersion(guess);
  }
  function setEvalVersion(v) {
    state.evalVersion = v;
    $$("#eval-version button").forEach((b) => b.classList.toggle("active", b.dataset.version === v));
  }
  $$("#eval-version button").forEach((b) => b.addEventListener("click", () => setEvalVersion(b.dataset.version)));

  function setMeter(id, value) {
    const bar = $(id);
    bar.style.width = "0";
    requestAnimationFrame(() => requestAnimationFrame(() => { bar.style.width = (value == null ? 0 : value * 100) + "%"; }));
  }

  $("#eval-btn").addEventListener("click", async () => {
    try {
      const ev = await api(`/api/scans/${state.jobId}/evaluate`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ version: state.evalVersion }),
      });
      $("#eval-output").classList.remove("hidden");
      $("#ev-tp").textContent = ev.tp; $("#ev-fp").textContent = ev.fp; $("#ev-fn").textContent = ev.fn;
      $("#ev-precision").textContent = ev.precision_display;
      $("#ev-recall").textContent = ev.recall_display;
      $("#ev-f1").textContent = ev.f1_display;
      setMeter("#ev-precision-bar", ev.precision); setMeter("#ev-recall-bar", ev.recall); setMeter("#ev-f1-bar", ev.f1);

      const cov = $("#coverage");
      cov.replaceChildren();
      Object.entries(ev.coverage_by_category).forEach(([cat, c]) => {
        const fill = el("i", { cls: c.documented && c.detected === c.documented ? "full" : "" });
        const right = ev.documented_vulnerabilities
          ? `${c.detected}/${c.documented}` + (c.false_positives ? ` · ${c.false_positives} FP` : "")
          : `${c.false_positives} FP`;
        cov.append(el("li", {}, el("span", { text: SHORT[cat] || cat }), el("strong", { text: right }), el("div", { cls: "meter" }, fill)));
        requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = (c.coverage == null ? 0 : c.coverage * 100) + "%"; }));
      });

      const rows = [
        ...ev.true_positives.map((t) => ["TP", "ok", t.ground_truth_id, t.finding_id, `${pathOf(t.url)}${t.parameter ? " · " + t.parameter : ""}`]),
        ...ev.false_negatives.map((g) => ["FN", "High", g.ground_truth_id, "—", g.function]),
        ...ev.false_positives.map((f) => ["FP", "Medium", "—", f.finding_id, `${pathOf(f.url)}${f.parameter ? " · " + f.parameter : ""}`]),
      ];
      $("#match-body").replaceChildren(...(rows.length ? rows.map(([k, cls, gt, fid, loc]) => el("tr", {},
        el("td", {}, badge(k, cls)), el("td", { cls: "mono", text: gt }), el("td", { cls: "mono", text: fid }), el("td", { cls: "mono", text: loc })))
        : [el("tr", {}, el("td", { text: "No findings and no documented vulnerabilities.", attrs: { colspan: "4" } }))]));
      toast("Evaluation saved");
    } catch (e) {
      toast(e.message);
    }
  });

  // ---------------------------------------------------------------- routing
  function route() {
    clearTimeout(state.poll);
    clearInterval(state.timer);
    const m = location.hash.match(/^#\/scan\/(\w+)/);
    if (m) {
      state.jobId = m[1];
      poll();
    } else {
      state.jobId = null;
      showView("view-new");
      updateSummary();
    }
    loadHistory();
  }
  window.addEventListener("hashchange", route);
  route();
})();
