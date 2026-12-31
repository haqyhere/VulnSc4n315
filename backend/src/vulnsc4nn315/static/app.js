/* VulnSc4nn315 — International Enterprise AppSec Workbench
 * Strict CSP (style-src 'self', script-src 'self') & 100% Zero-XSS (ZERO innerHTML, ZERO inline style attributes)
 */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const VIEW_TITLES = {
    dashboard: "URL Security Audit",
    report: "Finding & Fix Studio",
    codeaudit: "Local SAST & SCA",
    verify: "Domain Ownership Verification",
    diff: "Scan Diff & Unified Report",
    audit: "Audit Log & Integrity",
  };

  const SEV_COLORS = {
    CRITICAL: "#ef4444",
    HIGH: "#f97316",
    MEDIUM: "#f59e0b",
    LOW: "#3b82f6",
    INFO: "#64748b",
    PASS: "#10b981",
  };

  const GRADE_COLORS = {
    "A+": "#10b981",
    A: "#10b981",
    B: "#3b82f6",
    C: "#f59e0b",
    D: "#f97316",
    F: "#ef4444",
  };

  const state = {
    csrfToken: "",
    activeView: "dashboard",
    scanMode: "owned_verified", // "owned_verified" | "bug_bounty_vdp"
    activeScanId: null,
    activeEventSource: null,
    currentScan: null,
    filteredFindings: [],
    selectedFindingId: null,
    activeSevFilter: "ALL",
    activeOwaspFilter: null,
    activeDetailTab: "overview",
    scans: [],
    codeScans: [],
    currentCodeScan: null,
    selectedCodeFindingId: null,
    activeCodeTab: "findings",
    currentVerificationId: null,
    auditLogs: [],
    confirmResolver: null,
  };

  // ---------- Safe DOM & SVG Factories (ZERO innerHTML, ZERO inline style attr) ----------
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || k === "style") continue;
      if (k === "className") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, String(v));
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  }

  function svgEl(tag, attrs = {}, children = []) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || k === "style") continue;
      node.setAttribute(k, String(v));
    }
    for (const ch of Array.isArray(children) ? children : [children]) {
      if (ch !== null && ch !== undefined) {
        node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
      }
    }
    return node;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function isLightTheme() {
    return document.documentElement.getAttribute("data-theme") === "light";
  }

  // ---------- Toast & Confirmation Modal ----------
  function toast(message, kind = "info") {
    const stack = document.getElementById("toastStack");
    if (!stack) return;
    const item = el("div", { className: `toast toast-${kind}` }, [
      el("span", { text: message }),
      el("button", {
        className: "btn btn-ghost btn-xs",
        type: "button",
        text: "×",
        "aria-label": "Tutup notifikasi",
        onClick: () => item.remove(),
      }),
    ]);
    stack.appendChild(item);
    setTimeout(() => {
      if (item.parentNode) item.remove();
    }, 3400);
  }

  async function copyText(text, label = "Disalin ke clipboard") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label, "ok");
    } catch {
      toast("Gagal menyalin otomatis. Salin teks secara manual.", "warn");
    }
  }

  function confirmAction(title, message, okLabel = "Hapus Permanen") {
    return new Promise((resolve) => {
      state.confirmResolver = resolve;
      document.getElementById("confirmTitle").textContent = title;
      document.getElementById("confirmMessage").textContent = message;
      document.getElementById("btnConfirmOk").textContent = okLabel;
      document.getElementById("confirmModal").classList.remove("hidden");
      document.getElementById("btnConfirmCancel").focus();
    });
  }

  function closeConfirm(result) {
    document.getElementById("confirmModal").classList.add("hidden");
    if (state.confirmResolver) {
      const fn = state.confirmResolver;
      state.confirmResolver = null;
      fn(result);
    }
  }

  // ---------- Code Frame Component ----------
  function buildCodeFrame(headerLabel, codeText, copyLabel = "Snippet disalin") {
    const copyBtn = el("button", {
      className: "btn-copy-mini",
      type: "button",
      text: "Copy",
      onClick: async () => {
        await copyText(codeText, copyLabel);
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = "Copy"; }, 1200);
      },
    });
    return el("div", { className: "code-frame" }, [
      el("div", { className: "code-frame-head" }, [
        el("span", { text: headerLabel }),
        copyBtn,
      ]),
      el("pre", { text: codeText }),
    ]);
  }

  // ---------- Pure-SVG Visuals (100% Strict CSP Compliant) ----------
  function renderGauge(container, score, grade) {
    clear(container);
    const hasScore = score !== null && score !== undefined && !Number.isNaN(Number(score));
    const numScore = hasScore ? Math.max(0, Math.min(100, Number(score))) : 0;
    const radius = 48;
    const circ = 2 * Math.PI * radius;
    const offset = hasScore ? circ - (numScore / 100) * circ : circ;
    const stroke = hasScore ? (GRADE_COLORS[grade] || "#3b82f6") : "#64748b";
    const track = isLightTheme() ? "#e2e8f0" : "#1f2636";
    const fg = isLightTheme() ? "#0f172a" : "#f1f5f9";
    const sub = isLightTheme() ? "#64748b" : "#7e8ca6";
    const gradeLabel = hasScore && grade ? grade : "N/A";
    const scoreLabel = hasScore ? `${numScore}/100` : "No score";

    const svg = svgEl("svg", { viewBox: "0 0 120 120", width: "120", height: "120", role: "img", "aria-label": hasScore ? `Grade ${gradeLabel}, skor ${numScore} dari 100` : "Skor tidak tersedia" }, [
      svgEl("circle", { cx: 60, cy: 60, r: radius, fill: "none", stroke: track, "stroke-width": 9 }),
      svgEl("circle", {
        cx: 60, cy: 60, r: radius, fill: "none", stroke, "stroke-width": 9,
        "stroke-dasharray": circ.toFixed(1),
        "stroke-dashoffset": offset.toFixed(1),
        "stroke-linecap": "round",
        transform: "rotate(-90 60 60)",
      }),
      svgEl("text", { x: 60, y: 55, "text-anchor": "middle", fill: fg, "font-size": 26, "font-weight": 800 }, gradeLabel),
      svgEl("text", { x: 60, y: 76, "text-anchor": "middle", fill: sub, "font-size": 12.5, "font-weight": 650 }, scoreLabel),
    ]);
    container.appendChild(svg);
  }

  function renderProgressBar(container, pct) {
    clear(container);
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const track = isLightTheme() ? "#e2e8f0" : "#181d2a";
    const svg = svgEl("svg", { viewBox: "0 0 1000 8", preserveAspectRatio: "none", width: "100%", height: "8" }, [
      svgEl("rect", { x: 0, y: 0, width: 1000, height: 8, rx: 4, fill: track }),
      svgEl("rect", { x: 0, y: 0, width: Math.round(clamped * 10), height: 8, rx: 4, fill: "#3b82f6" }),
    ]);
    container.appendChild(svg);
  }

  function renderDistributionBar(container, counts) {
    clear(container);
    const keys = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"];
    const total = keys.reduce((acc, k) => acc + (Number(counts[k]) || 0), 0);
    const track = isLightTheme() ? "#e2e8f0" : "#181d2a";

    const rects = [svgEl("rect", { x: 0, y: 0, width: 1000, height: 10, rx: 5, fill: track })];
    if (total > 0) {
      let x = 0;
      const nonZero = keys.filter((k) => (Number(counts[k]) || 0) > 0);
      nonZero.forEach((k, idx) => {
        const val = Number(counts[k]) || 0;
        const rawW = (val / total) * 1000;
        const w = idx === nonZero.length - 1 ? Math.max(4, 1000 - x) : Math.max(6, rawW - 3);
        rects.push(svgEl("rect", { x: Math.round(x), y: 0, width: Math.round(w), height: 10, rx: 3, fill: SEV_COLORS[k] }));
        x += rawW;
      });
    }
    container.appendChild(svgEl("svg", { viewBox: "0 0 1000 10", preserveAspectRatio: "none", width: "100%", height: "10" }, rects));
  }

  function renderCvssMeter(score, severity) {
    const val = Math.max(0, Math.min(10, Number(score) || 0));
    const fill = SEV_COLORS[severity] || "#3b82f6";
    const track = isLightTheme() ? "#e2e8f0" : "#1f2636";
    return svgEl("svg", { viewBox: "0 0 160 8", width: "160", height: "8", role: "img", "aria-label": `CVSS ${val.toFixed(1)} dari 10` }, [
      svgEl("rect", { x: 0, y: 0, width: 160, height: 8, rx: 4, fill: track }),
      svgEl("rect", { x: 0, y: 0, width: Math.round((val / 10) * 160), height: 8, rx: 4, fill }),
    ]);
  }

  // ---------- HTTP API Helper ----------
  async function api(path, opts = {}) {
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    if (opts.method && opts.method !== "GET") {
      headers["Content-Type"] = "application/json";
      headers["X-VS315-CSRF"] = state.csrfToken;
    }
    const resp = await fetch(path, Object.assign({}, opts, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg = typeof data.detail === "string" ? data.detail : (data.detail?.message || `HTTP ${resp.status}`);
      const err = new Error(msg);
      err.status = resp.status;
      err.payload = data.detail;
      throw err;
    }
    return data;
  }

  // ---------- Navigation & Theme ----------
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("vs315_theme", t); } catch { /* ignore */ }
    document.getElementById("themeIconSun").classList.toggle("hidden", t !== "light");
    document.getElementById("themeIconMoon").classList.toggle("hidden", t === "light");
    // Re-render active gauges so SVG fills adapt to theme
    if (state.currentScan) {
      renderGauge(document.getElementById("repGaugeSlot"), state.currentScan.posture_score, state.currentScan.posture_grade);
      renderReportDistribution(state.currentScan);
    }
    if (state.currentCodeScan) {
      renderGauge(document.getElementById("codeGaugeSlot"), state.currentCodeScan.posture_score, state.currentCodeScan.posture_grade);
      renderDistributionBar(document.getElementById("codeDistBar"), state.currentCodeScan.severity_counts || {});
    }
  }

  function switchView(name) {
    state.activeView = name;
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
    const target = document.getElementById(`view-${name}`);
    if (target) target.classList.add("active");
    const btn = document.querySelector(`.nav-item[data-view="${name}"]`);
    if (btn) btn.classList.add("active");
    document.getElementById("headerBreadcrumb").textContent = VIEW_TITLES[name] || name;
    document.getElementById("sidebar").classList.remove("open");

    if (name === "audit") loadAuditLogs();
    if (name === "diff") populateDiffAndUnified();
    if (name === "codeaudit") loadCodeScans();
  }

  function showNotice(id, text, kind = "error") {
    const box = document.getElementById(id);
    if (!box) return;
    box.className = `notice notice-${kind}`;
    box.textContent = text;
    box.classList.remove("hidden");
  }

  function hide(id) {
    const box = document.getElementById(id);
    if (box) box.classList.add("hidden");
  }

  function setScanMode(mode) {
    state.scanMode = mode;
    document.querySelectorAll(".mode-tab").forEach((t) => {
      const active = t.dataset.mode === mode;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    document.getElementById("vdpFieldsPanel").classList.toggle("hidden", mode !== "bug_bounty_vdp");
    document.getElementById("launcherScopeHint").textContent =
      mode === "bug_bounty_vdp" ? "Passive-Only · Domain 9 Locked OFF" : "9 Domain · 57 Aturan";
    hide("scanFormMessage");
    hide("btnGoVerify");
  }

  // ---------- Initialization ----------
  async function init() {
    let savedTheme = "dark";
    try { savedTheme = localStorage.getItem("vs315_theme") || "dark"; } catch { /* ignore */ }
    applyTheme(savedTheme);

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll(".mode-tab").forEach((tab) => {
      tab.addEventListener("click", () => setScanMode(tab.dataset.mode));
    });

    bindEvents();

    try {
      const sess = await api("/api/v1/session");
      state.csrfToken = sess.csrf_token;
      if (sess.bind) document.getElementById("serverBindText").textContent = `${sess.bind} · Local`;
      const health = await api("/api/v1/health");
      document.getElementById("brandVersion").textContent = `v${health.version}`;
      document.getElementById("healthChip").textContent = `${health.rules_domains} Domains (${health.rules_total} Rules) · SAST/SCA`;
      document.getElementById("auditStatusPill").textContent = health.audit_chain.valid
        ? `Audit Chain: Verified (${health.audit_chain.total_entries})`
        : "Audit Chain: TAMPERED!";
      document.getElementById("serverLed").classList.remove("offline");
    } catch {
      document.getElementById("healthChip").textContent = "Server Offline";
      document.getElementById("serverLed").classList.add("offline");
    }

    await Promise.all([loadScans(), loadCodeScans()]);
    updateDashboardKpis();

    // Optional hash deep-linking (#view=audit, #report=<scan_id>, #theme=light)
    const hashParams = new URLSearchParams((window.location.hash || "").replace(/^#/, ""));
    if (hashParams.get("theme") === "light" || hashParams.get("theme") === "dark") {
      applyTheme(hashParams.get("theme"));
    }
    const repId = hashParams.get("report");
    const viewName = hashParams.get("view");
    if (repId) {
      await openScanReport(repId).catch(() => {});
    } else if (viewName && VIEW_TITLES[viewName]) {
      switchView(viewName);
    }
  }

  function bindEvents() {
    document.getElementById("btnThemeToggle").addEventListener("click", () => {
      applyTheme(isLightTheme() ? "dark" : "light");
    });

    document.getElementById("btnToggleSidebar").addEventListener("click", () => {
      document.getElementById("sidebar").classList.toggle("open");
    });

    document.getElementById("btnConfirmCancel").addEventListener("click", () => closeConfirm(false));
    document.getElementById("btnConfirmOk").addEventListener("click", () => closeConfirm(true));
    document.getElementById("confirmModal").addEventListener("click", (e) => {
      if (e.target.id === "confirmModal") closeConfirm(false);
    });

    // Global keyboard shortcuts (Escape modal, ArrowUp/Down in Studio)
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (!document.getElementById("confirmModal").classList.contains("hidden")) {
          closeConfirm(false);
        }
        document.getElementById("sidebar").classList.remove("open");
        return;
      }
      const tag = (e.target && e.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (state.activeView === "report" && state.filteredFindings.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
        e.preventDefault();
        const idx = state.filteredFindings.findIndex((f) => f.finding_id === state.selectedFindingId);
        const nextIdx = e.key === "ArrowDown"
          ? Math.min(state.filteredFindings.length - 1, idx + 1)
          : Math.max(0, idx - 1);
        selectFinding(state.filteredFindings[nextIdx]);
      }
    });

    document.getElementById("btnDemoSelf").addEventListener("click", () => {
      switchView("dashboard");
      setScanMode("owned_verified");
      document.getElementById("scanUrl").value = window.location.origin;
      document.getElementById("scanProfile").value = "quick";
      document.getElementById("roeCheckbox").checked = true;
      handleCheckTier();
      toast("Target localhost diisi otomatis. Klik 'Mulai Safe Scan' untuk mencoba.", "info");
    });

    document.getElementById("btnEmptyGoDash").addEventListener("click", () => switchView("dashboard"));
    document.getElementById("btnCompareFromReport").addEventListener("click", () => {
      switchView("diff");
      if (state.currentScan) {
        document.getElementById("diffCompare").value = state.currentScan.id;
      }
    });

    document.getElementById("btnCheckTier").addEventListener("click", handleCheckTier);
    document.getElementById("btnAutoVdp").addEventListener("click", handleAutoVdpLookup);
    document.getElementById("btnStartScan").addEventListener("click", handleStartScan);
    document.getElementById("btnGoVerify").addEventListener("click", () => {
      document.getElementById("verifyUrl").value = document.getElementById("scanUrl").value.trim();
      switchView("verify");
    });
    document.getElementById("btnStopScan").addEventListener("click", handleStopScan);
    document.getElementById("btnRefreshScans").addEventListener("click", async () => {
      await loadScans();
      updateDashboardKpis();
      toast("Riwayat pemindaian diperbarui.", "ok");
    });
    document.getElementById("historySearch").addEventListener("input", renderScansTable);

    // Verification wizard
    document.getElementById("btnInitVerify").addEventListener("click", handleInitVerify);
    document.getElementById("btnCheckVerify").addEventListener("click", handleCheckVerify);
    document.getElementById("btnCopyVerifyToken").addEventListener("click", () => {
      copyText(document.getElementById("verifyTokenDisplay").textContent, "Token verifikasi disalin.");
    });
    document.querySelectorAll(".proof-card").forEach((card) => {
      card.addEventListener("click", () => {
        const m = card.dataset.method;
        document.getElementById("verifyMethod").value = m;
        document.querySelectorAll(".proof-card").forEach((c) => c.classList.toggle("active", c.dataset.method === m));
      });
    });
    document.getElementById("verifyMethod").addEventListener("change", (e) => {
      const m = e.target.value;
      document.querySelectorAll(".proof-card").forEach((c) => c.classList.toggle("active", c.dataset.method === m));
    });
    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const pre = document.getElementById(btn.dataset.copyTarget);
        if (pre) copyText(pre.textContent, "Instruksi bukti kepemilikan disalin.");
      });
    });

    // Report filters & exports
    document.getElementById("filterDomain").addEventListener("change", renderFindingsList);
    document.getElementById("filterQuery").addEventListener("input", renderFindingsList);
    document.querySelectorAll("[data-export]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!state.currentScan) return;
        window.open(`/api/v1/scans/${encodeURIComponent(state.currentScan.id)}/export?format=${btn.dataset.export}`, "_blank", "noopener");
      });
    });

    // Local SAST & SCA
    document.getElementById("btnRunCodeScan").addEventListener("click", handleRunCodeScan);
    document.getElementById("btnExportCodeMd").addEventListener("click", () => exportCurrentCode("md"));
    document.getElementById("btnExportCodeSbom").addEventListener("click", () => exportCurrentCode("sbom"));
    document.getElementById("btnExportCodeSarif").addEventListener("click", () => exportCurrentCode("sarif"));
    document.getElementById("codeSevFilter").addEventListener("change", renderCodeFindingsList);
    document.getElementById("codeDepSearch").addEventListener("input", renderCodeDependencies);
    document.querySelectorAll("[data-codetab]").forEach((btn) => {
      btn.addEventListener("click", () => setCodeSubTab(btn.dataset.codetab));
    });

    // Diff, Unified & Audit
    document.getElementById("btnRunDiff").addEventListener("click", handleRunDiff);
    document.getElementById("btnUnifiedJson").addEventListener("click", handleUnifiedSummary);
    document.getElementById("btnUnifiedSarif").addEventListener("click", handleUnifiedSarif);
    document.getElementById("btnVerifyAudit").addEventListener("click", async () => {
      await loadAuditLogs();
      toast("Verifikasi rantai hash SHA-256 selesai.", "ok");
    });
    document.getElementById("auditActionFilter").addEventListener("change", renderAuditTable);
    document.getElementById("auditSearch").addEventListener("input", renderAuditTable);
  }

  function updateDashboardKpis() {
    document.getElementById("kpiTotalScans").textContent = String(state.scans.length);
    document.getElementById("kpiCodeScans").textContent = String(state.codeScans.length);
    document.getElementById("navScanCount").textContent = String(state.scans.length);
    document.getElementById("navCodeCount").textContent = String(state.codeScans.length);

    const scoredScans = state.scans.filter((s) => s.posture_score !== null && s.posture_score !== undefined);
    if (scoredScans.length) {
      const avg = Math.round(scoredScans.reduce((acc, s) => acc + Number(s.posture_score || 0), 0) / scoredScans.length);
      document.getElementById("kpiAvgScore").textContent = `${avg}/100`;
      const latest = state.scans[0];
      document.getElementById("kpiTotalSub").textContent = `Terbaru: ${latest.host} (${latest.posture_grade || latest.status})`;
      document.getElementById("kpiAvgSub").textContent = avg >= 85 ? "Postur keseluruhan kuat" : avg >= 60 ? "Perlu pengerasan moderat" : "Prioritaskan remediasi segera";
    } else if (state.scans.length) {
      const latest = state.scans[0];
      document.getElementById("kpiAvgScore").textContent = "N/A";
      document.getElementById("kpiTotalSub").textContent = `Terbaru: ${latest.host} (${latest.status})`;
      document.getElementById("kpiAvgSub").textContent = "Belum ada pemindaian dengan skor";
    } else {
      document.getElementById("kpiAvgScore").textContent = "-";
      document.getElementById("kpiTotalSub").textContent = "Siap memulai audit pertama";
      document.getElementById("kpiAvgSub").textContent = "Skala 0–100 (Grade A+–F)";
    }
  }

  // ---------- Target Classification & Auto security.txt ----------
  async function handleCheckTier() {
    hide("scanFormMessage");
    hide("btnGoVerify");
    const strip = document.getElementById("tierInfoBox");
    const url = document.getElementById("scanUrl").value.trim();
    if (!url) return showNotice("scanFormMessage", "Masukkan URL target terlebih dahulu.", "error");
    try {
      const info = await api(`/api/v1/targets/classify?url=${encodeURIComponent(url)}`);
      clear(strip);
      strip.appendChild(el("span", { className: "mono-sm", text: info.canonical_origin }));
      strip.appendChild(el("span", { className: "chip chip-neutral", text: `IP: ${info.pinned_ip}` }));
      strip.appendChild(el("span", { className: "chip chip-blue", text: info.tier }));

      if (info.verified) {
        strip.appendChild(el("span", { className: "chip chip-emerald", text: "Authorized · Siap Scan" }));
      } else if (info.tier === "TIER3_PUBLIC" && state.scanMode === "bug_bounty_vdp") {
        strip.appendChild(el("span", { className: "chip chip-amber", text: "VDP Passive-Only Ready" }));
      } else {
        strip.appendChild(el("span", { className: "chip chip-crimson", text: "Perlu Verifikasi Kepemilikan" }));
        if (info.tier === "TIER3_PUBLIC") document.getElementById("btnGoVerify").classList.remove("hidden");
      }
      strip.classList.remove("hidden");
    } catch (err) {
      strip.classList.add("hidden");
      showNotice("scanFormMessage", err.message, "error");
    }
  }

  async function handleAutoVdpLookup() {
    hide("vdpLookupInfo");
    const url = document.getElementById("scanUrl").value.trim();
    if (!url) return showNotice("vdpLookupInfo", "Isi URL Target terlebih dahulu untuk memeriksa /.well-known/security.txt.", "warn");
    showNotice("vdpLookupInfo", "Memeriksa /.well-known/security.txt secara pasif (RFC 9116)...", "info");
    try {
      const res = await api("/api/v1/targets/vdp-check", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
      if (res.found) {
        document.getElementById("vdpProgramUrl").value = res.suggested_vdp_url || res.security_txt_url;
        showNotice(
          "vdpLookupInfo",
          `security.txt ditemukan! URL kebijakan terisi otomatis (${res.suggested_vdp_url || res.security_txt_url}). Kontak: ${(res.contacts || []).join(", ") || "-"}`,
          "ok"
        );
        toast("Kebijakan security.txt ditemukan & diisi otomatis.", "ok");
      } else {
        showNotice(
          "vdpLookupInfo",
          "security.txt tidak ditemukan pada target. Tempel manual URL program Bug Bounty / VDP resmi (HackerOne, Bugcrowd, Intigriti, atau halaman VDP target).",
          "warn"
        );
      }
    } catch (err) {
      showNotice("vdpLookupInfo", err.message, "error");
    }
  }

  // ---------- Launch & Live Pipeline SSE ----------
  function updateLiveStepper(pct) {
    const stepIndex = pct >= 95 ? 5 : pct >= 78 ? 4 : pct >= 48 ? 3 : pct >= 28 ? 2 : pct >= 14 ? 1 : 0;
    document.querySelectorAll("#liveStepper .stage-step").forEach((node) => {
      const idx = Number(node.dataset.step);
      node.classList.toggle("done", idx < stepIndex);
      node.classList.toggle("active", idx === stepIndex);
    });
  }

  async function handleStartScan() {
    hide("scanFormMessage");
    hide("btnGoVerify");
    const url = document.getElementById("scanUrl").value.trim();
    const profile = document.getElementById("scanProfile").value;
    const roeAccepted = document.getElementById("roeCheckbox").checked;
    const vdpProgramUrl = document.getElementById("vdpProgramUrl").value.trim();
    const vdpInScope = document.getElementById("vdpScopeCheckbox").checked;

    if (!url) return showNotice("scanFormMessage", "Masukkan URL target terlebih dahulu.", "error");
    if (!roeAccepted) return showNotice("scanFormMessage", "Centang persetujuan Rules of Engagement (RoE) terlebih dahulu.", "warn");
    if (state.scanMode === "bug_bounty_vdp") {
      if (!vdpProgramUrl) return showNotice("scanFormMessage", "Masukkan URL Program Bug Bounty / VDP atau gunakan Auto-Cek security.txt.", "warn");
      if (!vdpInScope) return showNotice("scanFormMessage", "Centang deklarasi In-Scope Bug Bounty / VDP terlebih dahulu.", "warn");
    }

    try {
      const res = await api("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({
          url,
          profile,
          scan_mode: state.scanMode,
          roe_accepted: true,
          vdp_program_url: state.scanMode === "bug_bounty_vdp" ? vdpProgramUrl : null,
          vdp_in_scope_attested: state.scanMode === "bug_bounty_vdp" ? vdpInScope : false,
        }),
      });
      startLiveStream(res.scan_id, res.canonical_origin, res.passive_only_lock);
    } catch (err) {
      if (err.status === 403 && err.payload?.code === "AUTHORIZATION_REQUIRED") {
        showNotice("scanFormMessage", err.payload.message, "warn");
        document.getElementById("btnGoVerify").classList.remove("hidden");
      } else {
        showNotice("scanFormMessage", err.message, "error");
      }
    }
  }

  function startLiveStream(scanId, origin, passiveLock) {
    state.activeScanId = scanId;
    if (state.activeEventSource) state.activeEventSource.close();

    document.getElementById("liveScanPanel").classList.remove("hidden");
    document.getElementById("liveScanTitle").textContent = `${origin}${passiveLock ? " · Bug Bounty Passive-Only" : ""}`;
    document.getElementById("liveScanStage").textContent = "Memulai pipeline inspeksi aman...";
    document.getElementById("livePct").textContent = "6%";
    document.getElementById("liveReqs").textContent = "0";
    document.getElementById("livePages").textContent = "0";
    document.getElementById("liveBreaker").textContent = "Healthy";
    renderProgressBar(document.getElementById("liveProgressSlot"), 6);
    updateLiveStepper(6);

    const es = new EventSource(`/api/v1/scans/${encodeURIComponent(scanId)}/stream`);
    state.activeEventSource = es;

    es.addEventListener("stage", (ev) => {
      const d = JSON.parse(ev.data);
      const pct = Number(d.progress) || 10;
      document.getElementById("liveScanStage").textContent = d.message || d.stage;
      document.getElementById("livePct").textContent = `${pct}%`;
      renderProgressBar(document.getElementById("liveProgressSlot"), pct);
      updateLiveStepper(pct);
      if (d.requests_sent !== undefined) document.getElementById("liveReqs").textContent = String(d.requests_sent);
    });

    es.addEventListener("crawl_page", (ev) => {
      const d = JSON.parse(ev.data);
      document.getElementById("livePages").textContent = String(d.pages_inspected || 0);
      document.getElementById("liveReqs").textContent = String(d.requests_sent || 0);
    });

    es.addEventListener("complete", async () => {
      es.close();
      state.activeEventSource = null;
      renderProgressBar(document.getElementById("liveProgressSlot"), 100);
      updateLiveStepper(100);
      document.getElementById("livePct").textContent = "100%";
      document.getElementById("liveScanStage").textContent = "Audit selesai! Membuka Finding & Fix Studio...";
      await loadScans();
      updateDashboardKpis();
      await openScanReport(scanId);
      toast(`Pemindaian ${origin} selesai.`, "ok");
      setTimeout(() => document.getElementById("liveScanPanel").classList.add("hidden"), 700);
    });

    es.onerror = () => {
      es.close();
      state.activeEventSource = null;
    };
  }

  async function handleStopScan() {
    if (!state.activeScanId) return;
    await api(`/api/v1/scans/${encodeURIComponent(state.activeScanId)}/cancel`, { method: "POST" });
    document.getElementById("liveScanStage").textContent = "Menghentikan pemindaian secara aman...";
    document.getElementById("liveBreaker").textContent = "Stopping";
    toast("Permintaan penghentian aman dikirim.", "warn");
  }

  // ---------- Recent Scans Table ----------
  async function loadScans() {
    const data = await api("/api/v1/scans?limit=50");
    state.scans = data.scans || [];
    renderScansTable();
  }

  function renderMiniSevCounts(sev) {
    const item = (lbl, val, cls) => el("span", { className: `smc ${val > 0 ? cls : "smc-zero"}`, text: `${val}${lbl}` });
    return el("div", { className: "sev-mini-counts" }, [
      item("C", sev.CRITICAL || 0, "smc-c"),
      item("H", sev.HIGH || 0, "smc-h"),
      item("M", sev.MEDIUM || 0, "smc-m"),
      item("L", sev.LOW || 0, "smc-l"),
    ]);
  }

  function renderScansTable() {
    const wrap = document.getElementById("recentScansList");
    clear(wrap);

    const q = (document.getElementById("historySearch")?.value || "").trim().toLowerCase();
    const list = state.scans.filter((s) => !q || `${s.canonical_origin} ${s.host} ${s.status} ${s.profile}`.toLowerCase().includes(q));

    if (!list.length) {
      wrap.appendChild(el("div", { className: "empty-state compact" }, [
        el("p", {
          className: "muted-sm",
          text: state.scans.length
            ? "Tidak ada riwayat yang cocok dengan kata kunci pencarian."
            : "Belum ada riwayat pemindaian. Klik 'Quick Self-Audit' di bar atas untuk mencoba audit instan.",
        }),
      ]));
      return;
    }

    const tbody = el("tbody");
    for (const s of list) {
      const sev = s.summary?.severity_counts || {};
      const isVdp = s.roe_snapshot?.authorization_method === "BUG_BOUNTY_VDP_PASSIVE";
      const hasScore = s.posture_score !== null && s.posture_score !== undefined;
      const scoreBadge = !hasScore ? "INFO" : s.posture_score >= 85 ? "PASS" : s.posture_score >= 50 ? "MEDIUM" : "CRITICAL";
      const scoreText = hasScore ? `${s.posture_grade} · ${s.posture_score}` : "N/A";

      tbody.appendChild(el("tr", {}, [
        el("td", {}, [
          el("div", { className: "mono-sm", text: s.canonical_origin }),
          isVdp
            ? el("span", { className: "chip chip-amber", text: "Bug Bounty Passive" })
            : el("span", { className: "muted-sm", text: `${s.tier} · ${s.profile}` }),
        ]),
        el("td", {}, el("span", { className: `badge badge-${scoreBadge}`, text: scoreText })),
        el("td", {}, renderMiniSevCounts(sev)),
        el("td", {}, el("span", { className: "chip chip-neutral", text: s.status })),
        el("td", { className: "mono", text: (s.started_at || "").slice(0, 19).replace("T", " ") }),
        el("td", {}, el("div", { className: "btn-row" }, [
          el("button", { className: "btn btn-primary btn-xs", type: "button", text: "Inspeksi", onClick: () => openScanReport(s.id) }),
          el("button", {
            className: "btn btn-danger-ghost btn-xs",
            type: "button",
            text: "Hapus",
            onClick: async () => {
              const ok = await confirmAction("Hapus Riwayat Pemindaian", `Hapus permanen hasil audit untuk ${s.canonical_origin}? Jejak audit hash-chain tetap tersimpan.`);
              if (!ok) return;
              await api(`/api/v1/scans/${encodeURIComponent(s.id)}`, { method: "DELETE" });
              if (state.currentScan && state.currentScan.id === s.id) {
                state.currentScan = null;
                document.getElementById("reportEmpty").classList.remove("hidden");
                document.getElementById("reportContainer").classList.add("hidden");
              }
              await loadScans();
              updateDashboardKpis();
              toast("Riwayat pemindaian berhasil dihapus.", "ok");
            },
          }),
        ])),
      ]));
    }

    wrap.appendChild(el("table", {}, [
      el("thead", {}, el("tr", {}, [
        el("th", { text: "Target & Mode" }),
        el("th", { text: "Postur" }),
        el("th", { text: "Severity (C/H/M/L)" }),
        el("th", { text: "Status" }),
        el("th", { text: "Waktu (UTC)" }),
        el("th", { text: "Aksi" }),
      ])),
      tbody,
    ]));
  }

  // ---------- Finding & Fix Studio ----------
  function renderReportDistribution(detail) {
    const sev = detail.summary?.severity_counts || {};
    const counts = {
      CRITICAL: sev.CRITICAL || 0,
      HIGH: sev.HIGH || 0,
      MEDIUM: sev.MEDIUM || 0,
      LOW: sev.LOW || 0,
      INFO: sev.INFO || 0,
      PASS: detail.summary?.passed_count || 0,
    };
    renderDistributionBar(document.getElementById("repDistBar"), counts);

    const pills = document.getElementById("repSevPills");
    clear(pills);
    for (const k of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"]) {
      pills.appendChild(el("span", { className: "sev-stat-chip" }, [
        el("span", { className: `badge badge-${k}`, text: k }),
        document.createTextNode(String(counts[k])),
      ]));
    }
  }

  function renderSeverityQuickFilters(detail) {
    const group = document.getElementById("sevQuickFilters");
    clear(group);
    const findings = detail.findings || [];
    const sev = detail.summary?.severity_counts || {};
    const items = [
      ["ALL", "Semua", findings.length],
      ["CRITICAL", "Critical", sev.CRITICAL || 0],
      ["HIGH", "High", sev.HIGH || 0],
      ["MEDIUM", "Medium", sev.MEDIUM || 0],
      ["LOW", "Low", sev.LOW || 0],
      ["INFO", "Info", sev.INFO || 0],
      ["PASS", "Passed", detail.summary?.passed_count || 0],
    ];
    for (const [val, lbl, cnt] of items) {
      group.appendChild(el("button", {
        className: `filter-pill${state.activeSevFilter === val ? " active" : ""}`,
        type: "button",
        onClick: () => {
          state.activeSevFilter = val;
          renderSeverityQuickFilters(detail);
          renderFindingsList();
        },
      }, [
        el("span", { text: lbl }),
        el("span", { className: "pill-cnt", text: String(cnt) }),
      ]));
    }
  }

  async function openScanReport(scanId) {
    const detail = await api(`/api/v1/scans/${encodeURIComponent(scanId)}`);
    state.currentScan = detail;
    state.selectedFindingId = null;
    state.activeSevFilter = "ALL";
    state.activeOwaspFilter = null;
    state.activeDetailTab = "overview";
    switchView("report");

    document.getElementById("reportEmpty").classList.add("hidden");
    document.getElementById("reportContainer").classList.remove("hidden");

    document.getElementById("repSubtitle").textContent = `Scan ID: ${detail.id} · Profil: ${detail.profile} · Selesai: ${(detail.finished_at || detail.started_at || "").slice(0, 19).replace("T", " ")} UTC`;
    document.getElementById("repOriginLabel").textContent = detail.canonical_origin;

    const authMethod = detail.roe_snapshot?.authorization_method || "-";
    const modeBadge = document.getElementById("repModeBadge");
    modeBadge.textContent = authMethod === "BUG_BOUNTY_VDP_PASSIVE" ? "Bug Bounty / VDP (Passive-Only)" : `Authorized: ${authMethod}`;
    modeBadge.className = authMethod === "BUG_BOUNTY_VDP_PASSIVE" ? "chip chip-amber" : "chip chip-blue";

    document.getElementById("repMetaLine").textContent =
      `Status: ${detail.status} · Requests: ${detail.requests_sent} · Halaman: ${detail.pages_inspected} · Passed Controls: ${detail.summary?.passed_count || 0}`;

    renderGauge(document.getElementById("repGaugeSlot"), detail.posture_score, detail.posture_grade);
    renderReportDistribution(detail);
    renderSeverityQuickFilters(detail);

    const haltBox = document.getElementById("repHaltNote");
    if (detail.halt_reason) {
      haltBox.textContent = `Penghentian Aman (Circuit Breaker): ${detail.halt_reason}`;
      haltBox.classList.remove("hidden");
    } else {
      haltBox.classList.add("hidden");
    }

    // Clickable OWASP Top 10 filter chips & Module Coverage strip
    renderOwaspChips(detail);
    renderModuleCoverage(detail);

    // Domain dropdown
    const domSel = document.getElementById("filterDomain");
    clear(domSel);
    domSel.appendChild(el("option", { value: "ALL", text: "Semua Domain" }));
    for (const d of [...new Set((detail.findings || []).map((f) => f.domain))]) {
      domSel.appendChild(el("option", { value: d, text: d }));
    }
    document.getElementById("filterQuery").value = "";

    renderFindingsList();
    if (state.filteredFindings.length) selectFinding(state.filteredFindings[0]);
  }

  function renderOwaspChips(detail) {
    const owaspWrap = document.getElementById("repOwaspChips");
    const section = document.getElementById("repOwaspSection");
    clear(owaspWrap);
    const owaspMap = detail.summary?.owasp_top_10_breakdown || {};
    const entries = Object.entries(owaspMap);
    section.classList.toggle("hidden", entries.length === 0);

    for (const [k, cnt] of entries) {
      owaspWrap.appendChild(el("button", {
        className: `owasp-chip-btn${state.activeOwaspFilter === k ? " active" : ""}`,
        type: "button",
        text: `${k} (${cnt})`,
        onClick: () => {
          state.activeOwaspFilter = state.activeOwaspFilter === k ? null : k;
          renderOwaspChips(detail);
          renderFindingsList();
        },
      }));
    }
  }

  function renderModuleCoverage(detail) {
    const covSec = document.getElementById("repCoverageSection");
    const covWrap = document.getElementById("repCoverageChips");
    const errBox = document.getElementById("repPluginErrorsNote");
    if (!covSec || !covWrap) return;

    clear(covWrap);
    const coverage = detail.summary?.module_coverage || [];
    const errors = detail.summary?.plugin_errors || [];

    covSec.classList.toggle("hidden", coverage.length === 0);
    const statusChipMap = {
      COMPLETED: "chip-emerald",
      PARTIAL: "chip-amber",
      FAILED: "chip-crimson",
      SKIPPED: "chip-neutral",
    };
    for (const m of coverage) {
      const cls = statusChipMap[m.status] || "chip-neutral";
      const tip = m.error || m.reason || `${m.findings_count || 0} temuan (${m.duration_ms || 0} ms)`;
      covWrap.appendChild(el("span", {
        className: `chip ${cls} mono-xs`,
        title: tip,
        text: `${m.module}: ${m.status}`,
      }));
    }

    if (errBox) {
      if (errors.length) {
        const msg = errors.map((e) => `${e.plugin} (${e.error})`).join("; ");
        errBox.textContent = `Modul bermasalah/timeout (${errors.length}): ${msg}`;
        errBox.classList.remove("hidden");
      } else {
        errBox.classList.add("hidden");
      }
    }
  }

  function renderFindingsList() {
    const list = document.getElementById("findingsList");
    clear(list);
    if (!state.currentScan) return;

    const sevF = state.activeSevFilter;
    const domF = document.getElementById("filterDomain").value;
    const owaspF = state.activeOwaspFilter;
    const q = document.getElementById("filterQuery").value.trim().toLowerCase();

    const filtered = (state.currentScan.findings || []).filter((f) => {
      if (sevF === "PASS" && f.status !== "PASS") return false;
      if (sevF !== "ALL" && sevF !== "PASS" && (f.status === "PASS" || f.severity !== sevF)) return false;
      if (domF !== "ALL" && f.domain !== domF) return false;
      if (owaspF && !(f.standards?.owasp_top_10 || []).includes(owaspF)) return false;
      if (q) {
        const hay = `${f.rule_id} ${f.title} ${f.domain} ${(f.standards?.cwe || []).join(" ")} ${(f.standards?.owasp_top_10 || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    state.filteredFindings = filtered;
    document.getElementById("findingsCountLabel").textContent = `${filtered.length} Temuan`;

    if (!filtered.length) {
      list.appendChild(el("div", { className: "empty-state compact" }, [
        el("p", { className: "muted-sm", text: "Tidak ada temuan yang cocok dengan filter saat ini." }),
      ]));
      return;
    }

    for (const f of filtered) {
      const bCls = f.status === "PASS" ? "PASS" : f.severity;
      const isSelected = state.selectedFindingId === f.finding_id;
      list.appendChild(el("button", {
        className: `finding-row sev-${bCls}${isSelected ? " selected" : ""}`,
        type: "button",
        role: "option",
        "aria-selected": String(isSelected),
        onClick: () => selectFinding(f),
      }, [
        el("div", { className: "finding-row-top" }, [
          el("span", { className: `badge badge-${bCls}`, text: bCls }),
          el("span", { className: "mono", text: `${f.rule_id} · CVSS ${Number(f.cvss.score).toFixed(1)}` }),
        ]),
        el("div", { className: "finding-row-title", text: f.title }),
        el("div", { className: "finding-row-meta", text: `${f.domain} · ${(f.standards?.cwe || []).slice(0, 2).join(", ") || "Hygiene"}` }),
      ]));
    }
  }

  function selectFinding(f) {
    state.selectedFindingId = f.finding_id;
    renderFindingsList();
    renderFindingDetailPane(f);
  }

  function renderFindingDetailPane(f) {
    const box = document.getElementById("findingDetail");
    clear(box);

    const bCls = f.status === "PASS" ? "PASS" : f.severity;
    box.appendChild(el("div", { className: "detail-header" }, [
      el("div", { className: "btn-row" }, [
        el("span", { className: `badge badge-${bCls}`, text: `${bCls} · ${f.confidence}` }),
        el("span", { className: "chip chip-neutral", text: f.domain }),
      ]),
      el("button", {
        className: "btn btn-ghost btn-xs",
        type: "button",
        text: `${f.rule_id} · Copy ID`,
        onClick: () => copyText(f.rule_id, `Rule ID ${f.rule_id} disalin.`),
      }),
    ]));

    box.appendChild(el("h2", { className: "detail-title", text: f.title }));

    // Visual CVSS Meter Strip
    box.appendChild(el("div", { className: "cvss-meter-card" }, [
      el("span", { className: "mini-label", text: `CVSS v${f.cvss.version}` }),
      el("strong", { className: "mono-md", text: Number(f.cvss.score).toFixed(1) }),
      renderCvssMeter(f.cvss.score, bCls),
      el("span", { className: "mono", text: f.cvss.vector }),
    ]));

    // Detail Tabs
    const tabBar = el("div", { className: "detail-tabs", role: "tablist" });
    const tabs = [
      ["overview", "Ringkasan & Bukti"],
      ["standards", "Standar Internasional"],
      ...(f.status !== "PASS" ? [["remediation", "Remediation Studio"]] : []),
    ];
    if (!tabs.some(([id]) => id === state.activeDetailTab)) state.activeDetailTab = "overview";

    for (const [id, lbl] of tabs) {
      tabBar.appendChild(el("button", {
        className: `detail-tab${state.activeDetailTab === id ? " active" : ""}`,
        type: "button",
        role: "tab",
        "aria-selected": String(state.activeDetailTab === id),
        text: lbl,
        onClick: () => {
          state.activeDetailTab = id;
          renderFindingDetailPane(f);
        },
      }));
    }
    box.appendChild(tabBar);

    if (state.activeDetailTab === "overview") {
      box.appendChild(el("div", { className: "info-block" }, [
        el("div", { className: "info-block-lbl", text: "Deskripsi Teknis" }),
        el("div", { text: f.description }),
      ]));
      box.appendChild(el("div", { className: "info-block" }, [
        el("div", { className: "info-block-lbl", text: "Dampak Risiko Bisnis" }),
        el("div", { text: f.business_impact }),
      ]));
      box.appendChild(el("div", { className: "url-bar" }, [
        el("code", { text: f.affected_url }),
        el("button", {
          className: "btn btn-secondary btn-xs",
          type: "button",
          text: "Copy URL",
          onClick: () => copyText(f.affected_url, "URL terdampak disalin."),
        }),
      ]));
      box.appendChild(buildCodeFrame("Bukti Teknis Teredaksi (Redacted Evidence)", f.evidence?.observed || "-", "Bukti teknis disalin."));
    } else if (state.activeDetailTab === "standards") {
      const std = f.standards || {};
      const rows = [
        ["CVSS v3.1 Vector", `${Number(f.cvss.score).toFixed(1)} · ${f.cvss.vector}`],
        ...(f.cvss.v4_vector ? [["CVSS v4.0 Vector", f.cvss.v4_vector]] : []),
        ["OWASP Top 10:2021", std.owasp_top_10 || []],
        ["OWASP ASVS 4.0.3", std.owasp_asvs || []],
        ["OWASP WSTG v4.2", std.owasp_wstg || []],
        ["MITRE CWE", std.cwe || []],
        ["ISO/IEC 27001:2022", std.iso_27001_2022 || []],
        ["NIST CSF 2.0", std.nist_csf_2_0 || []],
      ];
      const tbody = el("tbody");
      for (const [k, v] of rows) {
        const valCell = Array.isArray(v)
          ? (v.length
            ? el("div", { className: "btn-row" }, v.map((tag) => el("span", { className: "chip chip-neutral mono-xs", text: tag })))
            : el("span", { className: "muted-sm", text: "—" }))
          : el("span", { className: "mono-sm", text: v });
        tbody.appendChild(el("tr", {}, [el("th", { text: k }), el("td", {}, valCell)]));
      }
      box.appendChild(el("div", { className: "table-wrap" }, el("table", {}, tbody)));
    } else if (state.activeDetailTab === "remediation") {
      renderRemediationBlock(box, f.remediation || {});
    }
  }

  function renderRemediationBlock(container, rem) {
    container.appendChild(el("h3", { className: "card-title", text: rem.title || "Panduan Perbaikan" }));
    if (rem.summary) container.appendChild(el("p", { className: "muted-sm", text: rem.summary }));

    if (Array.isArray(rem.rollout_strategy) && rem.rollout_strategy.length) {
      container.appendChild(el("div", { className: "mini-label", text: "Strategi Rollout Aman" }));
      const ol = el("ol", { className: "checklist" });
      for (const s of rem.rollout_strategy) ol.appendChild(el("li", { text: s }));
      container.appendChild(ol);
    }

    const stacks = rem.stacks || {};
    const keys = Object.keys(stacks);
    if (keys.length) {
      container.appendChild(el("div", { className: "mini-label", text: "Potongan Kode Konfigurasi / Perbaikan" }));
      const stBar = el("div", { className: "stack-tabs" });
      const codeHolder = el("div");
      const showStack = (k) => {
        clear(codeHolder);
        codeHolder.appendChild(buildCodeFrame(stacks[k].label || k, stacks[k].snippet || "", `Snippet ${stacks[k].label || k} disalin.`));
      };
      keys.forEach((k, i) => {
        const t = el("button", {
          className: `stack-tab${i === 0 ? " active" : ""}`,
          type: "button",
          text: stacks[k].label || k,
          onClick: () => {
            stBar.querySelectorAll(".stack-tab").forEach((b) => b.classList.remove("active"));
            t.classList.add("active");
            showStack(k);
          },
        });
        stBar.appendChild(t);
      });
      showStack(keys[0]);
      container.appendChild(stBar);
      container.appendChild(codeHolder);
    }

    if (Array.isArray(rem.verification_steps) && rem.verification_steps.length) {
      container.appendChild(el("div", { className: "mini-label", text: "Cara Memverifikasi Perbaikan (How to Verify Fix)" }));
      const ul = el("ul", { className: "checklist" });
      for (const v of rem.verification_steps) ul.appendChild(el("li", { text: v }));
      container.appendChild(ul);
    }

    if (Array.isArray(rem.references) && rem.references.length) {
      container.appendChild(el("div", { className: "mini-label", text: "Referensi Standar" }));
      const ul = el("ul", { className: "checklist" });
      for (const r of rem.references) ul.appendChild(el("li", { className: "mono-xs", text: r }));
      container.appendChild(ul);
    }
  }

  // ---------- Domain Ownership Verification Wizard ----------
  function setWizardStep(step) {
    [1, 2, 3].forEach((n) => {
      const node = document.getElementById(`wizStep${n}`);
      node.classList.toggle("done", n < step);
      node.classList.toggle("active", n === step);
    });
  }

  async function handleInitVerify() {
    hide("verifyError");
    hide("verifyCheckResult");
    const url = document.getElementById("verifyUrl").value.trim();
    if (!url) return showNotice("verifyError", "Masukkan URL domain publik terlebih dahulu.", "error");
    try {
      const ch = await api("/api/v1/targets/verify/init", { method: "POST", body: JSON.stringify({ url }) });
      state.currentVerificationId = ch.verification_id;
      document.getElementById("verifyTokenDisplay").textContent = ch.token;
      document.getElementById("instrDns").textContent = ch.instructions.DNS_TXT;
      document.getElementById("instrWellKnown").textContent = ch.instructions.WELL_KNOWN;
      document.getElementById("instrMeta").textContent = ch.instructions.HTML_META;
      document.getElementById("verifyChallengeBox").classList.remove("hidden");
      setWizardStep(2);
      toast("Token verifikasi kriptografis berhasil dibuat.", "ok");
    } catch (err) {
      showNotice("verifyError", err.message, "error");
    }
  }

  async function handleCheckVerify() {
    if (!state.currentVerificationId) return;
    const method = document.getElementById("verifyMethod").value;
    try {
      const res = await api("/api/v1/targets/verify/check", {
        method: "POST",
        body: JSON.stringify({ verification_id: state.currentVerificationId, method }),
      });
      if (res.verified) {
        setWizardStep(3);
        showNotice("verifyCheckResult", `Verifikasi BERHASIL (${res.method})! Izin Full 9-Domain aktif hingga ${res.expires_at}.`, "ok");
        toast("Verifikasi domain berhasil!", "ok");
      } else {
        showNotice("verifyCheckResult", `Verifikasi gagal: ${res.reason}`, "error");
      }
    } catch (err) {
      showNotice("verifyCheckResult", err.message, "error");
    }
  }

  // ---------- Engine #2: Local SAST & SCA Studio ----------
  function exportCurrentCode(fmt) {
    if (!state.currentCodeScan) return;
    window.open(`/api/v1/code-scans/${encodeURIComponent(state.currentCodeScan.id)}/export?format=${fmt}`, "_blank", "noopener");
  }

  function setCodeSubTab(tab) {
    state.activeCodeTab = tab;
    document.querySelectorAll("[data-codetab]").forEach((b) => {
      const active = b.dataset.codetab === tab;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    document.getElementById("codeFindingsPane").classList.toggle("hidden", tab !== "findings");
    document.getElementById("codeDepsPane").classList.toggle("hidden", tab !== "deps");
  }

  async function handleRunCodeScan() {
    hide("codeScanMsg");
    const ws = document.getElementById("codeWorkspacePath").value.trim();
    const ignoreFile = (document.getElementById("codeIgnoreFile")?.value || "").trim() || null;
    const respectGitignore = Boolean(document.getElementById("codeRespectGitignore")?.checked);
    if (!ws) return showNotice("codeScanMsg", "Masukkan path absolut direktori proyek lokal.", "error");
    showNotice("codeScanMsg", "Memindai AST, secrets, IaC, dan lockfile secara statis (Zero Execution)...", "info");
    try {
      const detail = await api("/api/v1/code-scans", {
        method: "POST",
        body: JSON.stringify({
          workspace_path: ws,
          respect_gitignore: respectGitignore,
          ignore_file: ignoreFile,
        }),
      });
      hide("codeScanMsg");
      renderCodeScanDetail(detail);
      await loadCodeScans();
      updateDashboardKpis();
      toast(`Analisis kode ${detail.project_name} selesai (${detail.posture_grade}).`, "ok");
    } catch (err) {
      showNotice("codeScanMsg", err.message, "error");
    }
  }

  function renderCodeScanDetail(detail) {
    state.currentCodeScan = detail;
    state.selectedCodeFindingId = null;
    document.getElementById("codeResultCard").classList.remove("hidden");
    document.getElementById("codeResultTitle").textContent = `${detail.project_name} — ${detail.workspace_path}`;
    const sev = detail.severity_counts || {};
    document.getElementById("codeResultSummary").textContent =
      `Berkas dipindai: ${detail.files_scanned} · Dilewati: ${detail.skipped_files_total || 0} · Dependensi: ${detail.dependencies_count} · Symlink Ditolak: ${(detail.skipped_symlinks || []).length}`;

    renderGauge(document.getElementById("codeGaugeSlot"), detail.posture_score, detail.posture_grade);
    renderDistributionBar(document.getElementById("codeDistBar"), sev);

    const pills = document.getElementById("codeSevPills");
    clear(pills);
    for (const k of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
      pills.appendChild(el("span", { className: "sev-stat-chip" }, [
        el("span", { className: `badge badge-${k}`, text: k }),
        document.createTextNode(String(sev[k] || 0)),
      ]));
    }

    document.getElementById("codeSevFilter").value = "ALL";
    setCodeSubTab("findings");
    renderCodeFindingsList();
    renderCodeDependencies();
    if (detail.findings && detail.findings.length) selectCodeFinding(detail.findings[0]);
    else {
      const dBox = document.getElementById("codeFindingDetail");
      clear(dBox);
      dBox.appendChild(el("div", { className: "empty-state compact" }, [
        el("span", { className: "badge badge-PASS", text: "CLEAN" }),
        el("p", { className: "muted-sm", text: "Tidak ditemukan kerentanan kode, hardcoded secrets, atau CVE dependensi." }),
      ]));
    }
  }

  function renderCodeFindingsList() {
    const list = document.getElementById("codeFindingsList");
    clear(list);
    const detail = state.currentCodeScan;
    if (!detail) return;
    const sevF = document.getElementById("codeSevFilter").value;
    const filtered = (detail.findings || []).filter((f) => sevF === "ALL" || f.severity === sevF);
    document.getElementById("codeFindingsCountLabel").textContent = `${filtered.length} Temuan`;

    if (!filtered.length) {
      list.appendChild(el("div", { className: "empty-state compact" }, el("p", { className: "muted-sm", text: "Tidak ada temuan pada filter ini." })));
      return;
    }

    for (const f of filtered) {
      const sel = state.selectedCodeFindingId === f.finding_id;
      list.appendChild(el("button", {
        className: `finding-row sev-${f.severity}${sel ? " selected" : ""}`,
        type: "button",
        onClick: () => selectCodeFinding(f),
      }, [
        el("div", { className: "finding-row-top" }, [
          el("span", { className: `badge badge-${f.severity}`, text: f.severity }),
          el("span", { className: "mono", text: f.rule_id }),
        ]),
        el("div", { className: "finding-row-title", text: f.title }),
        el("div", { className: "finding-row-meta", text: `${f.file_path}:${f.line}` }),
      ]));
    }
  }

  function selectCodeFinding(f) {
    state.selectedCodeFindingId = f.finding_id;
    renderCodeFindingsList();
    const box = document.getElementById("codeFindingDetail");
    clear(box);

    box.appendChild(el("div", { className: "detail-header" }, [
      el("div", { className: "btn-row" }, [
        el("span", { className: `badge badge-${f.severity}`, text: f.severity }),
        el("span", { className: "chip chip-neutral mono-xs", text: f.rule_id }),
        ...(f.standards?.cwe || []).map((c) => el("span", { className: "chip chip-blue mono-xs", text: c })),
      ]),
      el("span", { className: "mono-sm", text: `CVSS ${Number(f.cvss?.score || 0).toFixed(1)}` }),
    ]));

    box.appendChild(el("h2", { className: "detail-title", text: f.title }));
    box.appendChild(el("div", { className: "url-bar" }, [
      el("code", { text: `${f.file_path}:${f.line}:${f.column || 1}` }),
      el("button", {
        className: "btn btn-secondary btn-xs",
        type: "button",
        text: "Copy Path",
        onClick: () => copyText(`${f.file_path}:${f.line}`, "Lokasi berkas disalin."),
      }),
    ]));

    box.appendChild(el("div", { className: "info-block" }, [
      el("div", { className: "info-block-lbl", text: "Analisis Kerentanan" }),
      el("div", { text: f.description }),
    ]));

    const linePrefixed = `${String(f.line).padStart(4, " ")} | ${f.code_excerpt || "-"}`;
    box.appendChild(buildCodeFrame(`${f.file_path} (Line ${f.line} · Redacted)`, linePrefixed, "Cuplikan kode disalin."));

    if (f.remediation) {
      box.appendChild(el("div", { className: "info-block" }, [
        el("div", { className: "info-block-lbl", text: "Panduan Perbaikan" }),
      ]));
      renderRemediationBlock(box, f.remediation);
    }
  }

  function renderCodeDependencies() {
    const wrap = document.getElementById("codeDepsWrap");
    clear(wrap);
    const deps = state.currentCodeScan?.dependencies || [];
    const q = (document.getElementById("codeDepSearch")?.value || "").trim().toLowerCase();
    const list = deps.filter((d) => !q || `${d.name} ${d.version} ${d.ecosystem} ${d.source_file || ""}`.toLowerCase().includes(q));

    if (!list.length) {
      wrap.appendChild(el("div", { className: "empty-state compact" }, el("p", { className: "muted-sm", text: "Tidak ada dependensi yang terdeteksi / cocok dengan filter." })));
      return;
    }

    const tbody = el("tbody");
    for (const d of list) {
      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono-sm", text: d.name }),
        el("td", {}, el("span", { className: "chip chip-neutral mono-xs", text: d.version || "-" })),
        el("td", { text: d.ecosystem || "-" }),
        el("td", { className: "mono", text: d.source_file || d.manifest || "-" }),
      ]));
    }
    wrap.appendChild(el("table", {}, [
      el("thead", {}, el("tr", {}, [
        el("th", { text: "Paket" }),
        el("th", { text: "Versi" }),
        el("th", { text: "Ekosistem" }),
        el("th", { text: "Sumber Manifest" }),
      ])),
      tbody,
    ]));
  }

  async function loadCodeScans() {
    const data = await api("/api/v1/code-scans?limit=30");
    state.codeScans = data.code_scans || [];
    const wrap = document.getElementById("codeHistoryWrap");
    clear(wrap);
    if (!state.codeScans.length) {
      wrap.appendChild(el("div", { className: "empty-state compact" }, el("p", { className: "muted-sm", text: "Belum ada riwayat pemindaian kode lokal." })));
      return;
    }
    const tbody = el("tbody");
    for (const c of state.codeScans) {
      const scoreBadge = c.posture_score >= 85 ? "PASS" : c.posture_score >= 50 ? "MEDIUM" : "CRITICAL";
      tbody.appendChild(el("tr", {}, [
        el("td", { text: c.project_name }),
        el("td", { className: "mono", text: c.workspace_path }),
        el("td", {}, el("span", { className: `badge badge-${scoreBadge}`, text: `${c.posture_grade} · ${c.posture_score}` })),
        el("td", { text: `${c.files_scanned} file · ${c.dependencies_count} deps` }),
        el("td", {}, el("div", { className: "btn-row" }, [
          el("button", {
            className: "btn btn-primary btn-xs",
            type: "button",
            text: "Inspeksi",
            onClick: async () => renderCodeScanDetail(await api(`/api/v1/code-scans/${encodeURIComponent(c.id)}`)),
          }),
          el("button", {
            className: "btn btn-danger-ghost btn-xs",
            type: "button",
            text: "Hapus",
            onClick: async () => {
              const ok = await confirmAction("Hapus Riwayat Code Audit", `Hapus hasil SAST/SCA untuk proyek ${c.project_name}?`);
              if (!ok) return;
              await api(`/api/v1/code-scans/${encodeURIComponent(c.id)}`, { method: "DELETE" });
              await loadCodeScans();
              updateDashboardKpis();
              toast("Riwayat pemindaian kode dihapus.", "ok");
            },
          }),
        ])),
      ]));
    }
    wrap.appendChild(el("table", {}, [
      el("thead", {}, el("tr", {}, [
        el("th", { text: "Proyek" }),
        el("th", { text: "Workspace" }),
        el("th", { text: "Postur" }),
        el("th", { text: "Cakupan" }),
        el("th", { text: "Aksi" }),
      ])),
      tbody,
    ]));
  }

  // ---------- Scan Diff & Unified Defense-in-Depth ----------
  function populateDiffAndUnified() {
    const fill = (selId, list, fmt) => {
      const sel = document.getElementById(selId);
      clear(sel);
      if (!list.length) {
        sel.appendChild(el("option", { value: "", text: "— Belum ada data —" }));
        return;
      }
      for (const item of list) sel.appendChild(el("option", { value: item.id, text: fmt(item) }));
    };
    fill("diffBase", state.scans, (s) => `${s.canonical_origin} · ${s.posture_grade}(${s.posture_score}) · ${(s.started_at || "").slice(0, 19)}`);
    fill("diffCompare", state.scans, (s) => `${s.canonical_origin} · ${s.posture_grade}(${s.posture_score}) · ${(s.started_at || "").slice(0, 19)}`);
    if (state.scans.length >= 2) {
      document.getElementById("diffBase").value = state.scans[1].id;
      document.getElementById("diffCompare").value = state.scans[0].id;
    }
    fill("uniUrlScan", state.scans, (s) => `${s.canonical_origin} · ${s.posture_grade}(${s.posture_score})`);
    fill("uniCodeScan", state.codeScans, (c) => `${c.project_name} · ${c.posture_grade}(${c.posture_score})`);
  }

  async function handleRunDiff() {
    const base = document.getElementById("diffBase").value;
    const compare = document.getElementById("diffCompare").value;
    const out = document.getElementById("diffOutput");
    clear(out);
    if (!base || !compare) {
      out.appendChild(el("div", { className: "notice notice-warn", text: "Diperlukan minimal 1 pemindaian URL untuk dibandingkan." }));
      return;
    }
    const d = await api(`/api/v1/scans/diff?base=${encodeURIComponent(base)}&compare=${encodeURIComponent(compare)}`);
    const hasDelta = d.score_delta !== null && d.score_delta !== undefined;
    const sign = hasDelta && d.score_delta >= 0 ? "+" : "";

    out.appendChild(el("div", { className: "diff-summary-grid" }, [
      el("div", { className: "kpi-card" }, [
        el("span", { className: "kpi-lbl", text: "Perubahan Grade" }),
        el("div", { className: "kpi-val", text: `${d.base_grade || "N/A"} → ${d.compare_grade || "N/A"}` }),
      ]),
      el("div", { className: "kpi-card" }, [
        el("span", { className: "kpi-lbl", text: "Score Delta" }),
        el("div", { className: `kpi-val ${hasDelta ? (d.score_delta >= 0 ? "txt-emerald" : "txt-crimson") : ""}`, text: hasDelta ? `${sign}${d.score_delta}` : "N/A" }),
      ]),
      el("div", { className: "kpi-card" }, [
        el("span", { className: "kpi-lbl", text: "Berhasil Diperbaiki" }),
        el("div", { className: "kpi-val txt-emerald", text: String(d.fixed_count) }),
      ]),
      el("div", { className: "kpi-card" }, [
        el("span", { className: "kpi-lbl", text: "Regresi Baru" }),
        el("div", { className: `kpi-val ${d.new_count > 0 ? "txt-crimson" : ""}`, text: String(d.new_count) }),
      ]),
    ]));

    const buildCol = (title, items, badge) => {
      const col = el("div", { className: "diff-col" }, [
        el("h3", {}, [el("span", { text: title }), el("span", { className: `badge badge-${badge}`, text: String(items.length) })]),
      ]);
      if (!items.length) {
        col.appendChild(el("p", { className: "muted-sm", text: "Tidak ada item pada kategori ini." }));
      } else {
        for (const it of items) {
          col.appendChild(el("div", { className: "diff-item" }, [
            el("span", { className: `badge badge-${badge}`, text: it.rule_id }),
            el("div", { className: "diff-item-title", text: it.title }),
          ]));
        }
      }
      return col;
    };

    out.appendChild(el("div", { className: "diff-columns" }, [
      buildCol("Fixed (Selesai)", d.fixed || [], "PASS"),
      buildCol("New (Regresi)", d.new || [], "CRITICAL"),
      buildCol("Persisting (Masih Ada)", d.persisting || [], "MEDIUM"),
    ]));
  }

  async function handleUnifiedSummary() {
    const u = document.getElementById("uniUrlScan").value;
    const c = document.getElementById("uniCodeScan").value;
    const out = document.getElementById("unifiedOutput");
    clear(out);
    if (!u || !c) {
      out.appendChild(el("div", { className: "notice notice-warn", text: "Pilih 1 URL Scan dan 1 Local Code Scan terlebih dahulu." }));
      return;
    }
    const data = await api(`/api/v1/reports/unified?url_scan=${encodeURIComponent(u)}&code_scan=${encodeURIComponent(c)}&format=json`);
    const score = data.combined_posture_score;
    const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : score >= 30 ? "D" : "F";

    const gaugeBox = el("div", { className: "gauge-slot" });
    renderGauge(gaugeBox, score, grade);

    const distBox = el("div", { className: "dist-svg-wrap" });
    renderDistributionBar(distBox, data.combined_severity_counts || {});

    const hero = el("div", { className: "subcard" }, [
      el("div", { className: "score-hero" }, [
        gaugeBox,
        el("div", { className: "score-body" }, [
          el("div", { className: "score-origin-row" }, [
            el("span", { className: "mono-lg", text: "Unified Defense-in-Depth Posture" }),
            el("span", { className: "chip chip-emerald", text: `Combined ${score}/100` }),
          ]),
          distBox,
          el("div", { className: "sev-pills-row" }, ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((k) =>
            el("span", { className: "sev-stat-chip" }, [
              el("span", { className: `badge badge-${k}`, text: k }),
              document.createTextNode(String(data.combined_severity_counts?.[k] || 0)),
            ])
          )),
        ]),
      ]),
      el("div", { className: "unified-grid" }, [
        el("div", { className: "kpi-card" }, [
          el("span", { className: "kpi-lbl", text: "Engine #1 · URL Safe Audit" }),
          el("div", { className: "mono-sm", text: data.url_audit.canonical_origin }),
          el("div", { className: "kpi-val", text: `${data.url_audit.posture_grade} (${data.url_audit.posture_score}/100)` }),
          el("div", { className: "kpi-sub", text: `${data.url_audit.findings_count} temuan aktif` }),
        ]),
        el("div", { className: "kpi-card" }, [
          el("span", { className: "kpi-lbl", text: "Engine #2 · Local SAST & SCA" }),
          el("div", { className: "mono-sm", text: data.code_audit.project_name }),
          el("div", { className: "kpi-val", text: `${data.code_audit.posture_grade} (${data.code_audit.posture_score}/100)` }),
          el("div", { className: "kpi-sub", text: `${data.code_audit.files_scanned} file · ${data.code_audit.dependencies_count} deps · ${data.code_audit.findings_count} temuan` }),
        ]),
      ]),
      buildCodeFrame("Unified Report Payload (JSON)", JSON.stringify(data, null, 2), "Unified JSON disalin."),
    ]);

    out.appendChild(hero);
  }

  function handleUnifiedSarif() {
    const u = document.getElementById("uniUrlScan").value;
    const c = document.getElementById("uniCodeScan").value;
    if (!u || !c) return toast("Pilih URL Scan dan Code Scan terlebih dahulu.", "warn");
    window.open(`/api/v1/reports/unified?url_scan=${encodeURIComponent(u)}&code_scan=${encodeURIComponent(c)}&format=sarif`, "_blank", "noopener");
  }

  // ---------- Audit Log & Integrity ----------
  async function loadAuditLogs() {
    const data = await api("/api/v1/audit-logs?limit=150");
    state.auditLogs = data.logs || [];

    const banner = document.getElementById("auditIntegrityBanner");
    clear(banner);
    const ok = data.integrity.valid;
    banner.appendChild(el("div", { className: `audit-banner-card${ok ? "" : " tampered"}` }, [
      el("div", {}, [
        el("div", { className: "subcard-title", text: ok ? "SHA-256 Hash Chain TERVERIFIKASI (Utuh)" : `PERINGATAN: Rantai Hash Rusak pada ID #${data.integrity.broken_at_id}` }),
        el("div", {
          className: "mono-xs",
          text: ok
            ? `Total Entri: ${data.integrity.total_entries} · Head Hash: ${data.integrity.head_hash || "-"}`
            : `Alasan: ${data.integrity.reason}`,
        }),
      ]),
      ok && data.integrity.head_hash
        ? el("button", {
          className: "btn btn-secondary btn-sm",
          type: "button",
          text: "Salin Head Hash",
          onClick: () => copyText(data.integrity.head_hash, "Head SHA-256 hash disalin."),
        })
        : null,
    ]));

    // Populate action filter
    const sel = document.getElementById("auditActionFilter");
    const prevVal = sel.value || "ALL";
    clear(sel);
    sel.appendChild(el("option", { value: "ALL", text: "Semua Aksi" }));
    for (const act of [...new Set(state.auditLogs.map((r) => r.action))]) {
      sel.appendChild(el("option", { value: act, text: act }));
    }
    sel.value = prevVal;

    renderAuditTable();
  }

  function renderAuditTable() {
    const wrap = document.getElementById("auditTableWrap");
    clear(wrap);
    const actF = document.getElementById("auditActionFilter").value;
    const q = (document.getElementById("auditSearch").value || "").trim().toLowerCase();

    const rows = state.auditLogs.filter((r) => {
      if (actF !== "ALL" && r.action !== actF) return false;
      if (q && !`${r.action} ${r.target_host} ${r.entry_hash} ${JSON.stringify(r.details || {})}`.toLowerCase().includes(q)) return false;
      return true;
    });

    if (!rows.length) {
      wrap.appendChild(el("div", { className: "empty-state compact" }, el("p", { className: "muted-sm", text: "Tidak ada entri log audit yang cocok." })));
      return;
    }

    const tbody = el("tbody");
    for (const r of rows) {
      const badgeCls = r.action.includes("PURGED") || r.action.includes("FAILED") ? "HIGH" : r.action.includes("COMPLETED") || r.action.includes("VERIFIED") ? "PASS" : "LOW";
      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono", text: `#${r.id}` }),
        el("td", { className: "mono", text: (r.timestamp_utc || "").slice(0, 19).replace("T", " ") }),
        el("td", {}, el("span", { className: `badge badge-${badgeCls}`, text: r.action })),
        el("td", { className: "mono-sm", text: r.target_host }),
        el("td", {}, el("div", { className: "btn-row" }, [
          el("span", { className: "mono", text: `${(r.entry_hash || "").slice(0, 20)}...` }),
          el("button", {
            className: "btn btn-ghost btn-xs",
            type: "button",
            text: "Copy",
            onClick: () => copyText(r.entry_hash || "", `Hash entri #${r.id} disalin.`),
          }),
        ])),
      ]));
    }

    wrap.appendChild(el("table", {}, [
      el("thead", {}, el("tr", {}, [
        el("th", { text: "ID" }),
        el("th", { text: "UTC Time" }),
        el("th", { text: "Aksi" }),
        el("th", { text: "Target" }),
        el("th", { text: "SHA-256 Chain Hash" }),
      ])),
      tbody,
    ]));
  }

  document.addEventListener("DOMContentLoaded", init);
})();
