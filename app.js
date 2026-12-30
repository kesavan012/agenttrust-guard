import {
  registerConsentHandler,
  runAgentNetwork,
  exportTrustBadge,
} from "./runtime.js";

const STORAGE_KEYS = {
  theme: "agenttrust_theme",
  byok: "agenttrust_byok_config",
  demoMode: "agenttrust_demo_mode",
};

const PROVIDERS = {
  openai: { baseUrl: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  gemini: {
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    model: "gemini-2.0-flash",
  },
};

const $ = (id) => document.getElementById(id);

let lastResult = null;
let activeTab = "schema";
let activeConsentResolver = null;
let toastTimer = null;

function showToast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ---------- Theme ----------
function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  $("themeToggleBtn").textContent = t === "light" ? "Dark Mode" : "Light Mode";
  localStorage.setItem(STORAGE_KEYS.theme, t);
}

// ---------- BYOK Settings ----------
function loadByokSettings() {
  const savedDemo = localStorage.getItem(STORAGE_KEYS.demoMode);
  const demoMode = savedDemo === null ? true : savedDemo === "true";
  $("demoModeToggle").checked = demoMode;

  let cfg = { baseUrl: PROVIDERS.openai.baseUrl, model: PROVIDERS.openai.model, apiKey: "" };
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.byok);
    if (raw) {
      const parsed = JSON.parse(raw);
      cfg = { ...cfg, ...parsed };
    }
  } catch {
    // Ignore corrupted storage
  }
  $("byokBaseUrl").value = cfg.baseUrl || "";
  $("byokModel").value = cfg.model || "";
  $("byokApiKey").value = cfg.apiKey || "";
  updateModePill();
}

function getByokConfig() {
  return {
    baseUrl: $("byokBaseUrl").value.trim(),
    model: $("byokModel").value.trim(),
    apiKey: $("byokApiKey").value.trim(),
  };
}

function saveByokSettings() {
  const cfg = getByokConfig();
  localStorage.setItem(STORAGE_KEYS.byok, JSON.stringify(cfg));
  updateModePill();
  showToast("BYOK settings saved to origin-scoped localStorage.");
}

function clearByokCredentials() {
  localStorage.removeItem(STORAGE_KEYS.byok);
  $("byokApiKey").value = "";
  $("byokBaseUrl").value = PROVIDERS.openai.baseUrl;
  $("byokModel").value = PROVIDERS.openai.model;
  $("demoModeToggle").checked = true;
  localStorage.setItem(STORAGE_KEYS.demoMode, "true");
  updateModePill();
  showToast("Stored BYOK credentials deleted.");
}

function updateModePill() {
  const isDemo = $("demoModeToggle").checked;
  const pill = $("modeStatusPill");
  const fields = $("byokFields");
  if (isDemo) {
    pill.textContent = "Demo Mode (No Key Needed)";
    pill.className = "pill pill-pass";
    fields.style.opacity = "0.72";
  } else {
    const hasKey = Boolean($("byokApiKey").value.trim());
    pill.textContent = hasKey ? "Live BYOK Ready" : "BYOK Key Missing";
    pill.className = hasKey ? "pill pill-accent" : "pill pill-warn";
    fields.style.opacity = "1";
  }
}

// ---------- Explicit Consent Modal ----------
function openConsentModal(payload) {
  return new Promise((resolve) => {
    activeConsentResolver = resolve;
    $("consentActionType").textContent = payload.actionType || "cross_origin_fetch";
    $("consentOrigin").textContent = payload.origin || "unknown";
    $("consentTargetUrl").textContent = payload.targetUrl || payload.origin || "—";
    $("consentPurpose").textContent = payload.purpose || "Cross-origin agentic operation";
    $("consentModal").classList.remove("hidden");
    $("consentApproveBtn").focus();
  });
}

function closeConsentModal(approved) {
  $("consentModal").classList.add("hidden");
  if (activeConsentResolver) {
    const fn = activeConsentResolver;
    activeConsentResolver = null;
    fn(Boolean(approved));
  }
}

registerConsentHandler(openConsentModal);

// ---------- Trace Rendering ----------
function appendTraceEntry(entry) {
  const log = $("traceLog");
  const empty = log.querySelector(".empty-state");
  if (empty) empty.remove();

  const row = document.createElement("div");
  row.className = `trace-entry ${entry.level || "info"}`;
  const t = new Date(entry.timestamp).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  row.innerHTML = `
    <div class="trace-time">${escapeHtml(t)}<br/>h:${entry.hops} d:${entry.depth} t:${entry.toolCalls}</div>
    <div class="trace-agent">${escapeHtml(entry.agent)}</div>
    <div>
      <div class="trace-title">${escapeHtml(entry.title)}</div>
      <div class="trace-detail">${escapeHtml(entry.details)}</div>
    </div>
  `;
  log.appendChild(row);
  log.scrollTop = log.scrollHeight;
}

function renderContactedOrigins(origins = []) {
  const bar = $("contactedOriginsBar");
  if (!origins.length) {
    bar.innerHTML = `<span>Contacted Origins:</span><span class="pill">None yet</span>`;
    return;
  }
  bar.innerHTML =
    `<span>Contacted Origins:</span>` +
    origins.map((o) => `<span class="pill pill-accent mono">${escapeHtml(o)}</span>`).join("");
}

// ---------- Gauge & Report ----------
function updateGauge(score, verdict) {
  const circle = $("gaugeProgress");
  const circumference = 2 * Math.PI * 60; // ~377
  const safeScore = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
  circle.style.strokeDasharray = `${circumference}`;
  circle.style.strokeDashoffset = `${circumference * (1 - safeScore / 100)}`;

  let color = "var(--accent)";
  if (verdict === "PASS") color = "var(--pass)";
  else if (verdict === "WARN") color = "var(--warn)";
  else if (verdict === "BLOCK" || verdict === "ERROR") color = "var(--block)";
  circle.style.stroke = color;

  const valEl = $("scoreValue");
  valEl.textContent = Number.isFinite(score) ? String(safeScore) : "--";
  valEl.style.color = Number.isFinite(score) ? color : "var(--text)";
}

function renderReport(result) {
  lastResult = result;
  renderContactedOrigins(result.contactedOrigins || []);

  const b = result.budget;
  $("metricBudget").textContent = b
    ? `${b.hops}/${b.maxHops} · ${b.toolCalls}/${b.maxToolCalls}`
    : "—";

  if (!result.report) {
    updateGauge(result.status === "CONSENT_DENIED" ? NaN : 0, result.status === "CONSENT_DENIED" ? "" : "ERROR");
    $("verdictPill").textContent = result.status === "CONSENT_DENIED" ? "CONSENT DENIED" : "HALTED";
    $("verdictPill").className = "pill pill-block";
    $("reportSiteName").textContent = "Audit Halted (Fail-Closed)";
    $("reportNetworkBadge").textContent = "network: —";
    $("reportOriginText").textContent = result.contactedOrigins?.[0] || $("peerUrlInput").value.trim();
    $("reportSummary").textContent = result.error || "Unknown error.";
    $("metricSchema").textContent = "FAIL";
    $("metricPolicy").textContent = "SKIP";
    $("metricRisk").textContent = result.status === "CONSENT_DENIED" ? "ABORTED" : "HIGH";
    $("exportJsonBtn").disabled = true;
    $("exportHtmlBtn").disabled = true;
    $("graphStatusPill").textContent = "No graph loaded";
    $("graphCanvas").innerHTML = `<div class="empty-state">${escapeHtml(result.error || "Graph unavailable.")}</div>`;
    renderActiveTab();
    return;
  }

  const r = result.report;
  updateGauge(r.trustScore, r.verdict);

  const pillClass =
    r.verdict === "PASS" ? "pill-pass" : r.verdict === "WARN" ? "pill-warn" : "pill-block";
  $("verdictPill").textContent = r.verdict;
  $("verdictPill").className = `pill ${pillClass}`;

  $("reportSiteName").textContent = r.siteName;
  $("reportNetworkBadge").textContent = `network: ${r.networkName}`;
  $("reportOriginText").textContent = `${r.peerOrigin} • front_man: ${r.frontMan} • ${result.mode === "byok_live" ? "Live BYOK" : "Deterministic Demo"} • ${result.durationMs}ms`;
  $("reportSummary").textContent = r.summary;

  $("metricSchema").textContent = `${r.schemaScore}/100`;
  $("metricPolicy").textContent = `${r.policyScore}/100`;
  $("metricRisk").textContent = r.riskLevel;

  $("exportJsonBtn").disabled = false;
  $("exportHtmlBtn").disabled = false;

  renderDelegationGraph(r.schemaResult.graph);
  renderActiveTab();
}

// ---------- SVG Delegation Graph ----------
function renderDelegationGraph(graph) {
  const container = $("graphCanvas");
  const statusPill = $("graphStatusPill");
  if (!graph || !graph.nodes || graph.nodes.length === 0) {
    statusPill.textContent = "Empty graph";
    statusPill.className = "pill pill-warn";
    container.innerHTML = `<div class="empty-state">No agents/tools declared in network.</div>`;
    return;
  }

  const hasCycles = graph.cycles.length > 0;
  const hasDangling = graph.edges.some((e) => !e.valid);
  statusPill.textContent = hasCycles
    ? `${graph.cycles.length} Cycle(s) Detected`
    : hasDangling
      ? "Dangling Tool Ref"
      : `${graph.nodes.length} Nodes · Acyclic`;
  statusPill.className = `pill ${hasCycles || hasDangling ? "pill-block" : "pill-pass"}`;

  // Include ghost nodes for dangling tool refs
  const ghostNames = [...new Set(graph.edges.filter((e) => !e.valid).map((e) => e.to))];
  const allNodes = [
    ...graph.nodes,
    ...ghostNames.map((n) => ({ name: n, isFrontMan: false, type: "missing", inCycle: false })),
  ];

  // Simple layered layout: front_man top, others row below
  const width = Math.max(540, allNodes.length * 170);
  const height = 210;
  const frontNodes = allNodes.filter((n) => n.isFrontMan);
  const otherNodes = allNodes.filter((n) => !n.isFrontMan);
  const pos = new Map();

  if (frontNodes.length > 0) {
    frontNodes.forEach((n, i) => {
      pos.set(n.name, { x: (width / (frontNodes.length + 1)) * (i + 1), y: 52 });
    });
    otherNodes.forEach((n, i) => {
      pos.set(n.name, { x: (width / (otherNodes.length + 1)) * (i + 1), y: 156 });
    });
  } else {
    allNodes.forEach((n, i) => {
      pos.set(n.name, { x: (width / (allNodes.length + 1)) * (i + 1), y: 105 });
    });
  }

  const cyclePairs = new Set();
  for (const cyc of graph.cycles) {
    for (let i = 0; i < cyc.length - 1; i += 1) {
      cyclePairs.add(`${cyc[i]}->${cyc[i + 1]}`);
    }
  }

  const edgesSvg = graph.edges
    .map((e, idx) => {
      const p1 = pos.get(e.from);
      const p2 = pos.get(e.to);
      if (!p1 || !p2) return "";
      const isCycle = cyclePairs.has(`${e.from}->${e.to}`);
      const stroke = !e.valid ? "#f59e0b" : isCycle ? "#ef4444" : "#38bdf8";
      const dash = !e.valid ? `stroke-dasharray="6 4"` : "";
      const marker = isCycle ? "url(#arrowRed)" : !e.valid ? "url(#arrowAmber)" : "url(#arrowBlue)";

      if (e.from === e.to) {
        return `<path d="M ${p1.x + 42} ${p1.y - 16} C ${p1.x + 92} ${p1.y - 62}, ${p1.x + 92} ${p1.y + 42}, ${p1.x + 52} ${p1.y + 10}" fill="none" stroke="#ef4444" stroke-width="2.2" marker-end="url(#arrowRed)" />`;
      }

      const midX = (p1.x + p2.x) / 2;
      const midY = (p1.y + p2.y) / 2 + (isCycle ? (idx % 2 === 0 ? -36 : 36) : 0);
      return `<path d="M ${p1.x} ${p1.y} Q ${midX} ${midY} ${p2.x} ${p2.y}" fill="none" stroke="${stroke}" stroke-width="${isCycle ? 2.4 : 1.8}" ${dash} marker-end="${marker}" opacity="0.92" />`;
    })
    .join("");

  const nodesSvg = allNodes
    .map((n) => {
      const p = pos.get(n.name);
      const fill = n.type === "missing" ? "#451a03" : n.inCycle ? "#450a0a" : n.isFrontMan ? "#1e1b4b" : "#0f172a";
      const stroke = n.type === "missing" ? "#f59e0b" : n.inCycle ? "#ef4444" : n.isFrontMan ? "#818cf8" : n.type === "site_action" ? "#10b981" : "#38bdf8";
      const tag = n.type === "missing" ? "MISSING" : n.inCycle ? "CYCLE" : n.isFrontMan ? "front_man" : n.type === "site_action" ? "site_action" : "agent";
      const label = n.name.length > 20 ? `${n.name.slice(0, 18)}…` : n.name;
      return `
        <g transform="translate(${p.x - 68}, ${p.y - 24})">
          <rect width="136" height="48" rx="10" fill="${fill}" stroke="${stroke}" stroke-width="2" />
          <text x="68" y="21" text-anchor="middle" fill="#f8fafc" font-size="11.5" font-weight="700" font-family="ui-monospace, monospace">${escapeHtml(label)}</text>
          <text x="68" y="37" text-anchor="middle" fill="${stroke}" font-size="9.5" font-weight="700" font-family="system-ui, sans-serif">${escapeHtml(tag)}</text>
        </g>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img" aria-label="Agent network delegation graph">
      <defs>
        <marker id="arrowBlue" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/></marker>
        <marker id="arrowRed" viewBox="0 0 10 10" refX="24" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/></marker>
        <marker id="arrowAmber" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/></marker>
      </defs>
      ${edgesSvg}
      ${nodesSvg}
    </svg>
  `;
}

// ---------- Tabs ----------
function renderActiveTab() {
  const host = $("tabContent");
  if (!lastResult) {
    host.innerHTML = `<div class="empty-state">Audit results will appear here grouped by agent responsibility.</div>`;
    return;
  }

  if (activeTab === "slydata") {
    const iso = lastResult.isolatedContext;
    host.innerHTML = `
      <div class="check-list">
        <div class="check-item pass">
          <div>
            <div class="check-title">Allowed Keys Passed to Sub-Agents</div>
            <div class="check-detail mono">${escapeHtml((iso?.allowedKeys || []).join(", ") || "none")}</div>
          </div>
          <span class="pill pill-pass">SAFE</span>
        </div>
        <div class="check-item pass">
          <div>
            <div class="check-title">Private / Secret Keys Blocked From Peer</div>
            <div class="check-detail mono">${escapeHtml((iso?.blockedKeys || []).join(", ") || "none")}</div>
          </div>
          <span class="pill pill-accent">ISOLATED</span>
        </div>
        <div class="check-item pass">
          <div>
            <div class="check-title">Sanitized Session Payload Preview</div>
            <div class="check-detail mono">${escapeHtml(JSON.stringify(iso?.data || {}))}</div>
          </div>
          <span class="pill pill-pass">NO SECRET</span>
        </div>
      </div>
    `;
    return;
  }

  if (!lastResult.report) {
    host.innerHTML = `<div class="check-item fail"><div><div class="check-title">${escapeHtml(lastResult.status)}</div><div class="check-detail">${escapeHtml(lastResult.error)}</div></div><span class="pill pill-block">HALTED</span></div>`;
    return;
  }

  const r = lastResult.report;
  if (activeTab === "schema") {
    const checksHtml = r.schemaResult.checks
      .map(
        (c) => `
        <div class="check-item ${c.status}">
          <div>
            <div class="check-title">${escapeHtml(c.name)}</div>
            <div class="check-detail">${escapeHtml(c.detail)}</div>
          </div>
          <span class="pill ${c.status === "pass" ? "pill-pass" : c.status === "warn" ? "pill-warn" : "pill-block"}">${c.status.toUpperCase()}</span>
        </div>`
      )
      .join("");
    const issuesHtml = r.schemaResult.issues.length
      ? `<div style="margin-top:12px;"><div class="field-label">Schema Validation Errors (${r.schemaResult.issues.length})</div><div class="check-list">` +
        r.schemaResult.issues
          .map(
            (i) => `
          <div class="check-item ${i.severity === "critical" ? "fail" : "warn"}">
            <div>
              <div class="check-title mono">[${escapeHtml(i.code)}] ${escapeHtml(i.location)}</div>
              <div class="check-detail">${escapeHtml(i.message)}</div>
            </div>
            <span class="pill ${i.severity === "critical" ? "pill-block" : "pill-warn"}">${escapeHtml(i.severity.toUpperCase())}</span>
          </div>`
          )
          .join("") +
        `</div></div>`
      : "";
    host.innerHTML = `<div class="check-list">${checksHtml}</div>${issuesHtml}`;
    return;
  }

  if (activeTab === "policy") {
    const checksHtml = r.policyResult.checks
      .map(
        (c) => `
        <div class="check-item ${c.status}">
          <div>
            <div class="check-title">${escapeHtml(c.name)}</div>
            <div class="check-detail">${escapeHtml(c.detail)}</div>
          </div>
          <span class="pill ${c.status === "pass" ? "pill-pass" : "pill-block"}">${c.status.toUpperCase()}</span>
        </div>`
      )
      .join("");
    const findingsHtml = r.policyResult.findings.length
      ? `<div style="margin-top:12px;"><div class="field-label">Security Findings (${r.policyResult.findings.length})</div><div class="check-list">` +
        r.policyResult.findings
          .map(
            (f) => `
          <div class="check-item ${f.severity === "critical" || f.severity === "high" ? "fail" : "warn"}">
            <div>
              <div class="check-title">${escapeHtml(f.category)} &bull; <span class="mono">${escapeHtml(f.agent)}</span></div>
              <div class="check-detail">${escapeHtml(f.evidence)} — ${escapeHtml(f.recommendation)}</div>
            </div>
            <span class="pill ${f.severity === "critical" ? "pill-block" : "pill-warn"}">${escapeHtml(f.severity.toUpperCase())}</span>
          </div>`
          )
          .join("") +
        `</div></div>`
      : "";
    host.innerHTML = `<div class="check-list">${checksHtml}</div>${findingsHtml}`;
    return;
  }

  if (activeTab === "raw") {
    host.innerHTML = `
      <div class="field-label">agent-manifest.json</div>
      <pre class="raw-pre">${escapeHtml(JSON.stringify(lastResult.manifest, null, 2))}</pre>
      <div class="field-label" style="margin-top:12px;">Resolved Network JSON</div>
      <pre class="raw-pre">${escapeHtml(JSON.stringify(lastResult.network, null, 2))}</pre>
    `;
  }
}

// ---------- Run Audit ----------
async function executeAudit(peerUrl, networkName = "") {
  const btn = $("runAuditBtn");
  btn.disabled = true;
  btn.textContent = "Auditing…";

  $("traceLog").innerHTML = "";
  const demoMode = $("demoModeToggle").checked;
  const forceConsent = $("promptLocalConsentChk").checked;

  try {
    const result = await runAgentNetwork(peerUrl, {
      networkName: networkName || null,
      demoMode,
      byok: getByokConfig(),
      requireConsent: true,
      forceConsent,
      onTrace: appendTraceEntry,
    });
    renderReport(result);
  } catch (err) {
    showToast(`Audit error: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Trust & Policy Audit";
  }
}

// ---------- Download Receipt ----------
function triggerDownload(filename, mimeType, content) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function handleExport(format) {
  if (!lastResult?.report) return;
  const res = await exportTrustBadge(lastResult.report, format);
  if (!res.exported) {
    appendTraceEntry({
      timestamp: new Date().toISOString(),
      agent: "consent_gate",
      title: "export_trust_badge cancelled",
      details: res.reason,
      level: "warn",
      hops: lastResult.budget?.hops || 0,
      depth: 0,
      toolCalls: lastResult.budget?.toolCalls || 0,
    });
    showToast("Export cancelled (consent denied).");
    return;
  }
  triggerDownload(res.filename, res.mimeType, res.content);
  appendTraceEntry({
    timestamp: new Date().toISOString(),
    agent: "export_trust_badge",
    title: `Exported ${format.toUpperCase()} Trust Badge`,
    details: `${res.filename} | SHA-256: ${res.receipt.integrity_sha256.slice(0, 18)}…`,
    level: "pass",
    hops: lastResult.budget?.hops || 0,
    depth: 0,
    toolCalls: (lastResult.budget?.toolCalls || 0) + 1,
  });
  showToast(`Downloaded ${res.filename}`);
}

// ---------- Wire Events ----------
function init() {
  applyTheme(localStorage.getItem(STORAGE_KEYS.theme) || "dark");
  loadByokSettings();

  $("themeToggleBtn").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
  });

  $("demoModeToggle").addEventListener("change", () => {
    localStorage.setItem(STORAGE_KEYS.demoMode, String($("demoModeToggle").checked));
    updateModePill();
  });

  $("presetOpenAiBtn").addEventListener("click", () => {
    $("byokBaseUrl").value = PROVIDERS.openai.baseUrl;
    $("byokModel").value = PROVIDERS.openai.model;
    showToast("Loaded OpenAI endpoint defaults.");
  });

  $("presetGeminiBtn").addEventListener("click", () => {
    $("byokBaseUrl").value = PROVIDERS.gemini.baseUrl;
    $("byokModel").value = PROVIDERS.gemini.model;
    showToast("Loaded Google Gemini OpenAI-compatible defaults.");
  });

  $("toggleKeyVisBtn").addEventListener("click", () => {
    const input = $("byokApiKey");
    const isPw = input.type === "password";
    input.type = isPw ? "text" : "password";
    $("toggleKeyVisBtn").textContent = isPw ? "Hide" : "Show";
  });

  $("saveByokBtn").addEventListener("click", saveByokSettings);
  $("clearByokBtn").addEventListener("click", clearByokCredentials);

  $("auditForm").addEventListener("submit", (e) => {
    e.preventDefault();
    executeAudit($("peerUrlInput").value.trim(), $("networkNameInput").value.trim());
  });

  $("auditSelfBtn").addEventListener("click", () => {
    $("peerUrlInput").value = "./agent-manifest.json";
    $("networkNameInput").value = "trust_guard";
    executeAudit("./agent-manifest.json", "trust_guard");
  });

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const url = btn.getAttribute("data-preset");
      const net = btn.getAttribute("data-network") || "";
      $("peerUrlInput").value = url;
      $("networkNameInput").value = net;
      executeAudit(url, net);
    });
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeTab = btn.getAttribute("data-tab");
      renderActiveTab();
    });
  });

  $("clearTraceBtn").addEventListener("click", () => {
    $("traceLog").innerHTML = `<div class="empty-state">Trace cleared. Run an audit to stream new events.</div>`;
    renderContactedOrigins([]);
  });

  $("exportJsonBtn").addEventListener("click", () => handleExport("json"));
  $("exportHtmlBtn").addEventListener("click", () => handleExport("html"));

  $("consentApproveBtn").addEventListener("click", () => closeConsentModal(true));
  $("consentDenyBtn").addEventListener("click", () => closeConsentModal(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("consentModal").classList.contains("hidden")) {
      closeConsentModal(false);
    }
  });
}

init();
