"use strict";

const $ = (selector) => document.querySelector(selector);
const escapeHTML = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
})[character]);
const state = {
  data: null,
  token: "",
  page: "vulnerabilities",
  selected: new Set(),
  filters: {
    search: "",
    exactPackage: false,
    blocker: "",
    severity: "all",
    asset: null,
    status: "all"
  },
  pageNumber: 1,
  pageSize: 10,
  busy: false,
  drawer: null,
  returnFocus: null,
};
const pages = {
  overview: ["Overview", "A clear picture of your security posture."],
  vulnerabilities: ["Vulnerabilities", "Find what matters. Fix with confidence."],
  assets: ["Assets", "Your servers, their exposure, and the policies that protect them."],
  remediations: ["Remediations", "Every fix, from first check to verified outcome."],
  activity: ["Activity log", "A traceable record of your remediation workflow."],
  settings: ["Settings", "The connections and guardrails behind every fix."],
};
const jobStates = {
  pending: ["Queued", "status-queued"],
  leased: ["Patching", "status-running"],
  verifying: ["Verifying", "status-running"],
  succeeded: ["Verified", "status-ready"],
  failed: ["Failed", "status-failed"],
  reconciliation_required: ["Needs review", "status-failed"],
};
let toastTimer;
let refreshInProgress = false;
let lastRefreshed = 0;
let dashboardEtag = null;

function relative(timestamp) {
  if (!timestamp) return "Never";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000 - timestamp));
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function date(timestamp) {
  return timestamp ? new Date(timestamp * 1000).toLocaleString() : "Awaiting inventory";
}

function severityBadge(severity) {
  const known = ["Critical", "High", "Medium", "Low"].includes(severity) ? severity : "Unknown";
  return `<span class="severity ${known.toLowerCase()}">${known}</span>`;
}

function jobBadge(jobState) {
  const [label, style] = jobStates[jobState] || ["Detected", "status-muted"];
  return `<span class="state-badge ${style}">${label}</span>`;
}

function findingBadge(finding) {
  if (["pending", "leased", "verifying", "failed", "reconciliation_required"].includes(finding.job_state)) {
    return jobBadge(finding.job_state);
  }
  if (finding.can_fix) return '<span class="state-badge status-ready">Ready for checks</span>';
  return '<span class="state-badge status-muted">Needs review</span>';
}

function toast(message) {
  clearTimeout(toastTimer);
  $("#toast").textContent = message;
  $("#toast").hidden = false;
  toastTimer = setTimeout(() => {
    $("#toast").hidden = true;
  }, 6000);
}

async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...options.headers
  };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (path === "/api/dashboard" && state.data && dashboardEtag) headers["If-None-Match"] = dashboardEtag;
  const response = await fetch(path, {
    signal: AbortSignal.timeout(30000),
    ...options,
    headers,
    credentials: "omit",
    cache: "no-store"
  });
  if (response.status === 304 && path === "/api/dashboard" && state.data) return state.data;
  if (path === "/api/dashboard" && response.ok) dashboardEtag = response.headers.get("ETag");
  const body = await response.json();
  if (!response.ok) {
    if (response.status === 401) {
      state.token = "";
      dashboardEtag = null;
      $("#auth-overlay").hidden = false;
      $("#access-token").focus();
    }
    throw new Error(body.error || "The request could not be completed.");
  }
  return body;
}

async function refresh() {
  if (refreshInProgress) return;
  refreshInProgress = true;
  const connectButton = $("#auth-form button[type=submit]");
  connectButton.disabled = true;
  connectButton.textContent = "Connecting…";
  $("#auth-form").setAttribute("aria-busy", "true");
  $("#refresh-button").disabled = true;
  $("#source-status").textContent = "Loading inventory…";
  if (!state.data) $("#auth-error").textContent = "Loading your workspace. This may take a few seconds.";
  try {
    state.data = await api("/api/dashboard");
    lastRefreshed = Date.now();
    $("#auth-overlay").hidden = true;
    $("#auth-error").textContent = "";
    const activeIds = new Set(state.data.findings.filter((item) => item.can_fix).map((item) => item.id));
    state.selected.forEach((id) => {
      if (!activeIds.has(id)) state.selected.delete(id);
    });
    paint();
  } catch (error) {
    if (!state.data) {
      $("#auth-overlay").hidden = false;
      $("#auth-error").textContent = error.message;
    } else {
      $("#source-error").textContent = error.message;
      $("#source-error").hidden = false;
      $("#source-status").textContent = "Connection interrupted";
      $("#source-dot").classList.add("warning");
    }
  } finally {
    refreshInProgress = false;
    connectButton.disabled = false;
    connectButton.textContent = "Connect workspace";
    $("#auth-form").setAttribute("aria-busy", "false");
    $("#refresh-button").disabled = false;
  }
}

function stats() {
  const {
    findings,
    jobs,
    assets
  } = state.data;
  const cards = [
    ["Open vulnerabilities", findings.length, `${findings.filter((item) => item.can_fix).length} ready for preflight checks`, "◈", ""],
    ["Critical findings", findings.filter((item) => item.severity === "Critical").length, "Prioritize your highest-risk exposure", "!", "critical-number"],
    ["Affected assets", assets.filter((item) => item.vulnerabilities).length, `${assets.length} servers in this workspace`, "▤", ""],
    ["Verified fixes", jobs.filter((item) => item.state === "succeeded").length, `${jobs.filter((item) => ["pending", "leased", "verifying"].includes(item.state)).length} remediation jobs in progress`, "✓", ""],
  ];
  return `<section class="stats" aria-label="Workspace summary">${cards.map(([label, number, note, icon, style]) => `
    <article class="stat"><div class="stat-label">${label}<span class="stat-icon" aria-hidden="true">${icon}</span></div>
      <div class="stat-number count-text ${style}">${number}</div><div class="stat-note">${note}</div></article>`).join("")}</section>`;
}

function empty(title, message) {
  return `<div class="empty"><div class="empty-icon" aria-hidden="true">◇</div><h3>${escapeHTML(title)}</h3><p>${escapeHTML(message)}</p></div>`;
}

function paint() {
  if (!state.data) return;
  const focused = document.activeElement;
  const focusId = focused?.id;
  const cursor = focused instanceof HTMLInputElement && focused.type === "search" ? focused.selectionStart : null;
  const tableScroll = $(".table-wrap")?.scrollLeft || 0;
  const [title, description] = pages[state.page];
  document.title = `${title} · Remediator`;
  $("#page-title").textContent = title;
  $("#page-description").textContent = description;
  $("#breadcrumb-page").textContent = title;
  document.querySelectorAll("nav [data-page]").forEach((button) => {
    button.classList.toggle("active", button.dataset.page === state.page);
    if (button.dataset.page === state.page) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  $("#nav-count").textContent = state.data.findings.length;
  $("#demo-banner").hidden = !state.data.demo;
  $("#workspace-name").textContent = state.data.demo ? "Demo workspace" : "Security workspace";
  const monitoringOnly = state.data.assets.length > 0 && state.data.assets.every((asset) => asset.managed === false);
  $("#engine-label").textContent = state.data.halted ? "Dispatch paused" : monitoringOnly ? "Inventory monitoring" : state.data.automatic ? "Automation enabled" : "Click-to-fix enabled";
  $("#engine-caption").textContent = state.data.halted ? "Review remediation history" : monitoringOnly ? "SQLite-backed Wazuh inventory" : "Policy checks protect every fix";
  $("#engine-dot").classList.toggle("warning", state.data.halted);
  $("#source-status").textContent = state.data.sync.error ? "Source unavailable" : state.data.sync.last_success ? "Wazuh synchronized" : "Awaiting Wazuh";
  $("#source-dot").classList.toggle("warning", Boolean(state.data.sync.error || !state.data.sync.last_success));
  $("#source-error").hidden = !state.data.sync.error && !state.data.halted;
  $("#source-error").textContent = state.data.sync.error || "Fleet dispatch is paused after a failed or interrupted job. Review the recorded outcome before continuing.";
  $("#last-synced").textContent = `SQLite · Last synchronized ${relative(state.data.sync.last_success)}`;
  $("#fix-selected").hidden = state.page !== "vulnerabilities";
  $("#history-button").hidden = state.page === "remediations";
  if (state.filters.asset !== null && state.filters.asset !== "all" && !state.data.assets.some((asset) => asset.id === state.filters.asset)) {
    state.filters.asset = null;
    state.selected.clear();
    state.pageNumber = 1;
  }
  const content = $("#content");
  if (state.page === "vulnerabilities") {
    content.innerHTML = vulnerabilityPage();
    if (state.filters.asset !== null) {
      attachFilters();
      renderRows();
    }
  } else if (state.page === "overview") content.innerHTML = overviewPage();
  else if (state.page === "assets") content.innerHTML = assetsPage();
  else if (state.page === "remediations") content.innerHTML = remediationsPage();
  else if (state.page === "activity") content.innerHTML = activityPage();
  else content.innerHTML = settingsPage();
  updateSelection();
  if (state.drawer) renderDrawer();
  if (focusId && document.getElementById(focusId)) {
    const element = document.getElementById(focusId);
    element.focus({
      preventScroll: true
    });
    if (cursor !== null) element.setSelectionRange(cursor, cursor);
  }
  if ($(".table-wrap")) $(".table-wrap").scrollLeft = tableScroll;
}

function agentPicker() {
  const counts = new Map(state.data.assets.map((asset) => [asset.id, {Critical: 0, High: 0}]));
  state.data.findings.forEach((item) => {
    const count = counts.get(item.target_id);
    if (count && Object.hasOwn(count, item.severity)) count[item.severity]++;
  });
  return `${stats()}<section class="panel"><div class="panel-title"><div><h2>Vulnerabilities by agent</h2><p>Select a server to browse its findings.</p></div><button class="button secondary" data-asset="all">View all findings</button></div>
    <div class="agent-grid">${state.data.assets.map((asset) => `<article class="asset-card">
      <div class="asset-card-top"><span class="server-symbol" aria-hidden="true">▤</span><span class="state-badge status-muted">Agent ${escapeHTML(asset.agent_id || asset.id)}</span></div>
      <h3>${escapeHTML(asset.display_name || asset.id)}</h3><p class="asset-meta">${escapeHTML(asset.os)} ${escapeHTML(asset.os_version)}</p>
      <dl><div><dt>Active findings</dt><dd>${asset.vulnerabilities}</dd></div><div><dt>Critical / High</dt><dd>${counts.get(asset.id).Critical} / ${counts.get(asset.id).High}</dd></div></dl>
      <button class="button primary" data-asset="${escapeHTML(asset.id)}">View vulnerabilities</button></article>`).join("") || empty("No agents discovered", "Agents appear after Wazuh indexes their inventory.")}</div></section>`;
}

function vulnerabilityPage() {
  const f = state.filters;
  if (f.asset === null) return agentPicker();
  const asset = state.data.assets.find((item) => item.id === f.asset);
  const count = asset ? asset.vulnerabilities : state.data.findings.length;
  return `${stats()}
    <section class="panel"><div class="panel-title"><div><h2>${asset ? escapeHTML(asset.display_name || asset.id) : "All vulnerabilities"} <span class="title-count">${count} findings</span></h2><p>Browse findings, then select Next to continue.</p></div><div class="agent-actions"><button class="button secondary" data-action="choose-agent">Choose agent</button><button class="subtle-action" data-action="export">Export CSV</button></div></div>
    <div class="filters"><label class="search"><span aria-hidden="true">⌕</span><input id="finding-search" type="search" aria-label="Search vulnerabilities" placeholder="Search CVE, package, or asset…" value="${escapeHTML(f.search)}"></label>
      <label class="select-wrap"><select id="severity-filter" aria-label="Filter severity">${["all", "Critical", "High", "Medium", "Low", "Unknown"].map((item) => `<option value="${item}" ${f.severity === item ? "selected" : ""}>${item === "all" ? "All severities" : item}</option>`).join("")}</select></label>
      <label class="select-wrap"><select id="asset-filter" aria-label="Filter asset"><option value="all">All assets</option>${state.data.assets.map((asset) => `<option value="${escapeHTML(asset.id)}" ${f.asset === asset.id ? "selected" : ""}>${escapeHTML(asset.display_name || asset.id)}</option>`).join("")}</select></label>
      <label class="select-wrap"><select id="status-filter" aria-label="Filter status">${[["all", "All statuses"], ["ready", "Ready for checks"], ["active", "In progress"], ["review", "Needs review"]].map(([value, label]) => `<option value="${value}" ${f.status === value ? "selected" : ""}>${label}</option>`).join("")}</select></label><span class="filter-label">Updated from Wazuh</span></div>
    ${f.blocker ? `<div class="overview-filter-note"><span><strong>Remediation blocker</strong> · ${escapeHTML(f.blocker)}</span><button class="button secondary" data-action="clear-blocker">Clear filter</button></div>` : ""}
    <div class="table-wrap"><table class="vuln-table"><thead><tr><th><input type="checkbox" id="select-all" aria-label="Select eligible findings on this page"></th><th>Severity</th><th>Vulnerability</th><th>Affected package</th><th>Asset</th><th>Status</th><th>Action</th></tr></thead><tbody id="finding-rows"></tbody></table><div id="finding-empty" hidden></div></div>
    <div class="table-footer"><span id="finding-count"></span><label class="page-size">Rows per page <select id="page-size" aria-label="Rows per page">${[10, 25, 50, 100].map((size) => `<option value="${size}" ${state.pageSize === size ? "selected" : ""}>${size}</option>`).join("")}</select></label><div class="pagination" id="pagination"></div></div></section>
    <div class="flow-note"><span class="flow-icon" aria-hidden="true">✧</span><span><strong>Every fix follows the same guardrails.</strong> Vendor matching, repository validation, restricted execution, and fresh Wazuh verification.</span></div>`;
}

function filteredFindings() {
  const f = state.filters;
  const query = f.search.toLowerCase().trim();
  return state.data.findings.filter((item) => {
    const text = `${item.cve} ${item.package} ${item.target_id} ${item.target_name || ""} ${item.description || ""}`.toLowerCase();
    const active = ["pending", "leased", "verifying"].includes(item.job_state);
    const matchesSearch = f.exactPackage ? item.package === f.search : !query || text.includes(query);
    return matchesSearch && (!f.blocker || (!item.can_fix && item.reason === f.blocker)) && (f.severity === "all" || item.severity === f.severity) &&
      (f.asset === "all" || item.target_id === f.asset) &&
      (f.status === "all" || (f.status === "ready" && item.can_fix) || (f.status === "active" && active) || (f.status === "review" && !item.can_fix && !active));
  });
}

function renderRows() {
  if (!$("#finding-rows")) return;
  const findings = filteredFindings();
  const totalPages = Math.max(1, Math.ceil(findings.length / state.pageSize));
  state.pageNumber = Math.min(state.pageNumber, totalPages);
  const start = (state.pageNumber - 1) * state.pageSize;
  const visible = findings.slice(start, start + state.pageSize);
  $("#finding-rows").innerHTML = visible.map((item) => `<tr class="${state.selected.has(item.id) ? "selected" : ""}">
    <td><input type="checkbox" data-select="${escapeHTML(item.id)}" aria-label="Select ${escapeHTML(item.cve)} on ${escapeHTML(item.target_name || item.target_id)}" ${state.selected.has(item.id) ? "checked" : ""} ${!item.can_fix || state.busy ? "disabled" : ""}></td>
    <td>${severityBadge(item.severity)}</td><td><button class="cve-link" data-finding="${escapeHTML(item.id)}">${escapeHTML(item.cve)}</button><div class="cell-sub">${escapeHTML(item.description || `${item.package} security vulnerability`)}</div></td>
    <td><span class="package-name">${escapeHTML(item.package)}</span><div class="cell-sub">${escapeHTML(item.installed_version)}</div></td>
    <td><span class="asset-link">${escapeHTML(item.target_name || item.target_id)}</span><div class="cell-sub">${escapeHTML(item.os)} ${escapeHTML(item.os_version)}</div></td>
    <td>${findingBadge(item)}</td><td><button class="row-action" data-finding="${escapeHTML(item.id)}">${item.can_fix ? "Review & fix" : "View details"}</button></td></tr>`).join("");
  $("#finding-empty").hidden = findings.length > 0;
  $("#finding-empty").innerHTML = empty(state.data.findings.length ? "No matching findings" : "Your workspace is clear", state.data.findings.length ? "Try another search or adjust your filters." : state.data.sync.last_success ? "No active vulnerabilities were returned by the latest Wazuh inventory query." : "Findings will appear when the controller synchronizes with Wazuh.");
  $("#finding-count").textContent = `Showing ${findings.length ? start + 1 : 0}–${Math.min(start + state.pageSize, findings.length)} of ${findings.length} findings · Page ${state.pageNumber} of ${totalPages}`;
  const pageNumbers = Array.from({length: totalPages}, (_, index) => index + 1)
    .filter((number) => number === 1 || number === totalPages || Math.abs(number - state.pageNumber) <= 1);
  const pageButtons = pageNumbers.map((number) => {
    const current = number === state.pageNumber;
    return `<button data-pagination="${number}" class="${current ? "current" : ""}" aria-label="Page ${number}" ${current ? 'aria-current="page"' : ""}>${number}</button>`;
  }).join("");
  $("#pagination").innerHTML = `
    <button data-pagination="${state.pageNumber - 1}" ${state.pageNumber === 1 ? "disabled" : ""}>Previous</button>
    ${pageButtons}
    <button data-pagination="${state.pageNumber + 1}" ${state.pageNumber === totalPages ? "disabled" : ""}>Next</button>`;
  const eligible = visible.filter((item) => item.can_fix);
  $("#select-all").checked = eligible.length > 0 && eligible.every((item) => state.selected.has(item.id));
  $("#select-all").disabled = !eligible.length || state.busy;
  updateSelection();
}

function attachFilters() {
  $("#page-size").addEventListener("change", (event) => {
    state.pageSize = Number(event.target.value);
    state.pageNumber = 1;
    renderRows();
  });
  $("#finding-search").addEventListener("input", (event) => { state.filters.search = event.target.value; state.filters.exactPackage = false; state.pageNumber = 1; renderRows(); });
  for (const [id, key] of [["severity-filter", "severity"], ["asset-filter", "asset"], ["status-filter", "status"]]) {
    document.getElementById(id).addEventListener("change", (event) => { state.filters[key] = event.target.value; state.pageNumber = 1; if (key === "asset") { state.selected.clear(); paint(); } else renderRows(); });
  }
  $("#select-all").addEventListener("change", (event) => {
    filteredFindings().slice((state.pageNumber - 1) * state.pageSize, state.pageNumber * state.pageSize).filter((item) => item.can_fix).forEach((item) => {
      if (event.target.checked) state.selected.add(item.id); else state.selected.delete(item.id);
    });
    renderRows();
  });
}

function updateSelection() {
  $("#fix-selected").disabled = !state.selected.size || state.busy || state.data?.halted;
  $("#fix-selected-label").textContent = state.busy ? "Validating fixes…"
    : state.selected.size ? `Fix selected (${state.selected.size})` : "Fix selected";
}

function overviewPage() {
  const counts = ["Critical", "High", "Medium", "Low", "Unknown"].map((severity) =>
    [severity, state.data.findings.filter((item) => item.severity === severity).length]);
  const maximum = Math.max(1, ...counts.map((item) => item[1]));
  const bars = counts.map(([severity, count]) => `
    <div class="severity-bar-row"><button class="cve-link" data-overview-severity="${severity}" aria-label="View ${severity.toLowerCase()} findings" ${count ? "" : "disabled"}>${severity}</button>
      <progress class="severity-progress" max="${maximum}" value="${count}" aria-label="${severity} findings"></progress>
      <strong>${count.toLocaleString()}</strong></div>`).join("");
  const priorities = state.data.findings.slice(0, 4).map((item) => `
    <li>${severityBadge(item.severity)}<div><strong>${escapeHTML(item.cve)}</strong>
      <small>${escapeHTML(item.package)} · ${escapeHTML(item.target_name || item.target_id)}</small></div>
      <button class="button secondary" data-finding="${escapeHTML(item.id)}">Review</button></li>`).join("");
  return `${stats()}${overviewReadiness()}<div class="overview-grid">
    <section class="panel"><div class="panel-title"><div><h2>Exposure by severity</h2>
      <p>Current active findings from Wazuh</p></div></div><div class="panel-body">${bars}</div></section>
    <section class="panel"><div class="panel-title"><div><h2>Priority findings</h2><p>Highest-severity findings first</p></div></div>
      <div class="panel-body">${priorities ? `<ul class="priority-list">${priorities}</ul>` : empty("No active exposure", "Your latest inventory contains no active findings.")}</div></section></div>
    ${overviewOperations()}${overviewBreakdowns()}`;
}

function overviewReadiness() {
  const {assets, findings, jobs, halted, automatic, sync, settings} = state.data;
  const enrolled = assets.filter((asset) => asset.managed);
  const connected = enrolled.filter((asset) => asset.online).length;
  const ready = findings.filter((item) => item.can_fix).length;
  const active = jobs.filter((job) => ["pending", "leased", "verifying"].includes(job.state)).length;
  const attention = jobs.filter((job) => ["failed", "reconciliation_required"].includes(job.state)).length;
  const status = halted ? "Dispatch paused" : !assets.length ? "Awaiting agents" : !enrolled.length ? "Monitoring only"
    : automatic ? "Automatic remediation" : "Click to fix";
  let explanation = "Select an agent or package below to review findings.";
  if (halted) explanation = "Review failed or interrupted jobs before dispatch can resume.";
  else if (assets.length && !enrolled.length) explanation = "Enroll a supported agent and connect its patch connector to enable fixes.";
  else if (sync.error) explanation = "Restore Wazuh synchronization before starting a fix.";
  else if (enrolled.length && !connected) explanation = "Connect an enrolled agent to receive and run patch jobs.";
  return `<section class="panel overview-readiness" aria-label="Remediation readiness">
    <div class="panel-title"><div><h2>${status}</h2><p>${explanation}</p></div>
      <button class="button secondary" data-page="assets">View assets</button></div>
    <dl class="readiness-grid">
      <div><dt>Enrolled agents</dt><dd>${enrolled.length} of ${assets.length}</dd></div>
      <div><dt>Connected patch agents</dt><dd>${connected}</dd></div>
      <div><dt>Ready for preflight</dt><dd>${ready.toLocaleString()}</dd></div>
      <div><dt>Jobs active / need review</dt><dd>${active} / ${attention}</dd></div>
      <div><dt>Planner</dt><dd>${escapeHTML(settings.selection)}${settings.selection === "AI assisted" && settings.model ? `<small>${escapeHTML(settings.model)}</small>` : ""}</dd></div>
      <div><dt>Last Wazuh sync</dt><dd>${escapeHTML(date(sync.last_success))}</dd></div>
    </dl></section>`;
}

function overviewOperations() {
  const {findings, activity, jobs, assets} = state.data;
  const blockers = new Map();
  for (const finding of findings) {
    if (!finding.can_fix && finding.reason) {
      blockers.set(finding.reason, (blockers.get(finding.reason) || 0) + 1);
    }
  }
  const blockerRows = [...blockers.entries()].sort((a, b) => b[1] - a[1])
    .map(([reason, count]) => `<li><span>${escapeHTML(reason)}</span>
      <strong class="overview-count">${count.toLocaleString()}</strong>
      <button class="button secondary" data-overview-blocker="${escapeHTML(reason)}" aria-label="View findings: ${escapeHTML(reason)}">View</button></li>`).join("");
  const assetNames = new Map(assets.map((asset) => [asset.id, asset.display_name || asset.id]));
  const jobsById = new Map(jobs.map((job) => [job.id, job]));
  const activityRows = activity.slice(0, 5).map((event) => {
    const job = jobsById.get(event.job_id);
    return `<li><div><strong>${escapeHTML(assetNames.get(event.target_id) || event.target_id)}${job ? ` · ${escapeHTML(job.package)}` : ""}</strong>
      <small>${escapeHTML(relative(event.created_at))} · ${escapeHTML(event.detail)}</small></div>
      ${jobBadge(event.state)}${job ? `<button class="button secondary" data-job="${escapeHTML(job.id)}">Inspect</button>` : ""}</li>`;
  }).join("");
  return `<div class="overview-grid overview-breakdowns">
    <section class="panel"><div class="panel-title"><div><h2>Remediation blockers</h2><p>Primary reason recorded per finding</p></div></div>
      ${blockerRows ? `<ul class="overview-ranking">${blockerRows}</ul>`
        : empty(findings.length ? "No recorded blockers" : "No findings to assess",
          findings.length ? "Eligible findings still need a vendor and repository check." : "Blockers appear once Wazuh supplies findings.")}</section>
    <section class="panel"><div class="panel-title"><div><h2>Recent remediation activity</h2><p>Latest events from the audit log</p></div>
      <button class="button secondary" data-page="activity">Activity log</button></div>
      ${activityRows ? `<ul class="overview-ranking overview-events">${activityRows}</ul>`
        : empty("No remediation activity yet", "Queued, installed, and verified updates will appear here.")}</section>
    </div>`;
}

function overviewBreakdowns() {
  const agents = new Map(state.data.assets.map((asset) => [asset.id, {asset, critical: 0, high: 0}]));
  const packages = new Map();
  for (const finding of state.data.findings) {
    const agent = agents.get(finding.target_id);
    if (agent && finding.severity === "Critical") agent.critical++;
    if (agent && finding.severity === "High") agent.high++;
    packages.set(finding.package, (packages.get(finding.package) || 0) + 1);
  }
  const agentRows = [...agents.values()].sort((a, b) => b.asset.vulnerabilities - a.asset.vulnerabilities)
    .slice(0, 5).map(({asset, critical, high}) => `
    <li><div><strong>${escapeHTML(asset.display_name || asset.id)}</strong>
      <small>${critical.toLocaleString()} critical · ${high.toLocaleString()} high · ${!asset.managed ? "Monitoring only" : asset.online ? "Connector online" : "Connector offline"}</small></div>
      <span class="overview-count">${asset.vulnerabilities.toLocaleString()}</span>
      <button class="button secondary" data-asset="${escapeHTML(asset.id)}" aria-label="View findings for ${escapeHTML(asset.display_name || asset.id)}">View</button></li>`).join("");
  const packageRows = [...packages].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 5)
    .map(([name, count]) => `<li><strong>${escapeHTML(name)}</strong><span class="overview-count">${count.toLocaleString()}</span>
      <button class="button secondary" data-overview-package="${escapeHTML(name)}" aria-label="View findings for package ${escapeHTML(name)}">View</button></li>`).join("");
  return `<div class="overview-grid overview-breakdowns">
    <section class="panel"><div class="panel-title"><div><h2>Most affected agents</h2><p>Top 5 by active findings</p></div><button class="button secondary" data-page="assets">All assets</button></div>
      ${agentRows ? `<ul class="overview-ranking">${agentRows}</ul>` : empty("No agents discovered", "Agent exposure appears after inventory sync.")}</section>
    <section class="panel"><div class="panel-title"><div><h2>Most affected packages</h2><p>Top 5 by active findings across agents</p></div></div>
      ${packageRows ? `<ul class="overview-ranking">${packageRows}</ul>` : empty("No package findings", "Affected packages appear after inventory sync.")}</section>
    </div>`;
}

function assetsPage() {
  const cards = state.data.assets.map((asset) => `
    <article class="asset-card"><div class="asset-card-top"><span class="server-symbol" aria-hidden="true">▤</span>
      <span class="state-badge ${asset.online ? "status-ready" : "status-muted"}">${asset.managed === false ? "Monitoring only" : asset.online ? "Connected" : "Awaiting connector"}</span></div>
      <h3>${escapeHTML(asset.display_name || asset.id)}</h3><span class="asset-meta">${escapeHTML(asset.os)} ${escapeHTML(asset.os_version)} · ${escapeHTML(asset.arch)}</span>
      <dl><div><dt>Active vulnerabilities</dt><dd>${asset.vulnerabilities}</dd></div>
        <div><dt>${asset.managed === false ? "Last source sync" : "Last inventory"}</dt><dd>${relative(asset.managed === false ? asset.source_observed_at : asset.last_seen)}</dd></div>
        <div><dt>Patch policy</dt><dd>${asset.managed === false ? "Not enrolled" : `${asset.allowed_packages.length} approved packages`}</dd></div></dl>
      <button class="button secondary" data-asset="${escapeHTML(asset.id)}">View vulnerabilities</button></article>`).join("");
  return `${stats()}<div class="asset-grid">${cards}</div>`;
}

function remediationsPage() {
  const jobs = state.data.jobs;
  return `${stats()}<section class="panel"><div class="panel-title"><div><h2>Remediation history <span class="title-count">${jobs.length} jobs</span></h2><p>Installation and independent verification are tracked separately</p></div></div>${jobs.length ? `<div class="table-wrap"><table><thead><tr><th>Vulnerability</th><th>Package update</th><th>Asset</th><th>Status</th><th>Last update</th><th>Details</th></tr></thead><tbody>${jobs.map((job) => `<tr><td><button class="cve-link" data-job="${escapeHTML(job.id)}">${escapeHTML(job.cve)}</button><div class="cell-sub">${escapeHTML(job.id.slice(0, 8))}</div></td><td>${escapeHTML(job.package)}<div class="cell-sub">${escapeHTML(job.from_version)} → ${escapeHTML(job.to_version)}</div></td><td><span class="asset-link">${escapeHTML(job.target_id)}</span></td><td>${jobBadge(job.state)}</td><td>${relative(job.updated_at)}</td><td><button class="row-action" data-job="${escapeHTML(job.id)}">Inspect job</button></td></tr>`).join("")}</tbody></table></div>` : empty("No remediation jobs yet", "Open a vulnerability and choose Fix vulnerability to start a job.")}</section>`;
}

function activityPage() {
  return `<section class="panel"><div class="panel-title"><div><h2>Workspace activity</h2><p>Execution events recorded in your local audit history</p></div><span class="title-count">${state.data.activity.length} events</span></div><div class="activity-list">${state.data.activity.map((event) => `<article class="activity-item"><span class="event-icon" aria-hidden="true">${event.state === "succeeded" ? "✓" : "◇"}</span><div class="activity-text"><strong>${escapeHTML(event.target_id)}</strong><span class="event-state">${jobBadge(event.state)}</span><p>${escapeHTML(event.detail)}</p><small>Job ${escapeHTML(event.job_id.slice(0, 8))}</small></div><time datetime="${new Date(event.created_at * 1000).toISOString()}" title="${escapeHTML(date(event.created_at))}">${relative(event.created_at)}</time></article>`).join("") || empty("Activity starts with your first fix", "Job creation, execution, and verification events will appear here.")}</div></section>`;
}

function settingsPage() {
  const config = state.data.settings;
  const row = (label, value) => `<div class="setting-row"><span>${label}</span><strong>${escapeHTML(value)}</strong></div>`;
  return `<div class="settings-grid"><section class="panel"><div class="panel-title"><h2>Workspace connections</h2></div><div class="panel-body">${row("Vulnerability source", "Wazuh Indexer")}${row("Inventory storage", "SQLite")}${row("Last successful sync", date(state.data.sync.last_success))}${row("Procedure selection", config.selection)}${row("Model", config.model || "No model configured")}${row("Operator access", state.data.demo ? "Isolated local demo" : "Dedicated access token")}</div></section>
    <section class="panel"><div class="panel-title"><h2>Remediation guardrails</h2></div><div class="panel-body">${row("Execution mode", state.data.automatic ? "Automatic" : "Click to fix")}${row("Fleet concurrency", "One active job")}${row("Controller interval", `${config.tick_interval} seconds`)}${row("Job lease", `${config.lease_seconds} seconds`)}${row("Verification deadline", `${Math.round(config.verification_timeout / 3600)} hours`)}${row("Reboots", "Application-specific recovery required")}</div></section></div>
    <section class="panel wide-panel"><div class="panel-title"><div><h2>Server package policies</h2><p>Package and repository allowlists are configured on the controller and local helper</p></div></div><div class="panel-body">${state.data.assets.map((asset) => `<div class="setting-row"><span>${escapeHTML(asset.display_name || asset.id)}</span><div>${asset.managed === false ? '<span class="policy-chip">Monitoring only</span>' : ""}${asset.allowed_packages.map((name) => `<span class="policy-chip">${escapeHTML(name)}</span>`).join("")}<div class="cell-sub">${asset.managed === false ? "Remediation enrollment required" : `Origins: ${asset.allowed_origins.map(escapeHTML).join(", ")}`}</div></div></div>`).join("")}</div></section><div class="flow-note"><span class="flow-icon" aria-hidden="true">⚙</span><span>Workspace policies are managed in your controller and root-owned helper configuration. Changes take effect when those services restart.</span></div>`;
}

function openDrawer(kind, id) {
  state.returnFocus = document.activeElement;
  state.drawer = {
    kind,
    id
  };
  $("#drawer-backdrop").hidden = false;
  $("#drawer").hidden = false;
  document.body.style.overflow = "hidden";
  renderDrawer();
  $("#close-drawer").focus();
  if (kind === "finding") {
    api(`/api/findings/${encodeURIComponent(id)}`).then((response) => {
      if (state.drawer?.kind === "finding" && state.drawer.id === id) {
        state.drawer.detail = response.finding;
        renderDrawer();
      }
    }).catch((error) => toast(error.message));
  }
}

function closeDrawer() {
  state.drawer = null;
  $("#drawer").hidden = true;
  $("#drawer-backdrop").hidden = true;
  document.body.style.overflow = "";
  if (state.returnFocus?.isConnected) state.returnFocus.focus();
}

function renderDrawer() {
  const selection = state.drawer;
  const finding = selection.kind === "finding" ? state.data.findings.find((item) => item.id === selection.id) : null;
  const job = selection.kind === "job" ? state.data.jobs.find((item) => item.id === selection.id) : state.data.jobs.find((item) => item.finding_id === selection.id);
  if (!finding && !job) {
    $("#drawer-content").innerHTML = empty("Finding is no longer active", "Refresh your workspace to see the latest verified state.");
    return;
  }
  const item = finding || job;
  const active = job && ["pending", "leased", "verifying"].includes(job.state);
  const fields = [
    ["Asset", item.target_name || item.target_id],
    ["Package", item.package],
    ["Installed version", finding?.installed_version || job?.from_version],
    ["Repository candidate", finding?.candidate_version || job?.to_version || "Awaiting inventory"]
  ];
  $("#drawer-content").innerHTML = `${finding ? severityBadge(finding.severity) : jobBadge(job.state)}<h2 id="drawer-title">${escapeHTML(item.cve)}</h2><p class="detail-description">${escapeHTML(selection.detail?.description || finding?.description || job?.result?.detail || "A package vulnerability detected in the server inventory.")}</p>
    <section class="detail-section"><h3>Affected software</h3><dl class="detail-grid">${fields.map(([label, value]) => `<div><dt>${label}</dt><dd>${escapeHTML(value || "Unavailable")}</dd></div>`).join("")}</dl></section>
    <section class="detail-section"><h3>Remediation plan</h3><div class="version-box"><p><span>Procedure</span><strong>Validated package update</strong></p><p><span>Package source</span><strong>${escapeHTML(finding?.source_package || item.package)}</strong></p><p><span>Trust boundary</span><strong>${escapeHTML(finding?.repository_origin || "Local repository policy")}</strong></p></div><ul class="steps"><li>Match the exact vendor advisory and fixed version</li><li>Recheck the server and simulate package changes</li><li>Install through the restricted local helper</li><li>Check runtime health and verify with Wazuh</li></ul></section>
    ${job ? `<section class="detail-section"><h3>Job progress</h3>${jobBadge(job.state)}<div class="job-progress">${[0, 1, 2, 3].map((index) => `<span class="${job.state === "succeeded" ? "finished" : index <= ({ pending: 0, leased: 1, verifying: 2 }[job.state] ?? -1) ? "done" : ""}"></span>`).join("")}</div><p class="detail-notice">${escapeHTML(job.result?.detail || "The job is waiting for an authenticated server connector.")}</p></section>` : ""}
    <a class="drawer-link" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cve)}" target="_blank" rel="noopener noreferrer">View CVE reference</a>
    ${finding && !active ? `<button class="button primary drawer-action" data-fix="${escapeHTML(finding.id)}" ${!finding.can_fix || state.busy ? "disabled" : ""}>${state.busy ? "Validating…" : "Fix vulnerability"}</button><p class="detail-notice">${escapeHTML(finding.reason)}</p>` : `<button class="button secondary drawer-action" data-action="view-remediations">View remediation history</button>`}`;
}

async function queueFixes(ids) {
  if (state.busy || !ids.length) return;
  state.busy = true;
  paint();
  const jobs = new Set();
  let failures = 0;
  let lastError = "";
  for (const id of ids) {
    try {
      const result = await api("/api/remediate", {
        method: "POST",
        body: JSON.stringify({
          finding_id: id
        })
      });
      jobs.add(result.job.id);
      state.selected.delete(id);
    } catch (error) {
      failures += 1;
      lastError = error.message;
    }
  }
  state.busy = false;
  await refresh();
  if (failures && !jobs.size) toast(lastError);
  else toast(`${jobs.size} remediation ${jobs.size === 1 ? "job" : "jobs"} queued.${failures ? ` ${failures} findings need review.` : " Follow progress in Remediations."}`);
}

function exportCSV() {
  const rows = [
    ["CVE", "Severity", "Package", "Installed version", "Asset", "Status"], ...filteredFindings().map((item) => [item.cve, item.severity, item.package, item.installed_version, item.target_name || item.target_id, item.job_state || "detected"])
  ];
  const cell = (value) => {
    let text = String(value ?? "");
    if (/^[=+\-@]/.test(text)) text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
  };
  const blob = new Blob([rows.map((row) => row.map(cell).join(",")).join("\r\n")], {
    type: "text/csv;charset=utf-8"
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "remediator-vulnerabilities.csv";
  link.click();
  URL.revokeObjectURL(url);
  toast(`Exported ${rows.length - 1} findings.`);
}

function navigate(page) {
  if (!pages[page]) page = "vulnerabilities";
  state.page = page;
  location.hash = page;
  closeDrawer();
  paint();
}

document.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button || button.disabled) return;
  if (button.dataset.page) navigate(button.dataset.page);
  if (button.dataset.finding) openDrawer("finding", button.dataset.finding);
  if (button.dataset.job) openDrawer("job", button.dataset.job);
  if (button.dataset.fix) queueFixes([button.dataset.fix]);
  if (button.dataset.pagination) {
    state.pageNumber = Number(button.dataset.pagination);
    renderRows();
  }
  if (button.dataset.asset || button.dataset.overviewPackage || button.dataset.overviewSeverity || button.dataset.overviewBlocker) {
    state.filters.asset = button.dataset.asset || "all";
    state.filters.search = button.dataset.overviewPackage || "";
    state.filters.exactPackage = Boolean(button.dataset.overviewPackage);
    state.filters.severity = button.dataset.overviewSeverity || "all";
    state.filters.blocker = button.dataset.overviewBlocker || "";
    state.filters.status = "all";
    state.selected.clear();
    state.pageNumber = 1;
    navigate("vulnerabilities");
  }
  if (button.dataset.action === "clear-blocker") {
    state.filters.blocker = "";
    state.pageNumber = 1;
    paint();
    $("#finding-search").focus();
  }
  if (button.dataset.action === "choose-agent") {
    state.filters.asset = null;
    state.selected.clear();
    state.pageNumber = 1;
    paint();
  }
  if (button.dataset.action === "export") exportCSV();
  if (button.dataset.action === "view-remediations") navigate("remediations");
});
document.addEventListener("change", (event) => {
  const id = event.target.dataset.select;
  if (!id) return;
  if (event.target.checked) state.selected.add(id);
  else state.selected.delete(id);
  renderRows();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && state.drawer) closeDrawer();
  const container = !$("#auth-overlay").hidden ? $("#auth-overlay") : state.drawer ? $("#drawer") : null;
  if (event.key === "Tab" && container) {
    const elements = [...container.querySelectorAll("button:not(:disabled), input, a[href]")].filter((item) => !item.hidden);
    const first = elements[0];
    const last = elements[elements.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
});
$("#close-drawer").addEventListener("click", closeDrawer);
$("#drawer-backdrop").addEventListener("click", closeDrawer);
$("#history-button").addEventListener("click", () => navigate("remediations"));
$("#refresh-button").addEventListener("click", refresh);
$("#fix-selected").addEventListener("click", () => queueFixes([...state.selected]));
$("#lock-button").addEventListener("click", () => {
  if (state.data?.demo) {
    toast("This is an isolated demo workspace. Live workspaces require an operator token.");
    return;
  }
  state.token = "";
  state.data = null;
  state.filters.asset = null;
  dashboardEtag = null;
  state.selected.clear();
  closeDrawer();
  $("#content").innerHTML = "";
  $("#auth-overlay").hidden = false;
  $("#access-token").focus();
});
$("#auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  state.token = $("#access-token").value;
  $("#access-token").value = "";
  await refresh();
});
window.addEventListener("hashchange", () => {
  const page = location.hash.slice(1);
  if (pages[page] && state.page !== page) {
    state.page = page;
    closeDrawer();
    paint();
  }
});
state.page = pages[location.hash.slice(1)] ? location.hash.slice(1) : "vulnerabilities";
refresh();
setInterval(() => {
  const activeJobs = state.data?.jobs.some((job) => ["pending", "leased", "verifying"].includes(job.state));
  const interval = activeJobs ? 3000 : 15000;
  if (state.data && document.visibilityState === "visible" && Date.now() - lastRefreshed >= interval) refresh();
}, 3000);
