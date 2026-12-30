/**
 * Personal Data Guardian — Frontend Application Controller
 * Pure UI & REST API integration (zero detection logic or fake API results in JS).
 */
(() => {
  "use strict";

  const state = {
    currentSection: "dashboard",
    ownerVerified: false,
    ownerName: "",
    ownerHandles: [],
    impersonationStatuses: {},
    lastReportData: null,
    ownerStep: 1,
    otpSessionId: "",
    otpTimerId: null,
    otpSecondsLeft: 0,
    lockId: "",
    lockStatus: "",
  };

  const GATED_SECTIONS = new Set([
    "profile-search",
    "impersonation",
    "phishing",
    "social-engineering",
    "credential-safety",
  ]);

  const SECTION_TITLES = {
    "owner-search": "Owner-Only Digital Footprint Self-Search",
    dashboard: "Dashboard",
    "exposure-report": "Exposure Report",
    "profile-search": "Username & Profile Search",
    impersonation: "Impersonation Check",
    phishing: "Phishing & Message Analysis",
    "social-engineering": "Social Engineering Assessment",
    "credential-safety": "Credential Safety",
    history: "Scan History",
    analytics: "Analytics",
    settings: "Settings",
    "how-it-works": "How It Works",
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function announce(msg) {
    const el = $("#sr-announcer");
    if (el) el.textContent = msg;
  }

  function showAlert(msg, isError = false) {
    const banner = $("#alert-banner");
    const text = $("#alert-message");
    if (!banner || !text) return;
    text.textContent = msg;
    banner.classList.toggle("error", isError);
    banner.classList.remove("hidden");
    announce(msg);
  }

  function hideAlert() {
    $("#alert-banner")?.classList.add("hidden");
  }

  function showInlineError(id, msg) {
    const el = $(`#${id}`);
    if (!el) return;
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.innerHTML = `<span class="notice-icon" aria-hidden="true">⚠</span><div>${escapeHtml(msg)}</div>`;
    el.classList.remove("hidden");
    announce(msg);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeUrl(raw) {
    try {
      const parsed = new URL(String(raw || ""));
      if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.href;
    } catch (_) {
      // Reject malformed or non-http(s) URLs
    }
    return "";
  }

  function scoreToLevel(score) {
    const n = Number(score) || 0;
    if (n >= 75) return "CRITICAL";
    if (n >= 50) return "HIGH";
    if (n >= 25) return "MEDIUM";
    return "LOW";
  }

  function severityBadge(sev) {
    const raw = typeof sev === "number" ? scoreToLevel(sev) : String(sev || "LOW").trim();
    const upper = raw.toUpperCase();
    let cls = "info";
    let icon = "ℹ";
    if (upper.includes("CRITICAL")) { cls = "critical"; icon = "▲"; }
    else if (upper.includes("HIGH")) { cls = "high"; icon = "◆"; }
    else if (upper.includes("MEDIUM") || upper.includes("MODERATE")) { cls = "medium"; icon = "■"; }
    else if (upper.includes("LOW") || upper === "NONE") { cls = "low"; icon = "●"; }
    return `<span class="badge badge-${cls}">${icon} ${escapeHtml(upper)}</span>`;
  }

  function renderListCard(title, items, emptyText) {
    const body =
      Array.isArray(items) && items.length
        ? `<ul class="clean-list">${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
        : `<p class="empty-state">${escapeHtml(emptyText)}</p>`;
    return `<article class="card"><div class="card-header"><h3>${escapeHtml(title)}</h3></div><div class="card-body">${body}</div></article>`;
  }

  function renderTierItem(item) {
    if (item && typeof item === "object") {
      const text = item.summary || item.reason || item.title || item.description || JSON.stringify(item);
      const source = item.source || item.category || "";
      return source ? `<strong>${escapeHtml(source)}:</strong> ${escapeHtml(text)}` : escapeHtml(text);
    }
    return escapeHtml(item);
  }

  function setBusy(btn, busy, idleText, busyText = "Analyzing...") {
    if (!btn) return;
    btn.disabled = busy;
    btn.textContent = busy ? busyText : idleText;
  }

  // Navigation
  function closeMobileSidebar() {
    $("#sidebar")?.classList.remove("open");
    $("#sidebar-backdrop")?.classList.remove("open");
    $("#mobile-menu-btn")?.setAttribute("aria-expanded", "false");
  }

  function setPrivacyChecksUnlocked(unlocked) {
    state.ownerVerified = Boolean(unlocked);
    GATED_SECTIONS.forEach((secId) => {
      $$(`.nav-item[data-section="${secId}"]`).forEach((btn) => {
        btn.disabled = !state.ownerVerified;
        btn.setAttribute("aria-disabled", String(!state.ownerVerified));
        btn.classList.toggle("nav-locked", !state.ownerVerified);
        if (!state.ownerVerified) {
          btn.title = "Complete Owner-Only Search verification first to unlock.";
        } else {
          btn.removeAttribute("title");
        }
      });
      $$(`[data-nav-jump="${secId}"]`).forEach((btn) => {
        btn.disabled = !state.ownerVerified;
        btn.setAttribute("aria-disabled", String(!state.ownerVerified));
        btn.classList.toggle("nav-locked", !state.ownerVerified);
      });
    });

    const lockHint = $("#privacy-checks-lock-hint");
    if (lockHint) {
      lockHint.textContent = state.ownerVerified ? "Unlocked" : "Locked";
      lockHint.className = state.ownerVerified ? "badge badge-low nav-group-badge" : "badge badge-neutral nav-group-badge";
    }

    if (!state.ownerVerified && GATED_SECTIONS.has(state.currentSection)) {
      navigateTo("owner-search");
    }
  }

  function navigateTo(sectionId) {
    if (!SECTION_TITLES[sectionId]) return;
    if (GATED_SECTIONS.has(sectionId) && !state.ownerVerified) {
      showAlert("Complete Owner-Only Search verification (Dual-OTP + Name Match) to unlock Privacy Checks.", true);
      sectionId = "owner-search";
    }
    state.currentSection = sectionId;

    $$(".nav-item").forEach((btn) => {
      const active = btn.dataset.section === sectionId;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });

    $$(".content-section").forEach((sec) => {
      const active = sec.id === `section-${sectionId}`;
      sec.classList.toggle("active", active);
      sec.hidden = !active;
    });

    $("#page-title").textContent = SECTION_TITLES[sectionId];
    closeMobileSidebar();
    announce(`Navigated to ${SECTION_TITLES[sectionId]}`);

    if (sectionId === "owner-search") syncOwnerSession();
    if (sectionId === "dashboard") {
      loadHistory();
      loadAnalytics();
    }
    if (sectionId === "history") loadHistory();
    if (sectionId === "analytics") loadAnalytics();
    if (sectionId === "settings") loadSettings();
    if (sectionId === "credential-safety") loadCredentialSafety();
  }

  // Backend Health Check
  async function checkBackendHealth() {
    const dot = $("#api-status-dot");
    const text = $("#api-status-text");
    try {
      await PdgApi.checkHealth();
      dot.className = "status-dot online";
      text.textContent = "C++ Engine Online";
    } catch (_) {
      dot.className = "status-dot offline";
      text.textContent = "Backend Offline";
    }
  }

  function updateDashboardRiskBars(countsObj) {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    Object.entries(countsObj || {}).forEach(([k, v]) => {
      const key = String(k).toUpperCase();
      if (counts[key] !== undefined) counts[key] += Number(v) || 0;
    });
    const total = counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW;
    ["critical", "high", "medium", "low"].forEach((lvl) => {
      const c = counts[lvl.toUpperCase()];
      const pct = total ? Math.round((c / total) * 100) : 0;
      const bar = $(`#bar-${lvl}`);
      if (bar) {
        bar.style.width = `${pct}%`;
        bar.parentElement?.setAttribute("aria-valuenow", String(pct));
      }
      const cnt = $(`#count-${lvl}`);
      if (cnt) cnt.textContent = String(c);
    });
  }

  function updateDashboardFromReport(data) {
    state.lastReportData = data;
    const score = Number(data.overall_score ?? 0);
    const level = data.overall_level || scoreToLevel(score);
    const findings = data.prioritized_findings || [];

    $("#kpi-risk-score").innerHTML = `${escapeHtml(score)}<span class="kpi-unit">/100</span>`;
    $("#kpi-risk-level").innerHTML = severityBadge(level);

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach((f) => {
      const lvl = String(f.level || scoreToLevel(f.severity)).toUpperCase();
      if (counts[lvl] !== undefined) counts[lvl]++;
    });
    updateDashboardRiskBars(counts);

    $("#dashboard-recent-report").innerHTML = `
      <p><strong>Latest Exposure Report:</strong> ${findings.length} prioritized finding(s), overall risk <strong>${escapeHtml(score)}/100</strong> (${escapeHtml(level)}).</p>
      <p class="form-hint">Verified security incidents: ${(data.distinction?.verified_security_incidents || []).length}.</p>
    `;
  }

  // 2. Exposure Report (POST /api/report)
  async function submitExposureReport(e) {
    e.preventDefault();
    showInlineError("report-error", "");
    const username = $("#report-username").value.trim();
    const consent = $("#report-consent").checked;
    const message = $("#report-message").value.trim();
    const text = $("#report-text").value.trim();

    if (!username && !message && !text) {
      showInlineError("report-error", "Please enter at least a username, message, or text to generate a report.");
      return;
    }
    if (username && !consent) {
      showInlineError("report-error", "Please check the consent box before including a username lookup.");
      $("#report-consent").focus();
      return;
    }

    const btn = $("#report-generate-btn");
    setBusy(btn, true, "Generate Exposure Report", "Generating...");
    try {
      const data = await PdgApi.generateReport({ username, message, text, consent });
      renderExposureReport(data);
      updateDashboardFromReport(data);
      loadHistory();
      loadAnalytics();
      showAlert(`Exposure report generated: ${data.overall_level || "LOW"} (${data.overall_score ?? 0}/100).`);
    } catch (err) {
      showInlineError("report-error", err.message);
      showAlert(`Report failed: ${err.message}`, true);
    } finally {
      setBusy(btn, false, "Generate Exposure Report");
    }
  }

  function renderExposureReport(data) {
    const d = data.distinction || {};
    const exposed = d.publicly_exposed_information || [];
    const risks = d.potential_privacy_risks || [];
    const incidents = d.verified_security_incidents || [];
    const findings = data.prioritized_findings || [];
    const recs = data.recommendations || [];

    const tierHtml = (cls, label, badgeCls, items, emptyMsg) => `
      <div class="tier-card ${cls}">
        <h4><span class="badge ${badgeCls}">${label}</span><span class="tier-count">${items.length}</span></h4>
        ${
          items.length
            ? `<ul class="clean-list mt-12">${items.map((x) => `<li>${renderTierItem(x)}</li>`).join("")}</ul>`
            : `<p class="mt-12">${escapeHtml(emptyMsg)}</p>`
        }
      </div>`;

    const findingsRows = findings.length
      ? findings
          .map(
            (f) => `
        <tr>
          <td><strong>#${escapeHtml(f.priority)}</strong></td>
          <td>${escapeHtml(f.source)}</td>
          <td>${escapeHtml(f.category)}</td>
          <td>${severityBadge(f.level || f.severity)}</td>
          <td>${escapeHtml(f.severity)}/100</td>
          <td>${escapeHtml(f.summary)}${f.recommendation ? `<div class="form-hint mt-12">Tip: ${escapeHtml(f.recommendation)}</div>` : ""}</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="empty-state">No prioritized findings were flagged for the submitted inputs.</td></tr>`;

    $("#report-results").innerHTML = `
      <div class="status-strip">
        <div class="status-tile"><div class="status-tile-label">Overall Score</div><div class="status-tile-value">${escapeHtml(data.overall_score ?? 0)} / 100</div></div>
        <div class="status-tile"><div class="status-tile-label">Overall Level</div><div class="status-tile-value">${severityBadge(data.overall_level || data.overall_score || 0)}</div></div>
        <div class="status-tile"><div class="status-tile-label">Prioritized Findings</div><div class="status-tile-value">${findings.length}</div></div>
        <div class="status-tile"><div class="status-tile-label">Verified Incidents</div><div class="status-tile-value">${incidents.length}</div></div>
      </div>
      <article class="card mb-20">
        <div class="card-header"><h3>3-Tier Exposure Grouping</h3><span class="badge badge-info">ℹ Priority-Queue Ordered</span></div>
        <div class="card-body">
          <div class="tier-grid">
            ${tierHtml("tier-exposed", "Publicly Exposed", "badge-info", exposed, "No public exposure items returned.")}
            ${tierHtml("tier-risk", "Potential Risks", "badge-high", risks, "No potential privacy risks returned.")}
            ${tierHtml("tier-incident", "Verified Incidents", "badge-low", incidents, "None confirmed (no live breach API integrated).")}
          </div>
        </div>
      </article>
      <article class="card mb-20">
        <div class="card-header"><h3>Prioritized Findings</h3></div>
        <div class="table-responsive">
          <table class="data-table" aria-label="Prioritized exposure findings">
            <thead><tr><th scope="col">Priority</th><th scope="col">Source</th><th scope="col">Category</th><th scope="col">Severity</th><th scope="col">Score</th><th scope="col">Summary &amp; Action</th></tr></thead>
            <tbody>${findingsRows}</tbody>
          </table>
        </div>
      </article>
      ${renderListCard("Recommended Next Steps", recs, "No extra recommendations.")}
    `;
  }

  // 3. Username & Profile Search (POST /api/profiles/search)
  async function submitProfileSearch(e) {
    e.preventDefault();
    showInlineError("profile-error", "");
    const username = $("#profile-username").value.trim();
    const consent = $("#profile-consent").checked;

    if (!username) {
      showInlineError("profile-error", "Please enter a username to search.");
      $("#profile-username").focus();
      return;
    }
    if (!consent) {
      showInlineError("profile-error", "Consent is required before searching the demo profile catalog.");
      $("#profile-consent").focus();
      return;
    }

    const btn = $("#profile-search-btn");
    setBusy(btn, true, "Search My Records", "Searching...");
    try {
      const data = await PdgApi.searchProfiles(username, consent);
      renderProfileResults(data);
      loadHistory();
      loadAnalytics();
      showAlert(`Owner-scoped search finished for "${data.username}": ${data.total_matches ?? 0} match(es).`);
    } catch (err) {
      if (err.status === 403 && err.data?.status === "OWNER_DATA_MISMATCH") {
        $("#profile-results").innerHTML = "";
        const rem = err.data.retries_remaining;
        const msg = `${err.data.message || err.message}${rem !== undefined ? ` (${rem} attempt(s) left before 401 account lockout)` : ""}`;
        showInlineError("profile-error", msg);
        showAlert(msg, true);
      } else if (err.status !== 401) {
        showInlineError("profile-error", err.message);
        showAlert(`Profile search failed: ${err.message}`, true);
      }
    } finally {
      setBusy(btn, false, "Search My Records");
    }
  }

  function renderProfileResults(data) {
    const profiles = data.profiles || [];
    const cards = profiles.length
      ? `<div class="result-list">${profiles
          .map(
            (p) => `
          <div class="result-item">
            <div class="result-item-head">
              <span class="result-item-title">${escapeHtml(p.platform)} — @${escapeHtml(p.handle)}</span>
              <span class="badge badge-demo">◈ ${p.is_demo === false ? "Public" : "Demo Sample"}</span>
            </div>
            <p class="result-item-meta"><strong>${escapeHtml(p.display_name || "")}</strong>${p.location ? ` · ${escapeHtml(p.location)}` : ""}${p.workplace ? ` · ${escapeHtml(p.workplace)}` : ""}</p>
            ${p.public_bio ? `<p class="result-item-meta">${escapeHtml(p.public_bio)}</p>` : ""}
            ${p.url_example ? `<p class="result-item-meta">Example ref: <code>${escapeHtml(p.url_example)}</code></p>` : ""}
            ${
              Array.isArray(p.exposure_tags) && p.exposure_tags.length
                ? `<div class="tag-list">${p.exposure_tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")}</div>`
                : ""
            }
          </div>`
          )
          .join("")}</div>`
      : `<p class="empty-state">No records matched <strong>${escapeHtml(data.username)}</strong> in your verified owner vault.</p>`;

    $("#profile-results").innerHTML = `
      <div class="notice-banner notice-demo">
        <span class="notice-icon" aria-hidden="true">◈</span>
        <div>
          <strong>${escapeHtml(data.is_demo_data ? "Demo Fictional Catalog" : data.data_source)}</strong>
          ${data.notice ? ` — ${escapeHtml(data.notice)}` : ""}
          ${data.disclaimer ? `<div class="mt-12"><strong>Disclaimer:</strong> ${escapeHtml(data.disclaimer)}</div>` : ""}
        </div>
      </div>
      <div class="status-strip">
        <div class="status-tile"><div class="status-tile-label">Classification</div><div class="status-tile-value"><span class="badge badge-info">ℹ Public Exposure</span></div></div>
        <div class="status-tile"><div class="status-tile-label">Total Matches</div><div class="status-tile-value">${escapeHtml(data.total_matches ?? profiles.length)}</div></div>
        <div class="status-tile"><div class="status-tile-label">Duplicates Caught</div><div class="status-tile-value">${escapeHtml(data.duplicate_count ?? 0)}</div></div>
        <div class="status-tile"><div class="status-tile-label">Correlation Risk</div><div class="status-tile-value">${severityBadge(data.correlation_risk || data.risk_score || 0)} (${escapeHtml(data.risk_score ?? 0)})</div></div>
      </div>
      <article class="card mb-20">
        <div class="card-header"><h3>Matched Sample Profiles</h3></div>
        <div class="card-body">
          ${data.risk_explanation ? `<p class="section-desc">${escapeHtml(data.risk_explanation)}</p>` : ""}
          ${cards}
        </div>
      </article>
      ${renderListCard("Privacy Recommendations", data.recommendations, "No additional recommendations.")}
    `;
  }

  // 4. Impersonation Check (POST /api/profiles/impersonation)
  async function submitImpersonation(e) {
    e.preventDefault();
    showInlineError("imp-error", "");
    const username = $("#imp-username").value.trim();
    const display_name = $("#imp-display-name").value.trim();
    const location = $("#imp-location").value.trim();
    const workplace = $("#imp-workplace").value.trim();
    const consent = $("#imp-consent").checked;

    if (!username) {
      showInlineError("imp-error", "Please enter a reference handle.");
      $("#imp-username").focus();
      return;
    }
    if (!consent) {
      showInlineError("imp-error", "Consent is required before checking lookalike profiles.");
      $("#imp-consent").focus();
      return;
    }

    const btn = $("#imp-check-btn");
    setBusy(btn, true, "Check Lookalike Profiles", "Comparing...");
    try {
      const data = await PdgApi.checkImpersonation({ username, display_name, location, workplace, consent });
      renderImpersonationResults(data);
      loadHistory();
      loadAnalytics();
      showAlert(`Impersonation review complete: ${(data.candidates || []).length} candidate(s) found.`);
    } catch (err) {
      if (err.status === 403 && err.data?.status === "OWNER_DATA_MISMATCH") {
        $("#imp-results").innerHTML = "";
        const rem = err.data.retries_remaining;
        const msg = `${err.data.message || err.message}${rem !== undefined ? ` (${rem} attempt(s) left before 401 account lockout)` : ""}`;
        showInlineError("imp-error", msg);
        showAlert(msg, true);
      } else if (err.status !== 401) {
        showInlineError("imp-error", err.message);
        showAlert(`Impersonation check failed: ${err.message}`, true);
      }
    } finally {
      setBusy(btn, false, "Check Lookalike Profiles");
    }
  }

  function formatStatusLabel(val) {
    const map = {
      unverified: "Unverified",
      likely_mine: "Likely Mine",
      suspicious: "Suspicious",
      verified_impersonation: "Verified Impersonation",
    };
    return map[val] || "Unverified";
  }

  function statusBadgeClass(val) {
    if (val === "verified_impersonation") return "badge-critical";
    if (val === "suspicious") return "badge-high";
    if (val === "likely_mine") return "badge-low";
    return "badge-neutral";
  }

  function renderImpersonationResults(data) {
    const candidates = data.candidates || [];
    const resources = data.reporting_resources || [];

    const candHtml = candidates.length
      ? `<div class="result-list">${candidates
          .map((c) => {
            const cid = String(c.id ?? `${c.platform}_${c.handle}`);
            const currentStatus = state.impersonationStatuses[cid] || c.verification_status || "unverified";
            const statusKey = currentStatus.toLowerCase().replace(/\s+/g, "_");
            return `
            <div class="result-item">
              <div class="result-item-head">
                <span class="result-item-title">${escapeHtml(c.platform)} — @${escapeHtml(c.handle)}</span>
                <div>
                  <span class="badge badge-demo">◈ Demo</span>
                  ${severityBadge(c.similarity_score ?? 0)}
                </div>
              </div>
              <p class="result-item-meta">${c.display_name ? `<strong>${escapeHtml(c.display_name)}</strong> · ` : ""}Similarity Score: <strong>${escapeHtml(c.similarity_score ?? 0)}/100</strong></p>
              ${
                Array.isArray(c.shared_tokens) && c.shared_tokens.length
                  ? `<div class="tag-list">${c.shared_tokens.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")}</div>`
                  : ""
              }
              ${
                Array.isArray(c.reasons) && c.reasons.length
                  ? `<ul class="clean-list mt-12">${c.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>`
                  : ""
              }
              <div class="result-controls">
                <label for="imp-status-${escapeHtml(cid)}" class="form-label">Manual Verification:</label>
                <select id="imp-status-${escapeHtml(cid)}" class="form-select" data-imp-status="${escapeHtml(cid)}">
                  <option value="unverified" ${statusKey === "unverified" ? "selected" : ""}>Unverified</option>
                  <option value="likely_mine" ${statusKey === "likely_mine" ? "selected" : ""}>Likely Mine</option>
                  <option value="suspicious" ${statusKey === "suspicious" ? "selected" : ""}>Suspicious</option>
                  <option value="verified_impersonation" ${statusKey === "verified_impersonation" ? "selected" : ""}>Verified Impersonation</option>
                </select>
                <span class="badge ${statusBadgeClass(statusKey)}" data-imp-badge="${escapeHtml(cid)}">${escapeHtml(formatStatusLabel(statusKey))}</span>
              </div>
            </div>`;
          })
          .join("")}</div>`
      : `<p class="empty-state">No lookalike candidates matched <strong>${escapeHtml(data.reference_handle)}</strong> in the demo catalog.</p>`;

    const resHtml = resources.length
      ? `<div class="resource-grid">${resources
          .map((r) => {
            const href = safeUrl(r.url);
            if (!href) return "";
            return `<a class="resource-card" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">
              <span class="resource-card-title">${escapeHtml(r.platform)} Report Page ↗</span>
              <span class="resource-card-desc">Official impersonation reporting resource <span class="sr-only">(opens in a new tab)</span></span>
            </a>`;
          })
          .join("")}</div>`
      : `<p class="empty-state">No reporting links returned.</p>`;

    $("#imp-results").innerHTML = `
      <div class="notice-banner notice-warn">
        <span class="notice-icon" aria-hidden="true">⚠</span>
        <div><strong>Never Auto-Declared Fraudulent:</strong> ${escapeHtml(data.disclaimer || "Lookalike matches require manual human review before any reporting action.")} <span class="badge badge-demo">◈ ${escapeHtml(data.data_source || "demo_fictional_catalog")}</span></div>
      </div>
      <article class="card mb-20">
        <div class="card-header"><h3>Lookalike Candidates (${candidates.length})</h3><span class="form-hint">Reference: @${escapeHtml(data.reference_handle)}</span></div>
        <div class="card-body">${candHtml}</div>
      </article>
      <article class="card mb-20">
        <div class="card-header"><h3>Official Impersonation Reporting Links</h3></div>
        <div class="card-body">${resHtml}</div>
      </article>
      ${renderListCard("Verification Recommendations", data.recommendations, "No recommendations returned.")}
    `;
  }

  // 5. Phishing & Message Analysis (POST /api/messages/analyze)
  async function submitPhishingAnalysis(e) {
    e.preventDefault();
    showInlineError("phishing-error", "");
    const message = $("#phishing-input").value.trim();
    if (!message) {
      showInlineError("phishing-error", "Please enter a message or URL to analyze.");
      $("#phishing-input").focus();
      return;
    }

    const btn = $("#phishing-analyze-btn");
    setBusy(btn, true, "Analyze Message");
    try {
      const data = await PdgApi.analyzeMessage(message);
      renderPhishingResults(data);
      loadHistory();
      loadAnalytics();
      showAlert(`Message analysis complete: ${data.risk_level || "LOW"} (${data.risk_score ?? 0}/100).`);
    } catch (err) {
      if (err.status === 403 && err.data?.status === "OWNER_DATA_MISMATCH") {
        $("#phishing-results").innerHTML = "";
        const rem = err.data.retries_remaining;
        const msg = `${err.data.message || err.message}${rem !== undefined ? ` (${rem} attempt(s) left before 401 account lockout)` : ""}`;
        showInlineError("phishing-error", msg);
        showAlert(msg, true);
      } else if (err.status !== 401) {
        showInlineError("phishing-error", err.message);
        showAlert(`Message analysis failed: ${err.message}`, true);
      }
    } finally {
      setBusy(btn, false, "Analyze Message");
    }
  }

  function renderPhishingResults(data) {
    const dv = data.delimiter_validation || {};
    const balanced = Boolean(dv.balanced);
    const urls = data.urls_found || [];
    const indicators = data.indicators || [];
    const warnings = data.warnings || [];

    const urlHtml = urls.length
      ? `<div class="result-list">${urls
          .map(
            (u) => `
          <div class="result-item">
            <div class="result-item-head">
              <code>${escapeHtml(u.url)}</code>
              ${u.suspicious ? '<span class="badge badge-high">◆ Suspicious</span>' : '<span class="badge badge-low">● No Red Flags</span>'}
            </div>
            ${
              Array.isArray(u.reasons) && u.reasons.length
                ? `<div class="tag-list">${u.reasons.map((r) => `<span class="tag tag-warn">${escapeHtml(r)}</span>`).join("")}</div>`
                : `<p class="result-item-meta">No heuristic URL anomalies flagged. Always verify the domain manually.</p>`
            }
          </div>`
          )
          .join("")}</div>`
      : `<p class="empty-state">No HTTP/HTTPS or www URLs detected in this message.</p>`;

    $("#phishing-results").innerHTML = `
      <div class="status-strip">
        <div class="status-tile"><div class="status-tile-label">Risk Score</div><div class="status-tile-value">${escapeHtml(data.risk_score ?? 0)} / 100</div></div>
        <div class="status-tile"><div class="status-tile-label">Risk Level</div><div class="status-tile-value">${severityBadge(data.risk_level || data.risk_score || 0)}</div></div>
        <div class="status-tile"><div class="status-tile-label">Delimiter Check</div><div class="status-tile-value">${balanced ? '<span class="badge badge-low">✓ Balanced</span>' : '<span class="badge badge-high">⚠ Unbalanced</span>'}</div></div>
        <div class="status-tile"><div class="status-tile-label">Exposed Contacts</div><div class="status-tile-value">${escapeHtml(data.exposed_contact_count ?? 0)}</div></div>
      </div>
      ${
        !balanced && dv.issue
          ? `<div class="notice-banner notice-warn"><span class="notice-icon" aria-hidden="true">⚠</span><div><strong>Stack Delimiter Validation Issue:</strong> ${escapeHtml(dv.issue)}</div></div>`
          : ""
      }
      ${
        warnings.length
          ? `<div class="notice-banner notice-warn"><span class="notice-icon" aria-hidden="true">⚠</span><div><strong>OTP / Phishing Warnings:</strong><ul class="clean-list mt-12">${warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul></div></div>`
          : ""
      }
      <article class="card mb-20">
        <div class="card-header"><h3>Extracted URLs (${urls.length})</h3></div>
        <div class="card-body">${urlHtml}</div>
      </article>
      <div class="dashboard-grid">
        ${renderListCard("Detected Phishing Indicators", indicators, "No phishing keywords or urgency indicators matched.")}
        ${renderListCard("Safety Recommendations", data.recommendations, "Verify senders independently before replying or clicking links.")}
      </div>
    `;
  }

  // 6. Social Engineering (POST /api/social-engineering/analyze)
  async function submitSocialEngineering(e) {
    e.preventDefault();
    showInlineError("se-error", "");
    const text = $("#se-input").value.trim();
    if (!text) {
      showInlineError("se-error", "Please enter public bio or post text to analyze.");
      $("#se-input").focus();
      return;
    }

    const btn = $("#se-analyze-btn");
    setBusy(btn, true, "Assess Exposure");
    try {
      const data = await PdgApi.analyzeSocialEngineering(text);
      renderSocialEngineeringResults(data);
      loadHistory();
      loadAnalytics();
      showAlert(`Social engineering check complete: ${data.risk_level || "LOW"} (${data.risk_score ?? 0}/100).`);
    } catch (err) {
      if (err.status === 403 && err.data?.status === "OWNER_DATA_MISMATCH") {
        $("#se-results").innerHTML = "";
        const rem = err.data.retries_remaining;
        const msg = `${err.data.message || err.message}${rem !== undefined ? ` (${rem} attempt(s) left before 401 account lockout)` : ""}`;
        showInlineError("se-error", msg);
        showAlert(msg, true);
      } else if (err.status !== 401) {
        showInlineError("se-error", err.message);
        showAlert(`Social engineering analysis failed: ${err.message}`, true);
      }
    } finally {
      setBusy(btn, false, "Assess Exposure");
    }
  }

  function renderSocialEngineeringResults(data) {
    const attrs = data.exposed_attributes || [];
    const attrHtml = attrs.length
      ? `<div class="tag-list mb-16">${attrs.map((a) => `<span class="tag tag-warn">◆ ${escapeHtml(a.type)}</span>`).join("")}</div>
         <div class="result-list">${attrs
           .map(
             (a) => `
          <div class="result-item">
            <div class="result-item-head">
              <span class="result-item-title">${escapeHtml(a.type)}</span>
              <code>${escapeHtml(a.preview || "")}</code>
            </div>
            <p class="result-item-meta">${escapeHtml(a.reason || "")}</p>
          </div>`
           )
           .join("")}</div>`
      : `<p class="empty-state">No excessive personal attributes detected in this sample text.</p>`;

    $("#se-results").innerHTML = `
      <div class="status-strip">
        <div class="status-tile"><div class="status-tile-label">Classification</div><div class="status-tile-value"><span class="badge badge-info">ℹ Public Exposure</span></div></div>
        <div class="status-tile"><div class="status-tile-label">Exposure Score</div><div class="status-tile-value">${escapeHtml(data.risk_score ?? 0)} / 100</div></div>
        <div class="status-tile"><div class="status-tile-label">Risk Level</div><div class="status-tile-value">${severityBadge(data.risk_level || data.risk_score || 0)}</div></div>
        <div class="status-tile"><div class="status-tile-label">Attributes Flagged</div><div class="status-tile-value">${attrs.length}</div></div>
      </div>
      <article class="card mb-20">
        <div class="card-header"><h3>Excessive Information Tags &amp; Findings</h3></div>
        <div class="card-body">${attrHtml}</div>
      </article>
      <div class="dashboard-grid">
        ${renderListCard("Potential Misuse Scenarios", data.misuse_scenarios, "No specific misuse scenarios flagged.")}
        ${renderListCard("Exposure Reduction Tips", data.recommendations, "Keep personal schedules, birth dates, and private contact info off public bios.")}
      </div>
    `;
  }

  // 7. Credential Safety (GET /api/credential-safety — ZERO password inputs)
  async function loadCredentialSafety() {
    const container = $("#cred-dynamic-content");
    if (!container) return;
    try {
      const data = await PdgApi.getCredentialSafety();
      const services = data.authorized_services || [];
      const svcHtml = services.length
        ? `<div class="resource-grid">${services
            .map((s) => {
              const href = safeUrl(s.url);
              if (!href) return "";
              return `<a class="resource-card" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">
                <span class="resource-card-title">${escapeHtml(s.name)} ↗</span>
                <span class="resource-card-desc">${escapeHtml(s.description || "Authorized external check service.")} <span class="sr-only">(opens in a new tab)</span></span>
              </a>`;
            })
            .join("")}</div>`
        : `<p class="empty-state">No external service references returned.</p>`;

      container.innerHTML = `
        <div class="status-strip">
          <div class="status-tile"><div class="status-tile-label">Password Collection</div><div class="status-tile-value"><span class="badge badge-low">✓ Disabled (${escapeHtml(Boolean(data.password_collection_enabled))})</span></div></div>
          <div class="status-tile"><div class="status-tile-label">Live Breach API</div><div class="status-tile-value"><span class="badge badge-neutral">○ Not Integrated (${escapeHtml(Boolean(data.live_breach_api_integrated))})</span></div></div>
          <div class="status-tile"><div class="status-tile-label">Classification</div><div class="status-tile-value"><span class="badge badge-high">◆ Hygiene Guidance</span></div></div>
        </div>
        ${data.notice ? `<div class="notice-banner notice-info"><span class="notice-icon" aria-hidden="true">ℹ</span><div>${escapeHtml(data.notice)}</div></div>` : ""}
        <article class="card mb-20">
          <div class="card-header"><h3>Authorized External Verification Services</h3><span class="badge badge-info">↗ External Official Tools</span></div>
          <div class="card-body">${svcHtml}</div>
        </article>
        ${renderListCard("Recommended Account Hardening Steps", data.recommendations, "Use a password manager and enable MFA on every important account.")}
      `;
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        container.innerHTML = "";
        return;
      }
      container.innerHTML = `<div class="notice-banner notice-warn"><span class="notice-icon" aria-hidden="true">⚠</span><div>Unable to load credential safety metadata from the local backend (${escapeHtml(err.message)}). Start <code>pdg_server</code> and click Refresh Guidance.</div></div>`;
    }
  }

  // 8. History & 9. Analytics
  async function loadHistory() {
    const tbody = $("#history-tbody");
    try {
      const data = await PdgApi.getHistory();
      const items = Array.isArray(data) ? data : data.history || [];
      $("#kpi-total-scans").textContent = String(items.length);
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No scan history recorded.</td></tr>`;
        return;
      }
      tbody.innerHTML = items
        .map(
          (h) => `
        <tr>
          <td>#${escapeHtml(h.scan_id ?? h.id ?? "-")}</td>
          <td>${escapeHtml(h.timestamp ?? "-")}</td>
          <td>${escapeHtml(h.input_length ?? h.inputLength ?? 0)} chars</td>
          <td>${escapeHtml(h.total_findings ?? h.detectionCount ?? 0)}</td>
          <td>${escapeHtml(h.risk_score ?? h.maxRisk ?? 0)}/100 (${escapeHtml(h.risk_level ?? "-")})</td>
          <td>
            <button type="button" class="btn btn-ghost btn-sm" data-action="delete-history" data-id="${escapeHtml(h.scan_id ?? h.id ?? "")}">Delete</button>
          </td>
        </tr>`
        )
        .join("");
    } catch (_) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">Unable to load history from backend.</td></tr>`;
    }
  }

  async function loadAnalytics() {
    try {
      const data = await PdgApi.getAnalytics();
      $("#stat-total-scans").textContent = String(data.total_scans ?? 0);
      $("#kpi-total-findings").textContent = String(data.total_findings ?? 0);
      $("#stat-avg-risk").textContent = `${Number(data.average_risk_score ?? 0).toFixed(1)} / 100`;
      $("#stat-avg-time").textContent = `${Number(data.average_duration_ms ?? data.avgScanTimeMs ?? 0).toFixed(2)} ms`;
      $("#stat-total-bytes").textContent = `${data.total_bytes_scanned ?? data.totalBytesScanned ?? 0} B`;

      const catEntries = Object.entries(data.category_totals ?? data.byCategory ?? {});
      $("#analytics-categories").innerHTML = catEntries.length
        ? `<dl class="stats-list">${catEntries.map(([k, v]) => `<div class="stats-row"><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join("")}</dl>`
        : `<p class="empty-state">No category metrics recorded yet.</p>`;

      const lvlCounts = data.risk_level_counts ?? {};
      const lvlEntries = Object.entries(lvlCounts);
      $("#analytics-risk-levels").innerHTML = lvlEntries.length
        ? `<dl class="stats-list">${lvlEntries.map(([k, v]) => `<div class="stats-row"><dt>${severityBadge(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join("")}</dl>`
        : `<p class="empty-state">No risk-level distribution recorded yet.</p>`;

      if (!state.lastReportData) {
        updateDashboardRiskBars(lvlCounts);
      }
    } catch (_) {
      // Keep default analytics state if backend offline
    }

    try {
      const rl = await PdgApi.getRateLimitStatus();
      const maxReq = rl.max_requests ?? 60;
      const rem = rl.remaining ?? 0;
      $("#rl-window").textContent = `${rl.window_seconds ?? 60} s`;
      $("#rl-usage").textContent = `${rl.requests_in_window ?? 0} / ${maxReq}`;
      $("#rl-remaining").textContent = String(rem);
      $("#kpi-rate-remaining").innerHTML = `${escapeHtml(rem)}<span class="kpi-unit">/${escapeHtml(maxReq)}</span>`;
      $("#rl-status").innerHTML = rl.rate_limited
        ? '<span class="badge badge-critical">▲ Rate Limited</span>'
        : '<span class="badge badge-low">● OK</span>';
    } catch (_) {
      $("#rl-status").innerHTML = '<span class="badge badge-neutral">○ Unavailable</span>';
    }
  }

  async function loadSettings() {
    try {
      const cfg = await PdgApi.getSettings();
      if (cfg.enabled_categories) {
        $$("input[name='cat']").forEach((cb) => {
          if (cfg.enabled_categories[cb.value] !== undefined) cb.checked = Boolean(cfg.enabled_categories[cb.value]);
        });
      }
      if ($("#setting-store-raw")) $("#setting-store-raw").checked = false;
      if (cfg.high_threshold !== undefined && $("#setting-high-threshold")) {
        $("#setting-high-threshold").value = cfg.high_threshold;
      }
    } catch (_) {
      // Ignore if backend offline
    }
  }

  // Initialization & Event Bindings
  function init() {
    $$(".nav-item").forEach((btn) => btn.addEventListener("click", () => navigateTo(btn.dataset.section)));
    $$("[data-nav-jump]").forEach((btn) => btn.addEventListener("click", () => navigateTo(btn.dataset.navJump)));

    $("#mobile-menu-btn")?.addEventListener("click", () => {
      const sb = $("#sidebar");
      const open = sb.classList.toggle("open");
      $("#sidebar-backdrop")?.classList.toggle("open", open);
      $("#mobile-menu-btn").setAttribute("aria-expanded", String(open));
    });
    $("#sidebar-backdrop")?.addEventListener("click", closeMobileSidebar);

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeMobileSidebar();
        hideAlert();
      }
    });

    $("#quick-report-btn")?.addEventListener("click", () => navigateTo("exposure-report"));
    $("#alert-close")?.addEventListener("click", hideAlert);

    // Exposure Report
    $("#report-form")?.addEventListener("submit", submitExposureReport);
    $("#report-pull-btn")?.addEventListener("click", () => {
      const u = $("#profile-username").value.trim() || $("#imp-username").value.trim();
      const m = $("#phishing-input").value.trim();
      const t = $("#se-input").value.trim();
      if (u) $("#report-username").value = u;
      if ($("#profile-consent").checked || $("#imp-consent").checked) $("#report-consent").checked = true;
      if (m) $("#report-message").value = m;
      if (t) $("#report-text").value = t;
      showAlert("Pulled available inputs from other sections into Exposure Report.");
    });

    // Profile Search
    $("#profile-search-form")?.addEventListener("submit", submitProfileSearch);
    $("#profile-sample-btn")?.addEventListener("click", () => {
      const primary = state.ownerHandles[0] || state.ownerName;
      if (!primary) {
        showInlineError("profile-error", "Verify your identity in Owner-Only Search first.");
        return;
      }
      $("#profile-username").value = primary;
      $("#profile-consent").checked = true;
      showInlineError("profile-error", "");
    });

    // Impersonation Check
    $("#impersonation-form")?.addEventListener("submit", submitImpersonation);
    $("#imp-sample-btn")?.addEventListener("click", () => {
      const primary = state.ownerHandles[0] || state.ownerName;
      if (!primary) {
        showInlineError("imp-error", "Verify your identity in Owner-Only Search first.");
        return;
      }
      $("#imp-username").value = primary;
      $("#imp-display-name").value = state.ownerName || "";
      $("#imp-location").value = "";
      $("#imp-workplace").value = "";
      $("#imp-consent").checked = true;
      showInlineError("imp-error", "");
    });
    $("#imp-results")?.addEventListener("change", (e) => {
      const sel = e.target.closest("[data-imp-status]");
      if (!sel) return;
      const cid = sel.dataset.impStatus;
      const status = sel.value;
      state.impersonationStatuses[cid] = status;
      const badge = $("#imp-results").querySelector(`[data-imp-badge="${CSS.escape(cid)}"]`);
      if (badge) {
        badge.className = `badge ${statusBadgeClass(status)}`;
        badge.textContent = formatStatusLabel(status);
      }
      announce(`Updated verification status for candidate to ${formatStatusLabel(status)}.`);
    });

    // Phishing Analysis
    $("#phishing-form")?.addEventListener("submit", submitPhishingAnalysis);
    $("#phishing-sample-btn")?.addEventListener("click", () => {
      $("#phishing-input").value =
        "URGENT: Your account is suspended! Share your OTP code immediately and verify at http://secure-login.verify.example.xyz/reset (click[now)";
      showInlineError("phishing-error", "");
    });
    $("#phishing-clear-btn")?.addEventListener("click", () => {
      $("#phishing-input").value = "";
      showInlineError("phishing-error", "");
    });

    // Social Engineering
    $("#se-form")?.addEventListener("submit", submitSocialEngineering);
    $("#se-sample-btn")?.addEventListener("click", () => {
      $("#se-input").value =
        "Born 14 May 1998. Software engineer at Northstar Labs in Bengaluru, studied at Greenfield College. Traveling abroad next week.";
      showInlineError("se-error", "");
    });
    $("#se-clear-btn")?.addEventListener("click", () => {
      $("#se-input").value = "";
      showInlineError("se-error", "");
    });

    // Credential Safety
    $("#cred-refresh-btn")?.addEventListener("click", loadCredentialSafety);

    // History & Analytics
    $("#history-tbody")?.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-action='delete-history']");
      if (!btn || !btn.dataset.id) return;
      try {
        await PdgApi.deleteHistoryEntry(btn.dataset.id);
        loadHistory();
        loadAnalytics();
        showAlert(`Deleted scan record ${btn.dataset.id}.`);
      } catch (err) {
        showAlert(`Failed to delete record: ${err.message}`, true);
      }
    });
    $("#clear-history-btn")?.addEventListener("click", async () => {
      try {
        await PdgApi.clearHistory();
        loadHistory();
        loadAnalytics();
        showAlert("Scan history cleared.");
      } catch (err) {
        showAlert(`Failed to clear history: ${err.message}`, true);
      }
    });
    $("#refresh-analytics-btn")?.addEventListener("click", loadAnalytics);

    // Settings
    $("#settings-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const enabled_categories = {};
      $$("input[name='cat']").forEach((c) => {
        enabled_categories[c.value] = c.checked;
      });
      const high_threshold = Number($("#setting-high-threshold").value) || 75;
      try {
        await PdgApi.saveSettings({ enabled_categories, store_raw_sensitive_data: false, high_threshold });
        showAlert("Settings saved to C++ backend.");
      } catch (err) {
        showAlert(`Could not save settings: ${err.message}`, true);
      }
    });

    // Owner-Only Digital Footprint Self-Search & Lockout Handlers
    PdgApi.setLockoutHandler(showLockoutScreen);
    $("#owner-initiate-form")?.addEventListener("submit", submitOwnerInitiate);
    $("#owner-otp-form")?.addEventListener("submit", submitOwnerOtp);
    $("#owner-otp-back-btn")?.addEventListener("click", () => {
      stopOtpTimer();
      state.otpSessionId = "";
      setOwnerStep(1);
    });
    $("#owner-name-form")?.addEventListener("submit", submitOwnerName);
    $("#owner-step3-logout-btn")?.addEventListener("click", handleOwnerLogout);
    $("#owner-logout-btn")?.addEventListener("click", handleOwnerLogout);
    $("#owner-filter-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      loadMyFootprint();
    });
    $("#owner-filter-clear-btn")?.addEventListener("click", () => {
      if ($("#owner-filter-handle")) $("#owner-filter-handle").value = "";
      if ($("#owner-filter-platform")) $("#owner-filter-platform").value = "";
      loadMyFootprint();
    });
    $("#lockout-appeal-form")?.addEventListener("submit", submitLockoutAppeal);
    $("#lockout-check-btn")?.addEventListener("click", checkLockStatus);
    $("#lockout-pending-check-btn")?.addEventListener("click", checkLockStatus);

    window.addEventListener("popstate", () => syncOwnerSession());
    window.addEventListener("pageshow", () => syncOwnerSession());

    setPrivacyChecksUnlocked(false);
    checkBackendHealth();
    syncOwnerSession();
    loadHistory();
    loadAnalytics();
    loadSettings();
  }

  // --- Owner-Only Digital Footprint Self-Search & 401 Lockout ---

  function stopOtpTimer() {
    if (state.otpTimerId) {
      clearInterval(state.otpTimerId);
      state.otpTimerId = null;
    }
  }

  function startOtpTimer(seconds) {
    stopOtpTimer();
    state.otpSecondsLeft = Math.max(0, Number(seconds) || 300);
    const updateLabel = () => {
      const el = $("#owner-otp-timer");
      if (!el) return;
      const mins = String(Math.floor(state.otpSecondsLeft / 60)).padStart(2, "0");
      const secs = String(state.otpSecondsLeft % 60).padStart(2, "0");
      el.textContent = `⏱ ${mins}:${secs}`;
      if (state.otpSecondsLeft <= 0) {
        el.className = "badge badge-critical";
        stopOtpTimer();
      } else if (state.otpSecondsLeft <= 60) {
        el.className = "badge badge-high";
      } else {
        el.className = "badge badge-info";
      }
    };
    updateLabel();
    state.otpTimerId = setInterval(() => {
      if (state.otpSecondsLeft > 0) {
        state.otpSecondsLeft -= 1;
        updateLabel();
      } else {
        stopOtpTimer();
      }
    }, 1000);
  }

  function setOwnerStep(stepNum) {
    state.ownerStep = stepNum;
    showInlineError("owner-error", "");
    showInlineError("owner-name-error", "");

    $$("#owner-stepper .owner-step").forEach((li) => {
      const n = Number(li.dataset.step);
      li.classList.toggle("active", n === stepNum);
      li.classList.toggle("completed", n < stepNum);
      if (n === stepNum) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
    });

    [1, 2, 3, 4].forEach((n) => {
      const panel = $(`#owner-step-${n}`);
      if (!panel) return;
      const active = n === stepNum;
      panel.classList.toggle("hidden", !active);
      panel.hidden = !active;
    });
  }

  function updateOwnerHints() {
    const handlesText = state.ownerHandles.length ? state.ownerHandles.join(", ") : "—";
    const summary = state.ownerName
      ? `Verified as ${state.ownerName} · Your handles: ${handlesText}`
      : "";
    ["#profile-owner-hint", "#imp-owner-hint"].forEach((sel) => {
      const el = $(sel);
      if (el) el.textContent = summary;
    });
  }

  function clearPrivacyCheckOutputs() {
    state.ownerName = "";
    state.ownerHandles = [];
    updateOwnerHints();
    ["#profile-results", "#imp-results", "#phishing-results", "#se-results", "#cred-dynamic-content"].forEach((sel) => {
      const el = $(sel);
      if (el) el.innerHTML = "";
    });
  }

  function showLockoutScreen(errData = {}) {
    stopOtpTimer();
    clearPrivacyCheckOutputs();
    setPrivacyChecksUnlocked(false);
    const lockId = errData.lockId || errData.lock_reference || state.lockId || "LOCKED";
    const status = String(errData.status || "LOCKED_401").toUpperCase();
    state.lockId = lockId;
    state.lockStatus = status;

    const appShell = $("#app-shell");
    const lockoutScreen = $("#lockout-screen");
    if (appShell) {
      appShell.classList.add("hidden");
      appShell.hidden = true;
    }
    if (lockoutScreen) {
      lockoutScreen.classList.remove("hidden");
      lockoutScreen.hidden = false;
    }

    if ($("#lockout-id")) $("#lockout-id").textContent = lockId;
    if ($("#lockout-pending-id")) $("#lockout-pending-id").textContent = lockId;
    if ($("#lockout-message")) {
      $("#lockout-message").textContent =
        errData.message ||
        "Verification failed. Your phone and email have been locked to protect your digital footprint.";
    }

    const badge = $("#lockout-status-badge");
    const isPending = status === "PENDING_APPROVAL";
    const isRejected = status === "REJECTED";
    if (badge) {
      badge.className = isPending ? "badge badge-medium" : "badge badge-critical";
      badge.textContent = isPending
        ? "⏳ 401 PENDING_APPROVAL"
        : isRejected
          ? "✕ 401 REJECTED"
          : "▲ 401 LOCKED";
    }

    const appealForm = $("#lockout-appeal-form");
    const pendingPanel = $("#lockout-pending-panel");
    if (appealForm) {
      const hideForm = isPending || isRejected;
      appealForm.classList.toggle("hidden", hideForm);
      appealForm.hidden = hideForm;
    }
    if (pendingPanel) {
      pendingPanel.classList.toggle("hidden", !isPending);
      pendingPanel.hidden = !isPending;
    }

    showInlineError("lockout-appeal-error", "");
    announce(`Account locked: ${status}. Lock ID ${lockId}.`);
    lockoutScreen?.focus();
  }

  function hideLockoutScreen() {
    state.lockId = "";
    state.lockStatus = "";
    const appShell = $("#app-shell");
    const lockoutScreen = $("#lockout-screen");
    if (lockoutScreen) {
      lockoutScreen.classList.add("hidden");
      lockoutScreen.hidden = true;
    }
    if (appShell) {
      appShell.classList.remove("hidden");
      appShell.hidden = false;
    }
  }

  async function syncOwnerSession() {
    try {
      const sess = await PdgApi.getOwnerSession();
      hideLockoutScreen();
      if (sess.status === "VERIFIED") {
        setPrivacyChecksUnlocked(true);
        setOwnerStep(4);
        await loadMyFootprint();
      } else if (sess.status === "NAME_REQUIRED") {
        setPrivacyChecksUnlocked(false);
        setOwnerStep(3);
      } else {
        setPrivacyChecksUnlocked(false);
        if (state.ownerStep !== 2 || !state.otpSessionId) {
          setOwnerStep(1);
        }
      }
    } catch (err) {
      setPrivacyChecksUnlocked(false);
      if (err.status === 401 && (err.data?.status === "LOCKED_401" || err.data?.status === "PENDING_APPROVAL" || err.data?.status === "REJECTED")) {
        showLockoutScreen(err.data);
      }
    }
  }

  async function checkLockStatus() {
    showInlineError("lockout-appeal-error", "");
    try {
      const sess = await PdgApi.getOwnerSession();
      hideLockoutScreen();
      setOwnerStep(sess.status === "VERIFIED" ? 4 : sess.status === "NAME_REQUIRED" ? 3 : 1);
      if (sess.status === "VERIFIED") await loadMyFootprint();
      showAlert("Account lock cleared by administrator. You may continue.");
    } catch (err) {
      if (err.status === 401 && (err.data?.status === "LOCKED_401" || err.data?.status === "PENDING_APPROVAL" || err.data?.status === "REJECTED")) {
        showLockoutScreen(err.data);
        showInlineError("lockout-appeal-error", "Account is still locked pending administrator approval.");
      } else {
        showInlineError("lockout-appeal-error", err.message || "Unable to verify lock status.");
      }
    }
  }

  async function submitLockoutAppeal(e) {
    e.preventDefault();
    showInlineError("lockout-appeal-error", "");
    const reason = $("#lockout-appeal-reason")?.value.trim() || "";
    if (!reason) {
      showInlineError("lockout-appeal-error", "Please provide a brief reason for your unlock appeal.");
      $("#lockout-appeal-reason")?.focus();
      return;
    }
    const btn = $("#lockout-appeal-btn");
    setBusy(btn, true, "Request Team Approval", "Submitting...");
    try {
      const res = await PdgApi.submitLockoutAppeal({ lockId: state.lockId, reason });
      if ($("#lockout-appeal-reason")) $("#lockout-appeal-reason").value = "";
      showLockoutScreen({
        status: res.status || "PENDING_APPROVAL",
        lockId: res.lockId || state.lockId,
        message: res.message || "Appeal submitted and pending team approval.",
      });
    } catch (err) {
      showInlineError("lockout-appeal-error", err.message || "Could not submit appeal.");
    } finally {
      setBusy(btn, false, "Request Team Approval");
    }
  }

  async function submitOwnerInitiate(e) {
    e.preventDefault();
    showInlineError("owner-error", "");
    const phone_number = $("#owner-phone")?.value.trim() || "";
    const email = $("#owner-email")?.value.trim() || "";
    const claimed_name = $("#owner-claimed-name-init")?.value.trim() || "";
    const social_handle = $("#owner-social-handle-init")?.value.trim() || "";

    if (!phone_number || !email) {
      showInlineError("owner-error", "Phone number and email address are both required.");
      return;
    }

    const btn = $("#owner-initiate-btn");
    setBusy(btn, true, "Send Dual-Channel OTPs", "Sending OTPs...");
    try {
      const res = await PdgApi.initiateOwnerAuth({ phone_number, email, claimed_name, social_handle });
      state.otpSessionId = res.otp_session_id || "";
      if ($("#owner-otp-dest")) {
        $("#owner-otp-dest").textContent = `OTPs sent to ${res.phone_masked || "phone"} and ${res.email_masked || "email"}. Check the server terminal for dev-mode codes.`;
      }
      if ($("#owner-phone-otp")) $("#owner-phone-otp").value = "";
      if ($("#owner-email-otp")) $("#owner-email-otp").value = "";
      setOwnerStep(2);
      startOtpTimer(res.expires_in_seconds || 300);
      announce("Dual-channel OTPs initiated. Enter both 6-digit codes.");
    } catch (err) {
      if (err.status !== 401) {
        showInlineError("owner-error", err.message || "Could not initiate verification.");
      }
    } finally {
      setBusy(btn, false, "Send Dual-Channel OTPs");
    }
  }

  async function submitOwnerOtp(e) {
    e.preventDefault();
    showInlineError("owner-error", "");
    const phone_otp = $("#owner-phone-otp")?.value.trim() || "";
    const email_otp = $("#owner-email-otp")?.value.trim() || "";

    if (!/^[0-9]{6}$/.test(phone_otp) || !/^[0-9]{6}$/.test(email_otp)) {
      showInlineError("owner-error", "Please enter both 6-digit numeric OTP codes.");
      return;
    }

    const btn = $("#owner-verify-otp-btn");
    setBusy(btn, true, "Verify Both OTPs", "Verifying...");
    try {
      await PdgApi.verifyOwnerOtp({
        otp_session_id: state.otpSessionId,
        phone_otp,
        email_otp,
      });
      stopOtpTimer();
      state.otpSessionId = "";
      if ($("#owner-verify-name")) {
        $("#owner-verify-name").value = $("#owner-claimed-name-init")?.value.trim() || "";
      }
      if ($("#owner-verify-handle")) {
        $("#owner-verify-handle").value = $("#owner-social-handle-init")?.value.trim() || "";
      }
      setOwnerStep(3);
      announce("OTPs verified. Please confirm your registered name.");
    } catch (err) {
      if (err.status !== 401) {
        showInlineError("owner-error", err.message || "OTP verification failed.");
      }
    } finally {
      setBusy(btn, false, "Verify Both OTPs");
    }
  }

  async function submitOwnerName(e) {
    e.preventDefault();
    showInlineError("owner-name-error", "");
    const claimed_name = $("#owner-verify-name")?.value.trim() || "";
    const social_handle = $("#owner-verify-handle")?.value.trim() || "";

    if (!claimed_name) {
      showInlineError("owner-name-error", "Please enter your registered full name.");
      $("#owner-verify-name")?.focus();
      return;
    }

    const btn = $("#owner-verify-name-btn");
    setBusy(btn, true, "Confirm Identity", "Checking...");
    try {
      await PdgApi.verifyOwnerName({ claimed_name, social_handle });
      setPrivacyChecksUnlocked(true);
      setOwnerStep(4);
      await loadMyFootprint();
      showAlert("Identity verified. Privacy Checks are now unlocked and your scoped digital footprint is ready.");
    } catch (err) {
      if (err.status === 403 && err.data?.status === "NAME_MISMATCH") {
        const rem = err.data.retries_remaining;
        const suffix = rem !== undefined ? ` (${rem} attempt(s) remaining)` : "";
        showInlineError("owner-name-error", `${err.data.message || err.message}${suffix}`);
      } else if (err.status === 401 && err.data?.status === "REVERIFY_REQUIRED") {
        setOwnerStep(1);
        showInlineError("owner-error", err.data.message || "Too many mismatches. Please re-verify via OTP.");
      } else if (err.status !== 401) {
        showInlineError("owner-name-error", err.message || "Identity confirmation failed.");
      }
    } finally {
      setBusy(btn, false, "Confirm Identity");
    }
  }

  function formatFootprintSummary(summary) {
    if (summary === null || summary === undefined) return "—";
    if (typeof summary === "string") return summary;
    if (typeof summary === "object") {
      return Object.entries(summary)
        .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
        .join(" · ");
    }
    return String(summary);
  }

  async function loadMyFootprint() {
    const container = $("#owner-footprint-results");
    const summaryEl = $("#owner-verified-summary");
    const handle = $("#owner-filter-handle")?.value.trim() || "";
    const platform = $("#owner-filter-platform")?.value.trim() || "";

    try {
      const data = await PdgApi.getMyFootprint({ handle, platform });
      const owner = data.owner || {};
      const records = Array.isArray(data.records) ? data.records : [];
      state.ownerName = owner.full_name || state.ownerName || "";
      if (Array.isArray(owner.handles)) {
        state.ownerHandles = owner.handles;
      } else if (!handle && !platform) {
        state.ownerHandles = records.map((r) => r.handle_or_identifier).filter(Boolean);
      }
      updateOwnerHints();

      if (summaryEl) {
        summaryEl.innerHTML = `
          <div class="status-tile"><div class="status-tile-label">Verified Owner</div><div class="status-tile-value">${escapeHtml(owner.full_name || "—")}</div></div>
          <div class="status-tile"><div class="status-tile-label">Public UUID</div><div class="status-tile-value"><code>${escapeHtml(owner.public_uuid || "—")}</code></div></div>
          <div class="status-tile"><div class="status-tile-label">Masked Contact</div><div class="status-tile-value">${escapeHtml(owner.phone_masked || "—")} / ${escapeHtml(owner.email_masked || "—")}</div></div>
          <div class="status-tile"><div class="status-tile-label">Scoped Records</div><div class="status-tile-value">${escapeHtml(data.total ?? records.length)}</div></div>
        `;
      }

      if (!container) return;
      if (!records.length) {
        container.innerHTML = `<div class="card"><div class="card-body"><p class="empty-state">No digital footprint records matched your scoped filter.</p></div></div>`;
        return;
      }

      container.innerHTML = `
        <article class="card">
          <div class="card-header"><h3>Your Verified Digital Footprint (${records.length})</h3><span class="badge badge-low">🔒 Owner-Scoped Only</span></div>
          <div class="card-body">
            <div class="result-list">
              ${records
                .map(
                  (r) => `
                <div class="result-item">
                  <div class="result-item-head">
                    <span class="result-item-title">${escapeHtml(r.platform || "Platform")} — ${escapeHtml(r.handle_or_identifier || "")}</span>
                    ${severityBadge(r.risk_level || "LOW")}
                  </div>
                  <p class="result-item-meta">Discovered: ${escapeHtml(r.discovered_at || "—")}</p>
                  <p class="result-item-meta">${escapeHtml(formatFootprintSummary(r.summary))}</p>
                </div>`
                )
                .join("")}
            </div>
          </div>
        </article>
      `;
    } catch (err) {
      if (err.status === 401 && err.data?.status !== "LOCKED_401" && err.data?.status !== "PENDING_APPROVAL") {
        setOwnerStep(1);
        showInlineError("owner-error", err.message || "Session expired. Please verify again.");
      } else if (err.status === 403) {
        setOwnerStep(3);
      } else if (err.status !== 401 && container) {
        container.innerHTML = `<div class="notice-banner notice-warn"><span class="notice-icon" aria-hidden="true">⚠</span><div>${escapeHtml(err.message)}</div></div>`;
      }
    }
  }

  async function handleOwnerLogout() {
    try {
      await PdgApi.logoutOwner();
    } catch (_) {
      // Clear local UI state even if session already expired
    }
    stopOtpTimer();
    state.otpSessionId = "";
    clearPrivacyCheckOutputs();
    setPrivacyChecksUnlocked(false);
    if ($("#owner-verified-summary")) $("#owner-verified-summary").innerHTML = "";
    if ($("#owner-footprint-results")) $("#owner-footprint-results").innerHTML = "";
    setOwnerStep(1);
    showAlert("Signed out of Owner-Only Search. Privacy Checks are locked again.");
  }

  document.addEventListener("DOMContentLoaded", init);
})();
