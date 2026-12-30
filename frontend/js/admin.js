/**
 * Personal Data Guardian — Admin Approvals Controller
 * Keeps admin bearer token strictly in memory (never localStorage/sessionStorage).
 */
(() => {
  "use strict";

  let adminToken = "";
  let reviewerName = "security_team";

  const $ = (sel) => document.querySelector(sel);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function announce(msg) {
    const el = $("#admin-sr-announcer");
    if (el) el.textContent = msg;
  }

  function showAlert(msg, isError = false) {
    const banner = $("#admin-alert-banner");
    const text = $("#admin-alert-message");
    if (!banner || !text) return;
    text.textContent = msg;
    banner.classList.toggle("error", isError);
    banner.classList.remove("hidden");
    announce(msg);
  }

  function hideAlert() {
    $("#admin-alert-banner")?.classList.add("hidden");
  }

  function showAuthError(msg) {
    const el = $("#admin-auth-error");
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

  function formatTimestamp(ts) {
    if (ts === null || ts === undefined || ts === "") return "—";
    if (typeof ts === "number" || /^[0-9]+$/.test(String(ts))) {
      const n = Number(ts);
      const ms = n > 1e12 ? n : n * 1000;
      const d = new Date(ms);
      if (!Number.isNaN(d.getTime())) return d.toLocaleString();
    }
    return String(ts);
  }

  function lockStatusBadge(status) {
    const s = String(status || "").toUpperCase();
    if (s === "LOCKED_401") return '<span class="badge badge-critical">▲ LOCKED_401</span>';
    if (s === "PENDING_APPROVAL") return '<span class="badge badge-medium">⏳ PENDING_APPROVAL</span>';
    if (s === "APPROVED") return '<span class="badge badge-low">✓ APPROVED</span>';
    if (s === "REJECTED") return '<span class="badge badge-high">✕ REJECTED</span>';
    return `<span class="badge badge-neutral">${escapeHtml(s || "UNKNOWN")}</span>`;
  }

  function eventTypeBadge(eventType) {
    const e = String(eventType || "").toUpperCase();
    if (e.includes("FAILED") || e.includes("SPOOF") || e.includes("TAMPER") || e.includes("REJECTED") || e.includes("BLOCKED")) {
      return `<span class="badge badge-critical">${escapeHtml(e)}</span>`;
    }
    if (e.includes("MISMATCH") || e.includes("EXPIRED") || e.includes("APPEAL")) {
      return `<span class="badge badge-medium">${escapeHtml(e)}</span>`;
    }
    if (e.includes("APPROVED") || e.includes("VIEWED") || e.includes("SENT")) {
      return `<span class="badge badge-low">${escapeHtml(e)}</span>`;
    }
    return `<span class="badge badge-info">${escapeHtml(e || "EVENT")}</span>`;
  }

  function setAuthenticatedUI(isAuthed) {
    const authSec = $("#admin-auth-section");
    const dashSec = $("#admin-dashboard-section");
    const refreshBtn = $("#admin-refresh-btn");
    const signoutBtn = $("#admin-signout-btn");

    if (authSec) {
      authSec.classList.toggle("hidden", isAuthed);
      authSec.hidden = isAuthed;
    }
    if (dashSec) {
      dashSec.classList.toggle("hidden", !isAuthed);
      dashSec.hidden = !isAuthed;
    }
    if (refreshBtn) {
      refreshBtn.classList.toggle("hidden", !isAuthed);
      refreshBtn.hidden = !isAuthed;
    }
    if (signoutBtn) {
      signoutBtn.classList.toggle("hidden", !isAuthed);
      signoutBtn.hidden = !isAuthed;
    }
  }

  function renderLocks(locks) {
    const tbody = $("#admin-locks-tbody");
    const countEl = $("#admin-locks-count");
    const list = Array.isArray(locks) ? locks : [];
    if (countEl) countEl.textContent = `${list.length} record(s)`;

    if (!tbody) return;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No account locks recorded.</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((lock) => {
        const ref = String(lock.lock_reference || lock.lockId || "");
        const status = String(lock.status || "").toUpperCase();
        const canDecide = status === "LOCKED_401" || status === "PENDING_APPROVAL" || status === "REJECTED";
        const reviewNoteHtml = lock.review_note
          ? `<div class="form-hint mt-12">Note: ${escapeHtml(lock.review_note)}</div>`
          : "";
        const reviewedHtml = lock.reviewed_by
          ? `<div class="form-hint">Reviewed by ${escapeHtml(lock.reviewed_by)} (${escapeHtml(formatTimestamp(lock.reviewed_at))})</div>`
          : "";

        const actionCell = canDecide
          ? `<div class="admin-decision-box">
               <input type="text" class="form-input form-input-sm" data-note-for="${escapeHtml(ref)}" placeholder="Optional review note..." aria-label="Optional review note for ${escapeHtml(ref)}" />
               <div class="form-actions mt-12">
                 <button type="button" class="btn btn-primary btn-sm" data-decision="APPROVE" data-lock="${escapeHtml(ref)}">Approve &amp; Unlock</button>
                 <button type="button" class="btn btn-danger btn-sm" data-decision="REJECT" data-lock="${escapeHtml(ref)}">Reject</button>
               </div>
             </div>`
          : `${reviewedHtml}${reviewNoteHtml || '<span class="form-hint">Finalized</span>'}`;

        return `
          <tr>
            <td><code>${escapeHtml(ref)}</code></td>
            <td>
              <div>${escapeHtml(lock.phone_masked || "—")}</div>
              <div class="form-hint">${escapeHtml(lock.email_masked || "—")}</div>
            </td>
            <td>${escapeHtml(formatTimestamp(lock.locked_at))}</td>
            <td>${lockStatusBadge(status)}</td>
            <td>
              <div><strong>Reason:</strong> ${escapeHtml(lock.reason || "—")}</div>
              ${lock.appeal_message ? `<div class="mt-12"><strong>Appeal:</strong> ${escapeHtml(lock.appeal_message)}</div>` : ""}
            </td>
            <td>${actionCell}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderAuditLogs(logs) {
    const tbody = $("#admin-audit-tbody");
    const countEl = $("#admin-audit-count");
    const list = Array.isArray(logs) ? logs : [];
    if (countEl) countEl.textContent = `${list.length} event(s)`;

    if (!tbody) return;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No audit events recorded.</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((ev) => {
        const metaRaw = ev.metadata !== undefined ? ev.metadata : ev.metadata_json;
        const metaText = typeof metaRaw === "object" && metaRaw !== null ? JSON.stringify(metaRaw) : String(metaRaw ?? "");
        return `
          <tr>
            <td>${escapeHtml(formatTimestamp(ev.created_at))}</td>
            <td>${eventTypeBadge(ev.event_type)}</td>
            <td><code>${escapeHtml(ev.actor_hash || "—")}</code></td>
            <td><code>${escapeHtml(metaText || "{}")}</code></td>
          </tr>
        `;
      })
      .join("");
  }

  async function loadApprovals() {
    if (!adminToken) return;
    const data = await PdgApi.getAdminApprovals(adminToken);
    renderLocks(data.locks);
    renderAuditLogs(data.audit_logs);
  }

  async function handleSignIn(e) {
    e.preventDefault();
    showAuthError("");
    const tokenInput = $("#admin-token-input");
    const reviewerInput = $("#admin-reviewer-input");
    const token = tokenInput?.value.trim() || "";
    reviewerName = reviewerInput?.value.trim() || "security_team";

    if (!token) {
      showAuthError("Please enter the Admin Access Token from the server console.");
      tokenInput?.focus();
      return;
    }

    const btn = $("#admin-signin-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Verifying...";
    }

    try {
      adminToken = token;
      await loadApprovals();
      if (tokenInput) tokenInput.value = "";
      setAuthenticatedUI(true);
      showAlert("Authenticated. Loaded account lockouts and security audit trail.");
    } catch (err) {
      adminToken = "";
      setAuthenticatedUI(false);
      showAuthError(err.message || "Invalid or unauthorized Admin Access Token.");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Authenticate & Load Approvals";
      }
    }
  }

  async function handleDecisionClick(e) {
    const btn = e.target.closest("button[data-decision][data-lock]");
    if (!btn || !adminToken) return;
    const lockId = btn.dataset.lock;
    const decision = btn.dataset.decision;
    const noteEl = $(`[data-note-for="${CSS.escape(lockId)}"]`);
    const note = noteEl ? noteEl.value.trim() : "";

    btn.disabled = true;
    try {
      const res = await PdgApi.decideAdminApproval(adminToken, lockId, {
        decision,
        reviewed_by: reviewerName,
        note,
      });
      await loadApprovals();
      showAlert(`Lock ${res.lockId || lockId} updated to ${res.status || decision}.`);
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        signOut("Admin session rejected or expired. Please re-authenticate.");
      } else {
        showAlert(`Decision failed: ${err.message}`, true);
      }
    } finally {
      btn.disabled = false;
    }
  }

  function signOut(reasonMsg = "Signed out. Admin token cleared from memory.") {
    adminToken = "";
    const tokenInput = $("#admin-token-input");
    if (tokenInput) tokenInput.value = "";
    setAuthenticatedUI(false);
    if ($("#admin-locks-tbody")) {
      $("#admin-locks-tbody").innerHTML = `<tr><td colspan="6" class="empty-state">No account locks recorded.</td></tr>`;
    }
    if ($("#admin-audit-tbody")) {
      $("#admin-audit-tbody").innerHTML = `<tr><td colspan="4" class="empty-state">No audit events recorded.</td></tr>`;
    }
    showAlert(reasonMsg);
  }

  function init() {
    $("#admin-token-form")?.addEventListener("submit", handleSignIn);
    $("#admin-locks-tbody")?.addEventListener("click", handleDecisionClick);
    $("#admin-refresh-btn")?.addEventListener("click", async () => {
      try {
        await loadApprovals();
        showAlert("Approvals and audit trail refreshed.");
      } catch (err) {
        if (err.status === 401 || err.status === 403) {
          signOut("Admin token rejected. Please re-authenticate.");
        } else {
          showAlert(`Refresh failed: ${err.message}`, true);
        }
      }
    });
    $("#admin-signout-btn")?.addEventListener("click", () => signOut());
    $("#admin-alert-close")?.addEventListener("click", hideAlert);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
