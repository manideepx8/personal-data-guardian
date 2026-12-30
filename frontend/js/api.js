/**
 * Personal Data Guardian — REST API Client
 * Communicates exclusively with the local C++17 server.
 */
const PdgApi = (() => {
  const BASE_URL = "";
  let lockoutHandler = null;

  function setLockoutHandler(fn) {
    lockoutHandler = typeof fn === "function" ? fn : null;
  }

  async function request(path, options = {}) {
    const config = {
      credentials: "same-origin",
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    };
    const response = await fetch(`${BASE_URL}${path}`, config);
    if (!response.ok) {
      let errBody = null;
      let errMsg = `HTTP ${response.status}`;
      try {
        errBody = await response.json();
        if (errBody && (errBody.message || errBody.error)) {
          errMsg = errBody.message || errBody.error;
        }
      } catch (_) {
        // Ignore parse failure on non-JSON error responses
      }
      if (response.status === 429) {
        errMsg = `Rate limit exceeded (429). Please wait before retrying. ${errMsg !== "HTTP 429" ? errMsg : ""}`.trim();
      }
      if (
        response.status === 401 &&
        errBody &&
        (errBody.status === "LOCKED_401" || errBody.status === "PENDING_APPROVAL" || errBody.status === "REJECTED") &&
        lockoutHandler
      ) {
        lockoutHandler(errBody);
      }
      const err = new Error(errMsg);
      err.status = response.status;
      err.data = errBody || {};
      throw err;
    }
    return response.json();
  }

  return {
    setLockoutHandler,

    // Health
    checkHealth: () => request("/api/health"),

    // Owner-Only Digital Footprint Auth & Search
    initiateOwnerAuth: ({ phone_number, email, claimed_name, social_handle }) =>
      request("/api/auth/initiate", {
        method: "POST",
        body: JSON.stringify({
          phone_number: phone_number || "",
          email: email || "",
          claimed_name: claimed_name || "",
          social_handle: social_handle || "",
        }),
      }),
    verifyOwnerOtp: ({ otp_session_id, phone_otp, email_otp }) =>
      request("/api/auth/verify-otp", {
        method: "POST",
        body: JSON.stringify({
          otp_session_id: otp_session_id || "",
          phone_otp: phone_otp || "",
          email_otp: email_otp || "",
        }),
      }),
    getOwnerSession: () => request("/api/auth/session"),
    logoutOwner: () => request("/api/auth/logout", { method: "POST" }),
    verifyOwnerName: ({ claimed_name, social_handle }) =>
      request("/api/identity/verify-name", {
        method: "POST",
        body: JSON.stringify({
          claimed_name: claimed_name || "",
          social_handle: social_handle || "",
        }),
      }),
    getMyFootprint: ({ handle, platform } = {}) => {
      const params = new URLSearchParams();
      if (handle) params.set("handle", handle);
      if (platform) params.set("platform", platform);
      const qs = params.toString();
      return request(`/api/footprint/me${qs ? `?${qs}` : ""}`);
    },
    submitLockoutAppeal: ({ lockId, reason }) =>
      request("/api/lockout/appeal", {
        method: "POST",
        body: JSON.stringify({
          lockId: lockId || "",
          reason: reason || "",
        }),
      }),

    // Admin Approvals
    getAdminApprovals: (adminToken) =>
      request("/api/admin/approvals", {
        headers: { "X-Admin-Token": adminToken || "" },
      }),
    decideAdminApproval: (adminToken, lockId, { decision, reviewed_by, note }) =>
      request(`/api/admin/approvals/${encodeURIComponent(lockId)}/decision`, {
        method: "POST",
        headers: { "X-Admin-Token": adminToken || "" },
        body: JSON.stringify({
          decision,
          reviewed_by: reviewed_by || "admin",
          note: note || "",
        }),
      }),

    // Privacy Exposure & Threat Checks
    searchProfiles: (username, consent) =>
      request("/api/profiles/search", {
        method: "POST",
        body: JSON.stringify({ username, consent: Boolean(consent) }),
      }),
    checkImpersonation: ({ username, display_name, location, workplace, consent }) =>
      request("/api/profiles/impersonation", {
        method: "POST",
        body: JSON.stringify({
          username,
          display_name,
          location,
          workplace,
          consent: Boolean(consent),
        }),
      }),
    analyzeMessage: (message) =>
      request("/api/messages/analyze", {
        method: "POST",
        body: JSON.stringify({ message }),
      }),
    analyzeSocialEngineering: (text) =>
      request("/api/social-engineering/analyze", {
        method: "POST",
        body: JSON.stringify({ text }),
      }),
    getCredentialSafety: () => request("/api/credential-safety"),
    generateReport: ({ username, message, text, consent }) =>
      request("/api/report", {
        method: "POST",
        body: JSON.stringify({
          username: username || "",
          message: message || "",
          text: text || "",
          consent: Boolean(consent),
        }),
      }),
    getRateLimitStatus: () => request("/api/rate-limit/status"),

    // History, Analytics & Settings
    getHistory: () => request("/api/history"),
    deleteHistoryEntry: (scanId) =>
      request(`/api/history/${encodeURIComponent(scanId)}`, { method: "DELETE" }),
    clearHistory: () => request("/api/history", { method: "DELETE" }),
    getAnalytics: () => request("/api/analytics"),
    getSettings: () => request("/api/config"),
    saveSettings: (settings) =>
      request("/api/config", {
        method: "POST",
        body: JSON.stringify(settings),
      }),
  };
})();
