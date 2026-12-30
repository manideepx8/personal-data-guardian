# Testing & Verification Report (`v2.0.0`)

## 1. Environment & Build Configuration

- **OS:** Windows 11 (PowerShell 5.1)
- **Toolchain:** MinGW-Builds `g++.exe 16.2.0`, CMake `4.5.2` / CTest, Node.js `v24.16.0` (JS syntax check only).
- **CMake Targets:** `guardian_backend` (`ws2_32` + `bcrypt`), `pdg_server`, `test_privacy_scenarios`, `test_owner_auth`.
- **Flags:** Strict C++17 (`CMAKE_CXX_EXTENSIONS OFF`), `-Wall -Wextra -Wpedantic`, static MinGW linking, `CMAKE_EXPORT_COMPILE_COMMANDS ON`.

## 2. Latest Automated Verification Results

### CTest (`ctest --test-dir build --output-on-failure --verbose`) — **2/2 Passed (`1.91 sec`)**
```text
1/2 Test #1: test_privacy_scenarios ...........   Passed    1.64 sec
    Groups 1–17: valid/empty/invalid username, duplicate & similar detection,
    consent & honesty flags, malformed JSON, oversized inputs, risk scoring,
    phishing & stack delimiter validation, URL checks, sliding-window rate limit,
    priority-queue ordering, error handling, InputSanitizer, metadata-only HistoryStore,
    scan_N monotonicity & config propagation.
2/2 Test #2: test_owner_auth ..................   Passed    0.25 sec
    Groups 0–7: FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 KATs, constant_time_equal,
    CSPRNG 6-digit OTPs, normalizers, Alice Dual-OTP happy path & HttpOnly cookie,
    owner.handles, wrong-OTP 401 cross-lock, appeal & admin APPROVE unlock,
    Instagram spoofing & ?owner_id/?identity_id/?user_id tampering blocked,
    3-retry cap, +301s TTL expiry, admin REJECT stays 401-blocked,
    5 Privacy Checks owner-only scoping (Alice Verma, in/alice-verma, @user_a_insta OK)
    & 2-strike 403 OWNER_DATA_MISMATCH -> 401 LOCKED_401 + cookie clear.
100% tests passed out of 2
```

### Static & Integrity Checks
- `node --check`: `frontend/js/api.js`, `frontend/js/app.js`, `frontend/js/admin.js`, and embedded `<script>` in `PersonalDataGuardian_Learning_Materials/PersonalDataGuardian_Project_Video.html` — all exited `0`.
- `frontend/index.html`: `0` `<input type="password">`, `0` external CDN links, `161` DOM IDs with `0` duplicates, all `/css/*` and `/js/*` assets present.
- `data/scan_history.json`: valid JSON (`25` entries, strictly metadata keys — `category_counts`, `duration_ms`, `input_length`, `risk_level`, `risk_score`, `scan_id`, `source_name`, `timestamp`, `total_findings`).
- Markdown relative links across root, `docs/`, and `PersonalDataGuardian_Learning_Materials/`: `0` broken links.
- Stray `build/stRDCaUe` temporary file removed.
- `build/pdg_server.exe` timestamp is up-to-date (`30-12-2026 10:30:10 PM`, newer than `http_server.cpp` and `owner_vault.hpp`).

## 3. Sanitizer & Runtime Notes
- Local MinGW GCC `16.2.0` does not package `libsanitizer.spec`, so `-DPDG_ENABLE_SANITIZERS=ON` is reserved for Linux/macOS/WSL GCC or Clang CI.
- Live `data/owner_vault.json` currently retains 1 active test lock (`LOCK-181DE5C8:LOCKED_401` on Rohan Mehta, `r***@example.com`) from prior manual 2-strike testing; approve it in `/admin/approvals` before demoing Rohan.

See [10_Testing_And_Security_Guide.md](../PersonalDataGuardian_Learning_Materials/10_Testing_And_Security_Guide.md) for the full security matrix and manual smoke test steps.
