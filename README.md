# Personal Data Guardian (`v2.0.0`)

A local-first **C++17** personal digital privacy protection web application built by a **4-member team** (*B. Shiva, Puramshetty Manideep, R. Sriram, S. Vijay Bhaskar*). It runs strictly on loopback (`127.0.0.1:8080`), uses **zero** external cloud/AI services or CDNs, **never** scrapes external websites, **never** collects user passwords, and stores only metadata-only scan history.

> **Honest Data Notice:** Owner-Only Search uses 3 seeded fictional demo accounts in `data/owner_vault.json` (**Alice Verma**, **Rohan Mehta**, **Priya Nair**) with `[DEV-MODE OTP]` codes printed only to the server terminal. Stateless catalog helpers use `demo_fictional_catalog`. No live social-media search API, SMS/SMTP gateway, or breach-check API is integrated yet.

---

## Core Features

### Owner-Only Zero-Trust Security (Special Features)
- **Owner-Only Digital Footprint Self-Search** (`backend/core/owner_security.hpp`, `backend/core/owner_vault.hpp`): Dual-channel 6-digit CSPRNG OTPs (stored strictly as HMAC-SHA256 hashes, 5-min TTL, single-use), `constant_time_equal` verification, `HttpOnly; SameSite=Strict` session cookies (`pdg_session`), and registered Name/Handle Match Gate (max `3` retries → `401 REVERIFY_REQUIRED`).
- **Immediate `401 LOCKED_401` Lockout & Team Approval Panel** (`frontend/admin.html`, `frontend/js/admin.js`, `/admin/approvals`): Any wrong/expired OTP immediately locks **both** `phone_hash` and `email_hash`. Locked users submit appeals (`PENDING_APPROVAL`); admins authenticate with an in-memory `X-Admin-Token` to **Approve & Unlock** or **Reject** (`REJECTED` stays `401`-blocked).
- **Session-Gated Privacy Checks Sidebar**: All 5 Privacy Checks remain `Locked` and disabled until Owner-Only verification completes (`VERIFIED`).
- **2-Strike Anti-Spoofing Inside All 5 Privacy Checks**: Verified users see only their own data (`owner.handles`, handles with `@` or `/`, and their own verified full name). Entering another person's data triggers:
  1. **Strike 1:** HTTP `403 OWNER_DATA_MISMATCH` — `"Please enter your data. Please enter the correct data."`
  2. **Strike 2:** HTTP `401 LOCKED_401` — session revoked, cookie cleared (`Max-Age=0`), team approval required.
- **`How It Works` Section**: Interactive demo guide clearly marking seeded accounts as **Demo Purposes Only**.

### Five Privacy Scenarios & Five Approved Algorithm Concepts
1. **Username & Profile Exposure** (`POST /api/profiles/search`) — **#1 Hash-based lookup & deduplication** (`profile_discovery.hpp`, `owner_vault.hpp`).
2. **Suspicious Message & Phishing Analysis** (`POST /api/messages/analyze`) — **#4 Stack-based delimiter validation** + URL heuristics (`phishing_analyzer.hpp`).
3. **Impersonation Review** (`POST /api/profiles/impersonation`) — **#3 Two-pointer sorted comparison** + homoglyph folding + official reporting links (`impersonation_checker.hpp`).
4. **Social Engineering Exposure** (`POST /api/social-engineering/analyze`) — Excessive public-attribute cues + foreign-owner guard (`phishing_analyzer.hpp`).
5. **Credential Safety** (`GET /api/credential-safety`, `405` on non-GET) — Read-only MFA/passkey guidance with zero password inputs (`risk_guard.hpp`).
- **Combined 3-Tier Exposure Report** (`POST /api/report`) — **#5 Priority-queue risk processing** (`PriorityRiskQueue` in `risk_guard.hpp`).
- **API Rate Limiting** (`GET /api/rate-limit/status`) — **#2 Sliding-window analysis** (`60` POSTs / `60` s → HTTP `429`, `risk_guard.hpp`).

The workspace (`frontend/index.html`) contains **12 sections**: `Owner-Only Search`, `Dashboard`, `Exposure Report`, `Username Search`, `Impersonation Check`, `Phishing Analysis`, `Social Engineering`, `Credential Safety`, `Scan History`, `Analytics`, `Settings`, and `How It Works`, plus the full-page `#lockout-screen` and separate `/admin/approvals` panel (`frontend/admin.html`).

---

## Project Structure

```text
Personal data guardian/
├── CMakeLists.txt                            # C++17 build, ws2_32 + bcrypt, static MinGW, CTest
├── backend/
│   ├── main.cpp                              # Entry point (--port, --frontend, --data, --vault)
│   ├── api/http_server.{hpp,cpp}             # Loopback HTTP server, 23 REST routes, cookies, security
│   └── core/
│       ├── guardian_types.hpp                # Shared enums, structs, ProtectionConfig, JsonValue (depth<=64)
│       ├── owner_security.hpp                # CSPRNG, SHA-256, HMAC-SHA256, constant_time_equal, normalizers
│       ├── owner_vault.hpp                   # OwnerAuthService, Dual-OTP, locks, appeals, 2-strike policy
│       ├── scan_engine.hpp                   # InputSanitizer (10 MB), RuleCatalog, linear email scan
│       ├── assessment_engine.hpp             # FindingRanker & RiskEvaluator
│       ├── protection_engine.hpp             # Overlap-merged masking, ReviewManager, HistoryStore
│       ├── profile_discovery.hpp             # Hash lookup & deduplication (Scenario 1 / #1)
│       ├── impersonation_checker.hpp         # Two-pointer similarity & reporting links (Scenario 3 / #3)
│       ├── phishing_analyzer.hpp             # Stack delimiter check, phishing & social eng (Scenarios 2 & 4 / #4)
│       └── risk_guard.hpp                    # SlidingWindowRateLimiter (#2), PriorityRiskQueue (#5), guide (5)
├── frontend/
│   ├── index.html                            # 12-section accessible UI (zero password inputs)
│   ├── admin.html                            # /admin/approvals console (in-memory X-Admin-Token)
│   ├── css/styles.css                        # Dark theme, responsive grid, .nav-locked styles
│   └── js/{api.js,app.js,admin.js}           # REST wrapper (401 interceptor) & UI controllers
├── tests/
│   ├── test_privacy_scenarios.cpp            # 17-group scenario, algorithm, storage & config suite
│   └── test_owner_auth.cpp                   # 8-group (0–7) crypto, OTP, lockout & 2-strike suite
├── data/                                     # scan_history.json (metadata-only), owner_vault.json, .search_pepper
├── docs/                                     # ARCHITECTURE.md & TESTING_REPORT.md
└── PersonalDataGuardian_Learning_Materials/  # 11 updated guides + PersonalDataGuardian_Project_Video.html
```

---

## Build, Test, and Run (Windows PowerShell + MinGW)

```powershell
# Ensure MinGW GCC & CMake are on PATH (Scoop install):
$env:PATH = "C:\Users\Manideep\scoop\apps\mingw\current\bin;C:\Users\Manideep\scoop\shims;" + $env:PATH

# Configure, build, test, and run
cmake -S . -B build -G "MinGW Makefiles"
cmake --build build --parallel
ctest --test-dir build --output-on-failure --verbose
.\build\pdg_server.exe
```

Open **http://localhost:8080** (main workspace) and **http://localhost:8080/admin/approvals** (admin console — paste the `Admin Access Token` printed in the server terminal).

---

## Latest Verified CTest Output
- `test_privacy_scenarios`: **Passed** (`1.64 sec`, 17/17 groups)
- `test_owner_auth`: **Passed** (`0.25 sec`, Groups 0–7)
- Total: **2/2 passed** (`1.91 sec`)

---

## Learning Materials & Interactive Video Presentation
- **[Interactive HTML Video Presentation](PersonalDataGuardian_Learning_Materials/PersonalDataGuardian_Project_Video.html)** — 20 chapters, SVG diagrams, syntax-highlighted code, 4-member split, optional browser speech narration.
- Guides `01`–`11` in [PersonalDataGuardian_Learning_Materials/](PersonalDataGuardian_Learning_Materials/01_Project_Architecture_Guide.md), plus [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/TESTING_REPORT.md](docs/TESTING_REPORT.md).
