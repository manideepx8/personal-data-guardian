# Technical Architecture — Personal Data Guardian (`v2.0.0`)

## Layers

1. **Web Interface (`frontend/`)**: Pure HTML5, CSS3, and Vanilla JS (zero external CDNs, zero frameworks).
   - `index.html`, `css/styles.css`, `js/api.js`, `js/app.js` — 12 sections (`Owner-Only Search`, `Dashboard`, `Exposure Report`, 5 session-gated `Privacy Checks`, `Scan History`, `Analytics`, `Settings`, `How It Works`) plus full-page `#lockout-screen`. Zero `<input type="password">`.
   - `admin.html`, `js/admin.js` — `/admin/approvals` panel keeping `X-Admin-Token` strictly in browser tab memory (never `localStorage` / `sessionStorage`).
2. **Server Entry & HTTP Layer (`backend/main.cpp`, `backend/api/http_server.{hpp,cpp}`)**:
   - Listens on `127.0.0.1:8080` (`--port`, `--frontend`, `--data`, `--vault`), validates static paths via `std::filesystem::weakly_canonical`, restricts CORS to localhost, sets defensive security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`), enforces `SlidingWindowRateLimiter` (`60` POSTs / `60` s → HTTP `429`), and exposes 23 REST routes.
   - 4-arg constructor (`main.cpp`, `test_owner_auth.cpp`) enables `require_owner_session_ = true`; 3-arg constructor (`test_privacy_scenarios.cpp`) keeps `false` for stateless unit testing.
3. **Owner-Only Zero-Trust Core (`backend/core/`)**:
   - `owner_security.hpp`: OS CSPRNG (`BCryptGenRandom` on Windows / `/dev/urandom` on POSIX), FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, `constant_time_equal`, rejection-sampled 6-digit OTPs, UUIDv4, lock refs, and normalizers.
   - `owner_vault.hpp` (`OwnerAuthService`): 3 seeded fictional demo accounts, HMAC-SHA256 OTP hashes (`300s` TTL, single-use), immediate `401 LOCKED_401` cross-binding phone+email, appeal submission, admin `APPROVE` / `REJECT` (rejected stays `401`-blocked), `owner.handles`, owner-only scoping (accepting handles with `@` or `/` plus verified full names), and 2-strike policy (`403 OWNER_DATA_MISMATCH` → `401 LOCKED_401`).
4. **Scenario & Core Processing Modules (`backend/core/`)**:
   - `guardian_types.hpp`: Shared enums, structs, `ProtectionConfig`, bounded `JsonValue` parser (`MAX_PARSE_DEPTH = 64`).
   - `scan_engine.hpp`: `InputSanitizer` (`10 MB`), `RuleCatalog`, linear `@`-anchored `scan_emails_linear`.
   - `assessment_engine.hpp`: `FindingRanker`, `RiskEvaluator` (`0–100` heuristic score).
   - `protection_engine.hpp`: Overlap-merged `ProtectionService::mask_text`, `ReviewManager`, metadata-only `HistoryStore`.
   - `profile_discovery.hpp`: `ProfileDiscoveryService` (Scenario 1 / Algorithm #1 hash index + dedup).
   - `impersonation_checker.hpp`: `ImpersonationChecker` (Scenario 3 / Algorithm #3 two-pointer sorted comparison + homoglyph folding).
   - `phishing_analyzer.hpp`: `PhishingAnalyzer` (Scenario 2 / Algorithm #4 `std::stack` delimiter validation) & `SocialEngineeringAnalyzer` (Scenario 4).
   - `risk_guard.hpp`: `SlidingWindowRateLimiter` (Algorithm #2), `PriorityRiskQueue` (Algorithm #5 combined 3-tier report), `CredentialSafetyGuide` (Scenario 5, read-only `GET`).

## Build Targets (`CMakeLists.txt`)

- `guardian_backend` — static library (`backend/api/http_server.cpp`), links `ws2_32` and `bcrypt` on Windows.
- `pdg_server` — loopback server executable (`backend/main.cpp`).
- `test_privacy_scenarios` — 17-group scenario/storage test suite (`tests/test_privacy_scenarios.cpp`).
- `test_owner_auth` — 8-group (0–7) crypto, OTP, lockout, admin approval & 2-strike suite (`tests/test_owner_auth.cpp`).

See [01_Project_Architecture_Guide.md](../PersonalDataGuardian_Learning_Materials/01_Project_Architecture_Guide.md) for Mermaid diagrams and complete API/code mappings.
