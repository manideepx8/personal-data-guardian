#include "api/http_server.hpp"
#include "core/owner_security.hpp"
#include "core/owner_vault.hpp"

#include <filesystem>
#include <iostream>
#include <string>
#include <unordered_set>
#include <vector>

using namespace pdg;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL at line " << __LINE__ << ": " << #cond << "\n"; \
        return 1; \
    } \
} while (0)

namespace {

std::string extract_cookie_value(const std::vector<std::string>& set_cookies, const std::string& name) {
    const std::string prefix = name + "=";
    for (const auto& hdr : set_cookies) {
        if (hdr.rfind(prefix, 0) == 0) {
            size_t semi = hdr.find(';');
            return (semi == std::string::npos) ? hdr.substr(prefix.size())
                                               : hdr.substr(prefix.size(), semi - prefix.size());
        }
    }
    return "";
}

} // namespace

int main() {
    std::cout << "Running Owner-Only Auth & Security Tests...\n";

    const std::string hist_file = "data/test_owner_auth_hist_tmp.json";
    const std::string vault_file = "data/test_owner_auth_vault_tmp.json";
    const std::string pepper_file = "data/.test_owner_auth_pepper_tmp";
    std::filesystem::remove(hist_file);
    std::filesystem::remove(vault_file);
    std::filesystem::remove(pepper_file);

    // 0. Crypto Known-Answer Vectors & Normalizers
    {
        ASSERT_TRUE(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        ASSERT_TRUE(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        // RFC 4231 Test Case 1 & 2
        std::string rfc_key1(20, '\x0b');
        ASSERT_TRUE(hmac_sha256_hex(rfc_key1, "Hi There") ==
                    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        ASSERT_TRUE(hmac_sha256_hex("Jefe", "what do ya want for nothing?") ==
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

        ASSERT_TRUE(constant_time_equal("secret123", "secret123"));
        ASSERT_TRUE(!constant_time_equal("secret123", "secret124"));
        ASSERT_TRUE(!constant_time_equal("secret123", "secret12"));
        ASSERT_TRUE(!constant_time_equal("", "a"));

        std::unordered_set<std::string> otps;
        for (int i = 0; i < 12; ++i) {
            std::string otp = generate_otp_6digit();
            ASSERT_TRUE(otp.size() == 6);
            for (char c : otp) ASSERT_TRUE(c >= '0' && c <= '9');
            otps.insert(otp);
        }
        ASSERT_TRUE(otps.size() >= 10);

        ASSERT_TRUE(normalize_email("  Alice.Verma@Example.COM ") == "alice.verma@example.com");
        ASSERT_TRUE(normalize_email("not-an-email").empty());
        ASSERT_TRUE(normalize_phone_e164("98765 43210") == "+919876543210");
        ASSERT_TRUE(normalize_phone_e164("+91-9876-543210") == "+919876543210");
        ASSERT_TRUE(normalize_phone_e164("abc").empty());
        std::cout << "  [PASS] 0. Crypto known-answer vectors & normalizers\n";
    }

    HistoryStore history(hist_file);
    OwnerAuthService auth(vault_file, pepper_file, false);
    const std::string admin_token = auth.consume_startup_admin_token();
    ASSERT_TRUE(!admin_token.empty());

    HttpServer server(18090, "frontend", history, auth);
    server.configure_rate_limit(60, 500);

    // 1. Test 1 (Happy Path): User A -> Dual OTP -> Name + Handle -> Scoped Footprint
    {
        DevOtpPair otps;
        auto init_res = auth.initiate_verification(
            "+919876543210", "alice.verma@example.com", "", "", &otps
        );
        ASSERT_TRUE(init_res.status_code == 200);
        const std::string otp_sess_id = init_res.body.get("otp_session_id").as_string();
        ASSERT_TRUE(!otp_sess_id.empty());
        ASSERT_TRUE(otps.phone_otp.size() == 6 && otps.email_otp.size() == 6);
        // Ensure OTPs are never in API JSON
        std::string init_dump = init_res.body.dump();
        ASSERT_TRUE(init_dump.find(otps.phone_otp) == std::string::npos);
        ASSERT_TRUE(init_dump.find(otps.email_otp) == std::string::npos);

        // Also verify HTTP initiate endpoint never leaks OTPs
        int code = 0;
        HttpResponseMeta meta;
        std::string http_init = server.handle_api_request_ex(
            "POST", "/api/auth/initiate",
            R"({"phone_number":"+919876543210","email":"alice.verma@example.com"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(http_init.find("phone_otp") == std::string::npos);
        ASSERT_TRUE(http_init.find("email_otp") == std::string::npos);

        // Verify OTPs via HTTP endpoint and check HttpOnly; SameSite=Strict cookie
        JsonValue verify_req = JsonValue::object();
        verify_req["otp_session_id"] = otp_sess_id;
        verify_req["phone_otp"] = otps.phone_otp;
        verify_req["email_otp"] = otps.email_otp;
        meta = HttpResponseMeta{};
        std::string verify_resp = server.handle_api_request_ex(
            "POST", "/api/auth/verify-otp", verify_req.dump(), HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 200);
        JsonValue vj = JsonValue::parse(verify_resp);
        ASSERT_TRUE(vj.get("status").as_string() == "NAME_REQUIRED");
        ASSERT_TRUE(vj.get("name_confirmation_required").as_bool());
        ASSERT_TRUE(!vj.contains("session_token")); // Kept strictly in HttpOnly cookie
        ASSERT_TRUE(meta.set_cookies.size() == 1);
        ASSERT_TRUE(meta.set_cookies[0].find("HttpOnly") != std::string::npos);
        ASSERT_TRUE(meta.set_cookies[0].find("SameSite=Strict") != std::string::npos);
        ASSERT_TRUE(meta.set_cookies[0].find("Max-Age=1800") != std::string::npos);

        const std::string session_cookie = extract_cookie_value(meta.set_cookies, "pdg_session");
        ASSERT_TRUE(!session_cookie.empty());

        HttpRequestContext user_ctx;
        user_ctx.cookies["pdg_session"] = session_cookie;

        // Check GET /api/auth/session -> NAME_REQUIRED
        meta = HttpResponseMeta{};
        std::string sess_resp = server.handle_api_request_ex(
            "GET", "/api/auth/session", "", user_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(sess_resp).get("status").as_string() == "NAME_REQUIRED");

        // Footprint before name verification must be 403
        server.handle_api_request_ex("GET", "/api/footprint/me", "", user_ctx, code, meta);
        ASSERT_TRUE(code == 403);

        // Verify name + handle
        std::string name_resp = server.handle_api_request_ex(
            "POST", "/api/identity/verify-name",
            R"({"claimed_name":"Alice Verma","social_handle":"@user_a_insta"})",
            user_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        JsonValue nj = JsonValue::parse(name_resp);
        ASSERT_TRUE(nj.get("status").as_string() == "VERIFIED");
        ASSERT_TRUE(nj.get("matched").as_bool());
        ASSERT_TRUE(nj.get("verified_name").as_string() == "Alice Verma");

        // Fetch scoped footprint
        std::string fp_resp = server.handle_api_request_ex(
            "GET", "/api/footprint/me", "", user_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        JsonValue fp = JsonValue::parse(fp_resp);
        ASSERT_TRUE(fp.get("count").as_int() == 3);
        ASSERT_TRUE(fp.get("owner").get("full_name").as_string() == "Alice Verma");
        ASSERT_TRUE(!fp.get("owner").get("phone_masked").as_string().empty());
        ASSERT_TRUE(!fp.get("owner").get("email_masked").as_string().empty());
        ASSERT_TRUE(fp.get("owner").get("handles").as_array().size() == 3);
        ASSERT_TRUE(fp_resp.find("@user_a_insta") != std::string::npos);
        ASSERT_TRUE(fp_resp.find("@victim_insta") == std::string::npos);
        ASSERT_TRUE(fp_resp.find("@priya_nair_art") == std::string::npos);
        ASSERT_TRUE(fp_resp.find("\"identity_id\"") == std::string::npos);
        for (const auto& rec : fp.get("records").as_array()) {
            ASSERT_TRUE(!rec.contains("id"));
            ASSERT_TRUE(!rec.contains("identity_id"));
        }

        // Logout revokes session & clears cookie
        meta = HttpResponseMeta{};
        std::string out_resp = server.handle_api_request_ex(
            "POST", "/api/auth/logout", "", user_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(meta.set_cookies.size() == 1);
        ASSERT_TRUE(meta.set_cookies[0].find("Max-Age=0") != std::string::npos);

        std::string after_out = server.handle_api_request_ex(
            "GET", "/api/auth/session", "", user_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(after_out).get("status").as_string() == "UNAUTHENTICATED");
        std::cout << "  [PASS] 1. Happy path (User A dual OTP + name/handle + scoped footprint + logout)\n";
    }

    // 2. Test 2 (Immediate 401 Lockout) & 3. Test 3 (Team Approval Unlock)
    std::string lock_id;
    {
        DevOtpPair otps;
        auto init_res = auth.initiate_verification(
            "+919876543211", "rohan.mehta@example.com", "", "", &otps
        );
        ASSERT_TRUE(init_res.status_code == 200);
        const std::string otp_sess_id = init_res.body.get("otp_session_id").as_string();

        // Wrong email OTP (even with right phone OTP) -> immediate 401 LOCKED_401
        JsonValue bad_req = JsonValue::object();
        bad_req["otp_session_id"] = otp_sess_id;
        bad_req["phone_otp"] = otps.phone_otp;
        bad_req["email_otp"] = "000000";
        if (otps.email_otp == "000000") bad_req["email_otp"] = "999999";

        int code = 0;
        HttpResponseMeta meta;
        std::string lock_resp = server.handle_api_request_ex(
            "POST", "/api/auth/verify-otp", bad_req.dump(), HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);
        JsonValue lj = JsonValue::parse(lock_resp);
        ASSERT_TRUE(lj.get("status").as_string() == "LOCKED_401");
        lock_id = lj.get("lockId").as_string();
        ASSERT_TRUE(!lock_id.empty());
        ASSERT_TRUE(!meta.set_cookies.empty() && meta.set_cookies[0].find("Max-Age=0") != std::string::npos);

        // Single-use / locked replay also 401
        server.handle_api_request_ex(
            "POST", "/api/auth/verify-otp", bad_req.dump(), HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        // Retrying initiate with same phone+email, phone-only+alt email, OR alt phone+same email -> all 401!
        server.handle_api_request_ex(
            "POST", "/api/auth/initiate",
            R"({"phone_number":"+919876543211","email":"rohan.mehta@example.com"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        server.handle_api_request_ex(
            "POST", "/api/auth/initiate",
            R"({"phone_number":"+919876543211","email":"attacker.alt@example.com"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        server.handle_api_request_ex(
            "POST", "/api/auth/initiate",
            R"({"phone_number":"+919999999999","email":"rohan.mehta@example.com"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);
        std::cout << "  [PASS] 2. Immediate 401 lockout (phone/email cross-binding)\n";

        // Test 3: Appeal -> Admin auth check -> Admin APPROVE -> Fresh OTP succeeds
        JsonValue appeal_req = JsonValue::object();
        appeal_req["lockId"] = lock_id;
        appeal_req["reason"] = "Entered wrong code by mistake, please unlock.";
        std::string appeal_resp = server.handle_api_request_ex(
            "POST", "/api/lockout/appeal", appeal_req.dump(), HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(appeal_resp).get("status").as_string() == "PENDING_APPROVAL");

        // Still 401 on initiate while PENDING_APPROVAL
        server.handle_api_request_ex(
            "POST", "/api/auth/initiate",
            R"({"phone_number":"+919876543211","email":"rohan.mehta@example.com"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        // Unauthenticated admin calls -> 401
        server.handle_api_request_ex("GET", "/api/admin/approvals", "", HttpRequestContext{}, code, meta);
        ASSERT_TRUE(code == 401);
        server.handle_api_request_ex(
            "POST", "/api/admin/approvals/" + lock_id + "/decision",
            R"({"decision":"APPROVE","reviewed_by":"security_lead","note":"Verified"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        // Authenticated admin lists approvals & approves
        HttpRequestContext admin_ctx;
        admin_ctx.x_admin_token = admin_token;
        std::string list_resp = server.handle_api_request_ex(
            "GET", "/api/admin/approvals", "", admin_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(list_resp.find(lock_id) != std::string::npos);
        ASSERT_TRUE(list_resp.find("PENDING_APPROVAL") != std::string::npos);

        std::string dec_resp = server.handle_api_request_ex(
            "POST", "/api/admin/approvals/" + lock_id + "/decision",
            R"({"decision":"APPROVE","reviewed_by":"security_lead","note":"Identity confirmed"})",
            admin_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(dec_resp).get("status").as_string() == "APPROVED");

        // Now Rohan can initiate fresh dual-OTP verification
        DevOtpPair rohan_otps;
        auto reinit = auth.initiate_verification(
            "+919876543211", "rohan.mehta@example.com", "", "", &rohan_otps
        );
        ASSERT_TRUE(reinit.status_code == 200);
        std::cout << "  [PASS] 3. Team approval unlock workflow\n";
    }

    // 4. Test 4 (Instagram ID Spoofing Attack) & Test 5 (Direct API Tampering)
    {
        DevOtpPair otps;
        auto init_res = auth.initiate_verification(
            "+919876543210", "alice.verma@example.com", "", "", &otps
        );
        ASSERT_TRUE(init_res.status_code == 200);
        auto ver_res = auth.verify_otp(
            init_res.body.get("otp_session_id").as_string(), otps.phone_otp, otps.email_otp
        );
        ASSERT_TRUE(ver_res.status_code == 200);

        HttpRequestContext alice_ctx;
        alice_ctx.cookies["pdg_session"] = ver_res.body.get("session_token").as_string();

        // Attacker (Alice) submits User B's Instagram ID @victim_insta
        int code = 0;
        HttpResponseMeta meta;
        std::string spoof_resp = server.handle_api_request_ex(
            "POST", "/api/identity/verify-name",
            R"({"claimed_name":"Alice Verma","social_handle":"@victim_insta"})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 403);
        JsonValue sj = JsonValue::parse(spoof_resp);
        ASSERT_TRUE(sj.get("status").as_string() == "NAME_MISMATCH");
        ASSERT_TRUE(sj.get("retries_remaining").as_int() == 2);
        // Zero oracle leak: must NOT mention Rohan Mehta or victim_insta
        ASSERT_TRUE(spoof_resp.find("Rohan") == std::string::npos);
        ASSERT_TRUE(spoof_resp.find("Mehta") == std::string::npos);
        ASSERT_TRUE(spoof_resp.find("victim_insta") == std::string::npos);

        // Entering Alice's own name & handle succeeds
        std::string ok_resp = server.handle_api_request_ex(
            "POST", "/api/identity/verify-name",
            R"({"claimed_name":"Alice Verma","social_handle":"@user_a_insta"})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);

        // Test 5: Direct API Tampering (?handle=victim_insta, ?owner_id=2, ?identity_id=2, ?user_id=2)
        {
            HttpRequestContext tamper_ctx = alice_ctx;
            tamper_ctx.query_params["handle"] = "victim_insta";
            std::string r1 = server.handle_api_request_ex(
                "GET", "/api/footprint/me", "", tamper_ctx, code, meta
            );
            ASSERT_TRUE(code == 200);
            JsonValue j1 = JsonValue::parse(r1);
            ASSERT_TRUE(j1.get("records").as_array().empty());
            ASSERT_TRUE(r1.find("Rohan") == std::string::npos);
        }
        for (const char* param : {"owner_id", "identity_id", "user_id"}) {
            HttpRequestContext tamper_ctx = alice_ctx;
            tamper_ctx.query_params[param] = "2";
            std::string r2 = server.handle_api_request_ex(
                "GET", "/api/footprint/me", "", tamper_ctx, code, meta
            );
            ASSERT_TRUE(code == 403);
            ASSERT_TRUE(JsonValue::parse(r2).get("records").as_array().empty());
        }
        std::cout << "  [PASS] 4 & 5. Instagram ID spoofing defense & direct API tampering defense\n";
    }

    // 6. 3-Retry Cap -> REVERIFY_REQUIRED + Expired OTP TTL + REJECT Decision
    {
        DevOtpPair otps;
        auto init_res = auth.initiate_verification(
            "+919876543212", "priya.nair@example.com", "", "", &otps
        );
        ASSERT_TRUE(init_res.status_code == 200);
        auto ver_res = auth.verify_otp(
            init_res.body.get("otp_session_id").as_string(), otps.phone_otp, otps.email_otp
        );
        ASSERT_TRUE(ver_res.status_code == 200);

        HttpRequestContext priya_ctx;
        priya_ctx.cookies["pdg_session"] = ver_res.body.get("session_token").as_string();

        int code = 0;
        HttpResponseMeta meta;
        for (int i = 0; i < 2; ++i) {
            server.handle_api_request_ex(
                "POST", "/api/identity/verify-name",
                R"({"claimed_name":"Wrong Name"})",
                priya_ctx, code, meta
            );
            ASSERT_TRUE(code == 403);
        }
        std::string rev_resp = server.handle_api_request_ex(
            "POST", "/api/identity/verify-name",
            R"({"claimed_name":"Wrong Name"})",
            priya_ctx, code, meta
        );
        ASSERT_TRUE(code == 401);
        ASSERT_TRUE(JsonValue::parse(rev_resp).get("status").as_string() == "REVERIFY_REQUIRED");
        ASSERT_TRUE(!meta.set_cookies.empty() && meta.set_cookies[0].find("Max-Age=0") != std::string::npos);

        // Expired OTP TTL -> 401 LOCKED_401 -> Admin REJECT
        DevOtpPair exp_otps;
        auto exp_init = auth.initiate_verification(
            "+919876543212", "priya.nair@example.com", "", "", &exp_otps
        );
        ASSERT_TRUE(exp_init.status_code == 200);
        auth.set_time_offset_seconds(301);
        auto exp_ver = auth.verify_otp(
            exp_init.body.get("otp_session_id").as_string(), exp_otps.phone_otp, exp_otps.email_otp
        );
        ASSERT_TRUE(exp_ver.status_code == 401);
        ASSERT_TRUE(exp_ver.body.get("status").as_string() == "LOCKED_401");
        const std::string priya_lock = exp_ver.body.get("lockId").as_string();

        HttpRequestContext admin_ctx;
        admin_ctx.x_admin_token = admin_token;
        std::string rej_resp = server.handle_api_request_ex(
            "POST", "/api/admin/approvals/" + priya_lock + "/decision",
            R"({"decision":"REJECT","reviewed_by":"security_lead","note":"Suspicious activity"})",
            admin_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(rej_resp).get("status").as_string() == "REJECTED");

        // Rejected account MUST remain locked on subsequent initiate attempts
        auto blocked_after_reject = auth.initiate_verification(
            "+919876543212", "priya.nair@example.com"
        );
        ASSERT_TRUE(blocked_after_reject.status_code == 401);
        ASSERT_TRUE(blocked_after_reject.body.get("status").as_string() == "REJECTED");
        std::cout << "  [PASS] 6. 3-retry cap, expired OTP TTL, and admin REJECT decision\n";
    }

    // 7. Privacy Checks Owner-Only Scoping & 2-Strike 403 -> 401 Lockout + Team Approval
    {
        int code = 0;
        HttpResponseMeta meta;

        // 7a. Unauthenticated requests to all 5 Privacy Checks must return 401
        server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"user_a_insta","consent":true})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);
        server.handle_api_request_ex(
            "POST", "/api/profiles/impersonation",
            R"({"username":"user_a_insta","display_name":"Alice Verma","consent":true})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);
        server.handle_api_request_ex(
            "POST", "/api/messages/analyze",
            R"({"message":"Hello from your bank"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);
        server.handle_api_request_ex(
            "POST", "/api/social-engineering/analyze",
            R"({"text":"My birthday is May 12"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);
        server.handle_api_request_ex(
            "GET", "/api/credential-safety", "",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        // 7b. Verify Alice Verma (OTP + Name Gate)
        DevOtpPair alice_otps;
        auto a_init = auth.initiate_verification(
            "+919876543210", "alice.verma@example.com", "", "", &alice_otps
        );
        ASSERT_TRUE(a_init.status_code == 200);
        auto a_ver = auth.verify_otp(
            a_init.body.get("otp_session_id").as_string(), alice_otps.phone_otp, alice_otps.email_otp
        );
        ASSERT_TRUE(a_ver.status_code == 200);
        HttpRequestContext alice_ctx;
        alice_ctx.cookies["pdg_session"] = a_ver.body.get("session_token").as_string();

        // Still 403 NAME_REQUIRED before Step 3 completes
        server.handle_api_request_ex("GET", "/api/credential-safety", "", alice_ctx, code, meta);
        ASSERT_TRUE(code == 403);

        auto a_name = auth.verify_name(alice_ctx.cookies["pdg_session"], "Alice Verma", "@user_a_insta");
        ASSERT_TRUE(a_name.status_code == 200);

        // 7c. Valid own data succeeds and returns only owner-scoped data
        std::string own_search = server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"@user_a_insta","consent":true})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        JsonValue osj = JsonValue::parse(own_search);
        ASSERT_TRUE(osj.get("data_source").as_string() == "owner_verified_vault");
        ASSERT_TRUE(osj.get("total_matches").as_int() == 3);
        ASSERT_TRUE(own_search.find("user_a_insta") != std::string::npos);
        ASSERT_TRUE(own_search.find("victim_insta") == std::string::npos);
        ASSERT_TRUE(own_search.find("Rohan") == std::string::npos);

        std::string own_imp = server.handle_api_request_ex(
            "POST", "/api/profiles/impersonation",
            R"({"username":"@user_a_insta","display_name":"Alice Verma","consent":true})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(own_imp).get("owner").get("full_name").as_string() == "Alice Verma");

        // Verified owner full name (with whitespace) and slash handle both work cleanly
        std::string own_name_search = server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"Alice Verma","consent":true})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        JsonValue onsj = JsonValue::parse(own_name_search);
        ASSERT_TRUE(onsj.get("data_source").as_string() == "owner_verified_vault");
        ASSERT_TRUE(onsj.get("username").as_string() == "Alice Verma");
        ASSERT_TRUE(onsj.get("total_matches").as_int() == 3);

        std::string own_slash_search = server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"in/alice-verma","consent":true})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(own_slash_search).get("total_matches").as_int() == 3);

        std::string own_name_imp = server.handle_api_request_ex(
            "POST", "/api/profiles/impersonation",
            R"({"username":"Alice Verma","consent":true})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(own_name_imp).get("owner").get("full_name").as_string() == "Alice Verma");

        std::string cred_resp = server.handle_api_request_ex(
            "GET", "/api/credential-safety", "", alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(cred_resp).get("owner").get("full_name").as_string() == "Alice Verma");

        // 7d. Strike 1: Alice enters Rohan's handle in Username Search -> 403 exact message, zero oracle leak
        std::string strike1 = server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"@victim_insta","consent":true})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 403);
        JsonValue s1j = JsonValue::parse(strike1);
        ASSERT_TRUE(s1j.get("status").as_string() == "OWNER_DATA_MISMATCH");
        ASSERT_TRUE(s1j.get("attempt").as_int() == 1);
        ASSERT_TRUE(s1j.get("retries_remaining").as_int() == 1);
        ASSERT_TRUE(s1j.get("message").as_string() == "Please enter your data. Please enter the correct data.");
        ASSERT_TRUE(strike1.find("Rohan") == std::string::npos);
        ASSERT_TRUE(strike1.find("victim_insta") == std::string::npos);

        // 7e. Strike 2: Alice enters foreign email in Phishing Analysis -> 401 LOCKED_401 + cookie cleared
        meta = HttpResponseMeta{};
        std::string strike2 = server.handle_api_request_ex(
            "POST", "/api/messages/analyze",
            R"({"message":"Please confirm account rohan.mehta@example.com immediately"})",
            alice_ctx, code, meta
        );
        ASSERT_TRUE(code == 401);
        JsonValue s2j = JsonValue::parse(strike2);
        ASSERT_TRUE(s2j.get("status").as_string() == "LOCKED_401");
        const std::string alice_lock = s2j.get("lockId").as_string();
        ASSERT_TRUE(!alice_lock.empty());
        ASSERT_TRUE(!meta.set_cookies.empty() && meta.set_cookies[0].find("Max-Age=0") != std::string::npos);

        // Session revoked & subsequent calls blocked with 401
        server.handle_api_request_ex("GET", "/api/footprint/me", "", alice_ctx, code, meta);
        ASSERT_TRUE(code == 401);
        server.handle_api_request_ex(
            "POST", "/api/auth/initiate",
            R"({"phone_number":"+919876543210","email":"alice.verma@example.com"})",
            HttpRequestContext{}, code, meta
        );
        ASSERT_TRUE(code == 401);

        // Admin approves Alice's lock -> she can re-verify & test Social Engineering foreign phone/name
        HttpRequestContext admin_ctx;
        admin_ctx.x_admin_token = admin_token;
        std::string approve_alice = server.handle_api_request_ex(
            "POST", "/api/admin/approvals/" + alice_lock + "/decision",
            R"({"decision":"APPROVE","reviewed_by":"security_lead","note":"Cleared after review"})",
            admin_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);
        ASSERT_TRUE(JsonValue::parse(approve_alice).get("status").as_string() == "APPROVED");

        DevOtpPair alice_otps2;
        auto a_init2 = auth.initiate_verification(
            "+919876543210", "alice.verma@example.com", "", "", &alice_otps2
        );
        ASSERT_TRUE(a_init2.status_code == 200);
        auto a_ver2 = auth.verify_otp(
            a_init2.body.get("otp_session_id").as_string(), alice_otps2.phone_otp, alice_otps2.email_otp
        );
        ASSERT_TRUE(a_ver2.status_code == 200);
        HttpRequestContext alice_ctx2;
        alice_ctx2.cookies["pdg_session"] = a_ver2.body.get("session_token").as_string();
        ASSERT_TRUE(auth.verify_name(alice_ctx2.cookies["pdg_session"], "Alice Verma", "").status_code == 200);

        // Strike 1 via foreign phone in Social Engineering -> 403
        std::string se_s1 = server.handle_api_request_ex(
            "POST", "/api/social-engineering/analyze",
            R"({"text":"Contact +919876543211 for details"})",
            alice_ctx2, code, meta
        );
        ASSERT_TRUE(code == 403);
        ASSERT_TRUE(JsonValue::parse(se_s1).get("message").as_string() == "Please enter your data. Please enter the correct data.");

        // Strike 2 via foreign full name in Social Engineering -> 401 LOCKED_401
        meta = HttpResponseMeta{};
        std::string se_s2 = server.handle_api_request_ex(
            "POST", "/api/social-engineering/analyze",
            R"({"text":"Bio copied from Rohan Mehta working in tech"})",
            alice_ctx2, code, meta
        );
        ASSERT_TRUE(code == 401);
        ASSERT_TRUE(JsonValue::parse(se_s2).get("status").as_string() == "LOCKED_401");
        ASSERT_TRUE(!meta.set_cookies.empty() && meta.set_cookies[0].find("Max-Age=0") != std::string::npos);

        // Unlock Alice again and verify foreign full name (with space) in Profile Search triggers 403 -> 401 (NOT 400 whitespace!)
        const std::string alice_lock2 = JsonValue::parse(se_s2).get("lockId").as_string();
        server.handle_api_request_ex(
            "POST", "/api/admin/approvals/" + alice_lock2 + "/decision",
            R"({"decision":"APPROVE","reviewed_by":"security_lead","note":"Re-approved"})",
            admin_ctx, code, meta
        );
        ASSERT_TRUE(code == 200);

        DevOtpPair alice_otps3;
        auto a_init3 = auth.initiate_verification(
            "+919876543210", "alice.verma@example.com", "", "", &alice_otps3
        );
        ASSERT_TRUE(a_init3.status_code == 200);
        auto a_ver3 = auth.verify_otp(
            a_init3.body.get("otp_session_id").as_string(), alice_otps3.phone_otp, alice_otps3.email_otp
        );
        ASSERT_TRUE(a_ver3.status_code == 200);
        HttpRequestContext alice_ctx3;
        alice_ctx3.cookies["pdg_session"] = a_ver3.body.get("session_token").as_string();
        ASSERT_TRUE(auth.verify_name(alice_ctx3.cookies["pdg_session"], "Alice Verma", "").status_code == 200);

        std::string fn_s1 = server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"Rohan Mehta","consent":true})",
            alice_ctx3, code, meta
        );
        ASSERT_TRUE(code == 403);
        ASSERT_TRUE(JsonValue::parse(fn_s1).get("message").as_string() == "Please enter your data. Please enter the correct data.");

        meta = HttpResponseMeta{};
        std::string fn_s2 = server.handle_api_request_ex(
            "POST", "/api/profiles/search",
            R"({"username":"Rohan Mehta","consent":true})",
            alice_ctx3, code, meta
        );
        ASSERT_TRUE(code == 401);
        ASSERT_TRUE(JsonValue::parse(fn_s2).get("status").as_string() == "LOCKED_401");
        ASSERT_TRUE(!meta.set_cookies.empty() && meta.set_cookies[0].find("Max-Age=0") != std::string::npos);

        std::cout << "  [PASS] 7. Privacy Checks owner-only scoping & 2-strike 403 -> 401 lockout + team approval\n";
    }

    std::filesystem::remove(hist_file);
    std::filesystem::remove(vault_file);
    std::filesystem::remove(pepper_file);
    std::cout << "All Owner-Only Auth & Security tests passed!\n";
    return 0;
}
