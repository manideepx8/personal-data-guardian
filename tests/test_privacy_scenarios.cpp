#include "api/http_server.hpp"
#include "core/guardian_types.hpp"
#include "core/impersonation_checker.hpp"
#include "core/phishing_analyzer.hpp"
#include "core/profile_discovery.hpp"
#include "core/risk_guard.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

using namespace pdg;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL at line " << __LINE__ << ": " << #cond << "\n"; \
        return 1; \
    } \
} while (0)

int main() {
    std::cout << "Running Personal Data Guardian Privacy Scenarios Tests (15 scenarios)...\n";

    const std::string test_file = "data/test_privacy_scenarios_tmp.json";
    std::filesystem::remove(test_file);
    HistoryStore store(test_file);
    HttpServer server(18082, "frontend", store);
    // Use generous quota while testing scenarios 1-12, 14, and 15; scenario 13 configures a tight window.
    server.configure_rate_limit(60, 200);

    int code = 0;

    // 1. Valid username
    {
        auto direct = ProfileDiscoveryService::search_username("Alex_Dev", true);
        ASSERT_TRUE(direct.ok);
        ASSERT_TRUE(direct.username == "alex_dev");
        ASSERT_TRUE(direct.data_source == "demo_fictional_catalog");
        ASSERT_TRUE(direct.is_demo_data);
        ASSERT_TRUE(direct.classification == "publicly_exposed_information");
        ASSERT_TRUE(direct.total_matches == 5);
        ASSERT_TRUE(direct.duplicate_count == 2);
        ASSERT_TRUE(direct.correlation_risk == "High");
        ASSERT_TRUE(direct.risk_score >= 60);
        ASSERT_TRUE(direct.disclaimer.find("not proof") != std::string::npos);

        std::string resp = server.handle_api_request(
            "POST", "/api/profiles/search",
            R"({"username":"alex_dev","consent":true})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue j = JsonValue::parse(resp);
        ASSERT_TRUE(j.get("username").as_string() == "alex_dev");
        ASSERT_TRUE(j.get("data_source").as_string() == "demo_fictional_catalog");
        ASSERT_TRUE(j.get("is_demo_data").as_bool());
        ASSERT_TRUE(j.get("classification").as_string() == "publicly_exposed_information");
        ASSERT_TRUE(j.get("total_matches").as_int() == 5);
        ASSERT_TRUE(j.get("duplicate_count").as_int() == 2);
        ASSERT_TRUE(!j.get("risk_explanation").as_string().empty());
        ASSERT_TRUE(!j.get("recommendations").as_array().empty());
        std::cout << "  [PASS] 1. Valid username\n";
    }

    // 2. Empty username
    {
        auto direct = ProfileDiscoveryService::search_username("", true);
        ASSERT_TRUE(!direct.ok);
        ASSERT_TRUE(!direct.error.empty());

        std::string resp = server.handle_api_request(
            "POST", "/api/profiles/search",
            R"({"username":"","consent":true})",
            code
        );
        ASSERT_TRUE(code == 400);
        ASSERT_TRUE(resp.find("\"error\"") != std::string::npos);
        std::cout << "  [PASS] 2. Empty username\n";
    }

    // 3. Invalid username
    {
        std::vector<std::string> bad_names = {
            "a",
            std::string(41, 'x'),
            "alex dev",
            "alex@dev",
            "../admin",
            "alex$123",
            "alex/dev"
        };
        for (const auto& name : bad_names) {
            auto v = ProfileDiscoveryService::validate_username(name);
            ASSERT_TRUE(!v.valid);
            ASSERT_TRUE(!v.error.empty());

            JsonValue req = JsonValue::object();
            req["username"] = name;
            req["consent"] = true;
            server.handle_api_request("POST", "/api/profiles/search", req.dump(), code);
            ASSERT_TRUE(code == 400);
        }
        std::cout << "  [PASS] 3. Invalid username\n";
    }

    // 4. Duplicate profile detection
    {
        auto alex = ProfileDiscoveryService::search_username("alex_dev", true);
        ASSERT_TRUE(alex.ok && alex.duplicate_count == 2 && alex.total_matches == 5);
        std::unordered_set<std::string> seen;
        for (const auto& p : alex.profiles) {
            std::string key = detail_profile::make_dedup_key(p.platform, p.handle);
            ASSERT_TRUE(seen.insert(key).second);
        }

        auto priya = ProfileDiscoveryService::search_username("priya_sec", true);
        ASSERT_TRUE(priya.ok && priya.duplicate_count == 1 && priya.total_matches == 4);

        auto rahul = ProfileDiscoveryService::search_username("rahul_codes", true);
        ASSERT_TRUE(rahul.ok && rahul.duplicate_count == 1 && rahul.total_matches == 4);

        auto sam = ProfileDiscoveryService::search_username("sam_design", true);
        ASSERT_TRUE(sam.ok && sam.duplicate_count == 1 && sam.total_matches == 3);
        std::cout << "  [PASS] 4. Duplicate profile detection\n";
    }

    // 5. Similar username detection (two-pointer comparison)
    {
        auto shared = ImpersonationChecker::intersect_sorted(
            {"alex", "austin", "dev", "northbridge"},
            {"alex", "dallas", "dev", "orbitsoft"}
        );
        ASSERT_TRUE(shared.size() == 2 && shared[0] == "alex" && shared[1] == "dev");
        ASSERT_TRUE(ImpersonationChecker::count_shared_sorted_chars({'a', 'e', 'l', 'x'}, {'a', 'e', 'e', 'l'}) == 3);

        std::string resp = server.handle_api_request(
            "POST", "/api/profiles/impersonation",
            R"({"username":"alex_dev","display_name":"Alex Rivera","location":"Austin","workplace":"Northbridge Labs","consent":true})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue j = JsonValue::parse(resp);
        ASSERT_TRUE(j.get("reference_handle").as_string() == "alex_dev");
        ASSERT_TRUE(j.get("classification").as_string() == "potential_privacy_risk");
        ASSERT_TRUE(j.get("disclaimer").as_string().find("never automatically") != std::string::npos);

        bool saw_d3v = false, saw_dot = false, saw_official = false, saw_99 = false;
        for (const auto& c : j.get("candidates").as_array()) {
            std::string h = c.get("handle").as_string();
            ASSERT_TRUE(c.get("verification_status").as_string() == "unverified");
            ASSERT_TRUE(c.get("is_demo").as_bool());
            ASSERT_TRUE(c.get("similarity_score").as_int() >= ImpersonationChecker::MIN_CANDIDATE_SCORE);
            if (h == "alex_d3v") saw_d3v = true;
            if (h == "alex.dev_") saw_dot = true;
            if (h == "alex_dev_official") saw_official = true;
            if (h == "alex_dev99") saw_99 = true;
        }
        ASSERT_TRUE(saw_d3v && saw_dot && saw_official && saw_99);
        ASSERT_TRUE(j.get("reporting_resources").as_array().size() == 6);

        auto priya_imp = ImpersonationChecker::check_impersonation("priya_sec", "Priya Nair", "Bengaluru", "Kavach Digital", true);
        ASSERT_TRUE(priya_imp.ok);
        bool saw_priya_lookalike = false;
        for (const auto& c : priya_imp.candidates) {
            if (c.handle == "priya_s3c") saw_priya_lookalike = true;
        }
        ASSERT_TRUE(saw_priya_lookalike);

        auto rahul_imp = ImpersonationChecker::check_impersonation("rahul_codes", "Rahul Verma", "Hyderabad", "OrbitSoft Academy", true);
        ASSERT_TRUE(rahul_imp.ok);
        bool saw_rahul_lookalike = false;
        for (const auto& c : rahul_imp.candidates) {
            if (c.handle == "rahul_codez") saw_rahul_lookalike = true;
        }
        ASSERT_TRUE(saw_rahul_lookalike);
        std::cout << "  [PASS] 5. Similar username detection\n";
    }

    // 6. Empty / missing API / consent responses
    {
        // Unknown handle returns empty matches gracefully (200)
        std::string empty_profile = server.handle_api_request(
            "POST", "/api/profiles/search",
            R"({"username":"zzz_nobody_999","consent":true})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue ej = JsonValue::parse(empty_profile);
        ASSERT_TRUE(ej.get("total_matches").as_int() == 0);
        ASSERT_TRUE(ej.get("duplicate_count").as_int() == 0);
        ASSERT_TRUE(ej.get("correlation_risk").as_string() == "None");
        ASSERT_TRUE(ej.get("risk_score").as_int() == 0);
        ASSERT_TRUE(ej.get("profiles").as_array().empty());

        // Missing/false/non-boolean consent rejected with 400
        server.handle_api_request("POST", "/api/profiles/search", R"({"username":"alex_dev"})", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/profiles/search", R"({"username":"alex_dev","consent":false})", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/profiles/search", R"({"username":"alex_dev","consent":"true"})", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/profiles/impersonation", R"({"username":"alex_dev","consent":false})", code);
        ASSERT_TRUE(code == 400);

        // Missing/empty fields rejected with 400
        server.handle_api_request("POST", "/api/messages/analyze", "{}", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/messages/analyze", R"({"message":""})", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/social-engineering/analyze", "{}", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/social-engineering/analyze", R"({"text":""})", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/report", "{}", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/report", R"({"username":"alex_dev","consent":false})", code);
        ASSERT_TRUE(code == 400);
        std::cout << "  [PASS] 6. Empty/missing API and consent responses\n";
    }

    // 7. Unavailable external integration honesty flag
    {
        std::string cred = server.handle_api_request("GET", "/api/credential-safety", "", code);
        ASSERT_TRUE(code == 200);
        JsonValue cj = JsonValue::parse(cred);
        ASSERT_TRUE(!cj.get("password_collection_enabled").as_bool(true));
        ASSERT_TRUE(!cj.get("live_breach_api_integrated").as_bool(true));
        ASSERT_TRUE(cj.get("notice").as_string().find("NEVER collects") != std::string::npos);
        ASSERT_TRUE(cj.get("notice").as_string().find("not proof") != std::string::npos);
        ASSERT_TRUE(cj.get("authorized_services").as_array().size() == 2);

        std::string imp = server.handle_api_request(
            "POST", "/api/profiles/impersonation",
            R"({"username":"alex_dev","consent":true})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue ij = JsonValue::parse(imp);
        ASSERT_TRUE(ij.get("data_source").as_string() == "demo_fictional_catalog");
        ASSERT_TRUE(ij.get("is_demo_data").as_bool());

        // Never accept password submissions on credential-safety
        server.handle_api_request("POST", "/api/credential-safety", R"({"password":"nope"})", code);
        ASSERT_TRUE(code == 405);
        std::cout << "  [PASS] 7. Unavailable external integration honesty flags\n";
    }

    // 8. Malformed JSON
    {
        const std::vector<std::string> endpoints = {
            "/api/profiles/search",
            "/api/profiles/impersonation",
            "/api/messages/analyze",
            "/api/social-engineering/analyze",
            "/api/report"
        };
        std::string deep(100, '[');
        deep += std::string(100, ']');
        const std::vector<std::string> bad_payloads = {
            "{bad json",
            "",
            R"({"username":"alex_dev","consent":true}trailing)",
            deep
        };
        for (const auto& ep : endpoints) {
            for (const auto& payload : bad_payloads) {
                server.handle_api_request("POST", ep, payload, code);
                ASSERT_TRUE(code == 400);
            }
        }
        std::cout << "  [PASS] 8. Malformed JSON\n";
    }

    // 9. Oversized requests
    {
        std::string too_big_text(InputSanitizer::MAX_INPUT_BYTES + 1, 'a');

        JsonValue msg_req = JsonValue::object();
        msg_req["message"] = too_big_text;
        server.handle_api_request("POST", "/api/messages/analyze", msg_req.dump(), code);
        ASSERT_TRUE(code == 400);

        JsonValue se_req = JsonValue::object();
        se_req["text"] = too_big_text;
        server.handle_api_request("POST", "/api/social-engineering/analyze", se_req.dump(), code);
        ASSERT_TRUE(code == 400);

        JsonValue rep_req = JsonValue::object();
        rep_req["message"] = too_big_text;
        server.handle_api_request("POST", "/api/report", rep_req.dump(), code);
        ASSERT_TRUE(code == 400);

        std::string too_big_body(12 * 1024 * 1024 + 1, 'b');
        server.handle_api_request("POST", "/api/messages/analyze", too_big_body, code);
        ASSERT_TRUE(code == 400);
        std::cout << "  [PASS] 9. Oversized requests\n";
    }

    // 10. Risk classification (3-tier distinction + score bands)
    {
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(0) == "Low");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(24) == "Low");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(25) == "Medium");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(49) == "Medium");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(50) == "High");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(74) == "High");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(75) == "Critical");
        ASSERT_TRUE(PriorityRiskQueue::severity_to_level(100) == "Critical");

        std::string rep = server.handle_api_request(
            "POST", "/api/report",
            R"({"username":"alex_dev","message":"URGENT: Share your OTP at http://bit.ly/x123","text":"I work at Northbridge Labs and live in Austin, birthday 12/05/2001, mail alex@example.com","consent":true})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue rj = JsonValue::parse(rep);
        JsonValue dist = rj.get("distinction");
        ASSERT_TRUE(!dist.get("publicly_exposed_information").as_array().empty());
        ASSERT_TRUE(!dist.get("potential_privacy_risks").as_array().empty());
        ASSERT_TRUE(dist.get("verified_security_incidents").is_array());
        ASSERT_TRUE(dist.get("verified_security_incidents").as_array().empty());
        ASSERT_TRUE(rj.get("overall_score").as_int() >= 75);
        ASSERT_TRUE(rj.get("overall_level").as_string() == "Critical");
        std::cout << "  [PASS] 10. Risk classification\n";
    }

    // 11. Suspicious-message analysis & balanced/unbalanced stack delimiter validation
    {
        ASSERT_TRUE(PhishingAnalyzer::validate_delimiters("Check (this [nested {ok} <tag>]) \"quoted (text)\" it's fine").balanced);
        ASSERT_TRUE(PhishingAnalyzer::validate_delimiters(R"(Say "escaped \"quote\" ok")").balanced);
        ASSERT_TRUE(!PhishingAnalyzer::validate_delimiters("Mismatch ([)] here").balanced);
        ASSERT_TRUE(!PhishingAnalyzer::validate_delimiters("Unclosed (bracket").balanced);
        ASSERT_TRUE(!PhishingAnalyzer::validate_delimiters("Extra closing ) bracket").balanced);
        ASSERT_TRUE(!PhishingAnalyzer::validate_delimiters("Unclosed \"quote here").balanced);

        std::string phish_resp = server.handle_api_request(
            "POST", "/api/messages/analyze",
            R"({"message":"URGENT! Verify your account within 24 hours and share your OTP at http://bit.ly/reset-now (contact support@test.example or 9876543210"})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue pj = JsonValue::parse(phish_resp);
        ASSERT_TRUE(pj.get("classification").as_string() == "potential_privacy_risk");
        ASSERT_TRUE(!pj.get("delimiter_validation").get("balanced").as_bool(true));
        ASSERT_TRUE(!pj.get("delimiter_validation").get("issue").as_string().empty());
        ASSERT_TRUE(pj.get("risk_score").as_int() >= 75);
        ASSERT_TRUE(pj.get("risk_level").as_string() == "Critical");
        ASSERT_TRUE(pj.get("exposed_contact_count").as_int() == 2);
        ASSERT_TRUE(!pj.get("warnings").as_array().empty());
        ASSERT_TRUE(!pj.get("indicators").as_array().empty());

        std::string clean_resp = server.handle_api_request(
            "POST", "/api/messages/analyze",
            R"({"message":"Team sync moved to room 204 tomorrow at 10am."})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue cl = JsonValue::parse(clean_resp);
        ASSERT_TRUE(cl.get("delimiter_validation").get("balanced").as_bool());
        ASSERT_TRUE(cl.get("risk_level").as_string() == "Low");
        ASSERT_TRUE(cl.get("urls_found").as_array().empty());

        // Social engineering analyzer check (verifies masked previews, no raw contact leak)
        std::string se_resp = server.handle_api_request(
            "POST", "/api/social-engineering/analyze",
            R"({"text":"I work at OrbitSoft Academy, live in Hyderabad, born on 14/08/2000, studying at State University, traveling next week. Reach me at rahul.private@example.com or 9876543210."})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue sj = JsonValue::parse(se_resp);
        ASSERT_TRUE(sj.get("classification").as_string() == "publicly_exposed_information");
        ASSERT_TRUE(sj.get("exposed_attributes").as_array().size() >= 6);
        ASSERT_TRUE(sj.get("risk_score").as_int() >= 75);
        ASSERT_TRUE(se_resp.find("rahul.private@example.com") == std::string::npos);
        ASSERT_TRUE(se_resp.find("9876543210") == std::string::npos);
        ASSERT_TRUE(!sj.get("misuse_scenarios").as_array().empty());
        std::cout << "  [PASS] 11. Suspicious-message analysis & stack delimiter validation\n";
    }

    // 12. URL validation
    {
        auto safe_url = PhishingAnalyzer::inspect_url("https://github.com/octocat");
        ASSERT_TRUE(!safe_url.suspicious);

        ASSERT_TRUE(PhishingAnalyzer::inspect_url("http://example.com/login").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("http://192.168.1.10/auth").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("https://safe.example@evil.xyz/login").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("https://xn--pypal-4ve.com/signin").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("https://a.b.c.d.example.com/verify").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("https://bit.ly/3abcXYZ").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("https://account-check.zip/reset").suspicious);
        ASSERT_TRUE(PhishingAnalyzer::inspect_url("https://example.com/path(1").suspicious);

        auto extracted = PhishingAnalyzer::extract_urls(
            "Visit https://github.com/octocat, https://github.com/octocat! and www.example.org."
        );
        ASSERT_TRUE(extracted.size() == 2);
        ASSERT_TRUE(extracted[0] == "https://github.com/octocat");
        ASSERT_TRUE(extracted[1] == "www.example.org");

        // '@' inside URL authority must NOT inflate exposed_contact_count as an email
        std::string at_url_resp = server.handle_api_request(
            "POST", "/api/messages/analyze",
            R"({"message":"Open https://safe.example@evil.xyz/reset"})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue aj = JsonValue::parse(at_url_resp);
        ASSERT_TRUE(aj.get("exposed_contact_count").as_int() == 0);
        ASSERT_TRUE(aj.get("urls_found").as_array().size() == 1);
        ASSERT_TRUE(aj.get("urls_found").as_array()[0].get("suspicious").as_bool());
        std::cout << "  [PASS] 12. URL validation\n";
    }

    // 13. Sliding-window rate-limit behaviour (allow N, block N+1 with 429, recover after window)
    {
        SlidingWindowRateLimiter limiter(1, 3);
        auto r1 = limiter.allow_request();
        auto r2 = limiter.allow_request();
        auto r3 = limiter.allow_request();
        auto r4 = limiter.allow_request();
        ASSERT_TRUE(r1.allowed && r1.remaining == 2);
        ASSERT_TRUE(r2.allowed && r2.remaining == 1);
        ASSERT_TRUE(r3.allowed && r3.remaining == 0);
        ASSERT_TRUE(!r4.allowed && r4.rate_limited && r4.remaining == 0);

        std::this_thread::sleep_for(std::chrono::milliseconds(1150));
        auto r5 = limiter.allow_request();
        ASSERT_TRUE(r5.allowed && r5.requests_in_window == 1 && r5.remaining == 2);

        // HTTP server integration: allow N=4 POST requests, block 5th with HTTP 429
        server.configure_rate_limit(60, 4);
        std::string st0 = server.handle_api_request("GET", "/api/rate-limit/status", "", code);
        ASSERT_TRUE(code == 200);
        JsonValue s0 = JsonValue::parse(st0);
        ASSERT_TRUE(s0.get("window_seconds").as_int() == 60);
        ASSERT_TRUE(s0.get("max_requests").as_int() == 4);
        ASSERT_TRUE(s0.get("requests_in_window").as_int() == 0);
        ASSERT_TRUE(s0.get("remaining").as_int() == 4);
        ASSERT_TRUE(!s0.get("rate_limited").as_bool(true));

        for (int i = 0; i < 4; ++i) {
            server.handle_api_request(
                "POST", "/api/messages/analyze",
                R"({"message":"Hello world"})",
                code
            );
            ASSERT_TRUE(code == 200);
        }
        std::string blocked = server.handle_api_request(
            "POST", "/api/messages/analyze",
            R"({"message":"Hello again"})",
            code
        );
        ASSERT_TRUE(code == 429);
        JsonValue bj = JsonValue::parse(blocked);
        ASSERT_TRUE(bj.get("rate_limited").as_bool());
        ASSERT_TRUE(bj.get("remaining").as_int() == 0);
        ASSERT_TRUE(!bj.get("error").as_string().empty());

        std::string st1 = server.handle_api_request("GET", "/api/rate-limit/status", "", code);
        ASSERT_TRUE(code == 200);
        JsonValue s1 = JsonValue::parse(st1);
        ASSERT_TRUE(s1.get("requests_in_window").as_int() == 4);
        ASSERT_TRUE(s1.get("remaining").as_int() == 0);
        ASSERT_TRUE(s1.get("rate_limited").as_bool());

        server.reset_rate_limit();
        server.configure_rate_limit(60, 100);
        server.handle_api_request("POST", "/api/messages/analyze", R"({"message":"Recovered"})", code);
        ASSERT_TRUE(code == 200);
        std::cout << "  [PASS] 13. Sliding-window rate-limit behaviour\n";
    }

    // 14. Priority-queue ordering
    {
        PriorityRiskQueue pq;
        pq.push({"src_low", 10, "", "cat", "low", "rec", 0});
        pq.push({"src_crit_1", 92, "", "cat", "first crit", "rec", 0});
        pq.push({"src_med", 25, "", "cat", "med", "rec", 0});
        pq.push({"src_crit_2", 92, "", "cat", "second crit", "rec", 0});
        pq.push({"src_high", 50, "", "cat", "high", "rec", 0});
        pq.push({"src_edge_crit", 75, "", "cat", "edge crit", "rec", 0});

        auto sorted = pq.drain_sorted();
        ASSERT_TRUE(sorted.size() == 6);
        ASSERT_TRUE(sorted[0].source == "src_crit_1" && sorted[0].severity == 92);
        ASSERT_TRUE(sorted[1].source == "src_crit_2" && sorted[1].severity == 92);
        ASSERT_TRUE(sorted[2].source == "src_edge_crit" && sorted[2].severity == 75);
        ASSERT_TRUE(sorted[3].source == "src_high" && sorted[3].severity == 50);
        ASSERT_TRUE(sorted[4].source == "src_med" && sorted[4].severity == 25);
        ASSERT_TRUE(sorted[5].source == "src_low" && sorted[5].severity == 10);

        std::string rep = server.handle_api_request(
            "POST", "/api/report",
            R"({"username":"alex_dev","message":"Visit http://bit.ly/demo","text":"I live in Austin","consent":true})",
            code
        );
        ASSERT_TRUE(code == 200);
        JsonValue rj = JsonValue::parse(rep);
        const auto& findings = rj.get("prioritized_findings").as_array();
        ASSERT_TRUE(findings.size() >= 3);
        int prev_sev = 101;
        for (size_t i = 0; i < findings.size(); ++i) {
            ASSERT_TRUE(findings[i].get("priority").as_int() == static_cast<int>(i + 1));
            int sev = findings[i].get("severity").as_int();
            ASSERT_TRUE(sev <= prev_sev);
            prev_sev = sev;
        }
        std::cout << "  [PASS] 14. Priority-queue ordering\n";
    }

    // 15. Error handling
    {
        // Non-object JSON bodies
        for (const char* non_obj : {"[]", "42", "null", "\"hello\""}) {
            server.handle_api_request("POST", "/api/profiles/search", non_obj, code);
            ASSERT_TRUE(code == 400);
            server.handle_api_request("POST", "/api/report", non_obj, code);
            ASSERT_TRUE(code == 400);
        }

        // Control-character-only text rejected
        server.handle_api_request("POST", "/api/messages/analyze", R"({"message":"\u0001\u0002\u0003"})", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("POST", "/api/social-engineering/analyze", R"({"text":"\u0001\u0007"})", code);
        ASSERT_TRUE(code == 400);

        // Invalid username inside consented report
        server.handle_api_request("POST", "/api/report", R"({"username":"bad name!","consent":true})", code);
        ASSERT_TRUE(code == 400);

        // Unknown API endpoint
        server.handle_api_request("GET", "/api/nonexistent", "", code);
        ASSERT_TRUE(code == 404);

        // Static traversal blocked
        std::string mime;
        server.read_static_file("../CMakeLists.txt", code, mime);
        ASSERT_TRUE(code == 400);
        server.read_static_file("..\\CMakeLists.txt", code, mime);
        ASSERT_TRUE(code == 400);

        // Removed legacy DLP routes must return 404
        server.handle_api_request("POST", "/api/scan", R"({"text":"test@example.com"})", code);
        ASSERT_TRUE(code == 404);
        server.handle_api_request("POST", "/api/mask", R"({"text":"test@example.com"})", code);
        ASSERT_TRUE(code == 404);
        server.handle_api_request("GET", "/api/pipeline", "", code);
        ASSERT_TRUE(code == 404);
        std::cout << "  [PASS] 15. Error handling & removed route checks\n";
    }

    // 16. Core InputSanitizer, HistoryStore persistence/privacy, Analytics & Config
    {
        // Clear any entries logged by scenarios 1..15 so Group 16 checks exact known counts
        server.handle_api_request("DELETE", "/api/history", "", code);
        ASSERT_TRUE(code == 200 && store.get_all().empty());

        // InputSanitizer checks (carried over from removed test_guardian)
        ASSERT_TRUE(!InputSanitizer::validate_and_sanitize("").valid);
        std::string only_control("\x01\x02\x03\x07", 4);
        ASSERT_TRUE(!InputSanitizer::validate_and_sanitize(only_control).valid);
        std::string mixed = std::string("hello\0world\r\nline2\t!", 20);
        auto mixed_res = InputSanitizer::validate_and_sanitize(mixed);
        ASSERT_TRUE(mixed_res.valid);
        ASSERT_TRUE(mixed_res.sanitized_text == "helloworld\nline2\t!");
        std::string oversized(InputSanitizer::MAX_INPUT_BYTES + 1, 'a');
        ASSERT_TRUE(!InputSanitizer::validate_and_sanitize(oversized).valid);
        std::string safe_src = InputSanitizer::sanitize_source_name("../../secret/log.txt");
        ASSERT_TRUE(safe_src.find('/') == std::string::npos);
        ASSERT_TRUE(safe_src.find('\\') == std::string::npos);
        ASSERT_TRUE(InputSanitizer::compute_digest("abc") == InputSanitizer::compute_digest("abc"));
        ASSERT_TRUE(InputSanitizer::compute_digest("abc") != InputSanitizer::compute_digest("abd"));

        // Corrupted JSON file recovery
        const std::string corrupt_file = "data/test_corrupt_privacy_tmp.json";
        std::filesystem::remove(corrupt_file);
        {
            std::ofstream ofs(corrupt_file);
            ofs << "{not valid json";
        }
        HistoryStore corrupt_store(corrupt_file);
        ASSERT_TRUE(corrupt_store.get_all().empty());
        std::filesystem::remove(corrupt_file);

        // Metadata-only persistence check (never stores raw sensitive values)
        ScanResult sr1;
        sr1.scan_id = "entry_1";
        sr1.timestamp = "2026-12-29T18:00:00Z";
        sr1.source_name = "unit_test";
        sr1.input_length = 42;
        sr1.risk.overall_score = 70;
        sr1.risk.level = RiskLevel::High;
        sr1.risk.category_counts["email"] = 1;
        sr1.risk.category_counts["password"] = 1;
        sr1.masked_text = "User b***@test.org password=********";
        DetectionMatch dm1;
        dm1.category = SensitiveCategory::Email;
        dm1.masked_preview = "b***@test.org";
        dm1.value_hash = InputSanitizer::compute_digest("bob@test.org");
        DetectionMatch dm2;
        dm2.category = SensitiveCategory::Password;
        dm2.masked_preview = "My********";
        dm2.value_hash = InputSanitizer::compute_digest("MyPass123");
        sr1.matches = {dm1, dm2};
        sr1.duration_ms = 1.5;
        store.add_entry(sr1);

        ScanResult sr2;
        sr2.scan_id = "entry_2";
        sr2.timestamp = "2026-12-29T18:01:00Z";
        sr2.source_name = "unit_test_2";
        sr2.input_length = 15;
        sr2.risk.overall_score = 30;
        sr2.risk.level = RiskLevel::Medium;
        sr2.risk.category_counts["phone"] = 1;
        DetectionMatch dm3;
        dm3.category = SensitiveCategory::Phone;
        dm3.masked_preview = "******3210";
        dm3.value_hash = InputSanitizer::compute_digest("9876543210");
        sr2.matches = {dm3};
        sr2.duration_ms = 0.8;
        store.add_entry(sr2);

        // Reload from disk to verify persistence round-trip
        {
            HistoryStore reloaded(test_file);
            ASSERT_TRUE(reloaded.get_all().size() == 2);
            std::ifstream saved(test_file);
            std::string saved_text((std::istreambuf_iterator<char>(saved)), std::istreambuf_iterator<char>());
            ASSERT_TRUE(saved_text.find("bob@test.org") == std::string::npos);
            ASSERT_TRUE(saved_text.find("MyPass123") == std::string::npos);
            ASSERT_TRUE(saved_text.find("9876543210") == std::string::npos);
        }

        // Health, History, Analytics, Settings/Config endpoints
        std::string health = server.handle_api_request("GET", "/api/health", "", code);
        ASSERT_TRUE(code == 200 && health.find("\"status\":\"ok\"") != std::string::npos);

        std::string hist = server.handle_api_request("GET", "/api/history", "", code);
        ASSERT_TRUE(code == 200 && JsonValue::parse(hist).as_array().size() == 2);

        std::string analytics_json = server.handle_api_request("GET", "/api/analytics", "", code);
        ASSERT_TRUE(code == 200);
        JsonValue aj = JsonValue::parse(analytics_json);
        ASSERT_TRUE(aj.get("total_scans").as_int() == 2);
        ASSERT_TRUE(aj.get("total_findings").as_int() == 3);

        // Single delete, invalid id, missing id, clear all
        server.handle_api_request("DELETE", "/api/history/../bad", "", code);
        ASSERT_TRUE(code == 400);
        server.handle_api_request("DELETE", "/api/history/does_not_exist", "", code);
        ASSERT_TRUE(code == 404);
        server.handle_api_request("DELETE", "/api/history/entry_1", "", code);
        ASSERT_TRUE(code == 200 && store.get_all().size() == 1);
        server.handle_api_request("DELETE", "/api/history", "", code);
        ASSERT_TRUE(code == 200 && store.get_all().empty());

        // Settings / Config invariant: store_raw_sensitive_data remains false
        server.handle_api_request("POST", "/api/config", R"({"default_strategy":"redact","store_raw_sensitive_data":true})", code);
        ASSERT_TRUE(code == 200);
        std::string cfg_json = server.handle_api_request("GET", "/api/settings", "", code);
        ASSERT_TRUE(code == 200);
        JsonValue cj = JsonValue::parse(cfg_json);
        ASSERT_TRUE(cj.get("default_strategy").as_string() == "redact");
        ASSERT_TRUE(!cj.get("store_raw_sensitive_data").as_bool(true));
        std::cout << "  [PASS] 16. InputSanitizer, HistoryStore persistence/privacy, Analytics & Config\n";
    }

    // 17. Scenario metadata-only history recording, scan_N monotonicity across restarts & config propagation
    {
        const std::string wire_file = "data/test_history_wiring_tmp.json";
        std::filesystem::remove(wire_file);

        {
            HistoryStore wire_store(wire_file);
            HttpServer wire_server(18083, "frontend", wire_store);
            wire_server.configure_rate_limit(60, 100);

            // (a) Run all 5 scenario POST endpoints with distinctive raw strings that must NEVER persist
            wire_server.handle_api_request(
                "POST", "/api/profiles/search",
                R"({"username":"alex_dev","consent":true})",
                code
            );
            ASSERT_TRUE(code == 200);

            wire_server.handle_api_request(
                "POST", "/api/profiles/impersonation",
                R"({"username":"alex_dev","display_name":"SecretDisplayName99","location":"SecretCity99","workplace":"SecretCorp99","consent":true})",
                code
            );
            ASSERT_TRUE(code == 200);

            wire_server.handle_api_request(
                "POST", "/api/messages/analyze",
                R"({"message":"SecretPhraseXYZ visit http://evil-test-domain.xyz/login or mail secret.person@example.com"})",
                code
            );
            ASSERT_TRUE(code == 200);

            wire_server.handle_api_request(
                "POST", "/api/social-engineering/analyze",
                R"({"text":"I work at PrivateCompanyABC, live in PrivateTownXYZ, mail my.private.addr@example.com, phone 9876543210."})",
                code
            );
            ASSERT_TRUE(code == 200);

            wire_server.handle_api_request(
                "POST", "/api/report",
                R"({"username":"alex_dev","message":"SecretMsgToken99 http://bit.ly/secret99","text":"PrivateBioToken99 live in Austin","consent":true})",
                code
            );
            ASSERT_TRUE(code == 200);

            // Check GET /api/history and GET /api/analytics reflect all 5 runs
            std::string hist = wire_server.handle_api_request("GET", "/api/history", "", code);
            ASSERT_TRUE(code == 200);
            JsonValue h_arr = JsonValue::parse(hist);
            ASSERT_TRUE(h_arr.as_array().size() == 5);
            ASSERT_TRUE(h_arr.as_array()[0].get("scan_id").as_string() == "scan_5");
            ASSERT_TRUE(h_arr.as_array()[0].get("source_name").as_string() == "exposure_report");
            ASSERT_TRUE(h_arr.as_array()[1].get("source_name").as_string() == "social_engineering");
            ASSERT_TRUE(h_arr.as_array()[2].get("source_name").as_string() == "phishing_analysis");
            ASSERT_TRUE(h_arr.as_array()[3].get("source_name").as_string() == "impersonation_check");
            ASSERT_TRUE(h_arr.as_array()[4].get("scan_id").as_string() == "scan_1");
            ASSERT_TRUE(h_arr.as_array()[4].get("source_name").as_string() == "profile_search");

            std::string analytics = wire_server.handle_api_request("GET", "/api/analytics", "", code);
            ASSERT_TRUE(code == 200);
            JsonValue a_obj = JsonValue::parse(analytics);
            ASSERT_TRUE(a_obj.get("total_scans").as_int() == 5);
            ASSERT_TRUE(a_obj.get("total_findings").as_int() >= 10);

            // Verify raw strings never appear in serialized history file
            std::ifstream saved(wire_file);
            std::string saved_text((std::istreambuf_iterator<char>(saved)), std::istreambuf_iterator<char>());
            for (const char* forbidden : {
                "alex_dev", "SecretDisplayName99", "SecretCity99", "SecretCorp99",
                "SecretPhraseXYZ", "evil-test-domain.xyz", "secret.person@example.com",
                "PrivateCompanyABC", "PrivateTownXYZ", "my.private.addr@example.com", "9876543210",
                "SecretMsgToken99", "bit.ly/secret99", "PrivateBioToken99"
            }) {
                ASSERT_TRUE(saved_text.find(forbidden) == std::string::npos);
            }

            // Failed POSTs must NOT record history entries
            wire_server.handle_api_request("POST", "/api/profiles/search", R"({"username":"alex_dev","consent":false})", code);
            ASSERT_TRUE(code == 400);
            ASSERT_TRUE(wire_store.get_all().size() == 5);

            // Delete scan_4 so entries are scan_1, scan_2, scan_3, scan_5 (size=4 < max=5)
            wire_server.handle_api_request("DELETE", "/api/history/scan_4", "", code);
            ASSERT_TRUE(code == 200 && wire_store.get_all().size() == 4);
        }

        // (b) Restart server from disk and verify new scan_id jumps to scan_6 (no collision with scan_5)
        {
            HistoryStore restarted_store(wire_file);
            HttpServer restarted_server(18084, "frontend", restarted_store);
            restarted_server.configure_rate_limit(60, 100);

            restarted_server.handle_api_request(
                "POST", "/api/messages/analyze",
                R"({"message":"Routine team update tomorrow at 9am."})",
                code
            );
            ASSERT_TRUE(code == 200);
            std::string hist = restarted_server.handle_api_request("GET", "/api/history", "", code);
            ASSERT_TRUE(code == 200);
            JsonValue h_arr = JsonValue::parse(hist);
            ASSERT_TRUE(h_arr.as_array().size() == 5);
            ASSERT_TRUE(h_arr.as_array()[0].get("scan_id").as_string() == "scan_6");

            // (c) POST /api/config propagates enabled_categories & thresholds to /api/messages/analyze & /api/report
            std::string before_msg = restarted_server.handle_api_request(
                "POST", "/api/messages/analyze",
                R"({"message":"Reach bob.secret@example.com or open http://example.com"})",
                code
            );
            ASSERT_TRUE(code == 200);
            JsonValue bm = JsonValue::parse(before_msg);
            ASSERT_TRUE(bm.get("exposed_contact_count").as_int() == 1);
            ASSERT_TRUE(bm.get("risk_score").as_int() == 33); // 20 + 8 (http://) + 5 (1 email)
            ASSERT_TRUE(bm.get("risk_level").as_string() == "Medium");

            restarted_server.handle_api_request(
                "POST", "/api/config",
                R"({"enabled_categories":{"email":false},"low_threshold":10,"medium_threshold":20,"high_threshold":25})",
                code
            );
            ASSERT_TRUE(code == 200);

            std::string after_msg = restarted_server.handle_api_request(
                "POST", "/api/messages/analyze",
                R"({"message":"Reach bob.secret@example.com or open http://example.com"})",
                code
            );
            ASSERT_TRUE(code == 200);
            JsonValue am = JsonValue::parse(after_msg);
            ASSERT_TRUE(am.get("exposed_contact_count").as_int() == 0);
            ASSERT_TRUE(am.get("risk_score").as_int() == 28); // email disabled, http:// only (20 + 8)
            ASSERT_TRUE(am.get("risk_level").as_string() == "Critical"); // >= high_threshold (25)

            std::string after_rep = restarted_server.handle_api_request(
                "POST", "/api/report",
                R"({"message":"Reach bob.secret@example.com or open http://example.com","text":"Contact bob.secret@example.com"})",
                code
            );
            ASSERT_TRUE(code == 200);
            JsonValue ar = JsonValue::parse(after_rep);
            ASSERT_TRUE(ar.get("overall_score").as_int() == 28);
            ASSERT_TRUE(ar.get("overall_level").as_string() == "Critical");
            ASSERT_TRUE(ar.get("prioritized_findings").as_array().size() == 1); // SE email disabled -> 0 attrs
        }

        std::filesystem::remove(wire_file);
        std::cout << "  [PASS] 17. Metadata-only history wiring, scan_N monotonicity & config propagation\n";
    }

    std::filesystem::remove(test_file);
    std::cout << "All 17 privacy scenario & core storage test groups passed!\n";
    return 0;
}
