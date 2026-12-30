#pragma once

#include "guardian_types.hpp"
#include "impersonation_checker.hpp"
#include "phishing_analyzer.hpp"
#include "profile_discovery.hpp"
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <queue>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pdg {

struct RateLimitStatus {
    int window_seconds = 60;
    size_t max_requests = 60;
    size_t requests_in_window = 0;
    size_t remaining = 60;
    bool allowed = true;
    bool rate_limited = false;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["window_seconds"] = window_seconds;
        obj["max_requests"] = max_requests;
        obj["requests_in_window"] = requests_in_window;
        obj["remaining"] = remaining;
        obj["rate_limited"] = rate_limited;
        return obj;
    }
};

// Thread-safe sliding-window rate limiter.
//
// Algorithm #2: Sliding-window analysis using std::deque<time_point>.
//   Purpose : Track recent request timestamps within a moving time window and
//             throttle bursts once max_requests is reached (HTTP 429).
//   Input   : Current steady_clock timestamp on each allow_request() call.
//   Output  : RateLimitStatus with count, remaining allowance, and allowed/limited flags.
//   Complexity:
//     - Amortized O(1) time per request (each timestamp is pushed once and popped once).
//     - O(max_requests) space for timestamps currently inside the window.
class SlidingWindowRateLimiter {
public:
    using Clock = std::chrono::steady_clock;

    explicit SlidingWindowRateLimiter(int window_seconds = 60, size_t max_requests = 60)
        : window_seconds_(window_seconds > 0 ? window_seconds : 60),
          max_requests_(max_requests > 0 ? max_requests : 1) {}

    RateLimitStatus allow_request() {
        std::lock_guard<std::mutex> lock(mtx_);
        const auto now = Clock::now();
        prune_expired(now);

        RateLimitStatus status;
        status.window_seconds = window_seconds_;
        status.max_requests = max_requests_;

        if (timestamps_.size() >= max_requests_) {
            status.requests_in_window = timestamps_.size();
            status.remaining = 0;
            status.allowed = false;
            status.rate_limited = true;
            return status;
        }

        timestamps_.push_back(now);
        status.requests_in_window = timestamps_.size();
        status.remaining = max_requests_ - timestamps_.size();
        status.allowed = true;
        status.rate_limited = false;
        return status;
    }

    RateLimitStatus peek_status() const {
        std::lock_guard<std::mutex> lock(mtx_);
        const auto now = Clock::now();
        prune_expired(now);

        RateLimitStatus status;
        status.window_seconds = window_seconds_;
        status.max_requests = max_requests_;
        status.requests_in_window = timestamps_.size();
        status.remaining = (timestamps_.size() >= max_requests_)
            ? 0
            : (max_requests_ - timestamps_.size());
        status.allowed = (timestamps_.size() < max_requests_);
        status.rate_limited = !status.allowed;
        return status;
    }

    void configure(int window_seconds, size_t max_requests) {
        std::lock_guard<std::mutex> lock(mtx_);
        window_seconds_ = window_seconds > 0 ? window_seconds : 60;
        max_requests_ = max_requests > 0 ? max_requests : 1;
        timestamps_.clear();
    }

    void reset() {
        std::lock_guard<std::mutex> lock(mtx_);
        timestamps_.clear();
    }

    int window_seconds() const {
        std::lock_guard<std::mutex> lock(mtx_);
        return window_seconds_;
    }

    size_t max_requests() const {
        std::lock_guard<std::mutex> lock(mtx_);
        return max_requests_;
    }

private:
    int window_seconds_;
    size_t max_requests_;
    mutable std::mutex mtx_;
    mutable std::deque<Clock::time_point> timestamps_;

    void prune_expired(Clock::time_point now) const {
        const auto window = std::chrono::seconds(window_seconds_);
        while (!timestamps_.empty() && (now - timestamps_.front()) >= window) {
            timestamps_.pop_front();
        }
    }
};

struct PrioritizedFinding {
    std::string source;
    int severity = 0; // 0-100
    std::string level = "Low";
    std::string category;
    std::string summary;
    std::string recommendation;
    size_t sequence = 0; // deterministic tie-breaker (earlier inserted first)
};

struct FindingPriorityCompare {
    bool operator()(const PrioritizedFinding& a, const PrioritizedFinding& b) const {
        if (a.severity != b.severity) {
            return a.severity < b.severity; // max-heap: highest severity popped first
        }
        return a.sequence > b.sequence; // FIFO order for equal severities
    }
};

struct CombinedRiskReport {
    std::vector<std::string> publicly_exposed_information;
    std::vector<std::string> potential_privacy_risks;
    std::vector<std::string> verified_security_incidents; // Always empty offline
    int overall_score = 0;
    std::string overall_level = "Low";
    std::vector<PrioritizedFinding> prioritized_findings;
    std::vector<std::string> recommendations;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();

        JsonValue dist = JsonValue::object();
        JsonValue pub_arr = JsonValue::array();
        for (const auto& item : publicly_exposed_information) pub_arr.push_back(item);
        dist["publicly_exposed_information"] = std::move(pub_arr);

        JsonValue risk_arr = JsonValue::array();
        for (const auto& item : potential_privacy_risks) risk_arr.push_back(item);
        dist["potential_privacy_risks"] = std::move(risk_arr);

        // Explicitly empty: this offline tool never verifies real breaches or incidents.
        dist["verified_security_incidents"] = JsonValue::array();
        obj["distinction"] = std::move(dist);

        obj["overall_score"] = overall_score;
        obj["overall_level"] = overall_level;

        JsonValue pf_arr = JsonValue::array();
        for (size_t i = 0; i < prioritized_findings.size(); ++i) {
            const auto& f = prioritized_findings[i];
            JsonValue item = JsonValue::object();
            item["priority"] = i + 1;
            item["source"] = f.source;
            item["severity"] = f.severity;
            item["level"] = f.level;
            item["category"] = f.category;
            item["summary"] = f.summary;
            item["recommendation"] = f.recommendation;
            pf_arr.push_back(std::move(item));
        }
        obj["prioritized_findings"] = std::move(pf_arr);

        JsonValue rec_arr = JsonValue::array();
        for (const auto& r : recommendations) rec_arr.push_back(r);
        obj["recommendations"] = std::move(rec_arr);
        return obj;
    }
};

// Aggregates findings across privacy scenarios ordered highest severity first.
//
// Algorithm #5: Priority-based risk processing using std::priority_queue.
//   Purpose : Rank findings from multiple analyzers so users address the highest-
//             severity exposures first, keeping clear 3-tier classification.
//   Input   : PrioritizedFinding records produced by profile, impersonation,
//             phishing, and social-engineering analyzers.
//   Output  : Sorted findings list and CombinedRiskReport with verified_security_incidents=[].
//   Complexity:
//     - Push per finding: O(log N) time.
//     - Drain all N findings in priority order: O(N log N) time, O(N) space.
class PriorityRiskQueue {
public:
    static std::string severity_to_level(int severity, const ProtectionConfig& cfg) {
        if (severity >= cfg.high_threshold) return "Critical";
        if (severity >= cfg.medium_threshold) return "High";
        if (severity >= cfg.low_threshold) return "Medium";
        return "Low";
    }

    static std::string severity_to_level(int severity) {
        return severity_to_level(severity, ProtectionConfig{});
    }

    void push(PrioritizedFinding finding) {
        finding.severity = std::min(100, std::max(0, finding.severity));
        if (finding.level.empty()) {
            finding.level = severity_to_level(finding.severity);
        }
        finding.sequence = next_sequence_++;
        queue_.push(std::move(finding));
    }

    bool empty() const { return queue_.empty(); }
    size_t size() const { return queue_.size(); }

    std::vector<PrioritizedFinding> drain_sorted() {
        std::vector<PrioritizedFinding> ordered;
        ordered.reserve(queue_.size());
        while (!queue_.empty()) {
            ordered.push_back(queue_.top());
            queue_.pop();
        }
        return ordered;
    }

    static CombinedRiskReport build_combined_report(
        const std::string& username,
        const std::string& message,
        const std::string& text,
        bool consent,
        const ProtectionConfig& cfg = ProtectionConfig{}
    ) {
        CombinedRiskReport report;
        PriorityRiskQueue pq;
        std::unordered_set<std::string> rec_seen;

        auto add_rec = [&](const std::string& rec) {
            if (!rec.empty() && rec_seen.insert(rec).second) {
                report.recommendations.push_back(rec);
            }
        };

        int max_score = 0;
        int high_sources = 0;

        // 1. Profile discovery + impersonation check (only when consented and provided).
        if (!username.empty() && consent) {
            auto profile_res = ProfileDiscoveryService::search_username(username, true);
            if (profile_res.ok) {
                max_score = std::max(max_score, profile_res.risk_score);
                if (profile_res.risk_score >= 50) ++high_sources;

                if (profile_res.total_matches > 0) {
                    std::string summary =
                        "Demo catalog matched " + std::to_string(profile_res.total_matches) +
                        " unique profile(s) for handle '" + profile_res.username + "'" +
                        (profile_res.duplicate_count > 0
                            ? " (" + std::to_string(profile_res.duplicate_count) + " duplicate record(s) removed)."
                            : ".");
                    report.publicly_exposed_information.push_back(summary);
                    pq.push({
                        "profile_discovery",
                        profile_res.risk_score,
                        severity_to_level(profile_res.risk_score, cfg),
                        "publicly_exposed_information",
                        summary,
                        "Use distinct usernames for sensitive accounts; a matching handle is not proof of common ownership.",
                        0
                    });
                }
                for (const auto& r : profile_res.recommendations) add_rec(r);
            }

            auto imp_res = ImpersonationChecker::check_impersonation(username, "", "", "", true);
            if (imp_res.ok) {
                size_t lookalikes = 0;
                int top_similarity = 0;
                for (const auto& cand : imp_res.candidates) {
                    if (detail_impersonation::to_lower(cand.handle) != imp_res.reference_handle) {
                        ++lookalikes;
                        top_similarity = std::max(top_similarity, cand.similarity_score);
                    }
                }
                if (lookalikes > 0) {
                    int imp_sev = std::min(85, top_similarity);
                    max_score = std::max(max_score, imp_sev);
                    if (imp_sev >= 50) ++high_sources;

                    std::string summary =
                        "Found " + std::to_string(lookalikes) +
                        " unverified lookalike demo candidate(s) for '" + imp_res.reference_handle +
                        "' (top similarity " + std::to_string(top_similarity) + "/100).";
                    report.potential_privacy_risks.push_back(summary);
                    pq.push({
                        "impersonation_check",
                        imp_sev,
                        severity_to_level(imp_sev, cfg),
                        "potential_privacy_risk",
                        summary,
                        "Manually verify each candidate; never assume a similar handle is fraudulent automatically.",
                        0
                    });
                    for (const auto& r : imp_res.recommendations) add_rec(r);
                }
            }
        }

        // 2. Suspicious message & URL phishing analysis.
        if (!message.empty()) {
            auto msg_res = PhishingAnalyzer::analyze_message(message, cfg);
            if (msg_res.ok) {
                max_score = std::max(max_score, msg_res.risk_score);
                if (msg_res.risk_score >= 50) ++high_sources;

                if (msg_res.risk_score > 0 || !msg_res.indicators.empty()) {
                    std::string summary =
                        "Message analysis flagged " + std::to_string(msg_res.indicators.size()) +
                        " indicator(s) (score " + std::to_string(msg_res.risk_score) + "/100, " +
                        msg_res.risk_level + ").";
                    report.potential_privacy_risks.push_back(summary);
                    pq.push({
                        "phishing_analysis",
                        msg_res.risk_score,
                        msg_res.risk_level,
                        "potential_privacy_risk",
                        summary,
                        "Avoid clicking unverified links or sharing OTPs/passwords in response to unexpected messages.",
                        0
                    });
                }
                for (const auto& r : msg_res.recommendations) add_rec(r);
            }
        }

        // 3. Social-engineering exposure analysis.
        if (!text.empty()) {
            auto se_res = SocialEngineeringAnalyzer::analyze_text(text, cfg);
            if (se_res.ok) {
                max_score = std::max(max_score, se_res.risk_score);
                if (se_res.risk_score >= 50) ++high_sources;

                if (!se_res.exposed_attributes.empty()) {
                    std::string summary =
                        "Public text exposes " + std::to_string(se_res.exposed_attributes.size()) +
                        " personal attribute cue(s) (score " + std::to_string(se_res.risk_score) + "/100, " +
                        se_res.risk_level + ").";
                    report.publicly_exposed_information.push_back(summary);
                    pq.push({
                        "social_engineering",
                        se_res.risk_score,
                        se_res.risk_level,
                        "publicly_exposed_information",
                        summary,
                        "Trim DOB, phone, workplace, and travel-schedule details from public bios.",
                        0
                    });
                }
                for (const auto& r : se_res.recommendations) add_rec(r);
            }
        }

        report.prioritized_findings = pq.drain_sorted();
        int multi_source_bonus = (high_sources >= 2) ? 10 : 0;
        report.overall_score = std::min(100, max_score + multi_source_bonus);
        report.overall_level = severity_to_level(report.overall_score, cfg);

        add_rec("Use authorized services directly (such as Have I Been Pwned or Google Password Checkup) for breach verification; never paste passwords here.");
        return report;
    }

private:
    std::priority_queue<PrioritizedFinding, std::vector<PrioritizedFinding>, FindingPriorityCompare> queue_;
    size_t next_sequence_ = 0;
};

struct AuthorizedService {
    std::string name;
    std::string url;
    std::string description;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["name"] = name;
        obj["url"] = url;
        obj["description"] = description;
        return obj;
    }
};

struct CredentialSafetyInfo {
    std::string classification = "potential_privacy_risk";
    bool password_collection_enabled = false;
    bool live_breach_api_integrated = false;
    std::string notice =
        "This tool NEVER collects, accepts, displays, or stores passwords. "
        "No live breach API is integrated; a publicly visible email address is "
        "not proof that an account has been compromised.";
    std::vector<AuthorizedService> authorized_services;
    std::vector<std::string> recommendations;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["classification"] = classification;
        obj["password_collection_enabled"] = password_collection_enabled;
        obj["live_breach_api_integrated"] = live_breach_api_integrated;
        obj["notice"] = notice;

        JsonValue services = JsonValue::array();
        for (const auto& s : authorized_services) services.push_back(s.to_json());
        obj["authorized_services"] = std::move(services);

        JsonValue recs = JsonValue::array();
        for (const auto& r : recommendations) recs.push_back(r);
        obj["recommendations"] = std::move(recs);
        return obj;
    }
};

// Static credential-hygiene guidance pointing users only to authorized services.
// Zero password handling by design.
class CredentialSafetyGuide {
public:
    static CredentialSafetyInfo get_guidance() {
        CredentialSafetyInfo info;
        info.authorized_services = {
            {
                "Have I Been Pwned",
                "https://haveibeenpwned.com/",
                "Authorized public breach-notification checker (visit directly; not queried by this app)."
            },
            {
                "Google Password Checkup",
                "https://passwords.google.com/checkup/start",
                "Official Google account checkup for reused, weak, or exposed saved passwords."
            }
        };
        info.recommendations = {
            "Never enter or paste real passwords into third-party or demo analysis tools.",
            "Use a reputable password manager to generate unique passwords for every site (prevents credential stuffing).",
            "Enable multi-factor authentication (MFA) or passkeys on email, banking, and social accounts.",
            "Treat a public email match as potential exposure—not proof of account compromise.",
            "If an authorized breach checker notifies you of an exposure, change that password everywhere it was reused."
        };
        return info;
    }
};

} // namespace pdg
