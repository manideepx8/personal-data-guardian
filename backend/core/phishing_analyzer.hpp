#pragma once

#include "guardian_types.hpp"
#include "scan_engine.hpp"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <regex>
#include <sstream>
#include <stack>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pdg {

namespace detail_phishing {

inline std::string to_lower(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline bool is_matching_pair(char open, char close) {
    return (open == '(' && close == ')') ||
           (open == '[' && close == ']') ||
           (open == '{' && close == '}') ||
           (open == '<' && close == '>');
}

inline bool starts_with_ci(const std::string& text, size_t pos, const std::string& prefix) {
    if (pos + prefix.size() > text.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[pos + i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

inline bool is_ipv4_host(const std::string& host) {
    if (host.empty()) return false;
    int parts = 0;
    size_t i = 0;
    while (i < host.size()) {
        if (!std::isdigit(static_cast<unsigned char>(host[i]))) return false;
        int val = 0;
        int digits = 0;
        while (i < host.size() && std::isdigit(static_cast<unsigned char>(host[i]))) {
            val = val * 10 + (host[i] - '0');
            if (val > 255) return false;
            ++digits;
            ++i;
        }
        if (digits == 0 || digits > 3) return false;
        ++parts;
        if (i == host.size()) break;
        if (host[i] != '.') return false;
        ++i;
        if (i == host.size()) return false; // trailing dot
    }
    return parts == 4;
}

inline std::string extract_host_from_url(const std::string& url) {
    size_t start = 0;
    auto scheme_end = url.find("://");
    if (scheme_end != std::string::npos) {
        start = scheme_end + 3;
    }
    size_t end = url.find_first_of("/?#", start);
    std::string authority = (end == std::string::npos) ? url.substr(start) : url.substr(start, end - start);
    auto at_pos = authority.rfind('@');
    if (at_pos != std::string::npos) {
        authority = authority.substr(at_pos + 1);
    }
    auto colon_pos = authority.find(':');
    if (colon_pos != std::string::npos && authority.find('[') == std::string::npos) {
        authority = authority.substr(0, colon_pos);
    }
    return to_lower(authority);
}

inline bool contains_any_phrase(const std::string& lower_text, const std::vector<std::string>& phrases, std::string& matched) {
    for (const auto& phrase : phrases) {
        if (lower_text.find(phrase) != std::string::npos) {
            matched = phrase;
            return true;
        }
    }
    return false;
}

inline std::string risk_level_from_score(int score, const ProtectionConfig& cfg) {
    if (score >= cfg.high_threshold) return "Critical";
    if (score >= cfg.medium_threshold) return "High";
    if (score >= cfg.low_threshold) return "Medium";
    return "Low";
}

inline std::string risk_level_from_score(int score) {
    return risk_level_from_score(score, ProtectionConfig{});
}

} // namespace detail_phishing

struct DelimiterValidationResult {
    bool balanced = true;
    std::string issue;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["balanced"] = balanced;
        obj["issue"] = issue;
        return obj;
    }
};

struct UrlFinding {
    std::string url;
    bool suspicious = false;
    std::vector<std::string> reasons;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["url"] = url;
        obj["suspicious"] = suspicious;
        JsonValue r_arr = JsonValue::array();
        for (const auto& r : reasons) r_arr.push_back(r);
        obj["reasons"] = std::move(r_arr);
        return obj;
    }
};

struct PhishingAnalysisResult {
    bool ok = false;
    std::string error;
    std::string classification = "potential_privacy_risk";
    int risk_score = 0;
    std::string risk_level = "Low";
    DelimiterValidationResult delimiter_validation;
    std::vector<UrlFinding> urls_found;
    std::vector<std::string> indicators;
    size_t exposed_contact_count = 0;
    std::vector<std::string> warnings;
    std::vector<std::string> recommendations;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["classification"] = classification;
        obj["risk_score"] = risk_score;
        obj["risk_level"] = risk_level;
        obj["delimiter_validation"] = delimiter_validation.to_json();

        JsonValue url_arr = JsonValue::array();
        for (const auto& u : urls_found) url_arr.push_back(u.to_json());
        obj["urls_found"] = std::move(url_arr);

        JsonValue ind_arr = JsonValue::array();
        for (const auto& ind : indicators) ind_arr.push_back(ind);
        obj["indicators"] = std::move(ind_arr);

        obj["exposed_contact_count"] = exposed_contact_count;

        JsonValue warn_arr = JsonValue::array();
        for (const auto& w : warnings) warn_arr.push_back(w);
        obj["warnings"] = std::move(warn_arr);

        JsonValue rec_arr = JsonValue::array();
        for (const auto& r : recommendations) rec_arr.push_back(r);
        obj["recommendations"] = std::move(rec_arr);
        return obj;
    }
};

// Suspicious message, URL, and delimiter analyzer.
//
// Algorithm #4: Stack-based validation and analysis (std::stack LIFO).
//   Purpose : Verify balanced delimiters (), [], {}, <> and double quotes in
//             structured messages and extracted URLs to catch malformed or
//             obfuscated links/markup often used in phishing lures.
//   Input   : Message or URL string.
//   Output  : DelimiterValidationResult (balanced flag + exact mismatch/unclosed issue).
//   Complexity: O(N) time, O(N) worst-case space for nesting depth, where N is text length.
class PhishingAnalyzer {
public:
    static DelimiterValidationResult validate_delimiters(const std::string& input) {
        DelimiterValidationResult result;
        std::stack<std::pair<char, size_t>> st;
        bool in_double_quote = false;
        size_t quote_open_pos = 0;

        for (size_t i = 0; i < input.size(); ++i) {
            char c = input[i];
            if (c == '\\' && i + 1 < input.size() && input[i + 1] == '"') {
                ++i; // skip escaped quote
                continue;
            }
            if (c == '"') {
                if (!in_double_quote) {
                    in_double_quote = true;
                    quote_open_pos = i;
                } else {
                    in_double_quote = false;
                }
                continue;
            }
            if (in_double_quote) continue;

            if (c == '(' || c == '[' || c == '{' || c == '<') {
                st.push({c, i});
            } else if (c == ')' || c == ']' || c == '}' || c == '>') {
                if (st.empty()) {
                    result.balanced = false;
                    result.issue = std::string("Unexpected closing delimiter '") + c +
                                   "' at position " + std::to_string(i) + ".";
                    return result;
                }
                auto top = st.top();
                st.pop();
                if (!detail_phishing::is_matching_pair(top.first, c)) {
                    result.balanced = false;
                    result.issue = std::string("Mismatched delimiter: opened '") + top.first +
                                   "' at position " + std::to_string(top.second) +
                                   " but closed with '" + c + "' at position " + std::to_string(i) + ".";
                    return result;
                }
            }
        }

        if (in_double_quote) {
            result.balanced = false;
            result.issue = "Unclosed double quote '\"' opened at position " +
                           std::to_string(quote_open_pos) + ".";
            return result;
        }
        if (!st.empty()) {
            auto top = st.top();
            result.balanced = false;
            result.issue = std::string("Unclosed delimiter '") + top.first +
                           "' opened at position " + std::to_string(top.second) + ".";
            return result;
        }
        return result;
    }

    static std::vector<std::string> extract_urls(const std::string& text) {
        std::vector<std::string> urls;
        std::unordered_set<std::string> seen;

        size_t pos = 0;
        while (pos < text.size()) {
            bool is_http = detail_phishing::starts_with_ci(text, pos, "http://");
            bool is_https = detail_phishing::starts_with_ci(text, pos, "https://");
            bool is_www = detail_phishing::starts_with_ci(text, pos, "www.");
            bool valid_boundary = (pos == 0) ||
                (!std::isalnum(static_cast<unsigned char>(text[pos - 1])) && text[pos - 1] != '.');

            if ((is_http || is_https || is_www) && valid_boundary) {
                size_t end = pos;
                while (end < text.size()) {
                    unsigned char ch = static_cast<unsigned char>(text[end]);
                    if (std::isspace(ch) || ch == '"' || ch == '\'' || ch == '<' || ch == '>' ||
                        ch == ')' || ch == ']' || ch == '}') {
                        break;
                    }
                    ++end;
                }
                while (end > pos) {
                    char tail = text[end - 1];
                    if (tail == '.' || tail == ',' || tail == ';' || tail == '!' || tail == '?' || tail == ':') {
                        --end;
                    } else {
                        break;
                    }
                }
                std::string candidate = text.substr(pos, end - pos);
                if (candidate.size() > 7 && seen.insert(candidate).second) {
                    urls.push_back(std::move(candidate));
                }
                pos = (end > pos) ? end : (pos + 1);
            } else {
                ++pos;
            }
        }
        return urls;
    }

    static UrlFinding inspect_url(const std::string& url) {
        UrlFinding finding;
        finding.url = url;

        const std::string lower_url = detail_phishing::to_lower(url);
        const std::string host = detail_phishing::extract_host_from_url(url);

        if (lower_url.compare(0, 7, "http://") == 0) {
            finding.suspicious = true;
            finding.reasons.push_back("Uses insecure http:// scheme instead of https://.");
        }
        if (detail_phishing::is_ipv4_host(host)) {
            finding.suspicious = true;
            finding.reasons.push_back("Uses a raw IPv4 address instead of a recognizable domain name.");
        }
        if (url.find('@') != std::string::npos) {
            finding.suspicious = true;
            finding.reasons.push_back("Contains '@' in URL (may disguise the real destination host).");
        }
        if (host.find("xn--") != std::string::npos) {
            finding.suspicious = true;
            finding.reasons.push_back("Contains punycode ('xn--') label (possible homograph domain).");
        }

        // Count dot-separated host labels to flag excessive subdomain chaining.
        if (!host.empty() && !detail_phishing::is_ipv4_host(host)) {
            size_t labels = 1;
            for (char c : host) {
                if (c == '.') ++labels;
            }
            if (labels >= 4) {
                finding.suspicious = true;
                finding.reasons.push_back("Contains excessive subdomains (" + std::to_string(labels) + " domain labels).");
            }
        }

        static const std::unordered_set<std::string> shorteners = {
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
            "is.gd", "buff.ly", "rb.gy", "cutt.ly", "shorturl.at"
        };
        std::string bare_host = (host.compare(0, 4, "www.") == 0) ? host.substr(4) : host;
        if (shorteners.count(bare_host) > 0) {
            finding.suspicious = true;
            finding.reasons.push_back("Uses a known URL shortener that hides the final destination.");
        }

        static const std::vector<std::string> suspicious_tlds = {
            ".zip", ".click", ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".work"
        };
        for (const auto& tld : suspicious_tlds) {
            if (host.size() > tld.size() &&
                host.compare(host.size() - tld.size(), tld.size(), tld) == 0) {
                finding.suspicious = true;
                finding.reasons.push_back("Uses a high-risk/commonly abused top-level domain (" + tld + ").");
                break;
            }
        }

        if (!validate_delimiters(url).balanced) {
            finding.suspicious = true;
            finding.reasons.push_back("Contains unbalanced delimiters inside the URL.");
        }

        return finding;
    }

    static PhishingAnalysisResult analyze_message(
        const std::string& raw_message,
        const ProtectionConfig& cfg = ProtectionConfig{}
    ) {
        PhishingAnalysisResult result;
        ValidationResult validation = InputSanitizer::validate_and_sanitize(raw_message);
        if (!validation.valid) {
            result.error = validation.error;
            return result;
        }
        const std::string& text = validation.sanitized_text;
        const std::string lower = detail_phishing::to_lower(text);

        // 1. Stack-based delimiter validation on the message.
        result.delimiter_validation = validate_delimiters(text);
        int score = 0;
        if (!result.delimiter_validation.balanced) {
            score += 10;
            result.indicators.push_back("Unbalanced delimiters or quotes detected.");
            result.warnings.push_back("Malformed punctuation/brackets: " + result.delimiter_validation.issue);
        }

        // 2. URL extraction and indicator checks.
        auto urls = extract_urls(text);
        size_t suspicious_url_count = 0;
        for (const auto& url : urls) {
            UrlFinding uf = inspect_url(url);
            if (uf.suspicious) {
                ++suspicious_url_count;
                score += (suspicious_url_count == 1) ? 20 : 12;
                score += std::min(25, static_cast<int>(uf.reasons.size()) * 8);
            }
            result.urls_found.push_back(std::move(uf));
        }
        if (suspicious_url_count > 0) {
            result.indicators.push_back(
                std::to_string(suspicious_url_count) + " suspicious URL(s) detected."
            );
            result.warnings.push_back("Avoid clicking suspicious or shortened links directly.");
        }

        // 3. Social-engineering phrase cues: OTP, credentials, urgency, lure.
        static const std::vector<std::string> otp_phrases = {
            "otp", "one-time password", "verification code", "security code",
            "2fa code", "share your code", "send the code", "read back the code"
        };
        static const std::vector<std::string> credential_phrases = {
            "verify your account", "confirm your password", "reset your password",
            "update billing", "bank details", "credit card", "cvv", "enter your pin",
            "login now", "sign in to avoid", "password expired", "credential"
        };
        static const std::vector<std::string> urgency_phrases = {
            "urgent", "immediately", "within 24 hours", "within 10 minutes",
            "account suspended", "will be suspended", "will be closed",
            "act now", "final warning", "account locked", "unauthorized access"
        };
        static const std::vector<std::string> lure_phrases = {
            "you won", "claim your prize", "gift card", "free crypto", "guaranteed return"
        };

        std::string hit;
        if (detail_phishing::contains_any_phrase(lower, otp_phrases, hit)) {
            score += 22;
            result.indicators.push_back("OTP / verification-code request indicator (\"" + hit + "\").");
            result.warnings.push_back("Never share one-time passwords (OTPs) or verification codes.");
        }
        if (detail_phishing::contains_any_phrase(lower, credential_phrases, hit)) {
            score += 20;
            result.indicators.push_back("Credential / financial-info lure (\"" + hit + "\").");
            result.warnings.push_back("Do not submit passwords, PINs, or billing details via message links.");
        }
        if (detail_phishing::contains_any_phrase(lower, urgency_phrases, hit)) {
            score += 18;
            result.indicators.push_back("Urgency / account-suspension pressure (\"" + hit + "\").");
            result.warnings.push_back("High-pressure deadlines are a common phishing manipulation tactic.");
        }
        if (detail_phishing::contains_any_phrase(lower, lure_phrases, hit)) {
            score += 15;
            result.indicators.push_back("Unusual reward / lure wording (\"" + hit + "\").");
        }

        // 4. Reuse existing ScanManager to detect exposed contact/sensitive items.
        //    Skip email-like matches inside a URL authority (e.g. https://safe.com@evil.xyz/)
        //    so obfuscated phishing links are not miscounted as exposed email addresses.
        std::vector<std::pair<size_t, size_t>> url_authority_spans;
        for (const auto& u : urls) {
            size_t found = text.find(u);
            while (found != std::string::npos) {
                size_t scheme_end = u.find("://");
                size_t auth_start = (scheme_end == std::string::npos) ? 0 : (scheme_end + 3);
                size_t auth_end = u.find_first_of("/?#", auth_start);
                size_t span_len = (auth_end == std::string::npos) ? u.size() : auth_end;
                url_authority_spans.emplace_back(found + auth_start, found + span_len);
                found = text.find(u, found + u.size());
            }
        }
        auto in_url_authority = [&](size_t start, size_t end) {
            for (const auto& sp : url_authority_spans) {
                if (start >= sp.first && end <= sp.second) return true;
            }
            return false;
        };

        auto findings = ScanManager::scan_text(text, cfg);
        size_t contact_count = 0;
        bool has_secret = false;
        for (const auto& f : findings) {
            if (f.category == SensitiveCategory::Email && in_url_authority(f.start_pos, f.end_pos)) {
                continue;
            }
            if (f.category == SensitiveCategory::Email || f.category == SensitiveCategory::Phone) {
                ++contact_count;
            } else if (f.category == SensitiveCategory::Password ||
                       f.category == SensitiveCategory::ApiKey ||
                       f.category == SensitiveCategory::CreditCard ||
                       f.category == SensitiveCategory::GovtId) {
                has_secret = true;
            }
        }
        result.exposed_contact_count = contact_count;
        if (contact_count > 0) {
            score += std::min(15, static_cast<int>(contact_count) * 5);
            result.indicators.push_back(
                "Message contains " + std::to_string(contact_count) + " exposed email/phone contact value(s)."
            );
        }
        if (has_secret) {
            score += 20;
            result.indicators.push_back("Message contains high-sensitivity data (credential, card, or ID pattern).");
            result.warnings.push_back("Avoid sending passwords, cards, tokens, or IDs over chat or email.");
        }

        result.risk_score = std::min(100, std::max(0, score));
        result.risk_level = detail_phishing::risk_level_from_score(result.risk_score, cfg);
        result.ok = true;

        result.recommendations = {
            "Verify requests independently by visiting the official app or website directly.",
            "Never share OTPs, passwords, or payment details in response to unexpected messages.",
            "Inspect the full domain name (not just subdomains or link text) before opening any link."
        };
        if (result.risk_score >= 50) {
            result.recommendations.push_back("Treat this message as high risk and avoid replying or clicking embedded links.");
        }
        return result;
    }
};

struct ExposedAttribute {
    std::string type;
    std::string preview;
    std::string reason;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["type"] = type;
        obj["preview"] = preview;
        obj["reason"] = reason;
        return obj;
    }
};

struct SocialEngineeringResult {
    bool ok = false;
    std::string error;
    std::string classification = "publicly_exposed_information";
    int risk_score = 0;
    std::string risk_level = "Low";
    std::vector<ExposedAttribute> exposed_attributes;
    std::vector<std::string> misuse_scenarios;
    std::vector<std::string> recommendations;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["classification"] = classification;
        obj["risk_score"] = risk_score;
        obj["risk_level"] = risk_level;

        JsonValue attrs = JsonValue::array();
        for (const auto& a : exposed_attributes) attrs.push_back(a.to_json());
        obj["exposed_attributes"] = std::move(attrs);

        JsonValue scenarios = JsonValue::array();
        for (const auto& s : misuse_scenarios) scenarios.push_back(s);
        obj["misuse_scenarios"] = std::move(scenarios);

        JsonValue recs = JsonValue::array();
        for (const auto& r : recommendations) recs.push_back(r);
        obj["recommendations"] = std::move(recs);
        return obj;
    }
};

// Detects excessive public personal details in bios/posts that could enable
// targeted phishing or pretexting.
class SocialEngineeringAnalyzer {
public:
    static SocialEngineeringResult analyze_text(
        const std::string& raw_text,
        const ProtectionConfig& cfg = ProtectionConfig{}
    ) {
        SocialEngineeringResult result;
        ValidationResult validation = InputSanitizer::validate_and_sanitize(raw_text);
        if (!validation.valid) {
            result.error = validation.error;
            return result;
        }
        const std::string& text = validation.sanitized_text;
        const std::string lower = detail_phishing::to_lower(text);

        std::unordered_set<std::string> seen_types;
        int raw_score = 0;

        // Reuse ScanManager for email and phone exposure (storing only masked previews).
        auto scan_matches = ScanManager::scan_text(text, cfg);
        for (const auto& m : scan_matches) {
            if (m.category == SensitiveCategory::Email) {
                result.exposed_attributes.push_back({
                    "email", m.masked_preview,
                    "Public email address enables targeted phishing and credential-stuffing checks."
                });
                if (seen_types.insert("email").second) raw_score += 18;
            } else if (m.category == SensitiveCategory::Phone) {
                result.exposed_attributes.push_back({
                    "phone", m.masked_preview,
                    "Public phone number increases spam, vishing (voice phishing), and SIM-swap targeting."
                });
                if (seen_types.insert("phone").second) raw_score += 22;
            }
        }

        // Workplace / employer hints.
        std::string hit;
        static const std::vector<std::string> workplace_cues = {
            "work at", "working at", "works at", "employed at", "engineer at",
            "developer at", "manager at", "intern at", "analyst at", "company:"
        };
        if (detail_phishing::contains_any_phrase(lower, workplace_cues, hit)) {
            result.exposed_attributes.push_back({
                "workplace", "Cue: \"" + hit + "\"",
                "Workplace details help attackers craft believable HR/IT impersonation pretexts."
            });
            if (seen_types.insert("workplace").second) raw_score += 16;
        }

        // Location / city hints.
        static const std::vector<std::string> location_cues = {
            "live in", "living in", "lives in", "based in", "located in",
            "hometown", "city:", "address:"
        };
        if (detail_phishing::contains_any_phrase(lower, location_cues, hit)) {
            result.exposed_attributes.push_back({
                "location", "Cue: \"" + hit + "\"",
                "City or address hints narrow physical identity and local pretexting lures."
            });
            if (seen_types.insert("location").second) raw_score += 14;
        }

        // Birth date / DOB hints (keywords or DD/MM/YYYY-style numeric date).
        static const std::vector<std::string> dob_cues = {
            "date of birth", "dob", "born on", "born in", "birthday"
        };
        static const std::regex date_re(R"(\b\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b)");
        if (detail_phishing::contains_any_phrase(lower, dob_cues, hit)) {
            result.exposed_attributes.push_back({
                "birth_date", "Cue: \"" + hit + "\"",
                "Birth date information is frequently used in identity checks and account recovery."
            });
            if (seen_types.insert("birth_date").second) raw_score += 24;
        } else if (std::regex_search(text, date_re)) {
            result.exposed_attributes.push_back({
                "birth_date", "Date pattern detected",
                "Numeric date patterns may reveal birth dates or scheduled personal events."
            });
            if (seen_types.insert("birth_date").second) raw_score += 14;
        }

        // Education / college / school hints.
        static const std::vector<std::string> edu_cues = {
            "study at", "studying at", "student at", "graduated from",
            "alumni of", "university", "college", "school"
        };
        if (detail_phishing::contains_any_phrase(lower, edu_cues, hit)) {
            result.exposed_attributes.push_back({
                "education", "Cue: \"" + hit + "\"",
                "School or college names often overlap with common account-recovery questions."
            });
            if (seen_types.insert("education").second) raw_score += 12;
        }

        // Routine / travel / schedule hints.
        static const std::vector<std::string> schedule_cues = {
            "vacation", "out of town", "flying to", "home alone", "on leave",
            "every monday", "every friday", "commute", "gym at", "traveling", "travelling"
        };
        if (detail_phishing::contains_any_phrase(lower, schedule_cues, hit)) {
            result.exposed_attributes.push_back({
                "schedule", "Cue: \"" + hit + "\"",
                "Public travel or routine schedules reveal predictable timing windows."
            });
            if (seen_types.insert("schedule").second) raw_score += 18;
        }

        // Co-occurrence multiplier when multiple personal attributes appear together.
        if (seen_types.size() >= 4) {
            raw_score = static_cast<int>(raw_score * 1.25 + 0.5);
        } else if (seen_types.size() >= 2) {
            raw_score = static_cast<int>(raw_score * 1.10 + 0.5);
        }

        result.risk_score = std::min(100, std::max(0, raw_score));
        result.risk_level = detail_phishing::risk_level_from_score(result.risk_score, cfg);
        result.ok = true;

        if (seen_types.count("email") || seen_types.count("workplace")) {
            result.misuse_scenarios.push_back(
                "Targeted spear-phishing posing as your employer's IT helpdesk or HR team."
            );
        }
        if (seen_types.count("phone") || seen_types.count("location")) {
            result.misuse_scenarios.push_back(
                "Pretexting phone calls (vishing) using your city or employer to build false trust."
            );
        }
        if (seen_types.count("birth_date") || seen_types.count("education")) {
            result.misuse_scenarios.push_back(
                "Password-reset or security-question guessing using public birth date or school details."
            );
        }
        if (seen_types.count("schedule")) {
            result.misuse_scenarios.push_back(
                "Timing scams or physical safety exposure while publicly away from home or work."
            );
        }
        if (result.misuse_scenarios.empty()) {
            result.misuse_scenarios.push_back(
                "Low immediate social-engineering exposure detected in the provided text."
            );
        }

        result.recommendations = {
            "Remove birth dates, phone numbers, and real-time travel schedules from public bios.",
            "Avoid answering security questions truthfully with facts shared on social media.",
            "Use a separate public contact alias email rather than your primary login email.",
            "Limit audience visibility for workplace, campus, and routine posts."
        };
        return result;
    }
};

} // namespace pdg
