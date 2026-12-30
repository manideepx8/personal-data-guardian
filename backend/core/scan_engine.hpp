#pragma once

#include "guardian_types.hpp"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <regex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace pdg {

// Cleans and validates untrusted input before scanning or storage.
class InputSanitizer {
public:
    static constexpr size_t MAX_INPUT_BYTES = 10 * 1024 * 1024; // 10 MB

    static ValidationResult validate_and_sanitize(const std::string& raw_input) {
        ValidationResult result;
        if (raw_input.empty()) {
            result.error = "Input text cannot be empty.";
            return result;
        }
        if (raw_input.size() > MAX_INPUT_BYTES) {
            result.error = "Input text exceeds maximum allowed size (10 MB).";
            return result;
        }

        std::string cleaned;
        cleaned.reserve(raw_input.size());
        for (size_t i = 0; i < raw_input.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(raw_input[i]);
            if (c == '\0') continue;
            if (c == '\r') {
                if (i + 1 < raw_input.size() && raw_input[i + 1] == '\n') continue;
                cleaned.push_back('\n');
                continue;
            }
            if (c < 0x20 && c != '\n' && c != '\t') continue;
            cleaned.push_back(static_cast<char>(c));
        }

        if (cleaned.empty()) {
            result.error = "Input text contains no valid printable content.";
            return result;
        }

        result.valid = true;
        result.sanitized_text = std::move(cleaned);
        return result;
    }

    static std::string sanitize_source_name(const std::string& name) {
        if (name.empty()) return "manual_input";
        std::string out;
        out.reserve(64);
        for (unsigned char c : name) {
            if (out.size() >= 64) break;
            if (std::isalnum(c) || c == '_' || c == '-' || c == '.' || c == ' ') {
                out.push_back(static_cast<char>(c));
            }
        }
        return out.empty() ? "manual_input" : out;
    }

    // 64-bit FNV-1a non-reversible digest for identifying repeated matches without keeping raw values.
    static std::string compute_digest(const std::string& value) {
        uint64_t digest = 14695981039346656037ULL;
        for (unsigned char c : value) {
            digest ^= c;
            digest *= 1099511628211ULL;
        }
        std::ostringstream oss;
        oss << std::hex << std::setw(16) << std::setfill('0') << digest;
        return oss.str();
    }
};

struct DetectionRule {
    std::string id;
    SensitiveCategory category;
    std::string rule_name;
    std::string reason;
    std::string recommended_action;
    std::regex pattern;
    size_t capture_group = 0;
    double confidence = 0.90;
    int default_severity = 50;
    std::string hint; // Optional literal hint checked before running pattern matching
    bool hint_case_insensitive = false;
    bool requires_card_check = false;
    bool requires_phone_length = false;
    bool requires_ssn_prefix = false;
};

// Central registry of pattern-based detection rules and quick metadata lookup.
class RuleCatalog {
public:
    static const std::vector<DetectionRule>& all_rules() {
        static const std::vector<DetectionRule> rules = {
            {
                "email_addr", SensitiveCategory::Email, "Email Address",
                "Matched standard local-part@domain email format.",
                "Apply partial or full masking before sharing contact details.",
                std::regex(R"(\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})"),
                0, 0.95, 45, "@", false, false, false, false
            },
            {
                "card_number", SensitiveCategory::CreditCard, "Credit/Debit Card (Check Digit Verified)",
                "Matched a 13–19 digit payment card sequence that passed checksum validation.",
                "Mask or redact payment card numbers before storing or sending.",
                std::regex(R"(\b(?:\d[ \-]?){13,19}\b)"),
                0, 0.98, 85, "", false, true, false, false
            },
            {
                "phone_num", SensitiveCategory::Phone, "Phone Number",
                "Matched a phone-number format containing 10 to 15 digits.",
                "Mask phone numbers unless required by the recipient.",
                std::regex(R"((?:\+\d{1,3}[\s\-.]?)?(?:\(\d{2,4}\)|\d{3})[\s\-.]?\d{3,4}[\s\-.]?\d{4}\b)"),
                0, 0.85, 50, "", false, false, true, false
            },
            {
                "us_ssn", SensitiveCategory::GovtId, "US SSN",
                "Matched 3-2-4 numeric pattern with valid non-reserved area prefix.",
                "Redact government identification numbers immediately.",
                std::regex(R"(\b\d{3}-\d{2}-\d{4}\b)"),
                0, 0.92, 90, "-", false, false, false, true
            },
            {
                "in_pan", SensitiveCategory::GovtId, "Indian PAN Card",
                "Matched 5 uppercase letters, 4 digits, and 1 uppercase letter.",
                "Redact government identification numbers before sharing.",
                std::regex(R"(\b[A-Z]{5}[0-9]{4}[A-Z]\b)"),
                0, 0.90, 85, "", false, false, false, false
            },
            {
                "in_aadhaar", SensitiveCategory::GovtId, "Aadhaar Number",
                "Matched 12-digit identifier grouped as 4-4-4 digits.",
                "Redact government identification numbers before sharing.",
                std::regex(R"(\b\d{4}\s\d{4}\s\d{4}\b)"),
                0, 0.85, 88, " ", false, false, false, false
            },
            {
                "iban_acct", SensitiveCategory::BankAccount, "IBAN Account",
                "Matched international bank account format (country code, check digits, BBAN).",
                "Mask or tokenize financial account numbers before transmitting.",
                std::regex(R"(\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b)"),
                0, 0.90, 80, "", false, false, false, false
            },
            {
                "keyword_acct", SensitiveCategory::BankAccount, "Bank Account / Routing Number",
                "Matched an 8–17 digit number following account, acct, routing, or iban.",
                "Mask or tokenize financial account numbers before transmitting.",
                std::regex(R"((?:account|acct|routing|iban)\s*[:=#]?\s*([0-9]{8,17})\b)", std::regex::icase),
                1, 0.88, 78, "", false, false, false, false
            },
            {
                "exposed_pwd", SensitiveCategory::Password, "Exposed Password/Secret",
                "Matched a secret value assigned after password, passwd, pwd, secret, or passphrase.",
                "Remove plaintext passwords and rotate compromised credentials.",
                std::regex(R"((?:password|passwd|pwd|secret|passphrase)\s*[:=]\s*["']?([^\s"',;]{4,64})["']?)", std::regex::icase),
                1, 0.93, 95, "", false, false, false, false
            },
            {
                "aws_key", SensitiveCategory::ApiKey, "AWS Access Key",
                "Matched AWS access key ID prefix (AKIA) followed by 16 alphanumeric characters.",
                "Revoke and rotate the exposed key immediately.",
                std::regex(R"(\bAKIA[0-9A-Z]{16}\b)"),
                0, 0.99, 98, "AKIA", false, false, false, false
            },
            {
                "github_token", SensitiveCategory::ApiKey, "GitHub Personal Access Token",
                "Matched GitHub token prefix (ghp_/gho_/ghu_/ghs_/ghr_).",
                "Revoke the token and generate a replacement in GitHub settings.",
                std::regex(R"(\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b)"),
                0, 0.99, 98, "gh", false, false, false, false
            },
            {
                "stripe_key", SensitiveCategory::ApiKey, "Stripe API Key",
                "Matched Stripe live/test key prefix (sk_/pk_).",
                "Rotate the Stripe key and store secrets in environment variables.",
                std::regex(R"(\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b)"),
                0, 0.99, 98, "k_", false, false, false, false
            },
            {
                "jwt_token", SensitiveCategory::ApiKey, "JWT Bearer Token",
                "Matched three-segment Base64URL JSON Web Token format.",
                "Redact the token before sharing logs or debugging output.",
                std::regex(R"(\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b)"),
                0, 0.97, 92, "eyJ", false, false, false, false
            },
            {
                "generic_key", SensitiveCategory::ApiKey, "Generic API Key / Token",
                "Matched a long token following api_key, apikey, access_token, auth_token, or bearer.",
                "Rotate the token and remove it from plaintext content.",
                std::regex(R"((?:api_key|apikey|access_token|auth_token|bearer)\s*[:=]\s*["']?([A-Za-z0-9_\-\.]{16,})["']?)", std::regex::icase),
                1, 0.90, 90, "", false, false, false, false
            }
        };
        return rules;
    }

    static const DetectionRule* find_by_id(const std::string& rule_id) {
        static const std::unordered_map<std::string, const DetectionRule*> index = [] {
            std::unordered_map<std::string, const DetectionRule*> map;
            for (const auto& rule : all_rules()) map[rule.id] = &rule;
            return map;
        }();
        auto it = index.find(rule_id);
        return it != index.end() ? it->second : nullptr;
    }
};

// Scans sanitized text using active rules and produces privacy-safe detection records.
class ScanManager {
public:
    static bool is_valid_card_number(const std::string& digits) {
        if (digits.size() < 13 || digits.size() > 19) return false;
        int sum = 0;
        bool double_digit = false;
        for (size_t i = digits.size(); i > 0; --i) {
            char ch = digits[i - 1];
            if (!std::isdigit(static_cast<unsigned char>(ch))) return false;
            int digit = ch - '0';
            if (double_digit) {
                digit *= 2;
                if (digit > 9) digit -= 9;
            }
            sum += digit;
            double_digit = !double_digit;
        }
        return (sum % 10) == 0;
    }

    static std::string make_masked_preview(const std::string& raw, SensitiveCategory category) {
        if (raw.size() <= 4) return "****";
        if (category == SensitiveCategory::Email) {
            auto at = raw.find('@');
            if (at != std::string::npos && at > 1) {
                return raw.substr(0, 1) + "***" + raw.substr(at);
            }
        }
        if (category == SensitiveCategory::CreditCard ||
            category == SensitiveCategory::Phone ||
            category == SensitiveCategory::GovtId) {
            return std::string(raw.size() - 4, '*') + raw.substr(raw.size() - 4);
        }
        return raw.substr(0, 2) + std::string(std::min<size_t>(raw.size() - 2, 8), '*');
    }

    static std::vector<DetectionMatch> scan_text(const std::string& text, const ProtectionConfig& config) {
        std::vector<DetectionMatch> findings;
        int next_id = 0;

        for (const auto& rule : RuleCatalog::all_rules()) {
            if (!is_enabled(config, rule.category)) continue;
            if (!rule.hint.empty() && text.find(rule.hint) == std::string::npos) continue;

            if (rule.id == "email_addr") {
                scan_emails_linear(text, rule, config, findings, next_id);
                continue;
            }

            for (std::sregex_iterator it(text.begin(), text.end(), rule.pattern), end; it != end; ++it) {
                if (it->size() <= rule.capture_group) continue;
                size_t start = static_cast<size_t>(it->position(rule.capture_group));
                size_t length = static_cast<size_t>(it->length(rule.capture_group));
                size_t finish = start + length;
                if (start >= finish || finish > text.size()) continue;

                std::string raw = text.substr(start, length);
                if (!passes_validation(rule, raw)) continue;
                append_finding(findings, next_id, rule, config, start, finish, raw);
            }
        }
        return findings;
    }

private:
    static bool is_email_local_char(unsigned char c) {
        return std::isalnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
    }

    static bool is_email_domain_char(unsigned char c) {
        return std::isalnum(c) || c == '.' || c == '-';
    }

    static void append_finding(
        std::vector<DetectionMatch>& findings,
        int& next_id,
        const DetectionRule& rule,
        const ProtectionConfig& config,
        size_t start,
        size_t finish,
        const std::string& raw
    ) {
        DetectionMatch match;
        match.id = "det_" + std::to_string(++next_id);
        match.category = rule.category;
        match.rule_name = rule.rule_name;
        match.reason = rule.reason;
        match.recommended_action = rule.recommended_action;
        match.start_pos = start;
        match.end_pos = finish;
        match.confidence = rule.confidence;
        match.severity = compute_severity(config, rule.category, rule.default_severity);
        match.masked_preview = make_masked_preview(raw, rule.category);
        match.value_hash = InputSanitizer::compute_digest(raw);
        findings.push_back(std::move(match));
    }

    // Linear-time '@' anchored scan prevents slow backtracking on very large uninterrupted text.
    static void scan_emails_linear(
        const std::string& text,
        const DetectionRule& rule,
        const ProtectionConfig& config,
        std::vector<DetectionMatch>& findings,
        int& next_id
    ) {
        size_t pos = 0;
        while ((pos = text.find('@', pos)) != std::string::npos) {
            size_t start = pos;
            while (start > 0 && is_email_local_char(static_cast<unsigned char>(text[start - 1]))) {
                --start;
            }
            size_t finish = pos + 1;
            while (finish < text.size() && is_email_domain_char(static_cast<unsigned char>(text[finish]))) {
                ++finish;
            }
            while (finish > pos + 1 && (text[finish - 1] == '.' || text[finish - 1] == '-')) {
                --finish;
            }
            while (start < pos && (text[start] == '.' || text[start] == '-')) {
                ++start;
            }
            if (start < pos && finish > pos + 3) {
                std::string domain = text.substr(pos + 1, finish - (pos + 1));
                size_t dot = domain.rfind('.');
                bool valid_tld = dot != std::string::npos && dot > 0 && (domain.size() - dot - 1) >= 2;
                if (valid_tld) {
                    for (size_t i = dot + 1; i < domain.size(); ++i) {
                        if (!std::isalpha(static_cast<unsigned char>(domain[i]))) {
                            valid_tld = false;
                            break;
                        }
                    }
                }
                if (valid_tld) {
                    append_finding(findings, next_id, rule, config, start, finish, text.substr(start, finish - start));
                    pos = finish;
                    continue;
                }
            }
            ++pos;
        }
    }
    static bool is_enabled(const ProtectionConfig& config, SensitiveCategory category) {
        auto it = config.enabled_categories.find(category_to_string(category));
        return it == config.enabled_categories.end() || it->second;
    }

    static int compute_severity(const ProtectionConfig& config, SensitiveCategory category, int fallback) {
        auto it = config.category_weights.find(category_to_string(category));
        if (it == config.category_weights.end()) return fallback;
        return std::min(100, std::max(10, it->second * 2));
    }

    static bool passes_validation(const DetectionRule& rule, const std::string& raw) {
        if (rule.requires_card_check) {
            std::string digits;
            digits.reserve(raw.size());
            for (char c : raw) {
                if (std::isdigit(static_cast<unsigned char>(c))) digits.push_back(c);
            }
            return is_valid_card_number(digits);
        }
        if (rule.requires_phone_length) {
            int digits = 0;
            for (char c : raw) {
                if (std::isdigit(static_cast<unsigned char>(c))) ++digits;
            }
            return digits >= 10 && digits <= 15;
        }
        if (rule.requires_ssn_prefix) {
            if (raw.size() < 3) return false;
            std::string prefix = raw.substr(0, 3);
            return prefix != "000" && prefix != "666" && prefix[0] != '9';
        }
        return true;
    }
};

} // namespace pdg
