#pragma once

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pdg {

enum class SensitiveCategory {
    Email,
    Phone,
    CreditCard,
    BankAccount,
    GovtId,
    Password,
    ApiKey,
    Unknown
};

enum class RiskLevel {
    Low,
    Medium,
    High,
    Critical
};

enum class MaskingStrategy {
    Partial,
    Full,
    Redact,
    Tokenize
};

inline std::string category_to_string(SensitiveCategory category) {
    switch (category) {
        case SensitiveCategory::Email: return "email";
        case SensitiveCategory::Phone: return "phone";
        case SensitiveCategory::CreditCard: return "credit_card";
        case SensitiveCategory::BankAccount: return "bank_account";
        case SensitiveCategory::GovtId: return "govt_id";
        case SensitiveCategory::Password: return "password";
        case SensitiveCategory::ApiKey: return "api_key";
        default: return "unknown";
    }
}

inline SensitiveCategory string_to_category(const std::string& value) {
    if (value == "email" || value == "EMAIL") return SensitiveCategory::Email;
    if (value == "phone" || value == "PHONE") return SensitiveCategory::Phone;
    if (value == "credit_card" || value == "CREDIT_CARD" || value == "CARD") return SensitiveCategory::CreditCard;
    if (value == "bank_account" || value == "BANK_ACCOUNT") return SensitiveCategory::BankAccount;
    if (value == "govt_id" || value == "GOVT_ID" || value == "GOV_ID") return SensitiveCategory::GovtId;
    if (value == "password" || value == "PASSWORD") return SensitiveCategory::Password;
    if (value == "api_key" || value == "API_KEY") return SensitiveCategory::ApiKey;
    return SensitiveCategory::Unknown;
}

inline std::string risk_level_to_string(RiskLevel level) {
    switch (level) {
        case RiskLevel::Low: return "Low";
        case RiskLevel::Medium: return "Medium";
        case RiskLevel::High: return "High";
        case RiskLevel::Critical: return "Critical";
    }
    return "Low";
}

inline RiskLevel string_to_risk_level(const std::string& value) {
    if (value == "Critical") return RiskLevel::Critical;
    if (value == "High") return RiskLevel::High;
    if (value == "Medium") return RiskLevel::Medium;
    return RiskLevel::Low;
}

inline std::string masking_strategy_to_string(MaskingStrategy strategy) {
    switch (strategy) {
        case MaskingStrategy::Partial: return "partial";
        case MaskingStrategy::Full: return "full";
        case MaskingStrategy::Redact: return "redact";
        case MaskingStrategy::Tokenize: return "tokenize";
    }
    return "partial";
}

inline MaskingStrategy string_to_masking_strategy(const std::string& value) {
    if (value == "full") return MaskingStrategy::Full;
    if (value == "redact") return MaskingStrategy::Redact;
    if (value == "tokenize" || value == "hash") return MaskingStrategy::Tokenize;
    return MaskingStrategy::Partial;
}

struct DetectionMatch {
    std::string id;
    SensitiveCategory category = SensitiveCategory::Unknown;
    std::string rule_name;
    std::string reason;
    std::string recommended_action;
    size_t start_pos = 0;
    size_t end_pos = 0;
    double confidence = 1.0;
    int severity = 0; // 0-100
    std::string masked_preview;
    std::string value_hash; // Non-reversible digest; raw value is never persisted
};

struct RiskAssessment {
    int overall_score = 0; // 0-100
    RiskLevel level = RiskLevel::Low;
    std::unordered_map<std::string, int> category_counts;
    std::string summary;
    std::vector<std::string> recommendations;
};

struct ProtectionConfig {
    MaskingStrategy default_strategy = MaskingStrategy::Partial;
    bool store_raw_sensitive_data = false; // Privacy-first invariant; history stores metadata only
    int low_threshold = 25;
    int medium_threshold = 50;
    int high_threshold = 75;
    std::unordered_map<std::string, int> category_weights = {
        {"email", 15},
        {"phone", 20},
        {"credit_card", 40},
        {"bank_account", 35},
        {"govt_id", 45},
        {"password", 50},
        {"api_key", 50}
    };
    std::unordered_map<std::string, bool> enabled_categories = {
        {"email", true},
        {"phone", true},
        {"credit_card", true},
        {"bank_account", true},
        {"govt_id", true},
        {"password", true},
        {"api_key", true}
    };
};

struct ValidationResult {
    bool valid = false;
    std::string error;
    std::string sanitized_text;
};

struct ScanResult {
    std::string scan_id;
    std::string timestamp;
    std::string source_name;
    size_t input_length = 0;
    std::vector<DetectionMatch> matches;
    RiskAssessment risk;
    std::string masked_text;
    double duration_ms = 0.0;
};

struct ScanHistoryEntry {
    std::string scan_id;
    std::string timestamp;
    std::string source_name;
    size_t input_length = 0;
    size_t total_findings = 0;
    int risk_score = 0;
    RiskLevel risk_level = RiskLevel::Low;
    std::unordered_map<std::string, int> category_counts;
    double duration_ms = 0.0;
};

struct AnalyticsSummary {
    size_t total_scans = 0;
    size_t total_findings = 0;
    size_t total_bytes_scanned = 0;
    double average_risk_score = 0.0;
    double average_duration_ms = 0.0;
    std::unordered_map<std::string, int> category_totals;
    std::unordered_map<std::string, int> risk_level_counts;
};

// Lightweight JSON value used for REST messages and local history persistence.
class JsonValue {
public:
    enum class Type { Null, Bool, Number, String, Array, Object };
    using Array = std::vector<JsonValue>;
    using Object = std::map<std::string, JsonValue>;

    static constexpr int MAX_PARSE_DEPTH = 64;

    JsonValue() = default;
    JsonValue(std::nullptr_t) : type_(Type::Null) {}
    JsonValue(bool value) : type_(Type::Bool), bool_val_(value) {}
    JsonValue(int value) : type_(Type::Number), num_val_(static_cast<double>(value)) {}
    JsonValue(size_t value) : type_(Type::Number), num_val_(static_cast<double>(value)) {}
    JsonValue(double value) : type_(Type::Number), num_val_(value) {}
    JsonValue(const char* value) : type_(Type::String), str_val_(value ? value : "") {}
    JsonValue(std::string value) : type_(Type::String), str_val_(std::move(value)) {}
    JsonValue(Array value) : type_(Type::Array), arr_val_(std::move(value)) {}
    JsonValue(Object value) : type_(Type::Object), obj_val_(std::move(value)) {}

    static JsonValue array() { return JsonValue(Array{}); }
    static JsonValue object() { return JsonValue(Object{}); }

    bool is_null() const { return type_ == Type::Null; }
    bool is_bool() const { return type_ == Type::Bool; }
    bool is_number() const { return type_ == Type::Number; }
    bool is_string() const { return type_ == Type::String; }
    bool is_array() const { return type_ == Type::Array; }
    bool is_object() const { return type_ == Type::Object; }

    bool as_bool(bool fallback = false) const { return is_bool() ? bool_val_ : fallback; }
    double as_double(double fallback = 0.0) const { return is_number() ? num_val_ : fallback; }
    int as_int(int fallback = 0) const { return is_number() ? static_cast<int>(num_val_) : fallback; }

    const std::string& as_string() const {
        static const std::string empty;
        return is_string() ? str_val_ : empty;
    }
    const Array& as_array() const {
        static const Array empty;
        return is_array() ? arr_val_ : empty;
    }
    const Object& as_object() const {
        static const Object empty;
        return is_object() ? obj_val_ : empty;
    }

    void push_back(JsonValue value) {
        if (type_ != Type::Array) {
            type_ = Type::Array;
            arr_val_.clear();
        }
        arr_val_.push_back(std::move(value));
    }

    JsonValue& operator[](const std::string& key) {
        if (type_ != Type::Object) {
            type_ = Type::Object;
            obj_val_.clear();
        }
        return obj_val_[key];
    }

    bool contains(const std::string& key) const {
        return is_object() && obj_val_.find(key) != obj_val_.end();
    }

    const JsonValue& get(const std::string& key) const {
        static const JsonValue null_value;
        if (!is_object()) return null_value;
        auto it = obj_val_.find(key);
        return it != obj_val_.end() ? it->second : null_value;
    }

    static std::string escape_string(const std::string& input) {
        std::string out;
        out.reserve(input.size() + 8);
        for (unsigned char c : input) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        std::ostringstream oss;
                        oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                        out += oss.str();
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
            }
        }
        return out;
    }

    std::string dump() const {
        switch (type_) {
            case Type::Null: return "null";
            case Type::Bool: return bool_val_ ? "true" : "false";
            case Type::Number: {
                std::ostringstream oss;
                if (num_val_ == static_cast<double>(static_cast<long long>(num_val_))) {
                    oss << static_cast<long long>(num_val_);
                } else {
                    oss << std::fixed << std::setprecision(2) << num_val_;
                }
                return oss.str();
            }
            case Type::String: return "\"" + escape_string(str_val_) + "\"";
            case Type::Array: {
                std::string out = "[";
                for (size_t i = 0; i < arr_val_.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    out += arr_val_[i].dump();
                }
                out.push_back(']');
                return out;
            }
            case Type::Object: {
                std::string out = "{";
                bool first = true;
                for (const auto& entry : obj_val_) {
                    if (!first) out.push_back(',');
                    first = false;
                    out += "\"" + escape_string(entry.first) + "\":" + entry.second.dump();
                }
                out.push_back('}');
                return out;
            }
        }
        return "null";
    }

    static JsonValue parse(const std::string& input) {
        size_t pos = 0;
        JsonValue value = parse_value(input, pos, 0);
        skip_ws(input, pos);
        if (pos != input.size()) {
            throw std::runtime_error("Unexpected trailing characters in JSON");
        }
        return value;
    }

private:
    Type type_ = Type::Null;
    bool bool_val_ = false;
    double num_val_ = 0.0;
    std::string str_val_;
    Array arr_val_;
    Object obj_val_;

    static void skip_ws(const std::string& s, size_t& pos) {
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
    }

    static void append_utf8(std::string& out, unsigned int cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    static JsonValue parse_value(const std::string& s, size_t& pos, int depth) {
        if (depth > MAX_PARSE_DEPTH) {
            throw std::runtime_error("JSON nesting depth exceeded");
        }
        skip_ws(s, pos);
        if (pos >= s.size()) throw std::runtime_error("Unexpected end of JSON");
        char c = s[pos];
        if (c == 'n' && s.compare(pos, 4, "null") == 0) { pos += 4; return JsonValue(nullptr); }
        if (c == 't' && s.compare(pos, 4, "true") == 0) { pos += 4; return JsonValue(true); }
        if (c == 'f' && s.compare(pos, 5, "false") == 0) { pos += 5; return JsonValue(false); }
        if (c == '"') return JsonValue(parse_string(s, pos));
        if (c == '[') return parse_array(s, pos, depth + 1);
        if (c == '{') return parse_object(s, pos, depth + 1);
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parse_number(s, pos);
        throw std::runtime_error("Unexpected character in JSON");
    }

    static std::string parse_string(const std::string& s, size_t& pos) {
        ++pos; // skip opening quote
        std::string out;
        while (pos < s.size()) {
            char c = s[pos++];
            if (c == '"') return out;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos >= s.size()) throw std::runtime_error("Unterminated escape in JSON");
            char esc = s[pos++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u':
                    if (pos + 4 > s.size()) throw std::runtime_error("Invalid unicode escape in JSON");
                    append_utf8(out, static_cast<unsigned int>(std::stoul(s.substr(pos, 4), nullptr, 16)));
                    pos += 4;
                    break;
                default: out.push_back(esc); break;
            }
        }
        throw std::runtime_error("Unterminated string in JSON");
    }

    static JsonValue parse_number(const std::string& s, size_t& pos) {
        size_t start = pos;
        if (s[pos] == '-') ++pos;
        while (pos < s.size()) {
            char ch = s[pos];
            if (std::isdigit(static_cast<unsigned char>(ch)) || ch == '.' || ch == 'e' || ch == 'E' || ch == '+' || ch == '-') {
                ++pos;
            } else {
                break;
            }
        }
        return JsonValue(std::stod(s.substr(start, pos - start)));
    }

    static JsonValue parse_array(const std::string& s, size_t& pos, int depth) {
        ++pos; // skip '['
        Array arr;
        skip_ws(s, pos);
        if (pos < s.size() && s[pos] == ']') { ++pos; return JsonValue(arr); }
        while (pos < s.size()) {
            arr.push_back(parse_value(s, pos, depth));
            skip_ws(s, pos);
            if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
            if (pos < s.size() && s[pos] == ']') { ++pos; return JsonValue(arr); }
            throw std::runtime_error("Expected ',' or ']' in JSON array");
        }
        throw std::runtime_error("Unterminated JSON array");
    }

    static JsonValue parse_object(const std::string& s, size_t& pos, int depth) {
        ++pos; // skip '{'
        Object obj;
        skip_ws(s, pos);
        if (pos < s.size() && s[pos] == '}') { ++pos; return JsonValue(obj); }
        while (pos < s.size()) {
            skip_ws(s, pos);
            if (pos >= s.size() || s[pos] != '"') throw std::runtime_error("Expected string key in JSON object");
            std::string key = parse_string(s, pos);
            skip_ws(s, pos);
            if (pos >= s.size() || s[pos] != ':') throw std::runtime_error("Expected ':' in JSON object");
            ++pos;
            obj[key] = parse_value(s, pos, depth);
            skip_ws(s, pos);
            if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
            if (pos < s.size() && s[pos] == '}') { ++pos; return JsonValue(obj); }
            throw std::runtime_error("Expected ',' or '}' in JSON object");
        }
        throw std::runtime_error("Unterminated JSON object");
    }
};

} // namespace pdg
