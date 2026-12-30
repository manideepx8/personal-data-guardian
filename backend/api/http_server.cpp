#include "http_server.hpp"
#include "../core/impersonation_checker.hpp"
#include "../core/phishing_analyzer.hpp"
#include "../core/profile_discovery.hpp"
#include "../core/risk_guard.hpp"
#include "../core/scan_engine.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #include <winsock2.h>
  #include <ws2tcpip.h>
  using socket_t = SOCKET;
  #define CLOSE_SOCKET closesocket
  #define INVALID_SOCK INVALID_SOCKET
#else
  #include <arpa/inet.h>
  #include <netinet/in.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <unistd.h>
  using socket_t = int;
  #define CLOSE_SOCKET close
  #define INVALID_SOCK -1
#endif

namespace pdg {

namespace {

constexpr size_t MAX_HTTP_BODY_BYTES = 12 * 1024 * 1024; // 12 MB envelope for 10 MB text

std::string current_iso_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t raw_time = std::chrono::system_clock::to_time_t(now);
    std::tm utc_tm{};
#ifdef _WIN32
    gmtime_s(&utc_tm, &raw_time);
#else
    gmtime_r(&raw_time, &utc_tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string status_text(int code) {
    switch (code) {
        case 200: return "OK";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        default: return "OK";
    }
}

std::string to_lower_copy(const std::string& input) {
    std::string out = input;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string make_error_json(const std::string& message) {
    JsonValue err = JsonValue::object();
    err["error"] = message;
    return err.dump();
}

bool is_safe_scan_id(const std::string& id) {
    if (id.empty() || id.size() > 64) return false;
    return std::all_of(id.begin(), id.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '_' || c == '-';
    });
}

std::string trim_copy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string sanitize_owner_lookup_handle(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    bool prev_sep = false;
    for (unsigned char c : raw) {
        if (c == '@' && out.empty()) continue;
        if (std::isalnum(c) || c == '.' || c == '-' || c == '_') {
            out.push_back(static_cast<char>(std::tolower(c)));
            prev_sep = (c == '_');
        } else if (!out.empty() && !prev_sep) {
            out.push_back('_');
            prev_sep = true;
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.size() > ProfileDiscoveryService::MAX_USERNAME_LEN) {
        out.resize(ProfileDiscoveryService::MAX_USERNAME_LEN);
    }
    return out;
}

std::string url_decode(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '+') {
            out.push_back(' ');
        } else if (in[i] == '%' && i + 2 < in.size()) {
            auto hex_val = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int hi = hex_val(in[i + 1]);
            int lo = hex_val(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(in[i]);
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

std::unordered_map<std::string, std::string> parse_query_params(const std::string& qs) {
    std::unordered_map<std::string, std::string> params;
    size_t pos = 0;
    while (pos < qs.size()) {
        size_t amp = qs.find('&', pos);
        std::string pair = (amp == std::string::npos) ? qs.substr(pos) : qs.substr(pos, amp - pos);
        size_t eq = pair.find('=');
        if (eq != std::string::npos) {
            std::string key = url_decode(pair.substr(0, eq));
            std::string val = url_decode(pair.substr(eq + 1));
            if (!key.empty()) params[key] = val;
        } else if (!pair.empty()) {
            params[url_decode(pair)] = "";
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return params;
}

std::unordered_map<std::string, std::string> parse_cookie_header(const std::string& raw) {
    std::unordered_map<std::string, std::string> cookies;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t semi = raw.find(';', pos);
        std::string item = (semi == std::string::npos) ? raw.substr(pos) : raw.substr(pos, semi - pos);
        size_t eq = item.find('=');
        if (eq != std::string::npos) {
            std::string name = trim_copy(item.substr(0, eq));
            std::string val = trim_copy(item.substr(eq + 1));
            if (!name.empty()) cookies[name] = val;
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return cookies;
}

HttpRequestContext parse_request_headers(const std::string& headers, const std::string& query_string) {
    HttpRequestContext ctx;
    ctx.query_params = parse_query_params(query_string);
    std::istringstream iss(headers);
    std::string line;
    std::getline(iss, line); // Skip request line
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = to_lower_copy(trim_copy(line.substr(0, colon)));
        std::string val = trim_copy(line.substr(colon + 1));
        if (name == "cookie") {
            auto parsed = parse_cookie_header(val);
            for (auto& kv : parsed) ctx.cookies[kv.first] = std::move(kv.second);
        } else if (name == "authorization") {
            ctx.authorization = val;
        } else if (name == "x-admin-token") {
            ctx.x_admin_token = val;
        } else if (name == "x-forwarded-proto" && to_lower_copy(val) == "https") {
            ctx.is_https = true;
        }
    }
    return ctx;
}

std::string extract_bearer_token(const std::string& auth_header) {
    std::string trimmed = trim_copy(auth_header);
    if (trimmed.size() > 7) {
        std::string prefix = to_lower_copy(trimmed.substr(0, 7));
        if (prefix == "bearer ") {
            return trim_copy(trimmed.substr(7));
        }
    }
    return "";
}

std::string extract_session_token(const HttpRequestContext& ctx) {
    auto it = ctx.cookies.find("pdg_session");
    if (it != ctx.cookies.end() && !it->second.empty()) {
        return it->second;
    }
    return extract_bearer_token(ctx.authorization);
}

std::string extract_admin_token(const HttpRequestContext& ctx) {
    if (!ctx.x_admin_token.empty()) {
        return ctx.x_admin_token;
    }
    return extract_bearer_token(ctx.authorization);
}

bool should_set_secure_cookie(const HttpRequestContext& ctx) {
    if (ctx.is_https) return true;
    if (const char* env_val = std::getenv("PDG_SECURE_COOKIES")) {
        return std::string(env_val) == "1";
    }
    return false;
}

std::string build_session_cookie(const std::string& token, bool clear, bool is_secure) {
    std::ostringstream oss;
    if (clear) {
        oss << "pdg_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0";
    } else {
        oss << "pdg_session=" << token << "; Path=/; HttpOnly; SameSite=Strict; Max-Age="
            << OwnerAuthService::SESSION_TTL_SECONDS;
    }
    if (is_secure) {
        oss << "; Secure";
    }
    return oss.str();
}

void set_socket_timeout(socket_t sock, int seconds) {
#ifdef _WIN32
    DWORD timeout_ms = static_cast<DWORD>(seconds * 1000);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
#else
    timeval tv{};
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
}

int extract_max_scan_counter(const HistoryStore& history) {
    int max_id = 0;
    for (const auto& entry : history.get_all()) {
        if (entry.scan_id.rfind("scan_", 0) == 0 && entry.scan_id.size() > 5) {
            const std::string suffix = entry.scan_id.substr(5);
            bool all_digits = std::all_of(suffix.begin(), suffix.end(), [](unsigned char c) {
                return std::isdigit(c) != 0;
            });
            if (all_digits) {
                try {
                    int val = std::stoi(suffix);
                    if (val > max_id) max_id = val;
                } catch (...) {
                    // Ignore out-of-range numeric suffixes
                }
            }
        }
    }
    return max_id;
}

} // namespace

HttpServer::HttpServer(int port, std::string frontend_dir, HistoryStore& history)
    : port_(port),
      frontend_dir_(std::move(frontend_dir)),
      history_(history),
      owned_owner_auth_(std::make_unique<OwnerAuthService>(
          "data/owner_vault.json", "data/.search_pepper", false)),
      owner_auth_(owned_owner_auth_.get()),
      require_owner_session_(false),
      scan_counter_(extract_max_scan_counter(history_)) {}

HttpServer::HttpServer(int port, std::string frontend_dir, HistoryStore& history, OwnerAuthService& owner_auth)
    : port_(port),
      frontend_dir_(std::move(frontend_dir)),
      history_(history),
      owner_auth_(&owner_auth),
      require_owner_session_(true),
      scan_counter_(extract_max_scan_counter(history_)) {}

void HttpServer::set_require_owner_session(bool required) {
    require_owner_session_ = required;
}

HttpServer::~HttpServer() {
    stop();
}

void HttpServer::stop() {
    running_ = false;
}

void HttpServer::configure_rate_limit(int window_seconds, size_t max_requests) {
    rate_limiter_.configure(window_seconds, max_requests);
}

void HttpServer::reset_rate_limit() {
    rate_limiter_.reset();
}

RateLimitStatus HttpServer::get_rate_limit_status() const {
    return rate_limiter_.peek_status();
}

ProtectionConfig HttpServer::snapshot_config() const {
    std::lock_guard<std::mutex> lock(config_mtx_);
    return config_;
}

void HttpServer::record_history(
    const std::string& source_name,
    size_t input_length,
    size_t total_findings,
    int risk_score,
    RiskLevel risk_level,
    std::unordered_map<std::string, int> category_counts,
    double duration_ms
) {
    ScanResult entry;
    entry.scan_id = "scan_" + std::to_string(++scan_counter_);
    entry.timestamp = current_iso_timestamp();
    entry.source_name = source_name;
    entry.input_length = input_length;
    // HistoryStore persists only matches.size() as total_findings; never store raw inputs or previews here.
    entry.matches.resize(total_findings);
    entry.risk.overall_score = std::min(100, std::max(0, risk_score));
    entry.risk.level = risk_level;
    entry.risk.category_counts = std::move(category_counts);
    entry.duration_ms = duration_ms;
    history_.add_entry(entry);
}

std::string HttpServer::get_mime_type(const std::string& path) const {
    auto dot = path.rfind('.');
    if (dot == std::string::npos) return "application/octet-stream";
    std::string ext = to_lower_copy(path.substr(dot));
    if (ext == ".html") return "text/html; charset=utf-8";
    if (ext == ".css") return "text/css; charset=utf-8";
    if (ext == ".js") return "application/javascript; charset=utf-8";
    if (ext == ".json") return "application/json; charset=utf-8";
    if (ext == ".svg") return "image/svg+xml";
    if (ext == ".png") return "image/png";
    if (ext == ".ico") return "image/x-icon";
    return "application/octet-stream";
}

std::string HttpServer::build_cors_origin(const std::string& headers_lower) const {
    std::string allowed_localhost = "http://localhost:" + std::to_string(port_);
    std::string allowed_loopback = "http://127.0.0.1:" + std::to_string(port_);
    auto pos = headers_lower.find("\norigin:");
    if (pos == std::string::npos) return allowed_localhost;
    auto start = headers_lower.find(':', pos) + 1;
    auto end = headers_lower.find('\r', start);
    if (end == std::string::npos) end = headers_lower.find('\n', start);
    std::string origin = headers_lower.substr(start, end == std::string::npos ? std::string::npos : end - start);
    origin.erase(0, origin.find_first_not_of(" \t"));
    origin.erase(origin.find_last_not_of(" \t") + 1);
    if (origin == allowed_loopback) return allowed_loopback;
    return allowed_localhost;
}

std::string HttpServer::read_static_file(
    const std::string& rel_path,
    int& status_code,
    std::string& content_type
) const {
    if (rel_path.find("..") != std::string::npos || rel_path.find('\\') != std::string::npos || rel_path.find('\0') != std::string::npos) {
        status_code = 400;
        content_type = "text/plain";
        return "Invalid path";
    }

    std::string clean = rel_path;
    if (clean == "/" || clean.empty()) clean = "index.html";
    else if (clean.front() == '/') clean = clean.substr(1);

    try {
        std::filesystem::path base_dir = std::filesystem::weakly_canonical(frontend_dir_);
        std::filesystem::path candidate = std::filesystem::weakly_canonical(base_dir / clean);
        std::string base_str = base_dir.string();
        std::string cand_str = candidate.string();
        if (cand_str.rfind(base_str, 0) != 0) {
            status_code = 403;
            content_type = "text/plain";
            return "Forbidden";
        }
        if (!std::filesystem::exists(candidate) || std::filesystem::is_directory(candidate)) {
            status_code = 404;
            content_type = "text/plain";
            return "Not Found";
        }
        std::ifstream file(candidate, std::ios::binary);
        if (!file.is_open()) {
            status_code = 500;
            content_type = "text/plain";
            return "Failed to read file";
        }
        std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        status_code = 200;
        content_type = get_mime_type(clean);
        return content;
    } catch (...) {
        status_code = 400;
        content_type = "text/plain";
        return "Invalid path";
    }
}

std::string HttpServer::handle_api_request(
    const std::string& method,
    const std::string& path,
    const std::string& body,
    int& status_code
) {
    HttpRequestContext ctx;
    std::string clean_path = path;
    auto qpos = path.find('?');
    if (qpos != std::string::npos) {
        clean_path = path.substr(0, qpos);
        ctx.query_params = parse_query_params(path.substr(qpos + 1));
    }
    HttpResponseMeta meta;
    return handle_api_request_ex(method, clean_path, body, ctx, status_code, meta);
}

std::string HttpServer::handle_api_request_ex(
    const std::string& method,
    const std::string& path,
    const std::string& body,
    const HttpRequestContext& ctx,
    int& status_code,
    HttpResponseMeta& meta
) {
    if (method == "OPTIONS") {
        status_code = 204;
        return "";
    }

    // Sliding-window rate limiting applies to all POST endpoints; GET status checks do not consume quota.
    if (method == "POST") {
        RateLimitStatus rl = rate_limiter_.allow_request();
        if (!rl.allowed) {
            status_code = 429;
            JsonValue err = rl.to_json();
            err["error"] = "Rate limit exceeded. Too many requests in the current sliding window.";
            return err.dump();
        }
    }

    if (body.size() > MAX_HTTP_BODY_BYTES) {
        status_code = 400;
        return make_error_json("Payload exceeds maximum allowed size (12 MB).");
    }

    if (path == "/api/health" && method == "GET") {
        status_code = 200;
        JsonValue res = JsonValue::object();
        res["status"] = "ok";
        res["version"] = "2.0.0";
        res["timestamp"] = current_iso_timestamp();
        return res.dump();
    }

    if (path == "/api/history" && method == "GET") {
        auto entries = history_.get_all();
        JsonValue arr = JsonValue::array();
        for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
            JsonValue obj = JsonValue::object();
            obj["scan_id"] = it->scan_id;
            obj["timestamp"] = it->timestamp;
            obj["source_name"] = it->source_name;
            obj["input_length"] = it->input_length;
            obj["total_findings"] = it->total_findings;
            obj["risk_score"] = it->risk_score;
            obj["risk_level"] = risk_level_to_string(it->risk_level);
            obj["duration_ms"] = it->duration_ms;
            JsonValue counts = JsonValue::object();
            for (const auto& kv : it->category_counts) counts[kv.first] = kv.second;
            obj["category_counts"] = counts;
            arr.push_back(std::move(obj));
        }
        status_code = 200;
        return arr.dump();
    }

    if (path == "/api/history" && method == "DELETE") {
        history_.clear();
        status_code = 200;
        JsonValue res = JsonValue::object();
        res["status"] = "cleared";
        return res.dump();
    }

    const std::string history_prefix = "/api/history/";
    if (path.rfind(history_prefix, 0) == 0 && method == "DELETE") {
        std::string scan_id = path.substr(history_prefix.size());
        if (!is_safe_scan_id(scan_id)) {
            status_code = 400;
            return make_error_json("Invalid scan ID");
        }
        if (!history_.remove_entry(scan_id)) {
            status_code = 404;
            return make_error_json("Scan history entry not found");
        }
        status_code = 200;
        JsonValue res = JsonValue::object();
        res["status"] = "deleted";
        res["scan_id"] = scan_id;
        return res.dump();
    }

    if (path == "/api/analytics" && method == "GET") {
        auto summary = history_.get_analytics();
        JsonValue out = JsonValue::object();
        out["total_scans"] = summary.total_scans;
        out["total_findings"] = summary.total_findings;
        out["total_bytes_scanned"] = summary.total_bytes_scanned;
        out["average_risk_score"] = summary.average_risk_score;
        out["average_duration_ms"] = summary.average_duration_ms;
        JsonValue cats = JsonValue::object();
        for (const auto& kv : summary.category_totals) cats[kv.first] = kv.second;
        out["category_totals"] = cats;
        JsonValue lvls = JsonValue::object();
        for (const auto& kv : summary.risk_level_counts) lvls[kv.first] = kv.second;
        out["risk_level_counts"] = lvls;
        status_code = 200;
        return out.dump();
    }

    if ((path == "/api/config" || path == "/api/settings") && method == "GET") {
        std::lock_guard<std::mutex> lock(config_mtx_);
        JsonValue out = JsonValue::object();
        out["default_strategy"] = masking_strategy_to_string(config_.default_strategy);
        out["store_raw_sensitive_data"] = false;
        out["low_threshold"] = config_.low_threshold;
        out["medium_threshold"] = config_.medium_threshold;
        out["high_threshold"] = config_.high_threshold;
        JsonValue weights = JsonValue::object();
        for (const auto& kv : config_.category_weights) weights[kv.first] = kv.second;
        out["category_weights"] = weights;
        JsonValue enabled = JsonValue::object();
        for (const auto& kv : config_.enabled_categories) enabled[kv.first] = kv.second;
        out["enabled_categories"] = enabled;
        status_code = 200;
        return out.dump();
    }

    if ((path == "/api/config" || path == "/api/settings") && method == "POST") {
        try {
            JsonValue req = JsonValue::parse(body);
            std::lock_guard<std::mutex> lock(config_mtx_);
            if (req.contains("default_strategy")) {
                config_.default_strategy = string_to_masking_strategy(req.get("default_strategy").as_string());
            }
            if (req.contains("low_threshold")) {
                config_.low_threshold = std::min(100, std::max(0, req.get("low_threshold").as_int(25)));
            }
            if (req.contains("medium_threshold")) {
                config_.medium_threshold = std::min(100, std::max(config_.low_threshold, req.get("medium_threshold").as_int(50)));
            }
            if (req.contains("high_threshold")) {
                config_.high_threshold = std::min(100, std::max(config_.medium_threshold, req.get("high_threshold").as_int(75)));
            }
            if (req.contains("category_weights") && req.get("category_weights").is_object()) {
                for (const auto& kv : req.get("category_weights").as_object()) {
                    config_.category_weights[kv.first] = std::min(100, std::max(1, kv.second.as_int(20)));
                }
            }
            if (req.contains("enabled_categories") && req.get("enabled_categories").is_object()) {
                for (const auto& kv : req.get("enabled_categories").as_object()) {
                    config_.enabled_categories[kv.first] = kv.second.as_bool(true);
                }
            }
            config_.store_raw_sensitive_data = false; // Enforced privacy invariant
            status_code = 200;
            JsonValue res = JsonValue::object();
            res["status"] = "updated";
            return res.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(ex.what());
        }
    }

    if (path == "/api/profiles/search" && method == "POST") {
        try {
            const std::string sess_tok = extract_session_token(ctx);
            if (require_owner_session_) {
                OwnerServiceResult auth_res = owner_auth_->require_verified_owner(sess_tok);
                if (auth_res.status_code != 200) {
                    status_code = auth_res.status_code;
                    if (status_code == 401) {
                        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                    }
                    return auth_res.body.dump();
                }
            }

            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string username = req.get("username").as_string();
            bool consent = req.contains("consent") && req.get("consent").is_bool() && req.get("consent").as_bool();

            auto start_time = std::chrono::steady_clock::now();
            if (require_owner_session_) {
                if (!consent) {
                    status_code = 400;
                    return make_error_json("Explicit consent is required before searching.");
                }
                const std::string trimmed_input = trim_copy(username);
                if (trimmed_input.empty()) {
                    status_code = 400;
                    return make_error_json("Please enter your username/handle or your verified full name.");
                }
                const std::string clean_username = normalize_handle(trimmed_input);
                const bool ok_handle = owner_auth_->is_owner_handle(sess_tok, clean_username);
                const bool ok_name = owner_auth_->is_owner_name_match(sess_tok, trimmed_input);
                if (!ok_handle && !ok_name) {
                    OwnerServiceResult viol = owner_auth_->record_privacy_violation(sess_tok, "profile_search");
                    status_code = viol.status_code;
                    if (status_code == 401) {
                        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                    }
                    return viol.body.dump();
                }
                OwnerServiceResult owner_res = owner_auth_->build_owner_profile_search(
                    sess_tok, ok_handle ? clean_username : trimmed_input
                );
                auto end_time = std::chrono::steady_clock::now();
                status_code = owner_res.status_code;
                if (status_code == 200) {
                    ProtectionConfig cfg = snapshot_config();
                    double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
                    int total_m = owner_res.body.get("total_matches").as_int(0);
                    int r_score = owner_res.body.get("risk_score").as_int(0);
                    std::unordered_map<std::string, int> counts;
                    if (total_m > 0) counts["publicly_exposed_information"] = total_m;
                    record_history(
                        "profile_search",
                        username.size(),
                        static_cast<size_t>(total_m),
                        r_score,
                        string_to_risk_level(PriorityRiskQueue::severity_to_level(r_score, cfg)),
                        std::move(counts),
                        duration_ms
                    );
                }
                return owner_res.body.dump();
            }

            ProfileSearchResult result = ProfileDiscoveryService::search_username(username, consent);
            auto end_time = std::chrono::steady_clock::now();
            if (!result.ok) {
                status_code = 400;
                return make_error_json(result.error);
            }
            ProtectionConfig cfg = snapshot_config();
            double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            std::unordered_map<std::string, int> counts;
            if (result.total_matches > 0) {
                counts[result.classification] = static_cast<int>(result.total_matches);
            }
            record_history(
                "profile_search",
                username.size(),
                result.total_matches,
                result.risk_score,
                string_to_risk_level(PriorityRiskQueue::severity_to_level(result.risk_score, cfg)),
                std::move(counts),
                duration_ms
            );
            status_code = 200;
            return result.to_json().dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/profiles/impersonation" && method == "POST") {
        try {
            const std::string sess_tok = extract_session_token(ctx);
            JsonValue owner_meta;
            if (require_owner_session_) {
                OwnerServiceResult auth_res = owner_auth_->require_verified_owner(sess_tok);
                if (auth_res.status_code != 200) {
                    status_code = auth_res.status_code;
                    if (status_code == 401) {
                        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                    }
                    return auth_res.body.dump();
                }
                owner_meta = auth_res.body.get("owner");
            }

            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string username = req.get("username").as_string();
            std::string display_name = req.get("display_name").as_string();
            std::string location = req.get("location").as_string();
            std::string workplace = req.get("workplace").as_string();
            bool consent = req.contains("consent") && req.get("consent").is_bool() && req.get("consent").as_bool();

            if (require_owner_session_) {
                if (!consent) {
                    status_code = 400;
                    return make_error_json("Explicit consent is required before checking lookalike profiles.");
                }
                const std::string trimmed_input = trim_copy(username);
                if (trimmed_input.empty()) {
                    status_code = 400;
                    return make_error_json("Please enter your reference handle or verified full name.");
                }
                const std::string clean_handle = normalize_handle(trimmed_input);
                const bool ok_handle = owner_auth_->is_owner_handle(sess_tok, clean_handle);
                const bool ok_name_as_input = owner_auth_->is_owner_name_match(sess_tok, trimmed_input);
                const bool bad_name = !trim_copy(display_name).empty() &&
                                      !owner_auth_->is_owner_name_match(sess_tok, display_name);
                const bool bad_extra = owner_auth_->contains_foreign_owner_data(sess_tok, location + " " + workplace);
                if ((!ok_handle && !ok_name_as_input) || bad_name || bad_extra) {
                    OwnerServiceResult viol = owner_auth_->record_privacy_violation(sess_tok, "impersonation_check");
                    status_code = viol.status_code;
                    if (status_code == 401) {
                        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                    }
                    return viol.body.dump();
                }
                if (trim_copy(display_name).empty() && ok_name_as_input) {
                    display_name = trimmed_input;
                }
                username = ProfileDiscoveryService::validate_username(clean_handle).valid
                    ? clean_handle
                    : sanitize_owner_lookup_handle(trimmed_input);
                if (!ProfileDiscoveryService::validate_username(username).valid) {
                    username = "owner_profile";
                }
            }

            auto start_time = std::chrono::steady_clock::now();
            ImpersonationCheckResult result = ImpersonationChecker::check_impersonation(
                username, display_name, location, workplace, consent
            );
            auto end_time = std::chrono::steady_clock::now();
            if (!result.ok) {
                status_code = 400;
                return make_error_json(result.error);
            }
            ProtectionConfig cfg = snapshot_config();
            double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            int top_score = result.candidates.empty() ? 0 : result.candidates.front().similarity_score;
            std::unordered_map<std::string, int> counts;
            if (!result.candidates.empty()) {
                counts[result.classification] = static_cast<int>(result.candidates.size());
            }
            record_history(
                "impersonation_check",
                username.size() + display_name.size() + location.size() + workplace.size(),
                result.candidates.size(),
                top_score,
                string_to_risk_level(PriorityRiskQueue::severity_to_level(top_score, cfg)),
                std::move(counts),
                duration_ms
            );
            JsonValue out = result.to_json();
            if (require_owner_session_) {
                out["owner"] = std::move(owner_meta);
            }
            status_code = 200;
            return out.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/messages/analyze" && method == "POST") {
        try {
            const std::string sess_tok = extract_session_token(ctx);
            JsonValue owner_meta;
            if (require_owner_session_) {
                OwnerServiceResult auth_res = owner_auth_->require_verified_owner(sess_tok);
                if (auth_res.status_code != 200) {
                    status_code = auth_res.status_code;
                    if (status_code == 401) {
                        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                    }
                    return auth_res.body.dump();
                }
                owner_meta = auth_res.body.get("owner");
            }

            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string message = req.get("message").as_string();
            if (require_owner_session_ && owner_auth_->contains_foreign_owner_data(sess_tok, message)) {
                OwnerServiceResult viol = owner_auth_->record_privacy_violation(sess_tok, "phishing_analysis");
                status_code = viol.status_code;
                if (status_code == 401) {
                    meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                }
                return viol.body.dump();
            }

            ProtectionConfig cfg = snapshot_config();
            auto start_time = std::chrono::steady_clock::now();
            PhishingAnalysisResult result = PhishingAnalyzer::analyze_message(message, cfg);
            auto end_time = std::chrono::steady_clock::now();
            if (!result.ok) {
                status_code = 400;
                return make_error_json(result.error);
            }
            double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            std::unordered_map<std::string, int> counts;
            if (!result.indicators.empty()) {
                counts[result.classification] = static_cast<int>(result.indicators.size());
            }
            record_history(
                "phishing_analysis",
                message.size(),
                result.indicators.size(),
                result.risk_score,
                string_to_risk_level(result.risk_level),
                std::move(counts),
                duration_ms
            );
            JsonValue out = result.to_json();
            if (require_owner_session_) {
                out["owner"] = std::move(owner_meta);
            }
            status_code = 200;
            return out.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/social-engineering/analyze" && method == "POST") {
        try {
            const std::string sess_tok = extract_session_token(ctx);
            JsonValue owner_meta;
            if (require_owner_session_) {
                OwnerServiceResult auth_res = owner_auth_->require_verified_owner(sess_tok);
                if (auth_res.status_code != 200) {
                    status_code = auth_res.status_code;
                    if (status_code == 401) {
                        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                    }
                    return auth_res.body.dump();
                }
                owner_meta = auth_res.body.get("owner");
            }

            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string text = req.get("text").as_string();
            if (require_owner_session_ && owner_auth_->contains_foreign_owner_data(sess_tok, text)) {
                OwnerServiceResult viol = owner_auth_->record_privacy_violation(sess_tok, "social_engineering");
                status_code = viol.status_code;
                if (status_code == 401) {
                    meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                }
                return viol.body.dump();
            }

            ProtectionConfig cfg = snapshot_config();
            auto start_time = std::chrono::steady_clock::now();
            SocialEngineeringResult result = SocialEngineeringAnalyzer::analyze_text(text, cfg);
            auto end_time = std::chrono::steady_clock::now();
            if (!result.ok) {
                status_code = 400;
                return make_error_json(result.error);
            }
            double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            std::unordered_map<std::string, int> counts;
            for (const auto& attr : result.exposed_attributes) {
                counts[attr.type]++;
            }
            record_history(
                "social_engineering",
                text.size(),
                result.exposed_attributes.size(),
                result.risk_score,
                string_to_risk_level(result.risk_level),
                std::move(counts),
                duration_ms
            );
            JsonValue out = result.to_json();
            if (require_owner_session_) {
                out["owner"] = std::move(owner_meta);
            }
            status_code = 200;
            return out.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/credential-safety") {
        if (method != "GET") {
            status_code = 405;
            return make_error_json(
                "Method not allowed. Credential safety is read-only and never accepts passwords."
            );
        }
        JsonValue out = CredentialSafetyGuide::get_guidance().to_json();
        if (require_owner_session_) {
            const std::string sess_tok = extract_session_token(ctx);
            OwnerServiceResult auth_res = owner_auth_->require_verified_owner(sess_tok);
            if (auth_res.status_code != 200) {
                status_code = auth_res.status_code;
                if (status_code == 401) {
                    meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
                }
                return auth_res.body.dump();
            }
            out["owner"] = auth_res.body.get("owner");
        }
        status_code = 200;
        return out.dump();
    }

    if (path == "/api/report" && method == "POST") {
        try {
            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string username = req.get("username").as_string();
            std::string message = req.get("message").as_string();
            std::string text = req.get("text").as_string();
            bool consent = req.contains("consent") && req.get("consent").is_bool() && req.get("consent").as_bool();

            if (message.size() > InputSanitizer::MAX_INPUT_BYTES ||
                text.size() > InputSanitizer::MAX_INPUT_BYTES) {
                status_code = 400;
                return make_error_json("Input text exceeds maximum allowed size (10 MB).");
            }
            if (username.empty() && message.empty() && text.empty()) {
                status_code = 400;
                return make_error_json(
                    "Provide at least one of username (with consent), message, or text."
                );
            }
            if (!username.empty() && !consent && message.empty() && text.empty()) {
                status_code = 400;
                return make_error_json(
                    "Explicit consent is required to include a username in the exposure report."
                );
            }
            if (!username.empty() && consent) {
                UsernameValidationResult v = ProfileDiscoveryService::validate_username(username);
                if (!v.valid) {
                    status_code = 400;
                    return make_error_json(v.error);
                }
            }

            ProtectionConfig cfg = snapshot_config();
            auto start_time = std::chrono::steady_clock::now();
            CombinedRiskReport report = PriorityRiskQueue::build_combined_report(
                username, message, text, consent, cfg
            );
            auto end_time = std::chrono::steady_clock::now();
            double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            std::unordered_map<std::string, int> counts;
            for (const auto& finding : report.prioritized_findings) {
                counts[finding.category]++;
            }
            size_t analyzed_len = (consent ? username.size() : 0) + message.size() + text.size();
            record_history(
                "exposure_report",
                analyzed_len,
                report.prioritized_findings.size(),
                report.overall_score,
                string_to_risk_level(report.overall_level),
                std::move(counts),
                duration_ms
            );
            status_code = 200;
            return report.to_json().dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/rate-limit/status" && method == "GET") {
        status_code = 200;
        return rate_limiter_.peek_status().to_json().dump();
    }

    // --- Owner-Only Digital Footprint Auth & Admin Approval Routes ---
    if (path == "/api/auth/initiate" && method == "POST") {
        try {
            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string phone = req.contains("phone_number")
                ? req.get("phone_number").as_string()
                : req.get("phone").as_string();
            std::string email = req.get("email").as_string();
            std::string claimed_name = req.get("claimed_name").as_string();
            std::string social_handle = req.get("social_handle").as_string();

            OwnerServiceResult res = owner_auth_->initiate_verification(
                phone, email, claimed_name, social_handle
            );
            status_code = res.status_code;
            if (status_code == 200) {
                res.body["dev_mode"] = true;
            } else if (status_code == 401) {
                meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
            }
            return res.body.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/auth/verify-otp" && method == "POST") {
        try {
            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string otp_session_id = req.get("otp_session_id").as_string();
            std::string phone_otp = req.get("phone_otp").as_string();
            std::string email_otp = req.get("email_otp").as_string();
            std::string phone_opt = req.contains("phone_number")
                ? req.get("phone_number").as_string()
                : req.get("phone").as_string();
            std::string email_opt = req.get("email").as_string();

            OwnerServiceResult res = owner_auth_->verify_otp(
                otp_session_id, phone_otp, email_otp, phone_opt, email_opt
            );
            status_code = res.status_code;
            if (status_code == 200 && res.body.contains("session_token")) {
                const std::string token = res.body.get("session_token").as_string();
                meta.set_cookies.push_back(build_session_cookie(token, false, should_set_secure_cookie(ctx)));
                JsonValue out = JsonValue::object();
                out["status"] = res.body.get("status");
                out["otp_session_id"] = otp_session_id;
                out["expires_in_seconds"] = res.body.get("expires_in_seconds");
                out["name_confirmation_required"] = true;
                out["message"] = "Both OTPs verified. Confirm your registered name to view your footprint.";
                return out.dump();
            }
            if (status_code == 401) {
                meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
            }
            return res.body.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/auth/session" && method == "GET") {
        OwnerServiceResult res = owner_auth_->get_session_status(extract_session_token(ctx));
        const std::string st = res.body.get("status").as_string();
        if (st == "LOCKED_401" || st == "PENDING_APPROVAL" || st == "REJECTED") {
            status_code = 401;
            if (!res.body.contains("message")) {
                if (st == "PENDING_APPROVAL") {
                    res.body["message"] = "Your appeal is pending team approval.";
                } else if (st == "REJECTED") {
                    res.body["message"] = "Your unlock appeal was rejected. Contact the security team directly.";
                } else {
                    res.body["message"] = "Verification locked. Contact the team for approval.";
                }
            }
            meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
        } else {
            status_code = res.status_code;
        }
        return res.body.dump();
    }

    if (path == "/api/auth/logout" && method == "POST") {
        OwnerServiceResult res = owner_auth_->logout(extract_session_token(ctx));
        meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
        status_code = 200;
        JsonValue out = JsonValue::object();
        out["status"] = "logged_out";
        return out.dump();
    }

    if (path == "/api/identity/verify-name" && method == "POST") {
        try {
            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string claimed_name = req.get("claimed_name").as_string();
            std::string social_handle = req.get("social_handle").as_string();

            OwnerServiceResult res = owner_auth_->verify_name(
                extract_session_token(ctx), claimed_name, social_handle
            );
            status_code = res.status_code;
            if (status_code == 401) {
                meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
            }
            return res.body.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/footprint/me" && method == "GET") {
        std::string filter_handle;
        std::string filter_platform;
        bool client_override_attempted = false;

        auto h_it = ctx.query_params.find("handle");
        if (h_it != ctx.query_params.end()) filter_handle = h_it->second;
        auto p_it = ctx.query_params.find("platform");
        if (p_it != ctx.query_params.end()) filter_platform = p_it->second;

        for (const char* forbidden_key : {"owner_id", "identity_id", "user_id"}) {
            auto f_it = ctx.query_params.find(forbidden_key);
            if (f_it != ctx.query_params.end() && !f_it->second.empty()) {
                client_override_attempted = true;
            }
        }

        OwnerServiceResult res = owner_auth_->get_my_footprint(
            extract_session_token(ctx), filter_handle, filter_platform, client_override_attempted
        );
        status_code = res.status_code;
        if (status_code == 200) {
            res.body["total"] = res.body.get("count");
        } else if (status_code == 401) {
            meta.set_cookies.push_back(build_session_cookie("", true, should_set_secure_cookie(ctx)));
        }
        return res.body.dump();
    }

    if (path == "/api/lockout/appeal" && method == "POST") {
        try {
            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string lock_id = req.contains("lockId")
                ? req.get("lockId").as_string()
                : req.get("lock_reference").as_string();
            std::string reason = req.contains("reason")
                ? req.get("reason").as_string()
                : req.get("appeal_message").as_string();

            OwnerServiceResult res = owner_auth_->submit_appeal(lock_id, reason);
            status_code = res.status_code;
            return res.body.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    if (path == "/api/admin/approvals" && method == "GET") {
        if (!owner_auth_->verify_admin_token(extract_admin_token(ctx))) {
            status_code = 401;
            return make_error_json("Unauthorized: valid admin token required.");
        }
        OwnerServiceResult res = owner_auth_->list_approvals();
        status_code = res.status_code;
        return res.body.dump();
    }

    const std::string approvals_prefix = "/api/admin/approvals/";
    const std::string decision_suffix = "/decision";
    if (path.rfind(approvals_prefix, 0) == 0 &&
        path.size() > approvals_prefix.size() + decision_suffix.size() &&
        path.compare(path.size() - decision_suffix.size(), decision_suffix.size(), decision_suffix) == 0 &&
        method == "POST") {
        if (!owner_auth_->verify_admin_token(extract_admin_token(ctx))) {
            status_code = 401;
            return make_error_json("Unauthorized: valid admin token required.");
        }
        std::string lock_id = path.substr(
            approvals_prefix.size(),
            path.size() - approvals_prefix.size() - decision_suffix.size()
        );
        if (!is_safe_scan_id(lock_id)) {
            status_code = 400;
            return make_error_json("Invalid lock reference");
        }
        try {
            JsonValue req = JsonValue::parse(body);
            if (!req.is_object()) {
                status_code = 400;
                return make_error_json("Request body must be a JSON object.");
            }
            std::string decision = req.get("decision").as_string();
            std::string reviewed_by = req.get("reviewed_by").as_string();
            std::string note = req.get("note").as_string();
            OwnerServiceResult res = owner_auth_->decide_approval(lock_id, decision, reviewed_by, note);
            status_code = res.status_code;
            return res.body.dump();
        } catch (const std::exception& ex) {
            status_code = 400;
            return make_error_json(std::string("Invalid JSON request: ") + ex.what());
        }
    }

    status_code = 404;
    return make_error_json("Endpoint not found");
}

bool HttpServer::start() {
#ifdef _WIN32
    WSADATA wsa_data{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        std::cerr << "WSAStartup failed\n";
        return false;
    }
#endif

    socket_t server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == INVALID_SOCK) {
        std::cerr << "Failed to create socket\n";
        return false;
    }

    int reuse = 1;
#ifdef _WIN32
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
#else
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // Local-only binding keeps user text off the LAN
    addr.sin_port = htons(static_cast<uint16_t>(port_));

    if (bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "Bind failed on port " << port_ << "\n";
        CLOSE_SOCKET(server_fd);
#ifdef _WIN32
        WSACleanup();
#endif
        return false;
    }

    if (listen(server_fd, 16) < 0) {
        std::cerr << "Listen failed\n";
        CLOSE_SOCKET(server_fd);
#ifdef _WIN32
        WSACleanup();
#endif
        return false;
    }

    running_ = true;
    std::cout << "Personal Data Guardian server listening on http://localhost:" << port_ << std::endl;

    while (running_) {
        sockaddr_in client_addr{};
#ifdef _WIN32
        int client_len = sizeof(client_addr);
#else
        socklen_t client_len = sizeof(client_addr);
#endif
        socket_t client_fd = accept(server_fd, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
        if (client_fd == INVALID_SOCK) continue;
        set_socket_timeout(client_fd, 10);

        std::string request;
        char buffer[4096];
        int received = recv(client_fd, buffer, sizeof(buffer), 0);
        if (received > 0) {
            request.append(buffer, received);
            auto header_end = request.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                std::string headers = request.substr(0, header_end);
                std::string headers_lower = to_lower_copy(headers);

                size_t content_length = 0;
                auto cl_pos = headers_lower.find("content-length:");
                if (cl_pos != std::string::npos) {
                    try {
                        content_length = std::stoul(headers_lower.substr(cl_pos + 15));
                    } catch (...) {
                        content_length = 0;
                    }
                }

                std::string cors_origin = build_cors_origin(headers_lower);
                if (content_length > MAX_HTTP_BODY_BYTES) {
                    std::string err = make_error_json("Payload exceeds maximum allowed size (12 MB).");
                    std::ostringstream resp;
                    resp << "HTTP/1.1 400 Bad Request\r\n"
                         << "Content-Type: application/json; charset=utf-8\r\n"
                         << "X-Content-Type-Options: nosniff\r\n"
                         << "Content-Length: " << err.size() << "\r\n"
                         << "Connection: close\r\n\r\n" << err;
                    std::string resp_str = resp.str();
                    send(client_fd, resp_str.data(), static_cast<int>(resp_str.size()), 0);
                    CLOSE_SOCKET(client_fd);
                    continue;
                }

                while (request.size() < header_end + 4 + content_length) {
                    received = recv(client_fd, buffer, sizeof(buffer), 0);
                    if (received <= 0) break;
                    request.append(buffer, received);
                }

                std::istringstream req_line(headers);
                std::string method, raw_target;
                req_line >> method >> raw_target;
                std::string path = raw_target;
                std::string query_string;
                auto query_pos = raw_target.find('?');
                if (query_pos != std::string::npos) {
                    path = raw_target.substr(0, query_pos);
                    query_string = raw_target.substr(query_pos + 1);
                }

                HttpRequestContext req_ctx = parse_request_headers(headers, query_string);
                HttpResponseMeta resp_meta;

                std::string body = request.substr(header_end + 4);
                int status_code = 200;
                std::string content_type = "application/json; charset=utf-8";
                std::string resp_body;

                if (path.rfind("/api/", 0) == 0) {
                    resp_body = handle_api_request_ex(method, path, body, req_ctx, status_code, resp_meta);
                } else if (path == "/admin/approvals" || path == "/admin/approvals/" || path == "/admin") {
                    resp_body = read_static_file("/admin.html", status_code, content_type);
                } else {
                    resp_body = read_static_file(path, status_code, content_type);
                }

                std::ostringstream resp;
                resp << "HTTP/1.1 " << status_code << " " << status_text(status_code) << "\r\n"
                     << "Content-Type: " << content_type << "\r\n"
                     << "Content-Length: " << resp_body.size() << "\r\n"
                     << "X-Content-Type-Options: nosniff\r\n"
                     << "X-Frame-Options: DENY\r\n"
                     << "Referrer-Policy: no-referrer\r\n";
                for (const auto& cookie : resp_meta.set_cookies) {
                    resp << "Set-Cookie: " << cookie << "\r\n";
                }
                for (const auto& hdr : resp_meta.extra_headers) {
                    resp << hdr.first << ": " << hdr.second << "\r\n";
                }
                if (status_code == 429) {
                    resp << "Retry-After: " << rate_limiter_.window_seconds() << "\r\n";
                }
                resp << "Access-Control-Allow-Origin: " << cors_origin << "\r\n"
                     << "Access-Control-Allow-Credentials: true\r\n"
                     << "Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"
                     << "Access-Control-Allow-Headers: Content-Type, X-Admin-Token, Authorization, Cookie\r\n"
                     << "Connection: close\r\n\r\n"
                     << resp_body;

                std::string resp_str = resp.str();
                size_t total_sent = 0;
                while (total_sent < resp_str.size()) {
                    int sent = send(client_fd, resp_str.data() + total_sent, static_cast<int>(resp_str.size() - total_sent), 0);
                    if (sent <= 0) break;
                    total_sent += static_cast<size_t>(sent);
                }
            }
        }
        CLOSE_SOCKET(client_fd);
    }

    CLOSE_SOCKET(server_fd);
#ifdef _WIN32
    WSACleanup();
#endif
    return true;
}

} // namespace pdg
