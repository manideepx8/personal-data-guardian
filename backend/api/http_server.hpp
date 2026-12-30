#pragma once

#include "../core/guardian_types.hpp"
#include "../core/owner_vault.hpp"
#include "../core/protection_engine.hpp"
#include "../core/risk_guard.hpp"
#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pdg {

struct HttpRequestContext {
    std::unordered_map<std::string, std::string> cookies;
    std::string authorization;
    std::string x_admin_token;
    std::unordered_map<std::string, std::string> query_params;
    bool is_https = false;
};

struct HttpResponseMeta {
    std::vector<std::string> set_cookies;
    std::vector<std::pair<std::string, std::string>> extra_headers;
};

class HttpServer {
public:
    HttpServer(int port, std::string frontend_dir, HistoryStore& history);
    HttpServer(int port, std::string frontend_dir, HistoryStore& history, OwnerAuthService& owner_auth);
    ~HttpServer();

    bool start();
    void stop();

    // Configurable sliding-window rate limit for POST API endpoints.
    void configure_rate_limit(int window_seconds, size_t max_requests);
    void reset_rate_limit();
    RateLimitStatus get_rate_limit_status() const;
    void set_require_owner_session(bool required);

    // Exposed directly for automated API testing without opening a socket.
    std::string handle_api_request(
        const std::string& method,
        const std::string& path,
        const std::string& body,
        int& status_code
    );

    std::string handle_api_request_ex(
        const std::string& method,
        const std::string& path,
        const std::string& body,
        const HttpRequestContext& ctx,
        int& status_code,
        HttpResponseMeta& meta
    );

    std::string read_static_file(
        const std::string& rel_path,
        int& status_code,
        std::string& content_type
    ) const;

private:
    int port_;
    std::string frontend_dir_;
    HistoryStore& history_;
    std::unique_ptr<OwnerAuthService> owned_owner_auth_;
    OwnerAuthService* owner_auth_ = nullptr;
    bool require_owner_session_ = false;
    ProtectionConfig config_;
    SlidingWindowRateLimiter rate_limiter_{60, 60};
    mutable std::mutex config_mtx_;
    std::atomic<bool> running_{false};
    std::atomic<int> scan_counter_{0};

    ProtectionConfig snapshot_config() const;
    void record_history(
        const std::string& source_name,
        size_t input_length,
        size_t total_findings,
        int risk_score,
        RiskLevel risk_level,
        std::unordered_map<std::string, int> category_counts,
        double duration_ms
    );
    std::string get_mime_type(const std::string& path) const;
    std::string build_cors_origin(const std::string& headers_lower) const;
};

} // namespace pdg
