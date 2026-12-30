#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace pdg {

namespace detail_security {

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

inline std::string to_lower_ascii(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

inline std::string trim_ws(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

inline bool is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

} // namespace detail_security

inline std::string bytes_to_hex(const uint8_t* data, size_t len, bool uppercase = false) {
    static constexpr char kLower[] = "0123456789abcdef";
    static constexpr char kUpper[] = "0123456789ABCDEF";
    const char* digits = uppercase ? kUpper : kLower;
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(digits[(data[i] >> 4) & 0x0F]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

inline bool csprng_bytes(uint8_t* out, size_t len) {
    if (len == 0) return true;
    if (out == nullptr) return false;
#ifdef _WIN32
    NTSTATUS status = BCryptGenRandom(
        nullptr,
        reinterpret_cast<PUCHAR>(out),
        static_cast<ULONG>(len),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );
    return BCRYPT_SUCCESS(status);
#else
    int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd < 0) return false;
    size_t total = 0;
    while (total < len) {
        ssize_t n = ::read(fd, out + total, len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (n == 0) {
            ::close(fd);
            return false;
        }
        total += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
#endif
}

inline std::vector<uint8_t> random_bytes(size_t len) {
    std::vector<uint8_t> buf(len);
    if (!csprng_bytes(buf.data(), len)) {
        throw std::runtime_error("OS CSPRNG failure");
    }
    return buf;
}

// Standard FIPS 180-4 SHA-256 returning 32 raw bytes.
inline std::array<uint8_t, 32> sha256_raw(const uint8_t* data, size_t len) {
    static constexpr uint32_t kRoundConstants[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    // Build padded message: original bytes + 0x80 + zeros + 64-bit big-endian bit length.
    const size_t padded_len = ((len + 9 + 63) / 64) * 64;
    std::vector<uint8_t> padded(padded_len, 0);
    if (len > 0 && data != nullptr) {
        std::memcpy(padded.data(), data, len);
    }
    padded[len] = 0x80U;
    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        padded[padded_len - 1 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFU);
    }

    uint32_t w[64];
    for (size_t chunk = 0; chunk < padded_len; chunk += 64) {
        for (int i = 0; i < 16; ++i) {
            const size_t idx = chunk + static_cast<size_t>(i) * 4;
            w[i] = (static_cast<uint32_t>(padded[idx]) << 24) |
                   (static_cast<uint32_t>(padded[idx + 1]) << 16) |
                   (static_cast<uint32_t>(padded[idx + 2]) << 8) |
                   (static_cast<uint32_t>(padded[idx + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = detail_security::rotr32(w[i - 15], 7) ^
                          detail_security::rotr32(w[i - 15], 18) ^
                          (w[i - 15] >> 3);
            uint32_t s1 = detail_security::rotr32(w[i - 2], 17) ^
                          detail_security::rotr32(w[i - 2], 19) ^
                          (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = detail_security::rotr32(e, 6) ^
                          detail_security::rotr32(e, 11) ^
                          detail_security::rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + kRoundConstants[i] + w[i];
            uint32_t S0 = detail_security::rotr32(a, 2) ^
                          detail_security::rotr32(a, 13) ^
                          detail_security::rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> digest{};
    for (int i = 0; i < 8; ++i) {
        digest[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xFFU);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFU);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFU);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFU);
    }
    return digest;
}

inline std::array<uint8_t, 32> sha256_raw(const std::string& data) {
    return sha256_raw(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

inline std::string sha256_hex(const uint8_t* data, size_t len) {
    auto digest = sha256_raw(data, len);
    return bytes_to_hex(digest.data(), digest.size(), false);
}

inline std::string sha256_hex(const std::string& data) {
    return sha256_hex(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

// Standard RFC 2104 HMAC-SHA256 returning 32 raw bytes.
inline std::array<uint8_t, 32> hmac_sha256_raw(const std::string& key, const std::string& data) {
    static constexpr size_t kBlockSize = 64;
    std::array<uint8_t, kBlockSize> key_block{};
    if (key.size() > kBlockSize) {
        auto hashed_key = sha256_raw(key);
        std::memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
    } else if (!key.empty()) {
        std::memcpy(key_block.data(), key.data(), key.size());
    }

    std::vector<uint8_t> inner_buf(kBlockSize + data.size());
    for (size_t i = 0; i < kBlockSize; ++i) {
        inner_buf[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
    }
    if (!data.empty()) {
        std::memcpy(inner_buf.data() + kBlockSize, data.data(), data.size());
    }
    auto inner_hash = sha256_raw(inner_buf.data(), inner_buf.size());

    std::array<uint8_t, kBlockSize + 32> outer_buf{};
    for (size_t i = 0; i < kBlockSize; ++i) {
        outer_buf[i] = static_cast<uint8_t>(key_block[i] ^ 0x5cU);
    }
    std::memcpy(outer_buf.data() + kBlockSize, inner_hash.data(), inner_hash.size());
    return sha256_raw(outer_buf.data(), outer_buf.size());
}

inline std::string hmac_sha256_hex(const std::string& key, const std::string& data) {
    auto mac = hmac_sha256_raw(key, data);
    return bytes_to_hex(mac.data(), mac.size(), false);
}

// Constant-time string comparison using a volatile byte accumulator.
// Never early-returns on content mismatch or length mismatch.
inline bool constant_time_equal(const std::string& a, const std::string& b) {
    const size_t max_len = std::max(a.size(), b.size());
    const size_t len_diff = a.size() ^ b.size();
    volatile unsigned char accum = static_cast<unsigned char>(len_diff != 0 ? 1U : 0U);
    for (size_t i = 0; i < max_len; ++i) {
        const unsigned char ca = (i < a.size()) ? static_cast<unsigned char>(a[i]) : 0U;
        const unsigned char cb = (i < b.size()) ? static_cast<unsigned char>(b[i]) : 0U;
        accum = static_cast<unsigned char>(accum | static_cast<unsigned char>(ca ^ cb));
    }
    return (accum == 0U) && (len_diff == 0);
}

// Generates a zero-padded 6-digit OTP using OS CSPRNG + rejection sampling (zero modulo bias).
inline std::string generate_otp_6digit() {
    static constexpr uint64_t kRange = 1000000ULL;
    static constexpr uint64_t kLimit = (0x100000000ULL / kRange) * kRange;
    uint32_t sample = 0;
    while (true) {
        uint8_t buf[4] = {0, 0, 0, 0};
        if (!csprng_bytes(buf, sizeof(buf))) {
            throw std::runtime_error("OS CSPRNG failure generating OTP");
        }
        sample = (static_cast<uint32_t>(buf[0]) << 24) |
                 (static_cast<uint32_t>(buf[1]) << 16) |
                 (static_cast<uint32_t>(buf[2]) << 8) |
                 (static_cast<uint32_t>(buf[3]));
        if (static_cast<uint64_t>(sample) < kLimit) {
            break;
        }
    }
    uint32_t code = sample % static_cast<uint32_t>(kRange);
    std::ostringstream oss;
    oss << std::setw(6) << std::setfill('0') << code;
    return oss.str();
}

inline std::string generate_opaque_token(size_t bytes = 32) {
    if (bytes == 0) {
        throw std::invalid_argument("Token byte length must be positive");
    }
    auto raw = random_bytes(bytes);
    return bytes_to_hex(raw.data(), raw.size(), false);
}

inline std::string generate_uuid_v4() {
    auto b = random_bytes(16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0FU) | 0x40U);
    b[8] = static_cast<uint8_t>((b[8] & 0x3FU) | 0x80U);
    std::string hex = bytes_to_hex(b.data(), b.size(), false);
    return hex.substr(0, 8) + "-" +
           hex.substr(8, 4) + "-" +
           hex.substr(12, 4) + "-" +
           hex.substr(16, 4) + "-" +
           hex.substr(20, 12);
}

inline std::string generate_lock_reference() {
    auto b = random_bytes(4);
    return "LOCK-" + bytes_to_hex(b.data(), b.size(), true);
}

// Trim + lowercase + basic email validation; returns "" if invalid.
inline std::string normalize_email(const std::string& raw) {
    std::string s = detail_security::to_lower_ascii(detail_security::trim_ws(raw));
    if (s.empty() || s.size() > 254) return "";
    for (unsigned char c : s) {
        if (std::isspace(c) || c < 0x20 || c >= 0x7F) return "";
    }
    size_t at = s.find('@');
    if (at == std::string::npos || at == 0 || at + 1 >= s.size()) return "";
    if (s.find('@', at + 1) != std::string::npos) return "";
    std::string local = s.substr(0, at);
    std::string domain = s.substr(at + 1);
    if (local.front() == '.' || local.back() == '.') return "";
    if (local.find("..") != std::string::npos) return "";
    size_t dot = domain.find('.');
    if (dot == std::string::npos || dot == 0 || domain.back() == '.') return "";
    if (domain.find("..") != std::string::npos) return "";
    return s;
}

// Strip spaces/dashes/parens; accept +<8..15 digits>, 10-digit local (+91 prefix), or 11..15 digits (+ prefix).
// Returns "" if invalid.
inline std::string normalize_phone_e164(const std::string& raw) {
    std::string trimmed = detail_security::trim_ws(raw);
    if (trimmed.empty()) return "";

    std::string compact;
    compact.reserve(trimmed.size());
    for (char c : trimmed) {
        if (c == ' ' || c == '\t' || c == '-' || c == '(' || c == ')' || c == '.') {
            continue;
        }
        compact.push_back(c);
    }
    if (compact.empty()) return "";

    bool has_plus = (compact.front() == '+');
    std::string digits = has_plus ? compact.substr(1) : compact;
    if (digits.empty()) return "";
    for (char c : digits) {
        if (!detail_security::is_ascii_digit(c)) return "";
    }

    if (has_plus) {
        if (digits.size() < 8 || digits.size() > 15) return "";
        return "+" + digits;
    }
    if (digits.size() == 10) {
        return "+91" + digits;
    }
    if (digits.size() >= 11 && digits.size() <= 15) {
        return "+" + digits;
    }
    return "";
}

// Trim + collapse multiple whitespace + lowercase.
inline std::string normalize_name(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    bool in_ws = true;
    for (unsigned char c : raw) {
        if (std::isspace(c)) {
            if (!in_ws) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(std::tolower(c)));
            in_ws = false;
        }
    }
    if (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

// Trim + strip leading '@' + lowercase.
inline std::string normalize_handle(const std::string& raw) {
    std::string s = detail_security::to_lower_ascii(detail_security::trim_ws(raw));
    size_t pos = 0;
    while (pos < s.size() && s[pos] == '@') {
        ++pos;
    }
    return s.substr(pos);
}

inline std::string mask_email(const std::string& email) {
    std::string norm = normalize_email(email);
    std::string src = norm.empty() ? detail_security::trim_ws(email) : norm;
    size_t at = src.find('@');
    if (at == std::string::npos || at == 0) {
        return "***";
    }
    std::string local = src.substr(0, at);
    std::string domain = src.substr(at + 1);
    return local.substr(0, 1) + "***@" + domain;
}

inline std::string mask_phone(const std::string& phone) {
    std::string norm = normalize_phone_e164(phone);
    std::string src = norm.empty() ? detail_security::trim_ws(phone) : norm;
    if (src.size() <= 4) {
        return "***";
    }
    std::string out = src;
    size_t kept_tail = 0;
    size_t start_idx = (out.front() == '+') ? 1 : 0;
    // Keep country prefix '+' and up to 2 leading digits if length > 7, plus last 4 digits.
    size_t keep_prefix = (out.size() > 7) ? start_idx + 2 : start_idx;
    for (size_t i = out.size(); i > keep_prefix; --i) {
        char& c = out[i - 1];
        if (detail_security::is_ascii_digit(c)) {
            if (kept_tail < 4) {
                ++kept_tail;
            } else {
                c = '*';
            }
        }
    }
    return out;
}

inline std::string load_or_create_pepper(const std::string& path = "data/.search_pepper") {
    if (const char* env_val = std::getenv("SEARCH_PEPPER")) {
        std::string trimmed = detail_security::trim_ws(env_val);
        if (!trimmed.empty()) {
            return trimmed;
        }
    }

    std::filesystem::path pepper_path(path);
    if (std::filesystem::exists(pepper_path)) {
        std::ifstream in(pepper_path);
        if (in.is_open()) {
            std::string existing;
            std::getline(in, existing);
            existing = detail_security::trim_ws(existing);
            if (!existing.empty()) {
                return existing;
            }
        }
    }

    std::string generated = generate_opaque_token(32);
    if (pepper_path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(pepper_path.parent_path(), ec);
    }
    std::ofstream out(pepper_path, std::ios::trunc);
    if (out.is_open()) {
        out << generated << "\n";
    }
    return generated;
}

inline std::string load_or_generate_admin_token() {
    if (const char* env_val = std::getenv("ADMIN_TOKEN")) {
        std::string trimmed = detail_security::trim_ws(env_val);
        if (!trimmed.empty()) {
            return trimmed;
        }
    }
    return generate_opaque_token(24);
}

} // namespace pdg
