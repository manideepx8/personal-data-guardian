#pragma once

#include "guardian_types.hpp"
#include "owner_security.hpp"
#include "scan_engine.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace pdg {

struct IdentityRecord {
    int64_t id = 0;
    std::string public_uuid;
    std::string full_name;
    std::string email_hash;
    std::string email_masked;
    std::string phone_hash;
    std::string phone_masked;
};

struct FootprintRecord {
    int64_t id = 0;
    int64_t identity_id = 0;
    std::string platform;
    std::string handle_or_identifier;
    JsonValue summary_json = JsonValue::object();
    std::string risk_level = "Low";
    std::string discovered_at;
};

struct OtpSessionRecord {
    std::string id;
    std::string phone_hash;
    std::string email_hash;
    std::string phone_masked;
    std::string email_masked;
    std::string phone_otp_hash;
    std::string email_otp_hash;
    bool phone_verified = false;
    bool email_verified = false;
    int64_t expires_at = 0;
    bool used = false;
    std::string status = "PENDING"; // "PENDING" | "VERIFIED" | "FAILED_LOCKED"
    std::string claimed_name;
    std::string social_handle;
};

struct AccountLockRecord {
    int64_t id = 0;
    std::string lock_reference;
    std::string phone_hash;
    std::string email_hash;
    std::string phone_masked;
    std::string email_masked;
    std::string reason;
    std::string appeal_message;
    std::string status = "LOCKED_401"; // "LOCKED_401" | "PENDING_APPROVAL" | "APPROVED" | "REJECTED"
    int64_t locked_at = 0;
    std::string reviewed_by;
    int64_t reviewed_at = 0;
    std::string review_note;
};

struct AuditLogRecord {
    int64_t id = 0;
    std::string event_type;
    std::string actor_hash;
    JsonValue metadata_json = JsonValue::object();
    int64_t created_at = 0;
};

// In-memory only: keyed by sha256_hex(session_token).
struct SessionRecord {
    std::string token_hash;
    std::string phone_hash;
    std::string email_hash;
    bool owner_found = false;
    int64_t identity_id = -1;
    std::string public_uuid;
    bool name_verified = false;
    int name_retries = 0;
    int max_retries = 3;
    int privacy_violations = 0;
    int max_privacy_violations = 2;
    int64_t expires_at = 0;
};

struct DevOtpPair {
    std::string phone_otp;
    std::string email_otp;
};

struct OwnerServiceResult {
    int status_code = 200;
    JsonValue body = JsonValue::object();
};

class OwnerAuthService {
public:
    static constexpr int64_t OTP_TTL_SECONDS = 300;
    static constexpr int64_t SESSION_TTL_SECONDS = 1800;
    static constexpr int MAX_NAME_RETRIES = 3;
    static constexpr int MAX_PRIVACY_VIOLATIONS = 2;

    explicit OwnerAuthService(
        std::string vault_path = "data/owner_vault.json",
        std::string pepper_path = "data/.search_pepper",
        bool dev_otp_log = true
    )
        : vault_path_(std::move(vault_path)),
          pepper_path_(std::move(pepper_path)),
          dev_otp_log_(dev_otp_log) {
        pepper_ = load_or_create_pepper(pepper_path_);
        std::string raw_admin = load_or_generate_admin_token();
        admin_token_hash_ = sha256_hex(raw_admin);
        startup_admin_token_ = std::move(raw_admin);
        load_or_init();
    }

    // Returns the startup admin token once (for server startup log) and clears it from memory.
    std::string consume_startup_admin_token() {
        std::lock_guard<std::mutex> lock(mtx_);
        std::string out = startup_admin_token_;
        startup_admin_token_.clear();
        return out;
    }

    const std::string& admin_token_hash() const {
        return admin_token_hash_;
    }

    void set_dev_otp_log(bool enabled) {
        std::lock_guard<std::mutex> lock(mtx_);
        dev_otp_log_ = enabled;
    }

    // Allows deterministic TTL testing without sleeping.
    void set_time_offset_seconds(int64_t offset_seconds) {
        std::lock_guard<std::mutex> lock(mtx_);
        time_offset_seconds_ = offset_seconds;
    }

    std::optional<AccountLockRecord> is_locked(
        const std::string& phone_hash,
        const std::string& email_hash
    ) const {
        std::lock_guard<std::mutex> lock(mtx_);
        return is_locked_unlocked(phone_hash, email_hash);
    }

    OwnerServiceResult initiate_verification(
        const std::string& raw_phone,
        const std::string& raw_email,
        const std::string& claimed_name = "",
        const std::string& social_handle = "",
        DevOtpPair* dev_otp_out = nullptr
    ) {
        std::lock_guard<std::mutex> lock(mtx_);
        const std::string norm_phone = normalize_phone_e164(raw_phone);
        const std::string norm_email = normalize_email(raw_email);
        if (norm_phone.empty() || norm_email.empty()) {
            JsonValue err = JsonValue::object();
            err["error"] = "Valid phone number and email address are required.";
            return {400, std::move(err)};
        }

        const std::string phone_hash = hmac_sha256_hex(pepper_, norm_phone);
        const std::string email_hash = hmac_sha256_hex(pepper_, norm_email);
        const std::string phone_masked = mask_phone(norm_phone);
        const std::string email_masked = mask_email(norm_email);

        if (auto active_lock = is_locked_unlocked(phone_hash, email_hash)) {
            JsonValue meta = JsonValue::object();
            meta["lock_reference"] = active_lock->lock_reference;
            meta["lock_status"] = active_lock->status;
            append_audit_unlocked("LOCKED_ACCESS_BLOCKED", actor_digest(phone_hash, email_hash), meta);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = active_lock->status;
            res["lockId"] = active_lock->lock_reference;
            if (active_lock->status == "PENDING_APPROVAL") {
                res["message"] = "Your appeal is pending team approval.";
            } else if (active_lock->status == "REJECTED") {
                res["message"] = "Your unlock appeal was rejected. Contact the security team directly.";
            } else {
                res["message"] = "Verification locked. Contact the team for approval.";
            }
            return {401, std::move(res)};
        }

        const std::string session_id = generate_uuid_v4();
        const std::string phone_otp = generate_otp_6digit();
        const std::string email_otp = generate_otp_6digit();

        OtpSessionRecord otp_rec;
        otp_rec.id = session_id;
        otp_rec.phone_hash = phone_hash;
        otp_rec.email_hash = email_hash;
        otp_rec.phone_masked = phone_masked;
        otp_rec.email_masked = email_masked;
        otp_rec.phone_otp_hash = hmac_sha256_hex(pepper_, session_id + ":phone:" + phone_otp);
        otp_rec.email_otp_hash = hmac_sha256_hex(pepper_, session_id + ":email:" + email_otp);
        otp_rec.phone_verified = false;
        otp_rec.email_verified = false;
        otp_rec.expires_at = now_epoch_unlocked() + OTP_TTL_SECONDS;
        otp_rec.used = false;
        otp_rec.status = "PENDING";
        otp_rec.claimed_name = detail_security::trim_ws(claimed_name);
        otp_rec.social_handle = detail_security::trim_ws(social_handle);
        otp_sessions_.push_back(std::move(otp_rec));

        JsonValue meta = JsonValue::object();
        meta["otp_session_id"] = session_id;
        meta["ttl_seconds"] = static_cast<int>(OTP_TTL_SECONDS);
        append_audit_unlocked("OTP_SENT", actor_digest(phone_hash, email_hash), meta);
        save_unlocked();

        if (dev_otp_log_) {
            std::cout << "[DEV-MODE OTP] session=" << session_id
                      << " phone_otp=" << phone_otp
                      << " email_otp=" << email_otp << "\n";
        }
        if (dev_otp_out != nullptr) {
            dev_otp_out->phone_otp = phone_otp;
            dev_otp_out->email_otp = email_otp;
        }

        JsonValue res = JsonValue::object();
        res["otp_session_id"] = session_id;
        res["status"] = "PENDING";
        res["expires_in_seconds"] = static_cast<int>(OTP_TTL_SECONDS);
        res["phone_masked"] = phone_masked;
        res["email_masked"] = email_masked;
        res["message"] = "Verification codes generated for both phone and email.";
        return {200, std::move(res)};
    }

    OwnerServiceResult verify_otp(
        const std::string& otp_session_id,
        const std::string& phone_otp,
        const std::string& email_otp,
        const std::string& raw_phone_opt = "",
        const std::string& raw_email_opt = ""
    ) {
        std::lock_guard<std::mutex> lock(mtx_);
        OtpSessionRecord* otp_rec = find_otp_session_unlocked(otp_session_id);
        if (otp_rec == nullptr) {
            JsonValue res = JsonValue::object();
            res["status"] = "INVALID_SESSION";
            res["message"] = "Invalid or unknown OTP session.";
            return {401, std::move(res)};
        }

        if (auto active_lock = is_locked_unlocked(otp_rec->phone_hash, otp_rec->email_hash)) {
            JsonValue meta = JsonValue::object();
            meta["lock_reference"] = active_lock->lock_reference;
            append_audit_unlocked("LOCKED_ACCESS_BLOCKED", actor_digest(otp_rec->phone_hash, otp_rec->email_hash), meta);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = active_lock->status;
            res["lockId"] = active_lock->lock_reference;
            res["message"] = "Verification failed. Contact the team for approval.";
            return {401, std::move(res)};
        }

        const int64_t now = now_epoch_unlocked();
        const bool not_used = !otp_rec->used;
        const bool is_pending = (otp_rec->status == "PENDING");
        const bool not_expired = (now <= otp_rec->expires_at);

        const std::string trimmed_p_otp = detail_security::trim_ws(phone_otp);
        const std::string trimmed_e_otp = detail_security::trim_ws(email_otp);
        const std::string cand_phone_hash = hmac_sha256_hex(pepper_, otp_rec->id + ":phone:" + trimmed_p_otp);
        const std::string cand_email_hash = hmac_sha256_hex(pepper_, otp_rec->id + ":email:" + trimmed_e_otp);

        // Evaluate BOTH OTPs before branching (no short-circuiting).
        const bool phone_ok = constant_time_equal(cand_phone_hash, otp_rec->phone_otp_hash);
        const bool email_ok = constant_time_equal(cand_email_hash, otp_rec->email_otp_hash);

        bool opt_phone_ok = true;
        if (!detail_security::trim_ws(raw_phone_opt).empty()) {
            const std::string np = normalize_phone_e164(raw_phone_opt);
            opt_phone_ok = !np.empty() && constant_time_equal(hmac_sha256_hex(pepper_, np), otp_rec->phone_hash);
        }

        bool opt_email_ok = true;
        if (!detail_security::trim_ws(raw_email_opt).empty()) {
            const std::string ne = normalize_email(raw_email_opt);
            opt_email_ok = !ne.empty() && constant_time_equal(hmac_sha256_hex(pepper_, ne), otp_rec->email_hash);
        }

        const bool all_ok = not_used && is_pending && not_expired && phone_ok && email_ok && opt_phone_ok && opt_email_ok;
        if (!all_ok) {
            otp_rec->status = "FAILED_LOCKED";
            otp_rec->used = true;
            otp_rec->phone_verified = phone_ok;
            otp_rec->email_verified = email_ok;

            AccountLockRecord lock_rec;
            lock_rec.id = next_lock_id_++;
            lock_rec.lock_reference = generate_lock_reference();
            lock_rec.phone_hash = otp_rec->phone_hash;
            lock_rec.email_hash = otp_rec->email_hash;
            lock_rec.phone_masked = otp_rec->phone_masked;
            lock_rec.email_masked = otp_rec->email_masked;
            lock_rec.reason = !not_expired ? "OTP expired" : (!not_used ? "OTP session replay" : "Invalid OTP code");
            lock_rec.status = "LOCKED_401";
            lock_rec.locked_at = now;
            account_locks_.push_back(lock_rec);

            revoke_sessions_for_actor_unlocked(otp_rec->phone_hash, otp_rec->email_hash);

            JsonValue meta = JsonValue::object();
            meta["lock_reference"] = lock_rec.lock_reference;
            meta["reason"] = lock_rec.reason;
            append_audit_unlocked("OTP_FAILED_401", actor_digest(otp_rec->phone_hash, otp_rec->email_hash), meta);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = "LOCKED_401";
            res["lockId"] = lock_rec.lock_reference;
            res["message"] = "Verification failed. Contact the team for approval.";
            return {401, std::move(res)};
        }

        otp_rec->status = "VERIFIED";
        otp_rec->used = true;
        otp_rec->phone_verified = true;
        otp_rec->email_verified = true;

        // Resolve owner strictly by phone_hash AND email_hash; never leak existence here.
        const IdentityRecord* matched_id = find_identity_by_hashes_unlocked(otp_rec->phone_hash, otp_rec->email_hash);

        const std::string raw_token = generate_opaque_token(32);
        const std::string token_hash = sha256_hex(raw_token);

        SessionRecord sess;
        sess.token_hash = token_hash;
        sess.phone_hash = otp_rec->phone_hash;
        sess.email_hash = otp_rec->email_hash;
        sess.owner_found = (matched_id != nullptr);
        sess.identity_id = (matched_id != nullptr) ? matched_id->id : -1;
        sess.public_uuid = (matched_id != nullptr) ? matched_id->public_uuid : "";
        sess.name_verified = false;
        sess.name_retries = 0;
        sess.max_retries = MAX_NAME_RETRIES;
        sess.expires_at = now + SESSION_TTL_SECONDS;
        sessions_[token_hash] = std::move(sess);

        save_unlocked();

        JsonValue res = JsonValue::object();
        res["status"] = "NAME_REQUIRED";
        res["session_token"] = raw_token;
        res["expires_in_seconds"] = static_cast<int>(SESSION_TTL_SECONDS);
        res["name_confirmation_required"] = true;
        return {200, std::move(res)};
    }

    OwnerServiceResult get_session_status(const std::string& session_token) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (session_token.empty()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["authenticated"] = false;
            return {200, std::move(res)};
        }

        const std::string token_hash = sha256_hex(session_token);
        auto it = sessions_.find(token_hash);
        if (it == sessions_.end()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["authenticated"] = false;
            return {200, std::move(res)};
        }

        if (now_epoch_unlocked() > it->second.expires_at) {
            append_audit_unlocked("SESSION_EXPIRED", actor_digest(it->second.phone_hash, it->second.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["authenticated"] = false;
            res["reason"] = "SESSION_EXPIRED";
            return {200, std::move(res)};
        }

        if (auto active_lock = is_locked_unlocked(it->second.phone_hash, it->second.email_hash)) {
            const std::string lock_status = active_lock->status;
            const std::string lock_ref = active_lock->lock_reference;
            sessions_.erase(it);
            JsonValue res = JsonValue::object();
            res["status"] = lock_status;
            res["lockId"] = lock_ref;
            res["authenticated"] = false;
            return {200, std::move(res)};
        }

        if (!it->second.name_verified) {
            JsonValue res = JsonValue::object();
            res["status"] = "NAME_REQUIRED";
            res["authenticated"] = true;
            res["name_verified"] = false;
            res["retries_remaining"] = std::max(0, it->second.max_retries - it->second.name_retries);
            return {200, std::move(res)};
        }

        JsonValue res = JsonValue::object();
        res["status"] = "VERIFIED";
        res["authenticated"] = true;
        res["name_verified"] = true;
        res["public_uuid"] = it->second.public_uuid;
        return {200, std::move(res)};
    }

    OwnerServiceResult verify_name(
        const std::string& session_token,
        const std::string& raw_claimed_name,
        const std::string& raw_social_handle = ""
    ) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (session_token.empty()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["message"] = "Authentication required.";
            return {401, std::move(res)};
        }

        const std::string token_hash = sha256_hex(session_token);
        auto it = sessions_.find(token_hash);
        if (it == sessions_.end()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["message"] = "Session invalid or expired.";
            return {401, std::move(res)};
        }

        SessionRecord& sess = it->second;
        if (now_epoch_unlocked() > sess.expires_at) {
            append_audit_unlocked("SESSION_EXPIRED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["message"] = "Session expired. Please verify again.";
            return {401, std::move(res)};
        }

        if (auto active_lock = is_locked_unlocked(sess.phone_hash, sess.email_hash)) {
            append_audit_unlocked("LOCKED_ACCESS_BLOCKED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = active_lock->status;
            res["lockId"] = active_lock->lock_reference;
            res["message"] = "Account is locked. Contact the team for approval.";
            return {401, std::move(res)};
        }

        if (sess.name_retries >= sess.max_retries) {
            sessions_.erase(it);
            JsonValue res = JsonValue::object();
            res["status"] = "REVERIFY_REQUIRED";
            res["message"] = "Too many failed attempts. Please re-verify via OTP.";
            return {401, std::move(res)};
        }

        const std::string norm_claimed = normalize_name(raw_claimed_name);
        const std::string norm_handle = normalize_handle(raw_social_handle);

        const IdentityRecord* matched_id = sess.owner_found ? find_identity_by_id_unlocked(sess.identity_id) : nullptr;
        const bool name_ok = (matched_id != nullptr) &&
            !norm_claimed.empty() &&
            constant_time_equal(norm_claimed, normalize_name(matched_id->full_name));

        bool handle_ok = true;
        if (!norm_handle.empty()) {
            handle_ok = false;
            if (matched_id != nullptr) {
                for (const auto& rec : footprint_records_) {
                    if (rec.identity_id == matched_id->id &&
                        constant_time_equal(norm_handle, normalize_handle(rec.handle_or_identifier))) {
                        handle_ok = true;
                    }
                }
            }
        }

        if (!sess.owner_found || !name_ok || !handle_ok) {
            sess.name_retries += 1;
            const std::string event = (name_ok || !norm_handle.empty()) ? "SPOOF_BLOCKED" : "NAME_MISMATCH";
            JsonValue meta = JsonValue::object();
            meta["retries_used"] = sess.name_retries;
            meta["handle_supplied"] = !norm_handle.empty();
            append_audit_unlocked(event, actor_digest(sess.phone_hash, sess.email_hash), meta);

            if (sess.name_retries >= sess.max_retries) {
                sessions_.erase(it);
                save_unlocked();

                JsonValue res = JsonValue::object();
                res["status"] = "REVERIFY_REQUIRED";
                res["message"] = "Maximum name verification attempts exceeded. Please verify via OTP again.";
                return {401, std::move(res)};
            }

            save_unlocked();
            JsonValue res = JsonValue::object();
            res["status"] = "NAME_MISMATCH";
            res["matched"] = false;
            res["retries_remaining"] = sess.max_retries - sess.name_retries;
            res["message"] = "The name or handle entered does not match the verified personal profile for this phone number and email. Please enter your registered name correctly to view your own data.";
            return {403, std::move(res)};
        }

        sess.name_verified = true;

        JsonValue handles_arr = JsonValue::array();
        for (const auto& rec : footprint_records_) {
            if (rec.identity_id == matched_id->id) {
                JsonValue h = JsonValue::object();
                h["platform"] = rec.platform;
                h["handle"] = rec.handle_or_identifier;
                handles_arr.push_back(std::move(h));
            }
        }

        save_unlocked();

        JsonValue res = JsonValue::object();
        res["status"] = "VERIFIED";
        res["matched"] = true;
        res["verified_name"] = matched_id->full_name;
        res["public_uuid"] = matched_id->public_uuid;
        res["verified_handles"] = std::move(handles_arr);
        return {200, std::move(res)};
    }

    OwnerServiceResult get_my_footprint(
        const std::string& session_token,
        const std::string& filter_handle = "",
        const std::string& filter_platform = "",
        bool client_override_attempted = false
    ) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (session_token.empty()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Authentication required.";
            res["records"] = JsonValue::array();
            return {401, std::move(res)};
        }

        const std::string token_hash = sha256_hex(session_token);
        auto it = sessions_.find(token_hash);
        if (it == sessions_.end()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Session invalid or expired.";
            res["records"] = JsonValue::array();
            return {401, std::move(res)};
        }

        SessionRecord& sess = it->second;
        if (now_epoch_unlocked() > sess.expires_at) {
            append_audit_unlocked("SESSION_EXPIRED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Session expired.";
            res["records"] = JsonValue::array();
            return {401, std::move(res)};
        }

        if (auto active_lock = is_locked_unlocked(sess.phone_hash, sess.email_hash)) {
            append_audit_unlocked("LOCKED_ACCESS_BLOCKED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = active_lock->status;
            res["lockId"] = active_lock->lock_reference;
            res["error"] = "Account is locked.";
            res["records"] = JsonValue::array();
            return {401, std::move(res)};
        }

        if (client_override_attempted) {
            append_audit_unlocked("TAMPER_BLOCKED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["error"] = "Client-supplied identity overrides are not permitted.";
            res["records"] = JsonValue::array();
            return {403, std::move(res)};
        }

        if (!sess.name_verified || !sess.owner_found) {
            JsonValue res = JsonValue::object();
            res["error"] = "Name verification required before viewing personal footprint.";
            res["records"] = JsonValue::array();
            return {403, std::move(res)};
        }

        const std::string norm_filter_handle = normalize_handle(filter_handle);
        const std::string norm_filter_platform = detail_security::to_lower_ascii(detail_security::trim_ws(filter_platform));

        JsonValue records_arr = JsonValue::array();
        for (const auto& rec : footprint_records_) {
            if (rec.identity_id != sess.identity_id) {
                continue;
            }
            if (!norm_filter_handle.empty() &&
                normalize_handle(rec.handle_or_identifier) != norm_filter_handle) {
                continue;
            }
            if (!norm_filter_platform.empty() &&
                detail_security::to_lower_ascii(rec.platform) != norm_filter_platform) {
                continue;
            }

            // Never expose internal id or identity_id to the client.
            JsonValue item = JsonValue::object();
            item["platform"] = rec.platform;
            item["handle_or_identifier"] = rec.handle_or_identifier;
            item["summary"] = rec.summary_json;
            item["risk_level"] = rec.risk_level;
            item["discovered_at"] = rec.discovered_at;
            records_arr.push_back(std::move(item));
        }

        JsonValue meta = JsonValue::object();
        meta["returned_count"] = static_cast<int>(records_arr.as_array().size());
        append_audit_unlocked("FOOTPRINT_VIEWED", actor_digest(sess.phone_hash, sess.email_hash), meta);
        save_unlocked();

        JsonValue owner_obj = JsonValue::object();
        const IdentityRecord* owner_rec = find_identity_by_id_unlocked(sess.identity_id);
        if (owner_rec != nullptr) {
            owner_obj["full_name"] = owner_rec->full_name;
            owner_obj["public_uuid"] = owner_rec->public_uuid;
            owner_obj["phone_masked"] = owner_rec->phone_masked;
            owner_obj["email_masked"] = owner_rec->email_masked;
            owner_obj["handles"] = collect_owner_handles_unlocked(owner_rec->id);
        }

        JsonValue res = JsonValue::object();
        res["status"] = "VERIFIED";
        res["public_uuid"] = sess.public_uuid;
        res["owner"] = std::move(owner_obj);
        res["count"] = static_cast<int>(records_arr.as_array().size());
        res["records"] = std::move(records_arr);
        return {200, std::move(res)};
    }

    OwnerServiceResult logout(const std::string& session_token) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (!session_token.empty()) {
            sessions_.erase(sha256_hex(session_token));
        }
        JsonValue res = JsonValue::object();
        res["status"] = "LOGGED_OUT";
        return {200, std::move(res)};
    }

    // Validates that the request has a live, unlocked, name-verified owner session.
    OwnerServiceResult require_verified_owner(const std::string& session_token) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (session_token.empty()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Owner-Only Search verification is required before using Privacy Checks.";
            return {401, std::move(res)};
        }

        const std::string token_hash = sha256_hex(session_token);
        auto it = sessions_.find(token_hash);
        if (it == sessions_.end()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Session invalid or expired. Please verify via Owner-Only Search.";
            return {401, std::move(res)};
        }

        SessionRecord& sess = it->second;
        if (now_epoch_unlocked() > sess.expires_at) {
            append_audit_unlocked("SESSION_EXPIRED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Session expired. Please verify again.";
            return {401, std::move(res)};
        }

        if (auto active_lock = is_locked_unlocked(sess.phone_hash, sess.email_hash)) {
            append_audit_unlocked("LOCKED_ACCESS_BLOCKED", actor_digest(sess.phone_hash, sess.email_hash), JsonValue::object());
            sessions_.erase(it);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = active_lock->status;
            res["lockId"] = active_lock->lock_reference;
            res["message"] = "Account is locked. Team approval is required.";
            return {401, std::move(res)};
        }

        if (!sess.name_verified || !sess.owner_found) {
            JsonValue res = JsonValue::object();
            res["status"] = "NAME_REQUIRED";
            res["error"] = "Complete Step 3 (Name Match Gate) before using Privacy Checks.";
            return {403, std::move(res)};
        }

        const IdentityRecord* owner_rec = find_identity_by_id_unlocked(sess.identity_id);
        if (owner_rec == nullptr) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Verified owner record not found.";
            return {401, std::move(res)};
        }

        JsonValue owner_obj = JsonValue::object();
        owner_obj["full_name"] = owner_rec->full_name;
        owner_obj["public_uuid"] = owner_rec->public_uuid;
        owner_obj["phone_masked"] = owner_rec->phone_masked;
        owner_obj["email_masked"] = owner_rec->email_masked;
        owner_obj["handles"] = collect_owner_handles_unlocked(owner_rec->id);

        JsonValue res = JsonValue::object();
        res["status"] = "VERIFIED";
        res["owner"] = std::move(owner_obj);
        return {200, std::move(res)};
    }

    JsonValue collect_owner_handles_unlocked(int64_t identity_id) const {
        JsonValue arr = JsonValue::array();
        for (const auto& rec : footprint_records_) {
            if (rec.identity_id == identity_id) {
                arr.push_back(rec.handle_or_identifier);
            }
        }
        return arr;
    }

    bool is_owner_handle(const std::string& session_token, const std::string& raw_handle) const {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = sessions_.find(sha256_hex(session_token));
        if (it == sessions_.end() || !it->second.name_verified || !it->second.owner_found) return false;
        const std::string norm = normalize_handle(raw_handle);
        if (norm.empty()) return false;
        for (const auto& rec : footprint_records_) {
            if (rec.identity_id == it->second.identity_id &&
                constant_time_equal(norm, normalize_handle(rec.handle_or_identifier))) {
                return true;
            }
        }
        return false;
    }

    bool is_owner_name_match(const std::string& session_token, const std::string& raw_name) const {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = sessions_.find(sha256_hex(session_token));
        if (it == sessions_.end() || !it->second.name_verified || !it->second.owner_found) return false;
        const IdentityRecord* owner_rec = find_identity_by_id_unlocked(it->second.identity_id);
        if (owner_rec == nullptr) return false;
        const std::string norm = normalize_name(raw_name);
        return !norm.empty() && constant_time_equal(norm, normalize_name(owner_rec->full_name));
    }

    // Detects if free text references another registered owner's email, phone, or handle.
    bool contains_foreign_owner_data(const std::string& session_token, const std::string& text) const {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = sessions_.find(sha256_hex(session_token));
        if (it == sessions_.end() || !it->second.name_verified || !it->second.owner_found) return false;
        const int64_t owner_id = it->second.identity_id;

        ProtectionConfig cfg;
        auto findings = ScanManager::scan_text(text, cfg);
        for (const auto& f : findings) {
            if (f.start_pos >= f.end_pos || f.end_pos > text.size()) continue;
            const std::string raw = text.substr(f.start_pos, f.end_pos - f.start_pos);
            if (f.category == SensitiveCategory::Email) {
                const std::string ne = normalize_email(raw);
                if (ne.empty()) continue;
                const std::string eh = hmac_sha256_hex(pepper_, ne);
                for (const auto& id : identities_) {
                    if (id.id != owner_id && constant_time_equal(id.email_hash, eh)) {
                        return true;
                    }
                }
            } else if (f.category == SensitiveCategory::Phone) {
                const std::string np = normalize_phone_e164(raw);
                if (np.empty()) continue;
                const std::string ph = hmac_sha256_hex(pepper_, np);
                for (const auto& id : identities_) {
                    if (id.id != owner_id && constant_time_equal(id.phone_hash, ph)) {
                        return true;
                    }
                }
            }
        }

        const std::string lower_text = detail_security::to_lower_ascii(text);
        for (const auto& id : identities_) {
            if (id.id == owner_id) continue;
            const std::string other_name = detail_security::to_lower_ascii(detail_security::trim_ws(id.full_name));
            if (other_name.size() >= 5 && lower_text.find(other_name) != std::string::npos) {
                return true;
            }
        }
        for (const auto& rec : footprint_records_) {
            if (rec.identity_id == owner_id) continue;
            const std::string norm_h = normalize_handle(rec.handle_or_identifier);
            if (norm_h.size() < 4) continue;
            if (lower_text.find("@" + norm_h) != std::string::npos) {
                return true;
            }
            if (lower_text.find(norm_h) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    // 2-strike policy for attempting to enter another person's data inside Privacy Checks:
    //   Strike 1 -> HTTP 403 OWNER_DATA_MISMATCH ("Please enter your data. Please enter the correct data.")
    //   Strike 2 -> HTTP 401 LOCKED_401 (locks phone+email until admin approves in /admin/approvals)
    OwnerServiceResult record_privacy_violation(const std::string& session_token, const std::string& check_name) {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = sessions_.find(sha256_hex(session_token));
        if (it == sessions_.end()) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Session invalid or expired.";
            return {401, std::move(res)};
        }

        SessionRecord& sess = it->second;
        sess.privacy_violations += 1;

        if (sess.privacy_violations >= sess.max_privacy_violations) {
            const int64_t now = now_epoch_unlocked();
            const IdentityRecord* owner_rec = find_identity_by_id_unlocked(sess.identity_id);
            AccountLockRecord lock_rec;
            lock_rec.id = next_lock_id_++;
            lock_rec.lock_reference = generate_lock_reference();
            lock_rec.phone_hash = sess.phone_hash;
            lock_rec.email_hash = sess.email_hash;
            lock_rec.phone_masked = owner_rec ? owner_rec->phone_masked : "***";
            lock_rec.email_masked = owner_rec ? owner_rec->email_masked : "***";
            lock_rec.reason = "Repeated attempt to enter another person's data in " + check_name;
            lock_rec.status = "LOCKED_401";
            lock_rec.locked_at = now;
            account_locks_.push_back(lock_rec);

            const std::string actor = actor_digest(sess.phone_hash, sess.email_hash);
            revoke_sessions_for_actor_unlocked(sess.phone_hash, sess.email_hash);

            JsonValue meta = JsonValue::object();
            meta["lock_reference"] = lock_rec.lock_reference;
            meta["check"] = check_name;
            meta["violations"] = MAX_PRIVACY_VIOLATIONS;
            append_audit_unlocked("PRIVACY_VIOLATION_LOCKED_401", actor, meta);
            save_unlocked();

            JsonValue res = JsonValue::object();
            res["status"] = "LOCKED_401";
            res["lockId"] = lock_rec.lock_reference;
            res["message"] = "Repeated attempt to enter another person's data. Account locked — contact the team for approval.";
            return {401, std::move(res)};
        }

        JsonValue meta = JsonValue::object();
        meta["check"] = check_name;
        meta["attempt"] = sess.privacy_violations;
        append_audit_unlocked("PRIVACY_CHECK_MISMATCH", actor_digest(sess.phone_hash, sess.email_hash), meta);
        save_unlocked();

        JsonValue res = JsonValue::object();
        res["status"] = "OWNER_DATA_MISMATCH";
        res["attempt"] = sess.privacy_violations;
        res["retries_remaining"] = std::max(0, sess.max_privacy_violations - sess.privacy_violations);
        res["message"] = "Please enter your data. Please enter the correct data.";
        return {403, std::move(res)};
    }

    // Builds an owner-scoped Username Search response containing ONLY the verified owner's records.
    OwnerServiceResult build_owner_profile_search(const std::string& session_token, const std::string& raw_username) {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = sessions_.find(sha256_hex(session_token));
        if (it == sessions_.end() || !it->second.name_verified || !it->second.owner_found) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Verified owner session required.";
            return {401, std::move(res)};
        }
        const IdentityRecord* owner_rec = find_identity_by_id_unlocked(it->second.identity_id);
        if (owner_rec == nullptr) {
            JsonValue res = JsonValue::object();
            res["status"] = "UNAUTHENTICATED";
            res["error"] = "Verified owner record not found.";
            return {401, std::move(res)};
        }

        const std::string trimmed_raw = detail_security::trim_ws(raw_username);
        const std::string norm = normalize_handle(trimmed_raw);
        const bool matched_full_name =
            !trimmed_raw.empty() &&
            constant_time_equal(normalize_name(trimmed_raw), normalize_name(owner_rec->full_name));
        JsonValue profiles_arr = JsonValue::array();
        for (const auto& rec : footprint_records_) {
            if (rec.identity_id != owner_rec->id) continue;
            JsonValue p = JsonValue::object();
            p["platform"] = rec.platform;
            p["handle"] = rec.handle_or_identifier;
            p["display_name"] = owner_rec->full_name;
            p["public_bio"] = rec.summary_json.get("note").as_string();
            p["location"] = "";
            p["workplace"] = "";
            p["url_example"] = "";
            p["is_demo"] = true;
            JsonValue tags = JsonValue::array();
            tags.push_back(rec.risk_level);
            tags.push_back("owner_verified");
            p["exposure_tags"] = std::move(tags);
            profiles_arr.push_back(std::move(p));
        }

        const size_t total = profiles_arr.as_array().size();
        const int score = std::min(100, static_cast<int>(total) * 20);
        const std::string risk_label = (score >= 75) ? "Critical" : (score >= 50) ? "High" : (score >= 25) ? "Medium" : "Low";

        JsonValue out = JsonValue::object();
        out["username"] = matched_full_name ? owner_rec->full_name : norm;
        out["data_source"] = "owner_verified_vault";
        out["is_demo_data"] = true;
        out["notice"] = "Scoped strictly to your verified owner session. No other person's data is displayed.";
        out["disclaimer"] = "Demo fictional vault records only. A matching handle is not proof of common ownership.";
        out["classification"] = "publicly_exposed_information";
        out["total_matches"] = static_cast<int>(total);
        out["duplicate_count"] = 0;
        out["correlation_risk"] = risk_label;
        out["risk_score"] = score;
        out["profiles"] = std::move(profiles_arr);
        out["risk_explanation"] = "Showing only the " + std::to_string(total) + " linked record(s) belonging to your verified account.";
        JsonValue recs = JsonValue::array();
        recs.push_back("Use separate handles for personal and professional accounts.");
        recs.push_back("Review public bios and remove unnecessary personal contact details.");
        out["recommendations"] = std::move(recs);
        return {200, std::move(out)};
    }

    OwnerServiceResult submit_appeal(const std::string& lock_ref, const std::string& appeal_reason) {
        std::lock_guard<std::mutex> lock(mtx_);
        const std::string trimmed_ref = detail_security::trim_ws(lock_ref);
        const std::string trimmed_reason = detail_security::trim_ws(appeal_reason);
        if (trimmed_reason.empty()) {
            JsonValue res = JsonValue::object();
            res["error"] = "Appeal message is required.";
            return {400, std::move(res)};
        }

        AccountLockRecord* lock_rec = find_lock_by_ref_unlocked(trimmed_ref);
        if (lock_rec == nullptr) {
            JsonValue res = JsonValue::object();
            res["error"] = "Lock reference not found.";
            return {404, std::move(res)};
        }

        if (lock_rec->status != "LOCKED_401") {
            JsonValue res = JsonValue::object();
            res["error"] = "Appeal cannot be submitted for the current lock status.";
            res["status"] = lock_rec->status;
            return {400, std::move(res)};
        }

        lock_rec->status = "PENDING_APPROVAL";
        lock_rec->appeal_message = trimmed_reason;

        JsonValue meta = JsonValue::object();
        meta["lock_reference"] = lock_rec->lock_reference;
        append_audit_unlocked("APPEAL_SUBMITTED", actor_digest(lock_rec->phone_hash, lock_rec->email_hash), meta);
        save_unlocked();

        JsonValue res = JsonValue::object();
        res["status"] = "PENDING_APPROVAL";
        res["lockId"] = lock_rec->lock_reference;
        res["message"] = "Appeal submitted for team review.";
        return {200, std::move(res)};
    }

    bool verify_admin_token(const std::string& provided_token) const {
        if (provided_token.empty()) return false;
        return constant_time_equal(sha256_hex(provided_token), admin_token_hash_);
    }

    OwnerServiceResult list_approvals() const {
        std::lock_guard<std::mutex> lock(mtx_);

        JsonValue locks_arr = JsonValue::array();
        for (size_t i = account_locks_.size(); i > 0; --i) {
            const auto& l = account_locks_[i - 1];
            JsonValue obj = JsonValue::object();
            obj["lock_reference"] = l.lock_reference;
            obj["phone_masked"] = l.phone_masked;
            obj["email_masked"] = l.email_masked;
            obj["reason"] = l.reason;
            obj["appeal_message"] = l.appeal_message;
            obj["status"] = l.status;
            obj["locked_at"] = static_cast<double>(l.locked_at);
            obj["reviewed_by"] = l.reviewed_by;
            obj["reviewed_at"] = static_cast<double>(l.reviewed_at);
            obj["review_note"] = l.review_note;
            locks_arr.push_back(std::move(obj));
        }

        JsonValue audits_arr = JsonValue::array();
        size_t count = 0;
        for (size_t i = audit_logs_.size(); i > 0 && count < 50; --i, ++count) {
            const auto& a = audit_logs_[i - 1];
            JsonValue obj = JsonValue::object();
            obj["event_type"] = a.event_type;
            obj["actor_hash"] = a.actor_hash;
            obj["metadata"] = a.metadata_json;
            obj["created_at"] = static_cast<double>(a.created_at);
            audits_arr.push_back(std::move(obj));
        }

        JsonValue res = JsonValue::object();
        res["locks"] = std::move(locks_arr);
        res["audit_logs"] = std::move(audits_arr);
        return {200, std::move(res)};
    }

    OwnerServiceResult decide_approval(
        const std::string& lock_ref,
        const std::string& decision,
        const std::string& reviewed_by,
        const std::string& note
    ) {
        std::lock_guard<std::mutex> lock(mtx_);
        const std::string trimmed_ref = detail_security::trim_ws(lock_ref);
        AccountLockRecord* lock_rec = find_lock_by_ref_unlocked(trimmed_ref);
        if (lock_rec == nullptr) {
            JsonValue res = JsonValue::object();
            res["error"] = "Lock reference not found.";
            return {404, std::move(res)};
        }

        std::string upper_decision = detail_security::trim_ws(decision);
        for (char& c : upper_decision) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }

        if (upper_decision != "APPROVE" && upper_decision != "REJECT") {
            JsonValue res = JsonValue::object();
            res["error"] = "Decision must be APPROVE or REJECT.";
            return {400, std::move(res)};
        }

        const int64_t now = now_epoch_unlocked();
        lock_rec->reviewed_by = detail_security::trim_ws(reviewed_by).empty() ? "admin" : detail_security::trim_ws(reviewed_by);
        lock_rec->reviewed_at = now;
        lock_rec->review_note = detail_security::trim_ws(note);

        if (upper_decision == "APPROVE") {
            lock_rec->status = "APPROVED";
            JsonValue meta = JsonValue::object();
            meta["lock_reference"] = lock_rec->lock_reference;
            meta["reviewed_by"] = lock_rec->reviewed_by;
            append_audit_unlocked("ADMIN_APPROVED", actor_digest(lock_rec->phone_hash, lock_rec->email_hash), meta);
        } else {
            lock_rec->status = "REJECTED";
            JsonValue meta = JsonValue::object();
            meta["lock_reference"] = lock_rec->lock_reference;
            meta["reviewed_by"] = lock_rec->reviewed_by;
            append_audit_unlocked("ADMIN_REJECTED", actor_digest(lock_rec->phone_hash, lock_rec->email_hash), meta);
        }

        save_unlocked();

        JsonValue res = JsonValue::object();
        res["status"] = lock_rec->status;
        res["lockId"] = lock_rec->lock_reference;
        return {200, std::move(res)};
    }

private:
    std::string vault_path_;
    std::string pepper_path_;
    std::string pepper_;
    std::string admin_token_hash_;
    std::string startup_admin_token_;
    bool dev_otp_log_ = true;
    int64_t time_offset_seconds_ = 0;

    mutable std::mutex mtx_;

    std::vector<IdentityRecord> identities_;
    std::vector<FootprintRecord> footprint_records_;
    std::vector<OtpSessionRecord> otp_sessions_;
    std::vector<AccountLockRecord> account_locks_;
    std::vector<AuditLogRecord> audit_logs_;
    std::unordered_map<std::string, SessionRecord> sessions_;

    int64_t next_identity_id_ = 1;
    int64_t next_footprint_id_ = 1;
    int64_t next_lock_id_ = 1;
    int64_t next_audit_id_ = 1;

    int64_t now_epoch_unlocked() const {
        auto now = std::chrono::system_clock::now();
        int64_t sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
        return sec + time_offset_seconds_;
    }

    static std::string actor_digest(const std::string& phone_hash, const std::string& email_hash) {
        return sha256_hex(phone_hash + ":" + email_hash);
    }

    std::optional<AccountLockRecord> is_locked_unlocked(
        const std::string& phone_hash,
        const std::string& email_hash
    ) const {
        for (size_t i = account_locks_.size(); i > 0; --i) {
            const auto& l = account_locks_[i - 1];
            if (l.status != "LOCKED_401" && l.status != "PENDING_APPROVAL" && l.status != "REJECTED") {
                continue;
            }
            bool phone_match = !phone_hash.empty() && constant_time_equal(l.phone_hash, phone_hash);
            bool email_match = !email_hash.empty() && constant_time_equal(l.email_hash, email_hash);
            if (phone_match || email_match) {
                return l;
            }
        }
        return std::nullopt;
    }

    OtpSessionRecord* find_otp_session_unlocked(const std::string& id) {
        for (auto& s : otp_sessions_) {
            if (s.id == id) return &s;
        }
        return nullptr;
    }

    AccountLockRecord* find_lock_by_ref_unlocked(const std::string& lock_ref) {
        for (auto& l : account_locks_) {
            if (l.lock_reference == lock_ref) return &l;
        }
        return nullptr;
    }

    const IdentityRecord* find_identity_by_hashes_unlocked(
        const std::string& phone_hash,
        const std::string& email_hash
    ) const {
        for (const auto& id : identities_) {
            bool p_ok = constant_time_equal(id.phone_hash, phone_hash);
            bool e_ok = constant_time_equal(id.email_hash, email_hash);
            if (p_ok && e_ok) {
                return &id;
            }
        }
        return nullptr;
    }

    const IdentityRecord* find_identity_by_id_unlocked(int64_t identity_id) const {
        for (const auto& id : identities_) {
            if (id.id == identity_id) return &id;
        }
        return nullptr;
    }

    void revoke_sessions_for_actor_unlocked(const std::string& phone_hash, const std::string& email_hash) {
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            bool p_match = !phone_hash.empty() && constant_time_equal(it->second.phone_hash, phone_hash);
            bool e_match = !email_hash.empty() && constant_time_equal(it->second.email_hash, email_hash);
            if (p_match || e_match) {
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }

    void append_audit_unlocked(const std::string& event_type, const std::string& actor_hash, JsonValue metadata) {
        AuditLogRecord rec;
        rec.id = next_audit_id_++;
        rec.event_type = event_type;
        rec.actor_hash = actor_hash;
        rec.metadata_json = std::move(metadata);
        rec.created_at = now_epoch_unlocked();
        audit_logs_.push_back(std::move(rec));
    }

    void seed_default_identities_unlocked() {
        if (!identities_.empty()) return;

        struct SeedUser {
            const char* uuid;
            const char* full_name;
            const char* phone;
            const char* email;
            struct SeedRecord {
                const char* platform;
                const char* handle;
                const char* risk;
                const char* summary_note;
                const char* discovered_at;
            };
            std::vector<SeedRecord> records;
        };

        const std::vector<SeedUser> seeds = {
            {
                "00000000-0000-4000-8000-000000000001",
                "Alice Verma",
                "+919876543210",
                "alice.verma@example.com",
                {
                    {"instagram", "@user_a_insta", "Medium", "Public creator profile with bio email exposure", "2026-11-12T10:00:00Z"},
                    {"github", "alice-verma-dev", "Low", "Public open-source repositories and commit metadata", "2026-11-14T15:30:00Z"},
                    {"linkedin", "in/alice-verma", "Low", "Professional profile listing employer and city", "2026-11-18T09:15:00Z"}
                }
            },
            {
                "00000000-0000-4000-8000-000000000002",
                "Rohan Mehta",
                "+919876543211",
                "rohan.mehta@example.com",
                {
                    {"instagram", "@victim_insta", "High", "Public profile targeted in impersonation check", "2026-11-10T08:45:00Z"},
                    {"x", "@rohan_mehta_x", "Medium", "Public microblog posts with location tags", "2026-11-11T12:20:00Z"},
                    {"breach_log", "demo-breach-2024", "Critical", "Simulated credential dump metadata match", "2026-11-15T18:00:00Z"}
                }
            },
            {
                "00000000-0000-4000-8000-000000000003",
                "Priya Nair",
                "+919876543212",
                "priya.nair@example.com",
                {
                    {"instagram", "@priya_nair_art", "Low", "Public portfolio account with watermarked media", "2026-11-19T14:10:00Z"},
                    {"reddit", "u/priya_nair", "Medium", "Public forum posts revealing timezone and hobbies", "2026-11-20T19:40:00Z"}
                }
            }
        };

        for (const auto& u : seeds) {
            const std::string norm_phone = normalize_phone_e164(u.phone);
            const std::string norm_email = normalize_email(u.email);

            IdentityRecord id_rec;
            id_rec.id = next_identity_id_++;
            id_rec.public_uuid = u.uuid;
            id_rec.full_name = u.full_name;
            id_rec.email_hash = hmac_sha256_hex(pepper_, norm_email);
            id_rec.email_masked = mask_email(norm_email);
            id_rec.phone_hash = hmac_sha256_hex(pepper_, norm_phone);
            id_rec.phone_masked = mask_phone(norm_phone);
            identities_.push_back(id_rec);

            for (const auto& r : u.records) {
                FootprintRecord fp;
                fp.id = next_footprint_id_++;
                fp.identity_id = id_rec.id;
                fp.platform = r.platform;
                fp.handle_or_identifier = r.handle;
                fp.summary_json = JsonValue::object();
                fp.summary_json["note"] = r.summary_note;
                fp.summary_json["visibility"] = "public";
                fp.risk_level = r.risk;
                fp.discovered_at = r.discovered_at;
                footprint_records_.push_back(std::move(fp));
            }
        }
    }

    void reset_empty_unlocked() {
        identities_.clear();
        footprint_records_.clear();
        otp_sessions_.clear();
        account_locks_.clear();
        audit_logs_.clear();
        next_identity_id_ = 1;
        next_footprint_id_ = 1;
        next_lock_id_ = 1;
        next_audit_id_ = 1;
    }

    void load_or_init() {
        std::lock_guard<std::mutex> lock(mtx_);
        std::filesystem::path p(vault_path_);
        if (!std::filesystem::exists(p)) {
            reset_empty_unlocked();
            seed_default_identities_unlocked();
            save_unlocked();
            return;
        }

        std::ifstream in(p);
        if (!in.is_open()) {
            reset_empty_unlocked();
            seed_default_identities_unlocked();
            save_unlocked();
            return;
        }

        std::ostringstream ss;
        ss << in.rdbuf();
        std::string content = ss.str();
        if (detail_security::trim_ws(content).empty()) {
            reset_empty_unlocked();
            seed_default_identities_unlocked();
            save_unlocked();
            return;
        }

        try {
            JsonValue root = JsonValue::parse(content);
            if (!root.is_object()) {
                throw std::runtime_error("Vault root is not a JSON object");
            }
            reset_empty_unlocked();

            for (const auto& item : root.get("identities").as_array()) {
                IdentityRecord r;
                r.id = static_cast<int64_t>(item.get("id").as_double(0));
                r.public_uuid = item.get("public_uuid").as_string();
                r.full_name = item.get("full_name").as_string();
                r.email_hash = item.get("email_hash").as_string();
                r.email_masked = item.get("email_masked").as_string();
                r.phone_hash = item.get("phone_hash").as_string();
                r.phone_masked = item.get("phone_masked").as_string();
                if (r.id >= next_identity_id_) next_identity_id_ = r.id + 1;
                identities_.push_back(std::move(r));
            }

            for (const auto& item : root.get("footprint_records").as_array()) {
                FootprintRecord r;
                r.id = static_cast<int64_t>(item.get("id").as_double(0));
                r.identity_id = static_cast<int64_t>(item.get("identity_id").as_double(0));
                r.platform = item.get("platform").as_string();
                r.handle_or_identifier = item.get("handle_or_identifier").as_string();
                r.summary_json = item.get("summary_json").is_object() ? item.get("summary_json") : JsonValue::object();
                r.risk_level = item.get("risk_level").as_string();
                r.discovered_at = item.get("discovered_at").as_string();
                if (r.id >= next_footprint_id_) next_footprint_id_ = r.id + 1;
                footprint_records_.push_back(std::move(r));
            }

            for (const auto& item : root.get("otp_sessions").as_array()) {
                OtpSessionRecord r;
                r.id = item.get("id").as_string();
                r.phone_hash = item.get("phone_hash").as_string();
                r.email_hash = item.get("email_hash").as_string();
                r.phone_masked = item.get("phone_masked").as_string();
                r.email_masked = item.get("email_masked").as_string();
                r.phone_otp_hash = item.get("phone_otp_hash").as_string();
                r.email_otp_hash = item.get("email_otp_hash").as_string();
                r.phone_verified = item.get("phone_verified").as_bool(false);
                r.email_verified = item.get("email_verified").as_bool(false);
                r.expires_at = static_cast<int64_t>(item.get("expires_at").as_double(0));
                r.used = item.get("used").as_bool(false);
                r.status = item.get("status").as_string();
                r.claimed_name = item.get("claimed_name").as_string();
                r.social_handle = item.get("social_handle").as_string();
                otp_sessions_.push_back(std::move(r));
            }

            for (const auto& item : root.get("account_locks").as_array()) {
                AccountLockRecord r;
                r.id = static_cast<int64_t>(item.get("id").as_double(0));
                r.lock_reference = item.get("lock_reference").as_string();
                r.phone_hash = item.get("phone_hash").as_string();
                r.email_hash = item.get("email_hash").as_string();
                r.phone_masked = item.get("phone_masked").as_string();
                r.email_masked = item.get("email_masked").as_string();
                r.reason = item.get("reason").as_string();
                r.appeal_message = item.get("appeal_message").as_string();
                r.status = item.get("status").as_string();
                r.locked_at = static_cast<int64_t>(item.get("locked_at").as_double(0));
                r.reviewed_by = item.get("reviewed_by").as_string();
                r.reviewed_at = static_cast<int64_t>(item.get("reviewed_at").as_double(0));
                r.review_note = item.get("review_note").as_string();
                if (r.id >= next_lock_id_) next_lock_id_ = r.id + 1;
                account_locks_.push_back(std::move(r));
            }

            for (const auto& item : root.get("audit_logs").as_array()) {
                AuditLogRecord r;
                r.id = static_cast<int64_t>(item.get("id").as_double(0));
                r.event_type = item.get("event_type").as_string();
                r.actor_hash = item.get("actor_hash").as_string();
                r.metadata_json = item.get("metadata_json").is_object() ? item.get("metadata_json") : JsonValue::object();
                r.created_at = static_cast<int64_t>(item.get("created_at").as_double(0));
                if (r.id >= next_audit_id_) next_audit_id_ = r.id + 1;
                audit_logs_.push_back(std::move(r));
            }

            if (identities_.empty()) {
                seed_default_identities_unlocked();
                save_unlocked();
            }
        } catch (const std::exception&) {
            // Corrupted JSON safe recovery: preserve clean seeded state.
            reset_empty_unlocked();
            seed_default_identities_unlocked();
            save_unlocked();
        }
    }

    void save_unlocked() const {
        JsonValue root = JsonValue::object();

        JsonValue ids_arr = JsonValue::array();
        for (const auto& r : identities_) {
            JsonValue obj = JsonValue::object();
            obj["id"] = static_cast<double>(r.id);
            obj["public_uuid"] = r.public_uuid;
            obj["full_name"] = r.full_name;
            obj["email_hash"] = r.email_hash;
            obj["email_masked"] = r.email_masked;
            obj["phone_hash"] = r.phone_hash;
            obj["phone_masked"] = r.phone_masked;
            ids_arr.push_back(std::move(obj));
        }
        root["identities"] = std::move(ids_arr);

        JsonValue fp_arr = JsonValue::array();
        for (const auto& r : footprint_records_) {
            JsonValue obj = JsonValue::object();
            obj["id"] = static_cast<double>(r.id);
            obj["identity_id"] = static_cast<double>(r.identity_id);
            obj["platform"] = r.platform;
            obj["handle_or_identifier"] = r.handle_or_identifier;
            obj["summary_json"] = r.summary_json;
            obj["risk_level"] = r.risk_level;
            obj["discovered_at"] = r.discovered_at;
            fp_arr.push_back(std::move(obj));
        }
        root["footprint_records"] = std::move(fp_arr);

        JsonValue otp_arr = JsonValue::array();
        for (const auto& r : otp_sessions_) {
            JsonValue obj = JsonValue::object();
            obj["id"] = r.id;
            obj["phone_hash"] = r.phone_hash;
            obj["email_hash"] = r.email_hash;
            obj["phone_masked"] = r.phone_masked;
            obj["email_masked"] = r.email_masked;
            obj["phone_otp_hash"] = r.phone_otp_hash;
            obj["email_otp_hash"] = r.email_otp_hash;
            obj["phone_verified"] = r.phone_verified;
            obj["email_verified"] = r.email_verified;
            obj["expires_at"] = static_cast<double>(r.expires_at);
            obj["used"] = r.used;
            obj["status"] = r.status;
            obj["claimed_name"] = r.claimed_name;
            obj["social_handle"] = r.social_handle;
            otp_arr.push_back(std::move(obj));
        }
        root["otp_sessions"] = std::move(otp_arr);

        JsonValue lock_arr = JsonValue::array();
        for (const auto& r : account_locks_) {
            JsonValue obj = JsonValue::object();
            obj["id"] = static_cast<double>(r.id);
            obj["lock_reference"] = r.lock_reference;
            obj["phone_hash"] = r.phone_hash;
            obj["email_hash"] = r.email_hash;
            obj["phone_masked"] = r.phone_masked;
            obj["email_masked"] = r.email_masked;
            obj["reason"] = r.reason;
            obj["appeal_message"] = r.appeal_message;
            obj["status"] = r.status;
            obj["locked_at"] = static_cast<double>(r.locked_at);
            obj["reviewed_by"] = r.reviewed_by;
            obj["reviewed_at"] = static_cast<double>(r.reviewed_at);
            obj["review_note"] = r.review_note;
            lock_arr.push_back(std::move(obj));
        }
        root["account_locks"] = std::move(lock_arr);

        JsonValue audit_arr = JsonValue::array();
        for (const auto& r : audit_logs_) {
            JsonValue obj = JsonValue::object();
            obj["id"] = static_cast<double>(r.id);
            obj["event_type"] = r.event_type;
            obj["actor_hash"] = r.actor_hash;
            obj["metadata_json"] = r.metadata_json;
            obj["created_at"] = static_cast<double>(r.created_at);
            audit_arr.push_back(std::move(obj));
        }
        root["audit_logs"] = std::move(audit_arr);

        const std::string serialized = root.dump();
        std::filesystem::path target(vault_path_);
        if (target.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(target.parent_path(), ec);
        }

        std::filesystem::path temp_path = target;
        temp_path += ".tmp";
        {
            std::ofstream out(temp_path, std::ios::trunc);
            if (out.is_open()) {
                out << serialized;
                out.flush();
            }
        }

        std::error_code ec;
        std::filesystem::rename(temp_path, target, ec);
        if (ec) {
            std::filesystem::remove(temp_path, ec);
            std::ofstream fallback(target, std::ios::trunc);
            if (fallback.is_open()) {
                fallback << serialized;
            }
        }
    }
};

} // namespace pdg
