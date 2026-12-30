#pragma once

#include "assessment_engine.hpp"
#include "guardian_types.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace pdg {

// Applies reversible-free masking using original text offsets and overlap resolution.
class ProtectionService {
public:
    static std::string mask_text(
        const std::string& text,
        const std::vector<DetectionMatch>& findings,
        MaskingStrategy strategy
    ) {
        if (text.empty() || findings.empty()) return text;

        auto ordered = FindingRanker::order_by_position(findings);
        std::vector<DetectionMatch> resolved;
        resolved.reserve(ordered.size());

        for (const auto& match : ordered) {
            if (match.start_pos >= match.end_pos || match.end_pos > text.size()) continue;
            if (resolved.empty() || match.start_pos >= resolved.back().end_pos) {
                resolved.push_back(match);
            } else {
                // Merge overlapping ranges so neither sensitive span leaks unmasked characters.
                auto& current = resolved.back();
                current.end_pos = std::max(current.end_pos, match.end_pos);
                if (match.severity > current.severity) {
                    current.category = match.category;
                    current.severity = match.severity;
                }
            }
        }

        std::string protected_text;
        protected_text.reserve(text.size());
        size_t cursor = 0;
        int token_index = 0;

        for (const auto& match : resolved) {
            if (match.start_pos > cursor) {
                protected_text.append(text, cursor, match.start_pos - cursor);
            }
            std::string raw = text.substr(match.start_pos, match.end_pos - match.start_pos);
            protected_text.append(format_replacement(raw, match.category, strategy, ++token_index));
            cursor = match.end_pos;
        }
        if (cursor < text.size()) {
            protected_text.append(text, cursor, text.size() - cursor);
        }
        return protected_text;
    }

private:
    static std::string upper_category(SensitiveCategory category) {
        std::string label = category_to_string(category);
        for (char& c : label) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return label;
    }

    static std::string format_replacement(
        const std::string& raw,
        SensitiveCategory category,
        MaskingStrategy strategy,
        int token_index
    ) {
        if (raw.empty()) return "";
        switch (strategy) {
            case MaskingStrategy::Full:
                return std::string(raw.size(), '*');
            case MaskingStrategy::Redact:
                return "[REDACTED_" + upper_category(category) + "]";
            case MaskingStrategy::Tokenize:
                return "[TOKEN_" + std::to_string(token_index) + "_" + upper_category(category) + "]";
            case MaskingStrategy::Partial:
            default: {
                if (category == SensitiveCategory::Email) {
                    auto at = raw.find('@');
                    if (at != std::string::npos && at > 1) {
                        return raw.substr(0, 1) + std::string(at - 1, '*') + raw.substr(at);
                    }
                }
                if (raw.size() <= 4) return std::string(raw.size(), '*');
                if (category == SensitiveCategory::CreditCard ||
                    category == SensitiveCategory::Phone ||
                    category == SensitiveCategory::GovtId) {
                    std::string out = raw;
                    size_t kept = 0;
                    for (size_t i = out.size(); i > 0; --i) {
                        char& c = out[i - 1];
                        if (std::isalnum(static_cast<unsigned char>(c))) {
                            if (kept < 4) ++kept;
                            else c = '*';
                        }
                    }
                    return out;
                }
                return raw.substr(0, 2) + std::string(raw.size() - 2, '*');
            }
        }
    }
};

// Tracks which findings remain selected for masking, with undo/redo snapshots.
class ReviewManager {
public:
    void set_ignored(const std::string& finding_id, bool ignored) {
        undo_history_.push_back(ignored_ids_);
        redo_history_.clear();
        if (ignored) ignored_ids_.insert(finding_id);
        else ignored_ids_.erase(finding_id);
    }

    bool is_ignored(const std::string& finding_id) const {
        return ignored_ids_.count(finding_id) > 0;
    }

    bool undo() {
        if (undo_history_.empty()) return false;
        redo_history_.push_back(ignored_ids_);
        ignored_ids_ = std::move(undo_history_.back());
        undo_history_.pop_back();
        return true;
    }

    bool redo() {
        if (redo_history_.empty()) return false;
        undo_history_.push_back(ignored_ids_);
        ignored_ids_ = std::move(redo_history_.back());
        redo_history_.pop_back();
        return true;
    }

    std::vector<DetectionMatch> active_findings(const std::vector<DetectionMatch>& all) const {
        std::vector<DetectionMatch> active;
        active.reserve(all.size());
        for (const auto& match : all) {
            if (!is_ignored(match.id)) active.push_back(match);
        }
        return active;
    }

    void reset() {
        ignored_ids_.clear();
        undo_history_.clear();
        redo_history_.clear();
    }

private:
    std::unordered_set<std::string> ignored_ids_;
    std::vector<std::unordered_set<std::string>> undo_history_;
    std::vector<std::unordered_set<std::string>> redo_history_;
};

// Stores privacy-conscious scan metadata locally (never raw sensitive text).
class HistoryStore {
public:
    explicit HistoryStore(std::string storage_path = "data/scan_history.json")
        : storage_path_(std::move(storage_path)) {
        load_from_disk();
    }

    void add_entry(const ScanResult& result) {
        std::lock_guard<std::mutex> lock(mtx_);
        ScanHistoryEntry entry;
        entry.scan_id = result.scan_id;
        entry.timestamp = result.timestamp;
        entry.source_name = result.source_name;
        entry.input_length = result.input_length;
        entry.total_findings = result.matches.size();
        entry.risk_score = result.risk.overall_score;
        entry.risk_level = result.risk.level;
        entry.category_counts = result.risk.category_counts;
        entry.duration_ms = result.duration_ms;
        entries_.push_back(std::move(entry));
        save_to_disk();
    }

    bool remove_entry(const std::string& scan_id) {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = std::remove_if(entries_.begin(), entries_.end(), [&](const ScanHistoryEntry& e) {
            return e.scan_id == scan_id;
        });
        if (it == entries_.end()) return false;
        entries_.erase(it, entries_.end());
        save_to_disk();
        return true;
    }

    std::vector<ScanHistoryEntry> get_all() const {
        std::lock_guard<std::mutex> lock(mtx_);
        return entries_;
    }

    AnalyticsSummary get_analytics() const {
        std::lock_guard<std::mutex> lock(mtx_);
        AnalyticsSummary summary;
        summary.total_scans = entries_.size();
        if (entries_.empty()) return summary;

        double score_sum = 0.0;
        double duration_sum = 0.0;
        for (const auto& e : entries_) {
            summary.total_findings += e.total_findings;
            summary.total_bytes_scanned += e.input_length;
            score_sum += e.risk_score;
            duration_sum += e.duration_ms;
            summary.risk_level_counts[risk_level_to_string(e.risk_level)]++;
            for (const auto& kv : e.category_counts) {
                summary.category_totals[kv.first] += kv.second;
            }
        }
        summary.average_risk_score = score_sum / static_cast<double>(entries_.size());
        summary.average_duration_ms = duration_sum / static_cast<double>(entries_.size());
        return summary;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mtx_);
        entries_.clear();
        save_to_disk();
    }

private:
    std::string storage_path_;
    mutable std::mutex mtx_;
    std::vector<ScanHistoryEntry> entries_;

    void load_from_disk() {
        std::ifstream input(storage_path_);
        if (!input.is_open()) return;
        try {
            std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
            if (content.empty()) return;
            JsonValue root = JsonValue::parse(content);
            if (!root.is_array()) return;

            for (const auto& item : root.as_array()) {
                ScanHistoryEntry entry;
                entry.scan_id = item.get("scan_id").as_string();
                entry.timestamp = item.get("timestamp").as_string();
                entry.source_name = item.get("source_name").as_string();
                entry.input_length = static_cast<size_t>(std::max(0, item.get("input_length").as_int()));
                entry.total_findings = static_cast<size_t>(std::max(0, item.get("total_findings").as_int()));
                entry.risk_score = item.get("risk_score").as_int();
                entry.risk_level = string_to_risk_level(item.get("risk_level").as_string());
                entry.duration_ms = item.get("duration_ms").as_double();
                for (const auto& kv : item.get("category_counts").as_object()) {
                    entry.category_counts[kv.first] = kv.second.as_int();
                }
                entries_.push_back(std::move(entry));
            }
        } catch (...) {
            entries_.clear(); // Safely ignore corrupted history file
        }
    }

    void save_to_disk() const {
        try {
            std::filesystem::path target(storage_path_);
            if (target.has_parent_path()) {
                std::filesystem::create_directories(target.parent_path());
            }
            JsonValue arr = JsonValue::array();
            for (const auto& e : entries_) {
                JsonValue obj = JsonValue::object();
                obj["scan_id"] = e.scan_id;
                obj["timestamp"] = e.timestamp;
                obj["source_name"] = e.source_name;
                obj["input_length"] = e.input_length;
                obj["total_findings"] = e.total_findings;
                obj["risk_score"] = e.risk_score;
                obj["risk_level"] = risk_level_to_string(e.risk_level);
                obj["duration_ms"] = e.duration_ms;
                JsonValue counts = JsonValue::object();
                for (const auto& kv : e.category_counts) counts[kv.first] = kv.second;
                obj["category_counts"] = counts;
                arr.push_back(std::move(obj));
            }
            std::ofstream output(storage_path_, std::ios::trunc);
            if (output.is_open()) output << arr.dump();
        } catch (...) {
            // Persistence is best-effort so scanning remains usable offline/read-only.
        }
    }
};

} // namespace pdg
