#pragma once

#include "guardian_types.hpp"
#include <algorithm>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace pdg {

// Organizes findings by urgency and provides fast lookup by category or finding ID.
class FindingRanker {
public:
    static std::vector<DetectionMatch> prioritize(const std::vector<DetectionMatch>& findings) {
        std::vector<DetectionMatch> ordered = findings;
        std::sort(ordered.begin(), ordered.end(), [](const DetectionMatch& a, const DetectionMatch& b) {
            if (a.severity != b.severity) return a.severity > b.severity;
            if (a.confidence != b.confidence) return a.confidence > b.confidence;
            return a.start_pos < b.start_pos;
        });
        return ordered;
    }

    static std::vector<DetectionMatch> order_by_position(const std::vector<DetectionMatch>& findings) {
        std::vector<DetectionMatch> ordered = findings;
        std::sort(ordered.begin(), ordered.end(), [](const DetectionMatch& a, const DetectionMatch& b) {
            if (a.start_pos != b.start_pos) return a.start_pos < b.start_pos;
            if (a.severity != b.severity) return a.severity > b.severity;
            return (a.end_pos - a.start_pos) > (b.end_pos - b.start_pos);
        });
        return ordered;
    }

    static std::unordered_map<std::string, std::vector<size_t>> index_by_category(
        const std::vector<DetectionMatch>& findings
    ) {
        std::unordered_map<std::string, std::vector<size_t>> index;
        for (size_t i = 0; i < findings.size(); ++i) {
            index[category_to_string(findings[i].category)].push_back(i);
        }
        return index;
    }

    static std::vector<DetectionMatch> top_findings(const std::vector<DetectionMatch>& findings, size_t limit) {
        auto ordered = prioritize(findings);
        if (ordered.size() > limit) ordered.resize(limit);
        return ordered;
    }
};

// Computes heuristic 0-100 risk scores, severity bands, and practical guidance.
class RiskEvaluator {
public:
    static RiskAssessment evaluate(
        const std::vector<DetectionMatch>& findings,
        const ProtectionConfig& config
    ) {
        RiskAssessment result;
        if (findings.empty()) {
            result.overall_score = 0;
            result.level = RiskLevel::Low;
            result.summary = "No sensitive data detected.";
            result.recommendations.push_back("Content appears safe for sharing.");
            return result;
        }

        double raw_score = 0.0;
        std::set<std::string> distinct_categories;
        for (const auto& match : findings) {
            std::string key = category_to_string(match.category);
            result.category_counts[key]++;
            distinct_categories.insert(key);

            int weight = 20;
            auto it = config.category_weights.find(key);
            if (it != config.category_weights.end()) weight = it->second;
            raw_score += weight * match.confidence;
        }

        // Combining multiple sensitive data categories increases exposure risk.
        if (distinct_categories.size() >= 3) {
            raw_score *= 1.25;
        } else if (distinct_categories.size() == 2) {
            raw_score *= 1.10;
        }

        result.overall_score = std::min(100, std::max(0, static_cast<int>(raw_score + 0.5)));

        if (result.overall_score >= config.high_threshold) {
            result.level = RiskLevel::Critical;
            result.summary = "Critical exposure: high-severity credentials or financial/identity data detected.";
        } else if (result.overall_score >= config.medium_threshold) {
            result.level = RiskLevel::High;
            result.summary = "High risk: multiple or sensitive personal data elements found.";
        } else if (result.overall_score >= config.low_threshold) {
            result.level = RiskLevel::Medium;
            result.summary = "Moderate risk: personal identifiable information detected.";
        } else {
            result.level = RiskLevel::Low;
            result.summary = "Low risk: minor sensitive data detected.";
        }

        if (result.category_counts.count("password") || result.category_counts.count("api_key")) {
            result.recommendations.push_back("Rotate exposed passwords or API keys immediately and remove them from plaintext.");
        }
        if (result.category_counts.count("credit_card") || result.category_counts.count("bank_account")) {
            result.recommendations.push_back("Mask or tokenize financial account numbers before storing or transmitting.");
        }
        if (result.category_counts.count("govt_id")) {
            result.recommendations.push_back("Redact government-issued IDs to comply with privacy regulations.");
        }
        if (result.category_counts.count("email") || result.category_counts.count("phone")) {
            result.recommendations.push_back("Apply partial or full masking to contact details before sharing.");
        }

        return result;
    }
};

} // namespace pdg
