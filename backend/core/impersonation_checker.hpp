#pragma once

#include "guardian_types.hpp"
#include "profile_discovery.hpp"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pdg {

namespace detail_impersonation {

inline std::string to_lower(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline char fold_lookalike_char(char c) {
    switch (c) {
        case '0': return 'o';
        case '1': return 'l';
        case '3': return 'e';
        case '4': return 'a';
        case '5': return 's';
        case '7': return 't';
        case 'z': return 's';
        default: return c;
    }
}

inline std::string compact_alnum(const std::string& input, bool fold_homoglyphs) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char raw : input) {
        if (!std::isalnum(raw)) continue;
        char c = static_cast<char>(std::tolower(raw));
        out.push_back(fold_homoglyphs ? fold_lookalike_char(c) : c);
    }
    return out;
}

inline void append_tokens(const std::string& text, std::vector<std::string>& out) {
    std::string token;
    for (unsigned char raw : text) {
        if (std::isalnum(raw)) {
            token.push_back(static_cast<char>(std::tolower(raw)));
        } else if (!token.empty()) {
            if (token.size() >= 2) out.push_back(token);
            token.clear();
        }
    }
    if (token.size() >= 2) out.push_back(std::move(token));
}

inline std::vector<std::string> build_sorted_unique_tokens(
    const std::string& handle,
    const std::string& display_name,
    const std::string& location,
    const std::string& workplace
) {
    std::vector<std::string> tokens;
    append_tokens(handle, tokens);
    append_tokens(display_name, tokens);
    append_tokens(location, tokens);
    append_tokens(workplace, tokens);
    std::sort(tokens.begin(), tokens.end());
    tokens.erase(std::unique(tokens.begin(), tokens.end()), tokens.end());
    return tokens;
}

inline std::vector<std::string> build_sorted_unique_trigrams(const std::string& compact) {
    std::vector<std::string> trigrams;
    if (compact.empty()) return trigrams;
    std::string padded = "^" + compact + "$";
    if (padded.size() < 3) {
        trigrams.push_back(padded);
        return trigrams;
    }
    trigrams.reserve(padded.size() - 2);
    for (size_t i = 0; i + 3 <= padded.size(); ++i) {
        trigrams.push_back(padded.substr(i, 3));
    }
    std::sort(trigrams.begin(), trigrams.end());
    trigrams.erase(std::unique(trigrams.begin(), trigrams.end()), trigrams.end());
    return trigrams;
}

inline std::vector<char> build_sorted_chars(const std::string& compact) {
    std::vector<char> chars(compact.begin(), compact.end());
    std::sort(chars.begin(), chars.end());
    return chars;
}

inline bool has_lookalike_suffix(const std::string& ref_compact, const std::string& cand_compact) {
    if (cand_compact.size() <= ref_compact.size()) return false;
    if (cand_compact.compare(0, ref_compact.size(), ref_compact) != 0) return false;
    std::string tail = cand_compact.substr(ref_compact.size());
    bool all_digits = !tail.empty() && std::all_of(tail.begin(), tail.end(), [](unsigned char c) {
        return std::isdigit(c) != 0;
    });
    return all_digits || tail == "official" || tail == "real" || tail == "hq" ||
           tail == "help" || tail == "support" || tail == "backup" || tail == "alt";
}

} // namespace detail_impersonation

struct ReportingResource {
    std::string platform;
    std::string url;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["platform"] = platform;
        obj["url"] = url;
        return obj;
    }
};

struct ImpersonationCandidate {
    std::string id;
    std::string platform;
    std::string handle;
    std::string display_name;
    int similarity_score = 0; // 0-100 heuristic score
    std::vector<std::string> shared_tokens;
    std::vector<std::string> reasons;
    std::string verification_status = "unverified";
    bool is_demo = true;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["id"] = id;
        obj["platform"] = platform;
        obj["handle"] = handle;
        obj["display_name"] = display_name;
        obj["similarity_score"] = similarity_score;

        JsonValue tokens = JsonValue::array();
        for (const auto& t : shared_tokens) tokens.push_back(t);
        obj["shared_tokens"] = std::move(tokens);

        JsonValue reason_arr = JsonValue::array();
        for (const auto& r : reasons) reason_arr.push_back(r);
        obj["reasons"] = std::move(reason_arr);

        obj["verification_status"] = verification_status;
        obj["is_demo"] = is_demo;
        return obj;
    }
};

struct ImpersonationCheckResult {
    bool ok = false;
    std::string error;
    std::string reference_handle;
    std::string data_source = "demo_fictional_catalog";
    bool is_demo_data = true;
    std::string disclaimer =
        "Similarity scores highlight lookalike cues only. This tool never automatically "
        "declares a profile fraudulent or impersonating; verify each candidate manually.";
    std::string classification = "potential_privacy_risk";
    std::vector<ImpersonationCandidate> candidates;
    std::vector<ReportingResource> reporting_resources;
    std::vector<std::string> recommendations;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["reference_handle"] = reference_handle;
        obj["data_source"] = data_source;
        obj["is_demo_data"] = is_demo_data;
        obj["disclaimer"] = disclaimer;
        obj["classification"] = classification;

        JsonValue cand_arr = JsonValue::array();
        for (const auto& c : candidates) cand_arr.push_back(c.to_json());
        obj["candidates"] = std::move(cand_arr);

        JsonValue rep_arr = JsonValue::array();
        for (const auto& r : reporting_resources) rep_arr.push_back(r.to_json());
        obj["reporting_resources"] = std::move(rep_arr);

        JsonValue rec_arr = JsonValue::array();
        for (const auto& rec : recommendations) rec_arr.push_back(rec);
        obj["recommendations"] = std::move(rec_arr);
        return obj;
    }
};

// Lookalike profile comparison against the offline fictional demo catalog.
//
// Algorithm #3: Two-pointer comparison on sorted lists.
//   Purpose : Compare sorted token lists, sorted handle trigrams, and sorted handle
//             characters between a reference identity and each candidate record to
//             compute shared attributes and heuristic lookalike similarity.
//   Input   : Reference handle/display_name/location/workplace and demo catalog records.
//   Output  : Ranked ImpersonationCandidate list (all marked "unverified") plus official
//             platform impersonation reporting URLs.
//   Complexity:
//     - Sorting each list of length M: O(M log M) time, O(M) space.
//     - Two-pointer traversal of two sorted lists of lengths A and B:
//       O(A + B) time, O(min(A, B)) space for collected intersections.
class ImpersonationChecker {
public:
    static constexpr int MIN_CANDIDATE_SCORE = 30;

    static const std::vector<ReportingResource>& official_reporting_resources() {
        static const std::vector<ReportingResource> resources = {
            {"GitHub", "https://support.github.com/contact/report-abuse"},
            {"Instagram", "https://help.instagram.com/370054663112398"},
            {"Reddit", "https://www.reddit.com/report"},
            {"LinkedIn", "https://www.linkedin.com/help/linkedin/answer/a1341680"},
            {"X", "https://help.x.com/en/forms/authenticity/impersonation"},
            {"Google", "https://support.google.com/legal/troubleshooter/1114905"}
        };
        return resources;
    }

    // Two-pointer intersection on two sorted vectors of strings.
    // Input : sorted vectors `a` and `b`.
    // Output: elements common to both vectors in sorted order.
    // Time  : O(|a| + |b|), Space: O(min(|a|, |b|)).
    static std::vector<std::string> intersect_sorted(
        const std::vector<std::string>& a,
        const std::vector<std::string>& b
    ) {
        std::vector<std::string> shared;
        size_t i = 0;
        size_t j = 0;
        while (i < a.size() && j < b.size()) {
            if (a[i] == b[j]) {
                shared.push_back(a[i]);
                ++i;
                ++j;
            } else if (a[i] < b[j]) {
                ++i;
            } else {
                ++j;
            }
        }
        return shared;
    }

    // Two-pointer multiset overlap count on two sorted character vectors.
    // Input : sorted char vectors `a` and `b`.
    // Output: number of matching characters shared between the two handles.
    // Time  : O(|a| + |b|), Space: O(1).
    static size_t count_shared_sorted_chars(
        const std::vector<char>& a,
        const std::vector<char>& b
    ) {
        size_t matches = 0;
        size_t i = 0;
        size_t j = 0;
        while (i < a.size() && j < b.size()) {
            if (a[i] == b[j]) {
                ++matches;
                ++i;
                ++j;
            } else if (a[i] < b[j]) {
                ++i;
            } else {
                ++j;
            }
        }
        return matches;
    }

    static ImpersonationCheckResult check_impersonation(
        const std::string& raw_username,
        const std::string& display_name,
        const std::string& location,
        const std::string& workplace,
        bool consent
    ) {
        ImpersonationCheckResult result;
        result.reporting_resources = official_reporting_resources();

        if (!consent) {
            result.error = "Explicit consent is required before comparing public profile records.";
            return result;
        }
        UsernameValidationResult validation = ProfileDiscoveryService::validate_username(raw_username);
        if (!validation.valid) {
            result.error = validation.error;
            return result;
        }

        const std::string ref_lower = validation.normalized;
        result.reference_handle = ref_lower;

        const std::string ref_compact = detail_impersonation::compact_alnum(ref_lower, false);
        const std::string ref_folded = detail_impersonation::compact_alnum(ref_lower, true);
        const std::vector<std::string> ref_tokens =
            detail_impersonation::build_sorted_unique_tokens(ref_lower, display_name, location, workplace);
        const std::vector<std::string> ref_trigrams =
            detail_impersonation::build_sorted_unique_trigrams(ref_folded);
        const std::vector<char> ref_chars =
            detail_impersonation::build_sorted_chars(ref_folded);

        std::unordered_set<std::string> seen_profiles;
        int next_id = 0;

        for (const auto& entry : ProfileDiscoveryService::demo_catalog()) {
            const std::string cand_lower = detail_impersonation::to_lower(entry.handle);
            const std::string dedup_key = detail_impersonation::to_lower(entry.platform) + "|" + cand_lower;
            if (!seen_profiles.insert(dedup_key).second) continue;

            const std::string cand_compact = detail_impersonation::compact_alnum(cand_lower, false);
            const std::string cand_folded = detail_impersonation::compact_alnum(cand_lower, true);
            const std::vector<std::string> cand_tokens =
                detail_impersonation::build_sorted_unique_tokens(
                    cand_lower, entry.display_name, entry.location, entry.workplace
                );
            const std::vector<std::string> cand_trigrams =
                detail_impersonation::build_sorted_unique_trigrams(cand_folded);
            const std::vector<char> cand_chars =
                detail_impersonation::build_sorted_chars(cand_folded);

            // Two-pointer comparisons across sorted lists.
            const std::vector<std::string> shared_tokens = intersect_sorted(ref_tokens, cand_tokens);
            const std::vector<std::string> shared_trigrams = intersect_sorted(ref_trigrams, cand_trigrams);
            const size_t shared_char_count = count_shared_sorted_chars(ref_chars, cand_chars);

            const size_t trigram_union = ref_trigrams.size() + cand_trigrams.size() - shared_trigrams.size();
            const double trigram_jaccard = trigram_union > 0
                ? static_cast<double>(shared_trigrams.size()) / static_cast<double>(trigram_union)
                : 0.0;

            const size_t char_total = ref_chars.size() + cand_chars.size();
            const double char_dice = char_total > 0
                ? (2.0 * static_cast<double>(shared_char_count)) / static_cast<double>(char_total)
                : 0.0;

            const double token_ratio = !ref_tokens.empty()
                ? static_cast<double>(shared_tokens.size()) / static_cast<double>(ref_tokens.size())
                : 0.0;

            bool exact_handle = (cand_lower == ref_lower);
            bool punctuation_variant = (!exact_handle && !ref_compact.empty() && cand_compact == ref_compact);
            bool homoglyph_variant = (!exact_handle && !punctuation_variant && !ref_folded.empty() && cand_folded == ref_folded);
            bool suffix_variant = (!exact_handle && detail_impersonation::has_lookalike_suffix(ref_folded, cand_folded));

            double weighted = 0.0;
            weighted += trigram_jaccard * 48.0;
            weighted += char_dice * 28.0;
            weighted += token_ratio * 24.0;
            if (exact_handle) weighted = std::max(weighted, 95.0);
            if (punctuation_variant) weighted = std::max(weighted, 88.0);
            if (homoglyph_variant) weighted = std::max(weighted, 85.0);
            if (suffix_variant) weighted = std::max(weighted, 72.0);

            int score = std::min(100, std::max(0, static_cast<int>(weighted + 0.5)));
            if (score < MIN_CANDIDATE_SCORE) continue;

            std::vector<std::string> reasons;
            if (exact_handle) {
                reasons.push_back("Exact handle match (may be your own account; verify manually).");
            }
            if (punctuation_variant) {
                reasons.push_back("Punctuation/separator variant of reference handle (e.g., '.', '_', or '-').");
            }
            if (homoglyph_variant) {
                reasons.push_back("Possible lookalike character substitution (e.g., '3' for 'e', 'z' for 's').");
            }
            if (suffix_variant) {
                reasons.push_back("Reference handle combined with numeric or authority-style suffix.");
            }
            if (!shared_trigrams.empty() && trigram_jaccard >= 0.35) {
                reasons.push_back(
                    "High sorted-trigram overlap (" + std::to_string(shared_trigrams.size()) +
                    " shared trigrams via two-pointer comparison)."
                );
            }
            if (!shared_tokens.empty()) {
                reasons.push_back(
                    "Shared " + std::to_string(shared_tokens.size()) +
                    " sorted profile token(s) across handle, name, location, or workplace."
                );
            }
            if (reasons.empty()) {
                reasons.push_back("Partial sorted-character overlap with reference handle.");
            }

            ImpersonationCandidate candidate;
            candidate.id = "imp_" + std::to_string(++next_id);
            candidate.platform = entry.platform;
            candidate.handle = entry.handle;
            candidate.display_name = entry.display_name;
            candidate.similarity_score = score;
            candidate.shared_tokens = shared_tokens;
            candidate.reasons = std::move(reasons);
            candidate.verification_status = "unverified";
            candidate.is_demo = true;
            result.candidates.push_back(std::move(candidate));
        }

        std::sort(result.candidates.begin(), result.candidates.end(),
                  [](const ImpersonationCandidate& a, const ImpersonationCandidate& b) {
                      if (a.similarity_score != b.similarity_score) {
                          return a.similarity_score > b.similarity_score;
                      }
                      if (a.platform != b.platform) return a.platform < b.platform;
                      return a.handle < b.handle;
                  });

        result.ok = true;
        result.recommendations = {
            "Confirm ownership directly via official accounts or trusted contacts before taking action.",
            "Keep an immutable screenshot and profile URL if you believe an account is impersonating you.",
            "Report confirmed impersonation only through the official platform reporting links below.",
            "Never assume a similar handle is fraudulent automatically—common names often collide innocently."
        };
        return result;
    }
};

} // namespace pdg
