#pragma once

#include "guardian_types.hpp"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pdg {

namespace detail_profile {

inline std::string to_lower(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline bool is_allowed_username_char(unsigned char c) {
    return std::isalnum(c) || c == '.' || c == '_' || c == '-';
}

inline std::string make_dedup_key(const std::string& platform, const std::string& handle) {
    return to_lower(platform) + "|" + to_lower(handle);
}

} // namespace detail_profile

struct UsernameValidationResult {
    bool valid = false;
    std::string normalized;
    std::string error;
};

struct PublicProfile {
    std::string platform;
    std::string handle;
    std::string display_name;
    std::string public_bio;
    std::string location;
    std::string workplace;
    std::string url_example;
    bool is_demo = true;
    std::vector<std::string> exposure_tags;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["platform"] = platform;
        obj["handle"] = handle;
        obj["display_name"] = display_name;
        obj["public_bio"] = public_bio;
        obj["location"] = location;
        obj["workplace"] = workplace;
        obj["url_example"] = url_example;
        obj["is_demo"] = is_demo;
        JsonValue tags = JsonValue::array();
        for (const auto& tag : exposure_tags) {
            tags.push_back(tag);
        }
        obj["exposure_tags"] = std::move(tags);
        return obj;
    }
};

struct ProfileSearchResult {
    bool ok = false;
    std::string error;
    std::string username;
    std::string data_source = "demo_fictional_catalog";
    bool is_demo_data = true;
    std::string notice =
        "Results come solely from an offline fictional demo catalog. "
        "No external websites or live APIs were queried.";
    std::string disclaimer =
        "A matching username is not proof that two accounts belong to the same individual.";
    std::string classification = "publicly_exposed_information";
    size_t total_matches = 0;
    size_t duplicate_count = 0;
    std::string correlation_risk = "None";
    int risk_score = 0;
    std::vector<PublicProfile> profiles;
    std::string risk_explanation;
    std::vector<std::string> recommendations;

    JsonValue to_json() const {
        JsonValue obj = JsonValue::object();
        obj["username"] = username;
        obj["data_source"] = data_source;
        obj["is_demo_data"] = is_demo_data;
        obj["notice"] = notice;
        obj["disclaimer"] = disclaimer;
        obj["classification"] = classification;
        obj["total_matches"] = total_matches;
        obj["duplicate_count"] = duplicate_count;
        obj["correlation_risk"] = correlation_risk;
        obj["risk_score"] = risk_score;

        JsonValue arr = JsonValue::array();
        for (const auto& profile : profiles) {
            arr.push_back(profile.to_json());
        }
        obj["profiles"] = std::move(arr);
        obj["risk_explanation"] = risk_explanation;

        JsonValue recs = JsonValue::array();
        for (const auto& rec : recommendations) {
            recs.push_back(rec);
        }
        obj["recommendations"] = std::move(recs);
        return obj;
    }
};

// Offline demo public-profile lookup and duplicate filtering service.
//
// Algorithm #1: Hash-based lookup and duplicate identification.
//   Purpose : Quickly retrieve fictional demo profiles by normalized handle and
//             remove duplicate (platform, handle) records in the catalog.
//   Input   : A validated, lowercased username string and the demo profile vector.
//   Output  : Deduplicated list of matching profiles plus the count of duplicates skipped.
//   Complexity:
//     - Hash index build (done once via static cache): O(N) time, O(N) space
//       where N is the total number of records in the demo catalog.
//     - Per-query lookup + deduplication: O(1) average hash lookup + O(K) over
//       K matching records, using O(K) auxiliary space for std::unordered_set.
class ProfileDiscoveryService {
public:
    static constexpr const char* DATA_SOURCE = "demo_fictional_catalog";
    static constexpr const char* DISCLAIMER =
        "A matching username is not proof that two accounts belong to the same individual.";
    static constexpr size_t MIN_USERNAME_LEN = 2;
    static constexpr size_t MAX_USERNAME_LEN = 40;

    static UsernameValidationResult validate_username(const std::string& raw_username) {
        UsernameValidationResult result;
        if (raw_username.empty()) {
            result.error = "Username cannot be empty.";
            return result;
        }
        for (unsigned char c : raw_username) {
            if (std::isspace(c)) {
                result.error = "Username must not contain whitespace.";
                return result;
            }
        }
        if (raw_username.size() < MIN_USERNAME_LEN || raw_username.size() > MAX_USERNAME_LEN) {
            result.error = "Username length must be between 2 and 40 characters.";
            return result;
        }
        for (unsigned char c : raw_username) {
            if (!detail_profile::is_allowed_username_char(c)) {
                result.error = "Username may only contain letters, digits, '.', '_', or '-'.";
                return result;
            }
        }
        result.valid = true;
        result.normalized = detail_profile::to_lower(raw_username);
        return result;
    }

    // Clearly fictional offline catalog using reserved .example URLs.
    // Intentionally includes duplicate (platform, handle) records so hash-based
    // deduplication demonstrates real duplicate removal, plus lookalike handles
    // reused by ImpersonationChecker.
    static const std::vector<PublicProfile>& demo_catalog() {
        static const std::vector<PublicProfile> catalog = {
            // --- alex_dev (with 2 intentional duplicates) ---
            {
                "GitHub", "alex_dev", "Alex Rivera",
                "Backend student building C++ tools and CLI utilities.",
                "Austin", "Northbridge Labs",
                "https://demo.example/github/alex_dev", true,
                {"username_reuse", "workplace", "location", "bio_interests"}
            },
            {
                "GitHub", "alex_dev", "Alex Rivera",
                "Duplicate mirror record of fictional demo profile.",
                "Austin", "Northbridge Labs",
                "https://demo.example/github/alex_dev", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "LinkedIn", "alex_dev", "Alex Rivera",
                "Software Engineering Intern at Northbridge Labs.",
                "Austin", "Northbridge Labs",
                "https://demo.example/linkedin/alex_dev", true,
                {"username_reuse", "workplace", "location", "full_name"}
            },
            {
                "LinkedIn", "Alex_Dev", "Alex Rivera",
                "Duplicate case-variant record in fictional demo catalog.",
                "Austin", "Northbridge Labs",
                "https://demo.example/linkedin/alex_dev", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "Reddit", "alex_dev", "Alex R.",
                "Active in systems programming and open-source study threads.",
                "Austin", "",
                "https://demo.example/reddit/alex_dev", true,
                {"username_reuse", "location", "bio_interests"}
            },
            {
                "Instagram", "alex_dev", "Alex Rivera",
                "Coffee, weekend hikes, and hackathon photos.",
                "Austin", "",
                "https://demo.example/instagram/alex_dev", true,
                {"username_reuse", "location", "full_name", "lifestyle"}
            },
            {
                "X", "alex_dev", "Alex Rivera",
                "Sharing C++17 notes and conference slides.",
                "Austin", "Northbridge Labs",
                "https://demo.example/x/alex_dev", true,
                {"username_reuse", "workplace", "location"}
            },

            // --- Lookalike handles for alex_dev ---
            {
                "GitHub", "alex_d3v", "Alex R1vera",
                "Demo lookalike profile sharing similar handle characters.",
                "Austin", "Northbridge Labs",
                "https://demo.example/github/alex_d3v", true,
                {"lookalike_candidate", "workplace", "location"}
            },
            {
                "Instagram", "alex.dev_", "Alex Rivera",
                "Demo lookalike profile with punctuation variant handle.",
                "Austin", "",
                "https://demo.example/instagram/alex.dev_", true,
                {"lookalike_candidate", "location", "full_name"}
            },
            {
                "X", "alex_dev_official", "Alex Rivera Official",
                "Demo lookalike profile adding an official suffix.",
                "Austin", "Northbridge Labs",
                "https://demo.example/x/alex_dev_official", true,
                {"lookalike_candidate", "workplace", "location"}
            },
            {
                "Reddit", "alex_dev99", "Alex Dev",
                "Demo lookalike profile with numeric suffix.",
                "Dallas", "",
                "https://demo.example/reddit/alex_dev99", true,
                {"lookalike_candidate", "location"}
            },

            // --- priya_sec (with 1 intentional duplicate) ---
            {
                "GitHub", "priya_sec", "Priya Nair",
                "Cybersecurity researcher exploring static analysis.",
                "Bengaluru", "Kavach Digital",
                "https://demo.example/github/priya_sec", true,
                {"username_reuse", "workplace", "location", "bio_interests"}
            },
            {
                "GitHub", "priya_sec", "Priya Nair",
                "Duplicate mirror record in fictional demo catalog.",
                "Bengaluru", "Kavach Digital",
                "https://demo.example/github/priya_sec", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "LinkedIn", "priya_sec", "Priya Nair",
                "Application Security Analyst at Kavach Digital.",
                "Bengaluru", "Kavach Digital",
                "https://demo.example/linkedin/priya_sec", true,
                {"username_reuse", "workplace", "location", "full_name"}
            },
            {
                "X", "priya_sec", "Priya Nair",
                "Posts about threat modeling and secure coding.",
                "Bengaluru", "Kavach Digital",
                "https://demo.example/x/priya_sec", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "Reddit", "priya_sec", "Priya N.",
                "Blue-team learning resources and CTF writeups.",
                "", "",
                "https://demo.example/reddit/priya_sec", true,
                {"username_reuse", "bio_interests"}
            },

            // --- Lookalike handles for priya_sec ---
            {
                "X", "priya_s3c", "Priya Nair",
                "Demo lookalike profile using digit substitution.",
                "Bengaluru", "Kavach Digital",
                "https://demo.example/x/priya_s3c", true,
                {"lookalike_candidate", "workplace", "location"}
            },
            {
                "Instagram", "priya.sec_", "Priya N.",
                "Demo lookalike profile with separator changes.",
                "Bengaluru", "",
                "https://demo.example/instagram/priya.sec_", true,
                {"lookalike_candidate", "location"}
            },

            // --- rahul_codes (with 1 intentional duplicate) ---
            {
                "GitHub", "rahul_codes", "Rahul Verma",
                "Final-year CS student interested in algorithms and web backends.",
                "Hyderabad", "OrbitSoft Academy",
                "https://demo.example/github/rahul_codes", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "LinkedIn", "rahul_codes", "Rahul Verma",
                "Teaching Assistant at OrbitSoft Academy.",
                "Hyderabad", "OrbitSoft Academy",
                "https://demo.example/linkedin/rahul_codes", true,
                {"username_reuse", "workplace", "location", "full_name"}
            },
            {
                "Reddit", "rahul_codes", "Rahul V.",
                "Sharing data structures notes and project demos.",
                "Hyderabad", "",
                "https://demo.example/reddit/rahul_codes", true,
                {"username_reuse", "location", "bio_interests"}
            },
            {
                "Reddit", "RAHUL_CODES", "Rahul V.",
                "Duplicate uppercase-variant record in fictional demo catalog.",
                "Hyderabad", "",
                "https://demo.example/reddit/rahul_codes", true,
                {"username_reuse", "location"}
            },
            {
                "Instagram", "rahul_codes", "Rahul Verma",
                "Campus photography and coding nights.",
                "Hyderabad", "",
                "https://demo.example/instagram/rahul_codes", true,
                {"username_reuse", "location", "lifestyle"}
            },

            // --- Lookalike handles for rahul_codes ---
            {
                "GitHub", "rahul_codez", "Rahul Verma",
                "Demo lookalike profile replacing trailing 's' with 'z'.",
                "Hyderabad", "OrbitSoft Academy",
                "https://demo.example/github/rahul_codez", true,
                {"lookalike_candidate", "workplace", "location"}
            },
            {
                "Instagram", "rahul.codes_", "Rahul V.",
                "Demo lookalike profile with punctuation variant handle.",
                "Hyderabad", "",
                "https://demo.example/instagram/rahul.codes_", true,
                {"lookalike_candidate", "location"}
            },

            // --- sam_design (with 1 intentional duplicate) ---
            {
                "Instagram", "sam_design", "Sam Patel",
                "UI systems, accessibility audits, and typography sketches.",
                "Toronto", "CivicGrid Studio",
                "https://demo.example/instagram/sam_design", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "Instagram", "sam_design", "Sam Patel",
                "Duplicate record inside fictional demo catalog.",
                "Toronto", "CivicGrid Studio",
                "https://demo.example/instagram/sam_design", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "LinkedIn", "sam_design", "Sam Patel",
                "Product Designer at CivicGrid Studio.",
                "Toronto", "CivicGrid Studio",
                "https://demo.example/linkedin/sam_design", true,
                {"username_reuse", "workplace", "location", "full_name"}
            },
            {
                "GitHub", "sam_design", "Sam Patel",
                "Accessible CSS tokens and design-system docs.",
                "Toronto", "CivicGrid Studio",
                "https://demo.example/github/sam_design", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "X", "sam_d3sign", "Sam Patel",
                "Demo lookalike profile using digit substitution.",
                "Toronto", "",
                "https://demo.example/x/sam_d3sign", true,
                {"lookalike_candidate", "location"}
            },

            // --- Additional unrelated fictional profiles ---
            {
                "GitHub", "maya_data", "Maya Lin",
                "Exploring privacy-preserving analytics pipelines.",
                "Seattle", "Harbor Analytics",
                "https://demo.example/github/maya_data", true,
                {"username_reuse", "workplace", "location"}
            },
            {
                "LinkedIn", "neha_cloud", "Neha Kulkarni",
                "Cloud security student focused on IAM least privilege.",
                "Pune", "CloudNest Labs",
                "https://demo.example/linkedin/neha_cloud", true,
                {"username_reuse", "workplace", "location"}
            }
        };
        return catalog;
    }

    static ProfileSearchResult search_username(const std::string& raw_username, bool consent) {
        ProfileSearchResult result;
        if (!consent) {
            result.error = "Explicit consent is required before running a public profile search.";
            return result;
        }

        UsernameValidationResult validation = validate_username(raw_username);
        if (!validation.valid) {
            result.error = validation.error;
            return result;
        }
        result.username = validation.normalized;

        // Static hash index built once: maps normalized handle -> matching catalog entries.
        static const std::unordered_map<std::string, std::vector<const PublicProfile*>> handle_index = [] {
            std::unordered_map<std::string, std::vector<const PublicProfile*>> index;
            for (const auto& entry : demo_catalog()) {
                index[detail_profile::to_lower(entry.handle)].push_back(&entry);
            }
            return index;
        }();

        auto it = handle_index.find(result.username);
        if (it == handle_index.end()) {
            result.ok = true;
            result.correlation_risk = "None";
            result.risk_score = 0;
            result.risk_explanation =
                "No exact matches for '" + result.username +
                "' were found in the offline fictional demo catalog. "
                "This does not mean the handle is unused on real platforms.";
            result.recommendations = {
                "Use unique usernames for sensitive or financial accounts.",
                "Enable multi-factor authentication on accounts that remain public."
            };
            return result;
        }

        // Hash-based duplicate detection using (platform|handle) key.
        std::unordered_set<std::string> seen_keys;
        std::unordered_set<std::string> unique_platforms;
        std::unordered_set<std::string> unique_tags;

        for (const PublicProfile* entry : it->second) {
            std::string dedup_key = detail_profile::make_dedup_key(entry->platform, entry->handle);
            if (!seen_keys.insert(dedup_key).second) {
                ++result.duplicate_count;
                continue;
            }
            result.profiles.push_back(*entry);
            unique_platforms.insert(detail_profile::to_lower(entry->platform));
            for (const auto& tag : entry->exposure_tags) {
                if (tag != "username_reuse") {
                    unique_tags.insert(tag);
                }
            }
        }

        result.total_matches = result.profiles.size();
        result.ok = true;

        int base_score = 0;
        if (result.total_matches == 1) base_score = 18;
        else if (result.total_matches == 2) base_score = 38;
        else if (result.total_matches == 3) base_score = 56;
        else if (result.total_matches >= 4) base_score = 72;

        int tag_bonus = std::min(22, static_cast<int>(unique_tags.size()) * 4);
        int dup_bonus = std::min(6, static_cast<int>(result.duplicate_count) * 3);
        result.risk_score = std::min(100, base_score + tag_bonus + dup_bonus);

        if (result.risk_score == 0) result.correlation_risk = "None";
        else if (result.risk_score < 30) result.correlation_risk = "Low";
        else if (result.risk_score < 60) result.correlation_risk = "Medium";
        else result.correlation_risk = "High";

        result.risk_explanation =
            "Found " + std::to_string(result.total_matches) + " unique demo profile(s) across " +
            std::to_string(unique_platforms.size()) + " platform(s)";
        if (result.duplicate_count > 0) {
            result.risk_explanation +=
                " (" + std::to_string(result.duplicate_count) +
                " duplicate catalog record(s) removed by hash-set deduplication)";
        }
        result.risk_explanation +=
            ". Reusing the same handle across multiple platforms increases cross-profile correlation "
            "exposure, though matching usernames alone never prove common ownership.";

        result.recommendations = {
            "Use distinct usernames across personal, work, and developer platforms.",
            "Review public bios to avoid repeating workplace, city, and full name together.",
            "Audit privacy settings on older accounts and consider deleting unused demo/public handles."
        };
        if (result.duplicate_count > 0) {
            result.recommendations.push_back(
                "Note: duplicate catalog entries were automatically collapsed to avoid inflating match counts."
            );
        }
        return result;
    }
};

} // namespace pdg
