#include "PolicyEngine.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <cctype>

namespace pqc {

// Lightweight Zero-Dependency JSON Parser for Policy Schema
namespace {

/**
 * @brief Discriminated types supported by the mini JSON parser.
 */
enum class JsonType {
    Null,
    String,
    Array,
    Object
};

/**
 * @brief Representation of a parsed JSON node (value, string, list, or key-value map).
 */
struct JsonValue {
    JsonType type{JsonType::Null};
    std::string str_val{};
    std::vector<JsonValue> arr_val{};
    std::unordered_map<std::string, JsonValue> obj_val{};
};

/**
 * @brief Recursive descent parser designed specifically to parse policy.json.
 */
class MiniJsonParser {
public:
    explicit MiniJsonParser(const std::string& input) : src_(input), pos_(0) {}

    /**
     * @brief Entry point for JSON parsing.
     * @param root Output JSON value containing the parsed root object.
     * @param err Output error message populated if parsing fails.
     * @return true on successful parse, false on syntax error.
     */
    bool parse(JsonValue& root, std::string& err) {
        skipWhitespace();
        if (pos_ >= src_.size()) {
            err = "Empty JSON input";
            return false;
        }
        return parseValue(root, err);
    }

private:
    const std::string& src_;
    size_t pos_;

    /**
     * @brief Advances the read pointer past whitespace characters and '//' comments.
     */
    void skipWhitespace() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                pos_++;
            } else if (c == '/' && pos_ + 1 < src_.size() && src_[pos_ + 1] == '/') {
                pos_ += 2;
                while (pos_ < src_.size() && src_[pos_] != '\n') pos_++;
            } else {
                break;
            }
        }
    }

    /**
     * @brief Detects the token type at current position and delegates to specific parser.
     */
    bool parseValue(JsonValue& val, std::string& err) {
        skipWhitespace();
        if (pos_ >= src_.size()) {
            err = "Unexpected end of JSON";
            return false;
        }

        char c = src_[pos_];
        if (c == '{') {
            return parseObject(val, err);
        } else if (c == '[') {
            return parseArray(val, err);
        } else if (c == '"') {
            return parseString(val.str_val, err) ? (val.type = JsonType::String, true) : false;
        } else if (c == 'n' && src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            val.type = JsonType::Null;
            return true;
        }

        err = std::string("Unexpected token '") + c + "' at position " + std::to_string(pos_);
        return false;
    }

    /**
     * @brief Parses a double-quoted string, handling standard escape sequences (\", \\, \n, etc.).
     */
    bool parseString(std::string& out, std::string& err) {
        if (src_[pos_] != '"') {
            err = "Expected quote at position " + std::to_string(pos_);
            return false;
        }
        pos_++; // skip initial "
        out.clear();
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') {
                return true;
            } else if (c == '\\' && pos_ < src_.size()) {
                char esc = src_[pos_++];
                switch (esc) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    default: out += esc; break;
                }
            } else {
                out += c;
            }
        }
        err = "Unterminated string";
        return false;
    }

    /**
     * @brief Parses a JSON array [...] into a std::vector of JsonValue elements.
     */
    bool parseArray(JsonValue& val, std::string& err) {
        val.type = JsonType::Array;
        val.arr_val.clear();
        pos_++; // skip '['

        while (true) {
            skipWhitespace();
            if (pos_ >= src_.size()) {
                err = "Unterminated array";
                return false;
            }
            if (src_[pos_] == ']') {
                pos_++;
                return true;
            }

            JsonValue item;
            if (!parseValue(item, err)) return false;
            val.arr_val.push_back(std::move(item));

            skipWhitespace();
            if (pos_ < src_.size() && src_[pos_] == ',') {
                pos_++;
            } else if (pos_ < src_.size() && src_[pos_] == ']') {
                pos_++;
                return true;
            } else {
                err = "Expected ',' or ']' in array";
                return false;
            }
        }
    }

    /**
     * @brief Parses a JSON object {...} into a key-value std::unordered_map.
     */
    bool parseObject(JsonValue& val, std::string& err) {
        val.type = JsonType::Object;
        val.obj_val.clear();
        pos_++; // skip '{'

        while (true) {
            skipWhitespace();
            if (pos_ >= src_.size()) {
                err = "Unterminated object";
                return false;
            }
            if (src_[pos_] == '}') {
                pos_++;
                return true;
            }

            if (src_[pos_] != '"') {
                err = "Expected string key in object";
                return false;
            }

            std::string key;
            if (!parseString(key, err)) return false;

            skipWhitespace();
            if (pos_ >= src_.size() || src_[pos_] != ':') {
                err = "Expected ':' after key in object";
                return false;
            }
            pos_++; // skip ':'

            JsonValue item;
            if (!parseValue(item, err)) return false;
            val.obj_val[key] = std::move(item);

            skipWhitespace();
            if (pos_ < src_.size() && src_[pos_] == ',') {
                pos_++;
            } else if (pos_ < src_.size() && src_[pos_] == '}') {
                pos_++;
                return true;
            } else {
                err = "Expected ',' or '}' in object";
                return false;
            }
        }
    }
};

} // anonymous namespace

// PolicyEngine Implementation
/**
 * @brief Default Constructor: Initializes PolicyEngine with safe fallback defaults.
 *
 * This ensures the engine is always in a valid, usable state upon instantiation,
 * even before an external policy.json file is loaded.
 */
PolicyEngine::PolicyEngine() {
    auto default_data = std::make_shared<PolicyData>();
    default_data->active_tier = SecurityTier::HYBRID;
    default_data->default_kem_algorithm = "X25519_MLKEM768";
    default_data->default_sig_algorithm = "ECDSA_MLDSA65";

    TierConfig classic{"X25519", "ECDSA-P256", {"X25519"}, {"ECDSA-P256"}};
    TierConfig hybrid{"X25519_MLKEM768", "ECDSA_MLDSA65", {"X25519_MLKEM768"}, {"ECDSA_MLDSA65"}};
    TierConfig pure_pqc{"ML-KEM-768", "ML-DSA-65", {"ML-KEM-768"}, {"ML-DSA-65", "SLH-DSA-SHA2-128f"}};

    default_data->tiers["Classic"] = classic;
    default_data->tiers["Hybrid"] = hybrid;
    default_data->tiers["PurePQC"] = pure_pqc;
    default_data->disallowed_algorithms = {"RSA-1024", "MD5", "SHA1"};

    // Atomically store the initial snapshot pointer
    // simply, save the deafult policy data in an atomic pointer for thread-safe access
    std::atomic_store(&active_policy_, std::const_pointer_cast<const PolicyData>(default_data));
}

/**
 * @brief Parameterized Constructor: Initializes and immediately loads policy from disk.
 * @param initial_policy_path Path to the JSON configuration file
 */
PolicyEngine::PolicyEngine(const std::string& initial_policy_path) : PolicyEngine() {
    loadPolicy(initial_policy_path);
}

/**
 * @brief Retrieves an atomic snapshot of the currently active policy.
 *
 * Internal helper for thread safety. Readers obtain a std::shared_ptr copy
 * which guarantees that the policy data remains immutable and valid for the
 * lifetime of that read operation, even if a hot-reload occurs concurrently.
 */
std::shared_ptr<const PolicyEngine::PolicyData> PolicyEngine::getSnapshot() const {
    return std::atomic_load(&active_policy_);
}

/**
 * @brief Reads a policy JSON file from the filesystem and reloads the engine.
 *
 * Implements non-blocking hot-reload: if the file cannot be opened or is malformed,
 * the active policy remains completely unchanged and false is returned.
 *
 * @param policy_path Path to the JSON policy file.
 * @return true if successfully loaded and validated, false otherwise.
 */
bool PolicyEngine::loadPolicy(const std::string& policy_path) {
    std::ifstream file(policy_path);
    if (!file.is_open()) {
        std::cerr << "[PolicyEngine] Failed to open policy file: " << policy_path << std::endl;
        return false;
    }
    std::stringstream buffer;
    buffer << file.rdbuf();
    return loadPolicyFromString(buffer.str());
}

/**
 * @brief Parses an in-memory JSON string and atomically swaps the active policy.
 *
 * Key concurrency feature: parses and validates the new configuration completely
 * before touching the active pointer. Once validated, a single atomic pointer swap
 * publishes the new policy instantaneously with zero reader lock contention.
 *
 * @param json_content Raw JSON configuration string.
 * @return true on successful validation and hot-swap, false on parse error.
 */
bool PolicyEngine::loadPolicyFromString(const std::string& json_content) {
    std::string err;
    auto parsed = parsePolicyJson(json_content, err);
    if (!parsed) {
        std::cerr << "[PolicyEngine] Policy validation failed: " << err << std::endl;
        return false;
    }
    // Atomic hot-reload swap: existing readers keep old snapshot, new requests see new snapshot
    std::atomic_store(&active_policy_, std::const_pointer_cast<const PolicyData>(parsed));
    return true;
}

/**
 * @brief Validates and deserializes raw JSON into a structured PolicyData object.
 *
 * Validates the schema:
 * 1. Checks 'active_tier' string ("Classic", "Hybrid", "PurePQC").
 * 2. Extracts default KEM and Signature algorithms.
 * 3. Extracts per-tier lists ('kem_algorithms', 'sig_algorithms').
 * 4. Extracts the 'disallowed_algorithms' blacklist.
 *
 * @param json_str Raw JSON text.
 * @param error_out Populated with a descriptive message if validation fails.
 * @return std::shared_ptr<PolicyData> on success, nullptr on failure.
 */
std::shared_ptr<PolicyEngine::PolicyData> PolicyEngine::parsePolicyJson(
    const std::string& json_str,
    std::string& error_out
) {
    MiniJsonParser parser(json_str);
    JsonValue root;
    if (!parser.parse(root, error_out)) {
        return nullptr;
    }
    if (root.type != JsonType::Object) {
        error_out = "Root JSON must be an object";
        return nullptr;
    }

    auto data = std::make_shared<PolicyData>();

    // 1. Parse active_tier
    auto it_active = root.obj_val.find("active_tier");
    if (it_active != root.obj_val.end() && it_active->second.type == JsonType::String) {
        data->active_tier = securityTierFromString(it_active->second.str_val);
    } else {
        error_out = "Missing or invalid 'active_tier'";
        return nullptr;
    }

    // 2. Parse top-level default algorithms
    auto it_def_kem = root.obj_val.find("default_kem_algorithm");
    if (it_def_kem != root.obj_val.end() && it_def_kem->second.type == JsonType::String) {
        data->default_kem_algorithm = it_def_kem->second.str_val;
    }

    auto it_def_sig = root.obj_val.find("default_sig_algorithm");
    if (it_def_sig != root.obj_val.end() && it_def_sig->second.type == JsonType::String) {
        data->default_sig_algorithm = it_def_sig->second.str_val;
    }

    // 3. Parse individual tier configurations ("Classic", "Hybrid", "PurePQC")
    auto it_tiers = root.obj_val.find("tiers");
    if (it_tiers != root.obj_val.end() && it_tiers->second.type == JsonType::Object) {
        for (const auto& [tier_name, tier_obj] : it_tiers->second.obj_val) {
            if (tier_obj.type != JsonType::Object) continue;
            TierConfig cfg;

            auto it_dk = tier_obj.obj_val.find("default_kem");
            if (it_dk != tier_obj.obj_val.end() && it_dk->second.type == JsonType::String) {
                cfg.default_kem = it_dk->second.str_val;
            }

            auto it_ds = tier_obj.obj_val.find("default_sig");
            if (it_ds != tier_obj.obj_val.end() && it_ds->second.type == JsonType::String) {
                cfg.default_sig = it_ds->second.str_val;
            }

            auto it_ka = tier_obj.obj_val.find("kem_algorithms");
            if (it_ka != tier_obj.obj_val.end() && it_ka->second.type == JsonType::Array) {
                for (const auto& el : it_ka->second.arr_val) {
                    if (el.type == JsonType::String) cfg.kem_algorithms.push_back(el.str_val);
                }
            }

            auto it_sa = tier_obj.obj_val.find("sig_algorithms");
            if (it_sa != tier_obj.obj_val.end() && it_sa->second.type == JsonType::Array) {
                for (const auto& el : it_sa->second.arr_val) {
                    if (el.type == JsonType::String) cfg.sig_algorithms.push_back(el.str_val);
                }
            }

            data->tiers[tier_name] = cfg;
        }
    } else {
        error_out = "Missing or invalid 'tiers' section";
        return nullptr;
    }

    // 4. Parse disallowed algorithms (blacklist)
    auto it_disallowed = root.obj_val.find("disallowed_algorithms");
    if (it_disallowed != root.obj_val.end() && it_disallowed->second.type == JsonType::Array) {
        for (const auto& el : it_disallowed->second.arr_val) {
            if (el.type == JsonType::String) {
                data->disallowed_algorithms.push_back(el.str_val);
            }
        }
    }

    return data;
}

/**
 * @brief Returns the active security tier as an enum value.
 */
SecurityTier PolicyEngine::getActiveTier() const {
    return getSnapshot()->active_tier;
}

/**
 * @brief Returns the human-readable string name of the active security tier ("Classic", "Hybrid", "PurePQC").
 */
std::string PolicyEngine::getActiveTierName() const {
    return securityTierToString(getActiveTier());
}

/**
 * @brief Dynamically advances or switches the active security tier at runtime.
 *
 * When changing tiers (e.g. Classic -> Hybrid -> PurePQC):
 * 1. Creates a copy of the current policy snapshot.
 * 2. Updates the active tier and adjusts active default algorithms to match that tier.
 * 3. Atomically swaps the pointer so the new tier takes effect immediately.
 *
 * @param tier The target SecurityTier (CLASSIC, HYBRID, or PURE_PQC).
 * @return true on success.
 */
bool PolicyEngine::setActiveTier(SecurityTier tier) {
    auto current = getSnapshot();
    auto updated = std::make_shared<PolicyData>(*current);
    updated->active_tier = tier;

    // Automatically synchronize the default algorithms to match the new tier
    std::string tier_name = securityTierToString(tier);
    auto it = updated->tiers.find(tier_name);
    if (it != updated->tiers.end()) {
        if (!it->second.default_kem.empty()) {
            updated->default_kem_algorithm = it->second.default_kem;
        }
        if (!it->second.default_sig.empty()) {
            updated->default_sig_algorithm = it->second.default_sig;
        }
    }

    std::atomic_store(&active_policy_, std::const_pointer_cast<const PolicyData>(updated));
    return true;
}

/**
 * @brief Resolves requested KEM algorithm against the active policy.
 *
 * RFC 7696 requirement: If the caller passes "default" or an empty string,
 * this method dynamically looks up and returns the default KEM defined for the active tier.
 * Otherwise, it returns the requested algorithm name as-is.
 *
 * @param requested_alg Algorithm name requested by caller, or "default".
 * @return Resolved concrete algorithm identifier.
 */
std::string PolicyEngine::resolveKemAlgorithm(const std::string& requested_alg) const {
    if (requested_alg.empty() || requested_alg == "default") {
        auto snap = getSnapshot();
        std::string tier_name = securityTierToString(snap->active_tier);
        auto it = snap->tiers.find(tier_name);
        if (it != snap->tiers.end() && !it->second.default_kem.empty()) {
            return it->second.default_kem;
        }
        return snap->default_kem_algorithm;
    }
    return requested_alg;
}

/**
 * @brief Resolves requested Signature algorithm against the active policy.
 *
 * Dynamically resolves "default" to the default digital signature algorithm
 * for the currently active tier (e.g. "ECDSA-P256" for Classic, "ECDSA_MLDSA65" for Hybrid).
 *
 * @param requested_alg Algorithm name requested by caller, or "default".
 * @return Resolved concrete algorithm identifier.
 */
std::string PolicyEngine::resolveSigAlgorithm(const std::string& requested_alg) const {
    if (requested_alg.empty() || requested_alg == "default") {
        auto snap = getSnapshot();
        std::string tier_name = securityTierToString(snap->active_tier);
        auto it = snap->tiers.find(tier_name);
        if (it != snap->tiers.end() && !it->second.default_sig.empty()) {
            return it->second.default_sig;
        }
        return snap->default_sig_algorithm;
    }
    return requested_alg;
}

/**
 * @brief Checks if an algorithm is explicitly blacklisted in policy.json.
 *
 * Returns true if the algorithm is in 'disallowed_algorithms' (e.g. RSA-1024, SHA1).
 * Blacklisted algorithms are strictly prohibited regardless of tier.
 *
 * @param alg Algorithm name to check.
 */
bool PolicyEngine::isAlgorithmDisallowed(const std::string& alg) const {
    auto snap = getSnapshot();
    for (const auto& blocked : snap->disallowed_algorithms) {
        if (blocked == alg) return true;
    }
    return false;
}

/**
 * @brief Validates whether an algorithm is currently permitted.
 *
 * An algorithm is allowed IF AND ONLY IF:
 * 1. It is NOT present in the disallowed blacklist.
 * 2. It is explicitly listed in the active tier's kem_algorithms or sig_algorithms whitelist.
 * both conditions must be satisfied!
 *
 * @param alg Algorithm name to validate.
 * @return true if permitted in the active tier, false otherwise.
 */
bool PolicyEngine::isAlgorithmAllowed(const std::string& alg) const {
    if (isAlgorithmDisallowed(alg)) return false;

    auto snap = getSnapshot();
    std::string tier_name = securityTierToString(snap->active_tier);
    auto it = snap->tiers.find(tier_name);
    if (it == snap->tiers.end()) return false;

    // Check allowed KEMs for active tier
    const auto& kem_list = it->second.kem_algorithms;
    if (std::find(kem_list.begin(), kem_list.end(), alg) != kem_list.end()) return true;

    // Check allowed Signatures for active tier
    const auto& sig_list = it->second.sig_algorithms;
    if (std::find(sig_list.begin(), sig_list.end(), alg) != sig_list.end()) return true;

    return false;
}

/**
 * @brief Returns allowed candidate KEM algorithms for negotiation fallback.
 *
 * Adheres to RFC 7696: when a client requests an unsupported or disallowed algorithm,
 * the server rejects the call and returns this candidate list so the client can negotiate.
 *
 * @param tier Optional tier name ("Classic", "Hybrid", "PurePQC"). Defaults to active tier.
 * @return List of allowed KEM algorithms excluding any disallowed entries.
 */
std::vector<std::string> PolicyEngine::getCandidateKemAlgorithms(const std::string& tier) const {
    auto snap = getSnapshot();
    std::string target_tier = tier.empty() ? securityTierToString(snap->active_tier) : tier;
    auto it = snap->tiers.find(target_tier);
    if (it != snap->tiers.end()) {
        std::vector<std::string> result;
        for (const auto& alg : it->second.kem_algorithms) {
            if (!isAlgorithmDisallowed(alg)) result.push_back(alg);
        }
        return result;
    }
    return {};
}

/**
 * @brief Returns allowed candidate Signature algorithms for negotiation fallback.
 *
 * @param tier Optional tier name. Defaults to active tier.
 * @return List of allowed Signature algorithms excluding any disallowed entries.
 */
std::vector<std::string> PolicyEngine::getCandidateSigAlgorithms(const std::string& tier) const {
    auto snap = getSnapshot();
    std::string target_tier = tier.empty() ? securityTierToString(snap->active_tier) : tier;
    auto it = snap->tiers.find(target_tier);
    if (it != snap->tiers.end()) {
        std::vector<std::string> result;
        for (const auto& alg : it->second.sig_algorithms) {
            if (!isAlgorithmDisallowed(alg)) result.push_back(alg);
        }
        return result;
    }
    return {};
}

/**
 * @brief Returns the complete list of prohibited/blacklisted algorithms.
 */
std::vector<std::string> PolicyEngine::getDisallowedAlgorithms() const {
    return getSnapshot()->disallowed_algorithms;
}

/**
 * @brief RFC 7696 Negotiation Protocol Engine.
 *
 * Evaluates a client's proposed algorithm list against the server's policy candidates.
 * Prioritizes the server's preferred order (the first candidate is the tier default).
 * If a mutually supported, non-blacklisted algorithm is found, it is returned.
 * If no common secure algorithm exists, negotiation fails and returns an empty string.
 *
 * @param client_proposals List of algorithms the client is able/willing to use.
 * @param is_kem true for key exchange/KEM, false for digital signatures.
 * @return The negotiated algorithm name, or empty string if negotiation fails.
 */
std::string PolicyEngine::negotiateAlgorithm(
    const std::vector<std::string>& client_proposals,
    bool is_kem
) const {
    auto candidates = is_kem ? getCandidateKemAlgorithms() : getCandidateSigAlgorithms();

    // Prioritize server policy candidates (first candidate is the default/preferred one)
    for (const auto& candidate : candidates) {
        for (const auto& proposal : client_proposals) {
            if (candidate == proposal && !isAlgorithmDisallowed(proposal)) {
                return candidate;
            }
        }
    }
    return "";
}

} // namespace pqc
