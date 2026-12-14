#ifndef CRYPTO_TYPES_HPP
#define CRYPTO_TYPES_HPP

#include <cstdint>
#include <string>
#include <vector>

/*
* @brief This interface defines an helper class. 
* It includes status codes, security tiers, and result objects for cryptographic operations, as well as benchmark metrics.
*/
namespace pqc {

/**
 * @brief Status codes according to RFC 7696 negotiation instructions.
 */
enum class Status {
    SUCCESS,
    REJECTED_UNSUPPORTED,
    POLICY_VIOLATION,
    INTERNAL_ERROR
};

/**
 * @brief Migration lifecycle security tiers.
 * Models phased PQC migration: Classic -> Hybrid Composite -> Pure PQC.
 */
enum class SecurityTier {
    CLASSIC,
    HYBRID,
    PURE_PQC
};

/**
 * @brief Result object returned by cryptographic operations.
 * Decouples caller from concrete cryptographic implementations.
 */
struct CryptoResult {
    Status status{Status::INTERNAL_ERROR};
    std::vector<uint8_t> payload{};            // Ciphertext, shared secret, or signature
    std::vector<std::string> supported_algs{}; // Candidate list populated upon REJECTED / POLICY_VIOLATION for RFC 7696 fallback
    std::string resolved_alg{};                // Concrete algorithm name resolved by policy (especially when "default" was requested)
};

/**
 * @brief Benchmark telemetry capturing latency, payload expansion, and memory overhead.
 * Tracks PQC migration trade-offs: latency vs payload expansion (e.g. X25519 vs ML-KEM-768 composite).
 */
struct BenchmarkMetrics {
    std::string algorithm_name{};
    std::string tier{};
    std::string operation{};                   // "KEM_ENCAP", "KEM_DECAP", "SIGN", "VERIFY", "KEYGEN", etc.

    // Execution Latency (microseconds)
    uint64_t keygen_latency_us{0};
    uint64_t encapsulate_latency_us{0};
    uint64_t decapsulate_latency_us{0};
    uint64_t sign_latency_us{0};
    uint64_t verify_latency_us{0};

    // Memory & Payload Expansion (bytes)
    size_t public_key_size_bytes{0};
    size_t ciphertext_size_bytes{0};           // KEM ciphertext or encrypted envelope
    size_t signature_size_bytes{0};            // Digital signature byte length
    int64_t peak_memory_delta_bytes{0};        // Peak memory delta during execution
};

// String conversion helpers
inline std::string statusToString(Status s) {
    switch (s) {
        case Status::SUCCESS: return "SUCCESS";
        case Status::REJECTED_UNSUPPORTED: return "REJECTED_UNSUPPORTED";
        case Status::POLICY_VIOLATION: return "POLICY_VIOLATION";
        case Status::INTERNAL_ERROR: return "INTERNAL_ERROR";
        default: return "UNKNOWN";
    }
}

inline std::string securityTierToString(SecurityTier tier) {
    switch (tier) {
        case SecurityTier::CLASSIC: return "Classic";
        case SecurityTier::HYBRID: return "Hybrid";
        case SecurityTier::PURE_PQC: return "PurePQC";
        default: return "Unknown";
    }
}

inline SecurityTier securityTierFromString(const std::string& tier_str) {
    if (tier_str == "Classic" || tier_str == "CLASSIC") return SecurityTier::CLASSIC;
    if (tier_str == "Hybrid" || tier_str == "HYBRID") return SecurityTier::HYBRID;
    if (tier_str == "PurePQC" || tier_str == "PURE_PQC" || tier_str == "Pure_PQC") return SecurityTier::PURE_PQC;
    return SecurityTier::CLASSIC;
}

} // namespace pqc

#endif // CRYPTO_TYPES_HPP
