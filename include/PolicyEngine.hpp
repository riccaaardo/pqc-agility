#ifndef POLICY_ENGINE_HPP
#define POLICY_ENGINE_HPP

#include "CryptoTypes.hpp"
#include <string>
#include <vector>
#include <unordered_map>
#include <memory>
#include <atomic>

namespace pqc {

/**
 * @brief This interface defines a class which will have to parse the json policy file.
 * Complies with RFC 7696 Sec 3: enables externalized policy updates, algorithm
 * hot-reloading, default algorithm resolution, and negotiation fallback candidate generation.
 */
class IPolicyEngine {
public:
    virtual ~IPolicyEngine() = default;

    /**
     * @brief Loads or reloads the policy configuration from disk without service interruption.
     * @param policy_path Filepath to external policy JSON.
     * @return true if successfully loaded and validated, false otherwise.
     */
    virtual bool loadPolicy(const std::string& policy_path) = 0;

    /**
     * @brief Loads policy configuration from an in-memory JSON string.
     */
    virtual bool loadPolicyFromString(const std::string& json_content) = 0;

    /**
     * @brief Gets the currently active security tier.
     */
    virtual SecurityTier getActiveTier() const = 0;

    /**
     * @brief Gets string name of active security tier ("Classic", "Hybrid", "PurePQC").
     */
    virtual std::string getActiveTierName() const = 0;

    /**
     * @brief Sets the active security tier dynamically at runtime.
     */
    virtual bool setActiveTier(SecurityTier tier) = 0;

    /**
     * @brief Resolves requested KEM algorithm. If "default", resolves to the active tier's default KEM.
     */
    virtual std::string resolveKemAlgorithm(const std::string& requested_alg) const = 0;

    /**
     * @brief Resolves requested Signature algorithm. If "default", resolves to the active tier's default signature.
     */
    virtual std::string resolveSigAlgorithm(const std::string& requested_alg) const = 0;

    /**
     * @brief Validates if an algorithm is allowed under current policy and active tier.
     */
    virtual bool isAlgorithmAllowed(const std::string& alg) const = 0;

    /**
     * @brief Checks if an algorithm is explicitly blacklisted (e.g., deprecated primitives like RSA-1024, SHA1).
     */
    virtual bool isAlgorithmDisallowed(const std::string& alg) const = 0;

    /**
     * @brief Returns allowed candidate KEM algorithms for the active tier (or specified tier).
     * Used in RFC 7696 interactive negotiation when a caller's requested algorithm is rejected.
     */
    virtual std::vector<std::string> getCandidateKemAlgorithms(const std::string& tier = "") const = 0;

    /**
     * @brief Returns allowed candidate Signature algorithms for the active tier (or specified tier).
     */
    virtual std::vector<std::string> getCandidateSigAlgorithms(const std::string& tier = "") const = 0;

    /**
     * @brief Returns all currently prohibited/blacklisted algorithms.
     */
    virtual std::vector<std::string> getDisallowedAlgorithms() const = 0;

    /**
     * @brief RFC 7696 Negotiation Helper: selects the highest-priority algorithm mutually
     * supported by both client candidate list and current server policy tier.
     * @param client_proposals Algorithms proposed by the client.
     * @param is_kem true for KEM algorithms, false for Signature algorithms.
     * @return Selected algorithm, or empty string if negotiation fails.
     */
    virtual std::string negotiateAlgorithm(
        const std::vector<std::string>& client_proposals,
        bool is_kem
    ) const = 0;
};

/**
 * @brief Thread-safe implementation of IPolicyEngine.
 * Uses atomic pointer snapshots for wait-free concurrent reads during policy hot-reload.
 */
class PolicyEngine : public IPolicyEngine {
public:
    struct TierConfig {
        std::string default_kem{};
        std::string default_sig{};
        std::vector<std::string> kem_algorithms{};
        std::vector<std::string> sig_algorithms{};
    };

    struct PolicyData {
        SecurityTier active_tier{SecurityTier::HYBRID};
        std::string default_kem_algorithm{};
        std::string default_sig_algorithm{};
        std::unordered_map<std::string, TierConfig> tiers{};
        std::vector<std::string> disallowed_algorithms{};
    };

    PolicyEngine();
    explicit PolicyEngine(const std::string& initial_policy_path);
    ~PolicyEngine() override = default;

    bool loadPolicy(const std::string& policy_path) override;
    bool loadPolicyFromString(const std::string& json_content) override;

    SecurityTier getActiveTier() const override;
    std::string getActiveTierName() const override;
    bool setActiveTier(SecurityTier tier) override;

    std::string resolveKemAlgorithm(const std::string& requested_alg) const override;
    std::string resolveSigAlgorithm(const std::string& requested_alg) const override;

    bool isAlgorithmAllowed(const std::string& alg) const override;
    bool isAlgorithmDisallowed(const std::string& alg) const override;

    std::vector<std::string> getCandidateKemAlgorithms(const std::string& tier = "") const override;
    std::vector<std::string> getCandidateSigAlgorithms(const std::string& tier = "") const override;
    std::vector<std::string> getDisallowedAlgorithms() const override;

    std::string negotiateAlgorithm(
        const std::vector<std::string>& client_proposals,
        bool is_kem
    ) const override;

private:
    std::shared_ptr<const PolicyData> getSnapshot() const;
    static std::shared_ptr<PolicyData> parsePolicyJson(const std::string& json_str, std::string& error_out);

    std::shared_ptr<const PolicyData> active_policy_;
};

} // namespace pqc

#endif // POLICY_ENGINE_HPP
