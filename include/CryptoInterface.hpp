#ifndef CRYPTO_INTERFACE_HPP
#define CRYPTO_INTERFACE_HPP

#include "CryptoTypes.hpp"
#include "PolicyEngine.hpp"
#include <string>
#include <vector>
#include <memory>
#include <unordered_map>

// Forward declarations of OpenSSL structures
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct ossl_provider_st OSSL_PROVIDER;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;

namespace pqc {

/**
 * @brief Abstract cryptographic boundary adhering to RFC 7696.
 * Application code interacts strictly with this interface, remaining
 * completely decoupled from OpenSSL/liboqs primitive calls.
 */
class ICryptoInterface {
public:
    virtual ~ICryptoInterface() = default;

    // --- Policy & Negotiation Queries ---

    /**
     * @brief Returns available KEM/Encryption algorithms for a specific tier or active tier.
     */
    virtual std::vector<std::string> getCryptoAlgorithms(const std::string& tier = "") const = 0;

    /**
     * @brief Returns available Signature algorithms for a specific tier or active tier.
     */
    virtual std::vector<std::string> getSignAlgorithms(const std::string& tier = "") const = 0;

    /**
     * @brief Returns the active security tier ("Classic", "Hybrid", "PurePQC").
     */
    virtual std::string getActiveTier() const = 0;

    /**
     * @brief Reloads policy configuration dynamically without interrupting running processes.
     */
    virtual bool reloadPolicy(const std::string& policyFilePath) = 0;

    // --- Key Encapsulation & Encryption Operations ---

    /**
     * @brief Encrypts/Encapsulates data using specified algorithm (or "default" for active policy default).
     * On rejection (unsupported/policy violation), returns candidate algorithms in CryptoResult::supported_algs.
     */
    virtual CryptoResult encrypt(
        const std::string& alg,
        const std::vector<uint8_t>& plaintext
    ) = 0;

    /**
     * @brief Decrypts/Decapsulates ciphertext.
     */
    virtual CryptoResult decrypt(
        const std::string& alg,
        const std::vector<uint8_t>& ciphertext
    ) = 0;

    // --- Digital Signature Operations ---

    /**
     * @brief Generates a digital signature for a message using specified algorithm (or "default").
     */
    virtual CryptoResult sign(
        const std::string& alg,
        const std::vector<uint8_t>& message
    ) = 0;

    /**
     * @brief Verifies a digital signature against a message.
     */
    virtual bool verify(
        const std::string& alg,
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& signature
    ) = 0;
};

// ============================================================================
// RAII Smart Pointer Deleters for OpenSSL Primitives
// ============================================================================

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const;
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* c) const;
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const;
};

struct OsslProviderDeleter {
    void operator()(OSSL_PROVIDER* pr) const;
};

using UniquePkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniquePkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using UniqueMdCtx = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using UniqueProvider = std::unique_ptr<OSSL_PROVIDER, OsslProviderDeleter>;

/**
 * @brief Concrete implementation of ICryptoInterface using OpenSSL 3.x/4.x Provider API.
 * Encapsulates algorithm agility, RAII resource management, sensitive memory zeroization,
 * and support for Classic (X25519, ECDSA-P256), Hybrid (X25519_MLKEM768, ECDSA_MLDSA65),
 * and PurePQC (ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128f) algorithms.
 */
class OpenSSLCryptoProvider : public ICryptoInterface {
public:
    explicit OpenSSLCryptoProvider(std::shared_ptr<IPolicyEngine> policy_engine = nullptr);
    explicit OpenSSLCryptoProvider(const std::string& policy_path);
    ~OpenSSLCryptoProvider() override;

    // ICryptoInterface overrides
    std::vector<std::string> getCryptoAlgorithms(const std::string& tier = "") const override;
    std::vector<std::string> getSignAlgorithms(const std::string& tier = "") const override;
    std::string getActiveTier() const override;
    bool reloadPolicy(const std::string& policyFilePath) override;

    CryptoResult encrypt(
        const std::string& alg,
        const std::vector<uint8_t>& plaintext
    ) override;

    CryptoResult decrypt(
        const std::string& alg,
        const std::vector<uint8_t>& ciphertext
    ) override;

    CryptoResult sign(
        const std::string& alg,
        const std::vector<uint8_t>& message
    ) override;

    bool verify(
        const std::string& alg,
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& signature
    ) override;

    // Policy Engine accessor
    std::shared_ptr<IPolicyEngine> getPolicyEngine() const { return policy_engine_; }

    // Direct KEM Encapsulation & Decapsulation helpers (for benchmarking and raw operations)
    bool encapsulateKey(
        const std::string& alg,
        std::vector<uint8_t>& out_ciphertext,
        std::vector<uint8_t>& out_shared_secret
    );

    bool decapsulateKey(
        const std::string& alg,
        const std::vector<uint8_t>& ciphertext,
        std::vector<uint8_t>& out_shared_secret
    );

    // Public key size inspection helper
    size_t getPublicKeySize(const std::string& alg);

private:
    void initProviders();
    void generateInternalKeys();
    void zeroizeKeys();

    UniquePkey generateKeyForAlgorithm(const std::string& normalized_alg);
    static std::string normalizeAlgorithmName(const std::string& alg);
    EVP_PKEY* getKey(const std::string& norm);

    std::shared_ptr<IPolicyEngine> policy_engine_;

    // Provider handles
    UniqueProvider default_provider_;
    UniqueProvider oqs_provider_; // Loaded dynamically if oqsprovider is installed

    // Cached keypairs for supported algorithms
    std::unordered_map<std::string, UniquePkey> cached_keys_;

    // Dual composite key storage for Hybrid Signature (ECDSA-P256 + ML-DSA-65)
    UniquePkey hybrid_ec_sig_key_;
    UniquePkey hybrid_mldsa_sig_key_;
};

} // namespace pqc

#endif // CRYPTO_INTERFACE_HPP
