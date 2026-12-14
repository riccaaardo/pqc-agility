#include "CryptoInterface.hpp"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <openssl/x509.h>
#include <iostream>
#include <cstring>
#include <stdexcept>

namespace pqc {

// ============================================================================
// RAII Custom Smart Pointer Deleters
// ============================================================================

/*
* The following deleters are needed because OpenSSL is written in C.
* C requires manual memory management, meaning that OpenSSL structures were not allocated with the C++ new operator, and therefore 
* cannot be freed with the C++ delete operator.
* So, we use custom deleters to ensure that OpenSSL structures are properly freed.
*
* For a similar reason, we can't use namespaces to call OpenSSL methods, since there are no namespaces in C.
* So, every function declared in <openssl/...> lives in the global namespace, and we have to call them directly with their full name
*/

/**
 * @brief Custom deleter for EVP_PKEY pointers (automatically frees key resources).
 */
void EvpPkeyDeleter::operator()(EVP_PKEY* p) const {
    if (p) EVP_PKEY_free(p);
}

/**
 * @brief Custom deleter for EVP_PKEY_CTX pointers.
 */
void EvpPkeyCtxDeleter::operator()(EVP_PKEY_CTX* c) const {
    if (c) EVP_PKEY_CTX_free(c);
}

/**
 * @brief Custom deleter for EVP_MD_CTX pointers (message digest / signature contexts).
 */
void EvpMdCtxDeleter::operator()(EVP_MD_CTX* c) const {
    if (c) EVP_MD_CTX_free(c);
}

/**
 * @brief Custom deleter for OSSL_PROVIDER handles (unloads dynamically loaded providers).
 */
void OsslProviderDeleter::operator()(OSSL_PROVIDER* pr) const {
    if (pr) OSSL_PROVIDER_unload(pr);
}

// ============================================================================
// OpenSSLCryptoProvider Implementation
// ============================================================================

/**
 * @brief Constructor: Initializes OpenSSLCryptoProvider with an injected PolicyEngine.
 *
 * Sets up OpenSSL 3.x/4.x providers (loading "default" and dynamically probing "oqsprovider"),
 * and initializes internal cryptographic key pairs.
 *
 * @param policy_engine Shared pointer to IPolicyEngine (creates a default one if null).
 */
OpenSSLCryptoProvider::OpenSSLCryptoProvider(std::shared_ptr<IPolicyEngine> policy_engine)
    : policy_engine_(std::move(policy_engine)) {
    if (!policy_engine_) {
        policy_engine_ = std::make_shared<PolicyEngine>();
    }
    initProviders();
    generateInternalKeys();
}

/**
 * @brief Parameterized Constructor: Loads policy directly from disk file.
 * @param policy_path Path to the JSON policy configuration file.
 */
OpenSSLCryptoProvider::OpenSSLCryptoProvider(const std::string& policy_path)
    : policy_engine_(std::make_shared<PolicyEngine>(policy_path)) {
    initProviders();
    generateInternalKeys();
}

/**
 * @brief Destructor: Ensures all sensitive cryptographic key material is explicitly zeroized.
 */
OpenSSLCryptoProvider::~OpenSSLCryptoProvider() {
    zeroizeKeys();
}

/**
 * @brief Discovers and activates cryptographic providers.
 *
 * 1. Loads OpenSSL "default" provider (contains classical algorithms + OpenSSL 4.x native PQC).
 * 2. Attempts dynamic loading of "oqsprovider" (liboqs plugin) if available in system module paths.
 */
void OpenSSLCryptoProvider::initProviders() {
    // 1. Load the OpenSSL default provider
    OSSL_PROVIDER* def = OSSL_PROVIDER_load(nullptr, "default");
    if (def) {
        default_provider_.reset(def);
    } else {
        std::cerr << "[OpenSSLCryptoProvider] Warning: Failed to load default provider" << std::endl;
    }

    // 2. Attempt to load oqsprovider dynamically if present
    OSSL_PROVIDER* oqs = OSSL_PROVIDER_load(nullptr, "oqsprovider");
    if (oqs) {
        oqs_provider_.reset(oqs);
        std::cout << "[OpenSSLCryptoProvider] oqsprovider dynamically loaded successfully" << std::endl;
    }
}

/**
 * @brief Memory safety routine: zeroizes and frees all cached private keys.
 *
 * Called during object destruction and upon policy hot-reloading.
 * Protects dual keys in Hybrid mode and pure PQC keys against residual memory exposure.
 */
void OpenSSLCryptoProvider::zeroizeKeys() {
    for (auto& [name, key] : cached_keys_) {
        key.reset();
    }
    cached_keys_.clear();

    // Zeroize hybrid dual signature keys
    hybrid_ec_sig_key_.reset();
    hybrid_mldsa_sig_key_.reset();
}

/**
 * @brief Generates in-memory key pairs for all supported algorithms.
 *
 * Populates:
 * - KEMs: X25519 (Classic), X25519MLKEM768 (Hybrid Composite), ML-KEM-768 (Pure PQC).
 * - Signatures: ECDSA-P256 (Classic), ML-DSA-65 & SLH-DSA-SHA2-128f (Pure PQC).
 * - Dual composite keys for Hybrid Signature (ECDSA-P256 + ML-DSA-65).
 */
void OpenSSLCryptoProvider::generateInternalKeys() {
    zeroizeKeys();

    /*
    * Generate and cache keys for all algorithms
    * This implementation allows for key rotation and hot-reload of policy
    */

    // Generate KEM keys
    cached_keys_["X25519"] = generateKeyForAlgorithm("X25519");
    cached_keys_["X25519MLKEM768"] = generateKeyForAlgorithm("X25519MLKEM768");
    cached_keys_["ML-KEM-768"] = generateKeyForAlgorithm("ML-KEM-768");

    // Generate Signature keys
    cached_keys_["ECDSA-P256"] = generateKeyForAlgorithm("ECDSA-P256");
    cached_keys_["ML-DSA-65"] = generateKeyForAlgorithm("ML-DSA-65");
    cached_keys_["SLH-DSA-SHA2-128f"] = generateKeyForAlgorithm("SLH-DSA-SHA2-128f");

    // Dual keys for Hybrid Signature composite (ECDSA-P256 + ML-DSA-65)
    hybrid_ec_sig_key_ = generateKeyForAlgorithm("ECDSA-P256");
    hybrid_mldsa_sig_key_ = generateKeyForAlgorithm("ML-DSA-65");

    // Dynamically pre-generate keys for any additional algorithms declared in policy.json
    if (policy_engine_) {
        for (const std::string& tier : {"Classic", "Hybrid", "PurePQC"}) {
            for (const auto& alg : policy_engine_->getCandidateKemAlgorithms(tier)) {
                std::string norm = normalizeAlgorithmName(alg);
                if (cached_keys_.find(norm) == cached_keys_.end()) {
                    auto k = generateKeyForAlgorithm(norm);
                    if (k) cached_keys_[norm] = std::move(k);
                }
            }
            for (const auto& alg : policy_engine_->getCandidateSigAlgorithms(tier)) {
                std::string norm = normalizeAlgorithmName(alg);
                if (norm != "ECDSA_MLDSA65" && cached_keys_.find(norm) == cached_keys_.end()) {
                    auto k = generateKeyForAlgorithm(norm);
                    if (k) cached_keys_[norm] = std::move(k);
                }
            }
        }
    }
}

/**
 * @brief Factory method creating an OpenSSL EVP_PKEY using OpenSSL 3.x/4.x EVP_PKEY_CTX API.
 *
 * Uses EVP_PKEY_CTX_new_from_name to fetch key management implementations dynamically
 * across registered providers.
 *
 * Essentially, it generates via OpenSSL a suitable key for the chosen algorithm, safely wrapped in a smart pointer.
 *
 * @param normalized_alg Normalized algorithm name.
 * @return UniquePkey RAII smart pointer wrapping EVP_PKEY.

 */
UniquePkey OpenSSLCryptoProvider::generateKeyForAlgorithm(const std::string& normalized_alg) {


    /*
    * EC = Elliptic Curve, ECDSA = Elliptic Curve Digital Signature Algorithm
    * For EC we have to manually setup the parameters because of how EC cryptography works under the hood.
    * Elliptic curves are described by the equality y^2 = x^3 + ax + b (mod p)
    * At the time, there was not a standardized way to describe the curve parameters, so OpenSSL uses a set of named curves (like prime256v1) to identify them.
    * Which means that until you explicitely tell OpenSSL which are the domain parameters of the curve you want to use, it will not be able to generate a key.
    * Well this seems pretty dangerous, what if I choose weak parameters to generate a weak key on purpose? Idk, but this is how OpenSSL works
    */ 
    if (normalized_alg == "ECDSA-P256" || normalized_alg == "EC") {

        // Set up the context for a generic EC algorithm
        UniquePkeyCtx kctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
        if (!kctx || EVP_PKEY_keygen_init(kctx.get()) <= 0) return nullptr;

        // Set NIST P-256 curve (prime256v1 / secp256r1) -> EC is generic, you must specificy which EC algorithm you want to use
        OSSL_PARAM params[2];

        // In OpenSSL 3+ parameters are passed as a key-value array of OSSL_PARAM structures. 
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>("prime256v1"), 0);
        params[1] = OSSL_PARAM_construct_end();
        EVP_PKEY_CTX_set_params(kctx.get(), params);

        // After setting up the context, we can generate the key
        EVP_PKEY* pkey = nullptr;
        if (EVP_PKEY_keygen(kctx.get(), &pkey) <= 0) return nullptr;
        return UniquePkey(pkey);
    }

    /*
    * Standard EVP keygen for named algorithms (X25519, ML-KEM-768, X25519MLKEM768, ML-DSA-65, SLH-DSA)
    * For all classic and post-quantum algorithms, no parameter setup is needed, in OpenSSL 3+ the algorithm name is enough to generate the key
    * This is particularly powerful because to add a new algorithm we just need to add it to the policy and OpenSSL will handle the rest, as long as the provider supports it.
    */
    UniquePkeyCtx kctx(EVP_PKEY_CTX_new_from_name(nullptr, normalized_alg.c_str(), nullptr));
    if (!kctx) return nullptr;

    if (EVP_PKEY_keygen_init(kctx.get()) <= 0) return nullptr;

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(kctx.get(), &pkey) <= 0) return nullptr;
    return UniquePkey(pkey);
}

/**
 * @brief Maps policy-level naming conventions to OpenSSL provider identifiers.
 */
std::string OpenSSLCryptoProvider::normalizeAlgorithmName(const std::string& alg) {
    /*
    * In some cases in literature its possible to find different names for the same algorithm, 
    * so we normalize them (as much as possible) to the OpenSSL provider names.
    */
    if (alg == "X25519_MLKEM768" || alg == "X25519MLKEM768") return "X25519MLKEM768";
    if (alg == "ECDSA-P256" || alg == "ECDSA") return "ECDSA-P256";
    return alg;
}

/**
 * @brief Retrieves an existing key from cache, or lazily generates and caches it on demand.
 * This guarantees true algorithm agility: adding any provider-supported algorithm to policy.json
 * works immediately without changing C++ code.
 */
EVP_PKEY* OpenSSLCryptoProvider::getKey(const std::string& norm) {
    auto it = cached_keys_.find(norm);
    if (it != cached_keys_.end() && it->second) {
        return it->second.get();
    }
    // Lazy on-demand generation
    auto new_key = generateKeyForAlgorithm(norm);
    if (new_key) {
        EVP_PKEY* ptr = new_key.get();
        cached_keys_[norm] = std::move(new_key);
        return ptr;
    }
    return nullptr;
}

/**
 * @brief Returns available KEM candidate algorithms for a tier or active tier.
 */
std::vector<std::string> OpenSSLCryptoProvider::getCryptoAlgorithms(const std::string& tier) const {
    return policy_engine_->getCandidateKemAlgorithms(tier);
}

/**
 * @brief Returns available Signature candidate algorithms for a tier or active tier.
 */
std::vector<std::string> OpenSSLCryptoProvider::getSignAlgorithms(const std::string& tier) const {
    return policy_engine_->getCandidateSigAlgorithms(tier);
}

/**
 * @brief Returns the active security tier name ("Classic", "Hybrid", "PurePQC").
 */
std::string OpenSSLCryptoProvider::getActiveTier() const {
    return policy_engine_->getActiveTierName();
}

/**
 * @brief Hot-reloads policy from disk and regenerates keys without stopping service.
 */
bool OpenSSLCryptoProvider::reloadPolicy(const std::string& policyFilePath) {
    bool ok = policy_engine_->loadPolicy(policyFilePath);
    if (ok) {
        generateInternalKeys();
    }
    return ok;
}

// ============================================================================
// Direct KEM Encapsulation & Decapsulation
// ============================================================================

/**
 * @brief Encapsulates a shared secret using the recipient's public key (FIPS 203 / RFC 9180).
 *
 * Invokes OpenSSL EVP_PKEY_encapsulate_init and EVP_PKEY_encapsulate.
 * This method is intended to be used inside the high-level encrypt() method
 *
 * @param alg KEM algorithm name (e.g. "X25519", "X25519_MLKEM768", "ML-KEM-768").
 * @param out_ciphertext Output KEM ciphertext in bytes.
 * @param out_shared_secret Output symmetric key in bytes.
 * @return true on success, false on failure.
 */
bool OpenSSLCryptoProvider::encapsulateKey(
    const std::string& alg,
    std::vector<uint8_t>& out_ciphertext,
    std::vector<uint8_t>& out_shared_secret
) {
    std::string norm = normalizeAlgorithmName(alg);
    EVP_PKEY* pkey = getKey(norm);
    if (!pkey) {
        return false;
    }

    /*
    * In OpenSSL 3.x/4.x, cryptographic operations are state machines managed by EVP_PKEY_CTX (which is the context of the state machine).
    * EVP_PKEY_CTX_new_from_pkey binds the context to the chosen algorithm and key
    * Once the context is created, we can call the encapsulation functions to perform the KEM operation.
    */
    UniquePkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr));
    if (!ctx) return false;

    /*
    * given the created context, we call OpenSSL to configure it for a KEM encapsulation operation
    * OpenSSL is written in C; C doesn't have boolean types, the return value is an integer:
    *  - greater than 0 means success
    *  - 0 (or negative) means failure
    */
    if (EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0) return false;

    /*
    * We're calling the encapsulation method with all the arguments null or zeroed
    * That's because at this point we want to understand, based on the context, what will the size of the output of the algorithm 
    * (i.e. the shared secret and the cyphertext) be
    * If said sizes are not greater than zero we abort the encapsulation operation
    */
    size_t ct_len = 0, ss_len = 0;
    if (EVP_PKEY_encapsulate(ctx.get(), nullptr, &ct_len, nullptr, &ss_len) <= 0) return false;

    // After calculating the expected size of the output, we allocate the memory to store it 
    out_ciphertext.resize(ct_len);
    out_shared_secret.resize(ss_len);

    // This is the actual encapsulation operation: we use the public key to generate a shared secret wrapped in a ciphertext that can be sent to the other party
    if (EVP_PKEY_encapsulate(ctx.get(), out_ciphertext.data(), &ct_len, out_shared_secret.data(), &ss_len) <= 0) {
        OPENSSL_cleanse(out_shared_secret.data(), out_shared_secret.size());
        out_ciphertext.clear();
        out_shared_secret.clear();
        return false;
    }

    // To be extra safe, we resize the output vectors to the actual size returned by OpenSSL, in case it differs from the expected size
    out_ciphertext.resize(ct_len);
    out_shared_secret.resize(ss_len);

    return true;
}

/**
 * @brief Decapsulates a shared secret using the recipient's private key.
 *
 * Invokes OpenSSL EVP_PKEY_decapsulate_init and EVP_PKEY_decapsulate.
 * This method is intended to be used inside the high-level encrypt() method
 *
 * @param alg KEM algorithm name.
 * @param ciphertext KEM ciphertext received from sender.
 * @param out_shared_secret Recovered symmetric shared secret.
 * @return true on success, false on failure.
 */
bool OpenSSLCryptoProvider::decapsulateKey(
    const std::string& alg,
    const std::vector<uint8_t>& ciphertext,
    std::vector<uint8_t>& out_shared_secret
) {

    // algorithm name normalization and key retrieval 
    std::string norm = normalizeAlgorithmName(alg);
    EVP_PKEY* pkey = getKey(norm);
    if (!pkey) {
        // abort if no key is found for the algorithm
        return false;
    }

    // Create a new context (of the OpenSSL state machine) for the decapsulation operation using the recipient's private key
    UniquePkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr));
    if (!ctx) return false; // abort if no context is created

    // Initialize the context for decapsulation operation, if the inizialization fails we abort the operation
    if (EVP_PKEY_decapsulate_init(ctx.get(), nullptr) <= 0) return false;

    // We checked wether the provided ciperthext size matches the algorithm's expected size. If it doesn't we abort the operation
    size_t ss_len = 0;
    if (EVP_PKEY_decapsulate(ctx.get(), nullptr, &ss_len, ciphertext.data(), ciphertext.size()) <= 0) return false;

    /*
    * We allocate enough memory to store the shared secret 
    * then we call the decapsulation operation to recover the shared secret from the ciphertext using the private key.
    * if there is an error during the decapsulation operation we zeroize the shared secret buffer and return false
    * If no error occurs, we resize the shared secret buffer to the actual size (technically superfluous, but safer) returned by OpenSSL and return true
    */
    out_shared_secret.resize(ss_len);
    if (EVP_PKEY_decapsulate(ctx.get(), out_shared_secret.data(), &ss_len, ciphertext.data(), ciphertext.size()) <= 0) {
        OPENSSL_cleanse(out_shared_secret.data(), out_shared_secret.size());
        out_shared_secret.clear();
        return false;
    }
    out_shared_secret.resize(ss_len);
    return true;
}

/**
 * @brief Measures public key size in bytes for benchmark telemetry.
 *
 * size_t is a type that represents the size of an object in bytes, and is guaranteed to be able to represent the size of any object in memory.
 * so, we use it to safely store the size of the public key in bytes.
 * This is also useful for benchmarking: 
 *   classic keys are of the order of 32 or 64 bytes; 
 *   PQC keys can be several kilobytes in size, so we need to use a type that can represent large sizes.
 */
size_t OpenSSLCryptoProvider::getPublicKeySize(const std::string& alg) {
    std::string norm = normalizeAlgorithmName(alg);

    // Composite Hybrid Public Key Sizes: Sum of constituent public keys
    if (norm == "ECDSA_MLDSA65") {
        int len_ec = hybrid_ec_sig_key_ ? i2d_PUBKEY(hybrid_ec_sig_key_.get(), nullptr) : 0;
        int len_ml = hybrid_mldsa_sig_key_ ? i2d_PUBKEY(hybrid_mldsa_sig_key_.get(), nullptr) : 0;
        return (len_ec > 0 ? static_cast<size_t>(len_ec) : 0) + 
               (len_ml > 0 ? static_cast<size_t>(len_ml) : 0);
    }
    if (norm == "X25519MLKEM768") {
        size_t len_x = getPublicKeySize("X25519");
        size_t len_ml = getPublicKeySize("ML-KEM-768");
        return len_x + len_ml;
    }

    EVP_PKEY* pkey = getKey(norm);
    if (!pkey) return 0;

    int len = i2d_PUBKEY(pkey, nullptr);
    return (len > 0) ? static_cast<size_t>(len) : 0;
}

// ============================================================================
// ICryptoInterface: Encrypt & Decrypt (Hybrid KEM + AES-256-GCM Envelope)
// ============================================================================

/**
 * @brief High-level Encrypt: Agility boundary for data encryption.
 *
 * Implements RFC 7696 governance and HPKE-style hybrid encryption:
 * 1. Dynamically resolves "default" to active tier's KEM.
 * 2. Checks policy: rejects blacklisted or disallowed algorithms with candidate fallback lists.
 * 3. Encapsulates a symmetric secret key using the negotiated KEM.
 * 4. Derives AES-256 key via SHA-256 and immediately cleanses the raw shared secret.
 * 5. Encrypts plaintext using AES-256-GCM with a fresh random 12-byte IV.
 * 6. Returns serialized encrypted envelope: [4B kem_ct_len][kem_ct][12B IV][16B TAG][AES ciphertext].
 */
CryptoResult OpenSSLCryptoProvider::encrypt(
    const std::string& alg,
    const std::vector<uint8_t>& plaintext
) {
    CryptoResult result;
    std::string resolved = policy_engine_->resolveKemAlgorithm(alg);
    result.resolved_alg = resolved;

    // To adhere to RFC 7696, if the resolved algorithm is disallowed or unsupported, 
    // we reject the request and return a candidate list for negotiation
    if (policy_engine_->isAlgorithmDisallowed(resolved)) {
        result.status = Status::POLICY_VIOLATION;
    } else if (!policy_engine_->isAlgorithmAllowed(resolved)) {
        result.status = Status::REJECTED_UNSUPPORTED;
    }

    if (result.status != Status::INTERNAL_ERROR) {
        result.supported_algs = policy_engine_->getCandidateKemAlgorithms();
        return result;
    }

    if (result.status != Status::INTERNAL_ERROR) {
        result.supported_algs = policy_engine_->getCandidateKemAlgorithms();
        return result;
    }


    // Perform KEM Encapsulation to obtain shared secret
    std::vector<uint8_t> kem_ct;
    std::vector<uint8_t> shared_secret;
    if (!encapsulateKey(resolved, kem_ct, shared_secret)) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // Derive 256-bit symmetric key from shared secret using SHA-256
    uint8_t aes_key[32];
    EVP_Q_digest(nullptr, "SHA256", nullptr, shared_secret.data(), shared_secret.size(), aes_key, nullptr);

    // Explicitly zeroize shared secret immediately after key derivation
    OPENSSL_cleanse(shared_secret.data(), shared_secret.size());

    // Generate random 12-byte IV for AES-256-GCM, everytime the method is called, a new iv has to be generated!
    uint8_t iv[12];
    // RAND_bytes is a method that generates random bytes, we pass iv to it in order to fill it with random bytes
    // if the result is less than or equal to 0, it means that the random bytes generation failed, so we zeroize the aes_key and return an error
    if (RAND_bytes(iv, sizeof(iv)) <= 0) {
        OPENSSL_cleanse(aes_key, sizeof(aes_key));
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // Encrypt plaintext using AES-256-GCM
    EVP_CIPHER_CTX* cctx = EVP_CIPHER_CTX_new();
    if (!cctx) {
        OPENSSL_cleanse(aes_key, sizeof(aes_key));
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // EVP_EncryptInit_ex initializes the encryption operation, we pass the context, the cipher type (AES-256-GCM), the key and the iv
    EVP_EncryptInit_ex(cctx, EVP_aes_256_gcm(), nullptr, aes_key, iv);
    std::vector<uint8_t> ciphertext_body(plaintext.size() + 16);
    int out_len1 = 0, out_len2 = 0;

    /*
    * EVP_EncryptUpdate encrypts the plaintext and writes the ciphertext to ciphertext_body, out_len1 is the length of the ciphertext written
    * EVP_EncryptFinal_ex finalizes the encryption operation, writing any remaining ciphertext to ciphertext
    */
    EVP_EncryptUpdate(cctx, ciphertext_body.data(), &out_len1, plaintext.data(), static_cast<int>(plaintext.size()));
    EVP_EncryptFinal_ex(cctx, ciphertext_body.data() + out_len1, &out_len2);

    /*
    * retrieves the 16-byte authentication tag (GCM - Galois/Counter Mode), ensuring integrity and authenticity (tampering detection)
    * The tag is appended to the ciphertext envelope for verification during decryption
    * After retrieving the tag, we free the encryption context and cleanse the AES key from memory
    */
    uint8_t tag[16];
    EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag);
    EVP_CIPHER_CTX_free(cctx);
    OPENSSL_cleanse(aes_key, sizeof(aes_key));

    ciphertext_body.resize(out_len1 + out_len2);

    /*
    * The idea is to create a binary envelope which simulate a network packet
    * the envelope is a vector of bytes, structurred as follows:
    *   - [4 bytes: KEM ciphertext length][KEM ciphertext][12 bytes: IV][16 bytes: GCM tag][AES-256 ciphertext]
    *
    * The push_back operations are needed because since we use different algorithms we also have different key sizes, the length of the key
    * must be stored in the envelope, and since the length of the key is a 32-bit integer, we slice it into 4 bytes and push them into the envelope
    *
    * The insert instructions then sequentially append the actual data payloads into the envelope:
    */
    uint32_t kem_len = static_cast<uint32_t>(kem_ct.size());
    std::vector<uint8_t> envelope;
    envelope.reserve(4 + kem_len + sizeof(iv) + sizeof(tag) + ciphertext_body.size());

    envelope.push_back((kem_len >> 24) & 0xFF);
    envelope.push_back((kem_len >> 16) & 0xFF);
    envelope.push_back((kem_len >> 8) & 0xFF);
    envelope.push_back(kem_len & 0xFF);

    envelope.insert(envelope.end(), kem_ct.begin(), kem_ct.end());
    envelope.insert(envelope.end(), iv, iv + sizeof(iv));
    envelope.insert(envelope.end(), tag, tag + sizeof(tag));
    envelope.insert(envelope.end(), ciphertext_body.begin(), ciphertext_body.end());

    result.status = Status::SUCCESS;
    result.payload = std::move(envelope);
    return result;
}

/**
 * @brief High-level Decrypt: Decapsulates KEM shared secret and decrypts AES-GCM envelope.
 *
 * Verifies GCM authentication tag before returning plaintext.
 * Explicitly cleanses symmetric key and shared secret buffers.
 */
CryptoResult OpenSSLCryptoProvider::decrypt(
    const std::string& alg,
    const std::vector<uint8_t>& ciphertext
) {
    CryptoResult result;
    std::string resolved = policy_engine_->resolveKemAlgorithm(alg);
    result.resolved_alg = resolved;

    // To adhere to RFC 7696, if the resolved algorithm is disallowed or unsupported, 
    // we reject the request and return a candidate list for negotiation
    if (policy_engine_->isAlgorithmDisallowed(resolved)) {
        result.status = Status::POLICY_VIOLATION;
    } else if (!policy_engine_->isAlgorithmAllowed(resolved)) {
        result.status = Status::REJECTED_UNSUPPORTED;
    }

    if (result.status != Status::INTERNAL_ERROR) {
        result.supported_algs = policy_engine_->getCandidateKemAlgorithms();
        return result;
    }

    if (ciphertext.size() < 4 + 12 + 16) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // We verify wether the envelope is well-formed (4 bytes for the KEM length prefix + 12 bytes IV + 16 bytes GCM tag)
    uint32_t kem_len = (static_cast<uint32_t>(ciphertext[0]) << 24) |
                       (static_cast<uint32_t>(ciphertext[1]) << 16) |
                       (static_cast<uint32_t>(ciphertext[2]) << 8)  |
                       (static_cast<uint32_t>(ciphertext[3]));

    // Verify the buffer actually contains all declared bytes
    if (ciphertext.size() < 4 + kem_len + 12 + 16) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // reconstruct the KEM ciphertext, IV, GCM tag, and AES ciphertext from the envelope
    const uint8_t* ptr = ciphertext.data() + 4; // skip the 4-byte KEM length prefix
    std::vector<uint8_t> kem_ct(ptr, ptr + kem_len);
    ptr += kem_len;

    const uint8_t* iv = ptr; ptr += 12;
    const uint8_t* tag = ptr; ptr += 16;
    size_t body_len = ciphertext.data() + ciphertext.size() - ptr;
    const uint8_t* body = ptr;

    // Decapsulate KEM
    std::vector<uint8_t> shared_secret;
    if (!decapsulateKey(resolved, kem_ct, shared_secret)) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // Derive AES-256 key
    uint8_t aes_key[32];
    EVP_Q_digest(nullptr, "SHA256", nullptr, shared_secret.data(), shared_secret.size(), aes_key, nullptr);
    OPENSSL_cleanse(shared_secret.data(), shared_secret.size());

    // Decrypt AES-256-GCM
    EVP_CIPHER_CTX* cctx = EVP_CIPHER_CTX_new();
    if (!cctx) {
        OPENSSL_cleanse(aes_key, sizeof(aes_key));
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // Initialize decryption context with AES-256-GCM, key, and IV
    EVP_DecryptInit_ex(cctx, EVP_aes_256_gcm(), nullptr, aes_key, iv);
    std::vector<uint8_t> decrypted(body_len);
    int out_len1 = 0, out_len2 = 0;

    // DecryptUpdate processes the ciphertext, and EVP_CIPHER_CTX_ctrl sets the expected GCM tag for verification
    // If the tag does not match, EVP_DecryptFinal_ex will return an error
    EVP_DecryptUpdate(cctx, decrypted.data(), &out_len1, body, static_cast<int>(body_len));
    EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag));

    // Finalize decryption, if no error occur, clean up and return the decrypted plaintext
    int ret = EVP_DecryptFinal_ex(cctx, decrypted.data() + out_len1, &out_len2);
    EVP_CIPHER_CTX_free(cctx);
    OPENSSL_cleanse(aes_key, sizeof(aes_key));

    if (ret <= 0) {
        // Tag verification failed or corrupted ciphertext
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    decrypted.resize(out_len1 + out_len2);
    result.status = Status::SUCCESS;
    result.payload = std::move(decrypted);
    return result;
}

// ============================================================================
// ICryptoInterface: Digital Signatures (ECDSA, ML-DSA, SLH-DSA & Hybrid Composite)
// ============================================================================

/**
 * @brief Digital Signature Generation.
 *
 * Supports:
 * - Single Signatures: Classic ECDSA-P256, PurePQC ML-DSA-65 (FIPS 204), PurePQC SLH-DSA-SHA2-128f (FIPS 205).
 * - Dual Hybrid Composite: "ECDSA_MLDSA65" generates both ECDSA-P256 and ML-DSA-65 signatures,
 *   serializing both into a composite format [4B ec_len][ec_sig][4B ml_len][ml_sig].
 */
CryptoResult OpenSSLCryptoProvider::sign(
    const std::string& alg,
    const std::vector<uint8_t>& message
) {
    CryptoResult result;
    std::string resolved = policy_engine_->resolveSigAlgorithm(alg);
    result.resolved_alg = resolved;

    // To adhere to RFC 7696, if the resolved algorithm is disallowed or unsupported, 
    // we reject the request and return a candidate list for negotiation
    if (policy_engine_->isAlgorithmDisallowed(resolved)) {
        result.status = Status::POLICY_VIOLATION;
    } else if (!policy_engine_->isAlgorithmAllowed(resolved)) {
        result.status = Status::REJECTED_UNSUPPORTED;
    }

    if (result.status != Status::INTERNAL_ERROR) {
        result.supported_algs = policy_engine_->getCandidateSigAlgorithms();
        return result;
    }

    // Case A: Hybrid Composite Signature (ECDSA-P256 + ML-DSA-65): Elliptic Curve + Post-Quantum Signature
    // OpenSSL has no native support for hybrid composite signatures, so we manually generate both signatures and serialize them into a single payload.
    if (resolved == "ECDSA_MLDSA65") {
        if (!hybrid_ec_sig_key_ || !hybrid_mldsa_sig_key_) {
            result.status = Status::INTERNAL_ERROR;
            return result;
        }

        // Sign with ECDSA-P256 (SHA-256)
        // UniqueMdCtx ec_ctx(EVP_MD_CTX_new() is a smart pointer that automatically frees the EVP_MD_CTX when it goes out of scope
        // EVP_MD_CTX is the context for the message digest operation, which is used to compute the hash of the message before signing.
        UniqueMdCtx ec_ctx(EVP_MD_CTX_new());
        if (!ec_ctx || EVP_DigestSignInit_ex(ec_ctx.get(), nullptr, "SHA256", nullptr, nullptr, hybrid_ec_sig_key_.get(), nullptr) <= 0) {
            result.status = Status::INTERNAL_ERROR;
            return result;
        }

        /*
        * ec_sig_len is the length of the ECDSA signature, which is determined by calling EVP_DigestSign with a null output buffer.
        * This code does not actually perform the signing operation yet; it just queries the required signature length
        * If the expected length of the signature is zero most likely there is an error in the signing context or the key, so we abort the operation
        */
        size_t ec_sig_len = 0;
        EVP_DigestSign(ec_ctx.get(), nullptr, &ec_sig_len, message.data(), message.size());
        std::vector<uint8_t> ec_sig(ec_sig_len);
        if (EVP_DigestSign(ec_ctx.get(), ec_sig.data(), &ec_sig_len, message.data(), message.size()) <= 0) {
            result.status = Status::INTERNAL_ERROR;
            return result;
        }
        ec_sig.resize(ec_sig_len); // resize to actual signature length

        // Sign with ML-DSA-65 (pure message)
        // just like the ECDSA check, if the signature length is zero, we abort the operation
        UniqueMdCtx ml_ctx(EVP_MD_CTX_new()); // another smart pointer for the ML-DSA signature context
        if (!ml_ctx || EVP_DigestSignInit_ex(ml_ctx.get(), nullptr, nullptr, nullptr, nullptr, hybrid_mldsa_sig_key_.get(), nullptr) <= 0) {
            result.status = Status::INTERNAL_ERROR;
            return result;
        }
        size_t ml_sig_len = 0;
        EVP_DigestSign(ml_ctx.get(), nullptr, &ml_sig_len, message.data(), message.size());
        std::vector<uint8_t> ml_sig(ml_sig_len);
        if (EVP_DigestSign(ml_ctx.get(), ml_sig.data(), &ml_sig_len, message.data(), message.size()) <= 0) {
            result.status = Status::INTERNAL_ERROR;
            return result;
        }
        ml_sig.resize(ml_sig_len);

        // Serialize Composite Signature: [4B ec_len][ec_sig][4B ml_len][ml_sig]
        // same procedure of the encrypt algorithm, create an envelope which emulates a network packet
        std::vector<uint8_t> composite;

        // the reserve method is used to preallocate memory for the composite vector, which can improve performance by reducing the number of memory allocations needed as we append data to the vector
        composite.reserve(4 + ec_sig.size() + 4 + ml_sig.size());

        /* 
        * just like the encrypt method, we don't know a priori the size of the signature because different algorithms produce different signature sizes, so we store the length of each signature in the envelope
        * and we need to slice the lengths so that they fit in a vector of elements of 1 byte each 
        * we insert first the length of the ECDSA signature, then the signature itself, then the length of the ML-DSA signature, and finally the signature itself
        */
        uint32_t ec_l = static_cast<uint32_t>(ec_sig.size());
        composite.push_back((ec_l >> 24) & 0xFF);
        composite.push_back((ec_l >> 16) & 0xFF);
        composite.push_back((ec_l >> 8) & 0xFF);
        composite.push_back(ec_l & 0xFF);
        composite.insert(composite.end(), ec_sig.begin(), ec_sig.end());

        uint32_t ml_l = static_cast<uint32_t>(ml_sig.size());
        composite.push_back((ml_l >> 24) & 0xFF);
        composite.push_back((ml_l >> 16) & 0xFF);
        composite.push_back((ml_l >> 8) & 0xFF);
        composite.push_back(ml_l & 0xFF);
        composite.insert(composite.end(), ml_sig.begin(), ml_sig.end());   

        result.status = Status::SUCCESS;
        result.payload = std::move(composite);
        return result;
    }

    // Case B: Single Signature (ECDSA-P256, ML-DSA-65, SLH-DSA-SHA2-128f)
    // simpler, no need to generate and serialize two signatures, just generate one signature and return it
    std::string norm = normalizeAlgorithmName(resolved);
    EVP_PKEY* pkey = getKey(norm);
    if (!pkey) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    // usual sanity checks on the expected signature length
    UniqueMdCtx mctx(EVP_MD_CTX_new());
    if (!mctx) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    const char* md_name = (norm == "ECDSA-P256" || norm == "EC") ? "SHA256" : nullptr;
    if (EVP_DigestSignInit_ex(mctx.get(), nullptr, md_name, nullptr, nullptr, pkey, nullptr) <= 0) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    size_t sig_len = 0;
    if (EVP_DigestSign(mctx.get(), nullptr, &sig_len, message.data(), message.size()) <= 0) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }

    std::vector<uint8_t> sig(sig_len);
    if (EVP_DigestSign(mctx.get(), sig.data(), &sig_len, message.data(), message.size()) <= 0) {
        result.status = Status::INTERNAL_ERROR;
        return result;
    }
    sig.resize(sig_len);

    result.status = Status::SUCCESS;
    result.payload = std::move(sig);
    return result;
}

/**
 * @brief Digital Signature Verification.
 *
 * For Hybrid composite "ECDSA_MLDSA65", BOTH the classical ECDSA-P256 and post-quantum
 * ML-DSA-65 signatures must verify. If either fails, returns false immediately.
 */
bool OpenSSLCryptoProvider::verify(
    const std::string& alg,
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& signature
) {
    std::string resolved = policy_engine_->resolveSigAlgorithm(alg);

    /*
    * The verify method is used to answer the question 
    * "Do I trust that this message was signed by the legitimate key holder and has not beenaltered?"
    * Logically, this can be modelled with a boolean return type
    * thus, no need to signal status and results, just return true or false
    */
    if (policy_engine_->isAlgorithmDisallowed(resolved)) return false;
    if (!policy_engine_->isAlgorithmAllowed(resolved)) return false;

    // Case A: Hybrid Composite Verification (Both ECDSA and ML-DSA must verify)
    // based on the sign method, we need to deserialize the emulated network packet to extract the two signatures and verify them separately
    if (resolved == "ECDSA_MLDSA65") {

        // if either of the hybrid keys is not available or the signature is too short to contain both signatures, abort
        if (!hybrid_ec_sig_key_ || !hybrid_mldsa_sig_key_ || signature.size() < 8) return false;

        // extraction of the ECDSA signature length from the serialized composite signature
        uint32_t ec_len = (static_cast<uint32_t>(signature[0]) << 24) |
                          (static_cast<uint32_t>(signature[1]) << 16) |
                          (static_cast<uint32_t>(signature[2]) << 8)  |
                          (static_cast<uint32_t>(signature[3]));

        if (signature.size() < 4 + ec_len + 4) return false;

        const uint8_t* ec_ptr = signature.data() + 4;
        const uint8_t* ml_len_ptr = ec_ptr + ec_len;

        // extraction of the ML-DSA signature length from the serialized composite signature
        uint32_t ml_len = (static_cast<uint32_t>(ml_len_ptr[0]) << 24) |
                          (static_cast<uint32_t>(ml_len_ptr[1]) << 16) |
                          (static_cast<uint32_t>(ml_len_ptr[2]) << 8)  |
                          (static_cast<uint32_t>(ml_len_ptr[3]));

        if (signature.size() < 4 + ec_len + 4 + ml_len) return false;
        const uint8_t* ml_ptr = ml_len_ptr + 4;

        // Verify ECDSA component
        UniqueMdCtx ec_ctx(EVP_MD_CTX_new());
        if (!ec_ctx || EVP_DigestVerifyInit_ex(ec_ctx.get(), nullptr, "SHA256", nullptr, nullptr, hybrid_ec_sig_key_.get(), nullptr) <= 0) {
            return false;
        }
        if (EVP_DigestVerify(ec_ctx.get(), ec_ptr, ec_len, message.data(), message.size()) != 1) {
            return false; // Classical component failed
        }

        // Verify ML-DSA component
        UniqueMdCtx ml_ctx(EVP_MD_CTX_new());
        if (!ml_ctx || EVP_DigestVerifyInit_ex(ml_ctx.get(), nullptr, nullptr, nullptr, nullptr, hybrid_mldsa_sig_key_.get(), nullptr) <= 0) {
            return false;
        }
        if (EVP_DigestVerify(ml_ctx.get(), ml_ptr, ml_len, message.data(), message.size()) != 1) {
            return false; // PQC component failed
        }

        return true; // Both passed
    }

    // Case B: Single Signature Verification
    // no need to deserialize, just verify the signature with the corresponding key
    std::string norm = normalizeAlgorithmName(resolved);
    EVP_PKEY* pkey = getKey(norm);
    if (!pkey) return false;

    UniqueMdCtx mctx(EVP_MD_CTX_new());
    if (!mctx) return false;

    const char* md_name = (norm == "ECDSA-P256" || norm == "EC") ? "SHA256" : nullptr;
    if (EVP_DigestVerifyInit_ex(mctx.get(), nullptr, md_name, nullptr, nullptr, pkey, nullptr) <= 0) {
        return false;
    }

    int res = EVP_DigestVerify(mctx.get(), signature.data(), signature.size(), message.data(), message.size());
    return (res == 1);
}

} // namespace pqc
