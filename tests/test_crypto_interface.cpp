#include "CryptoInterface.hpp"
#include <iostream>
#include <cassert>
#include <string>
#include <vector>

using namespace pqc;

void runCryptoTests(const std::string& policy_path) {
    std::cout << "============================================================" << std::endl;
    std::cout << " Running OpenSSL 3.x/4.x Agility & PQC Crypto Backend Tests  " << std::endl;
    std::cout << "============================================================" << std::endl;

    auto policy_engine = std::make_shared<PolicyEngine>(policy_path);
    OpenSSLCryptoProvider provider(policy_engine);

    // ------------------------------------------------------------------------
    // Test 1: Direct KEM Encapsulation & Decapsulation
    // ------------------------------------------------------------------------
    std::cout << "\n[Test 1] Testing Direct KEM Primitives..." << std::endl;
    std::vector<std::string> kem_algs = {"X25519", "X25519_MLKEM768", "ML-KEM-768"};

    for (const auto& alg : kem_algs) {
        std::vector<uint8_t> ct, ss_encap, ss_decap;
        bool encap_ok = provider.encapsulateKey(alg, ct, ss_encap);
        assert(encap_ok && "KEM encapsulation failed");
        assert(!ct.empty() && !ss_encap.empty());

        bool decap_ok = provider.decapsulateKey(alg, ct, ss_decap);
        assert(decap_ok && "KEM decapsulation failed");
        assert(ss_encap == ss_decap && "Shared secrets must match!");

        std::cout << "  ✓ " << alg << ": CT size = " << ct.size() 
                  << " bytes, Shared Secret = " << ss_encap.size() << " bytes" << std::endl;
    }

    // ------------------------------------------------------------------------
    // Test 2: High-Level Encrypt / Decrypt in Hybrid Tier (Default)
    // ------------------------------------------------------------------------
    std::cout << "\n[Test 2] Testing Agility 'encrypt'/'decrypt' with 'default' in Hybrid tier..." << std::endl;
    policy_engine->setActiveTier(SecurityTier::HYBRID);

    std::string secret_message = "Confidential quantum-safe payload transmitted across agile boundary!";
    std::vector<uint8_t> plaintext(secret_message.begin(), secret_message.end());

    CryptoResult enc_res = provider.encrypt("default", plaintext);
    assert(enc_res.status == Status::SUCCESS);
    assert(enc_res.resolved_alg == "X25519_MLKEM768");
    assert(!enc_res.payload.empty());
    std::cout << "  ✓ Encrypted with resolved algorithm: " << enc_res.resolved_alg 
              << ", Envelope size = " << enc_res.payload.size() << " bytes" << std::endl;

    CryptoResult dec_res = provider.decrypt("default", enc_res.payload);
    assert(dec_res.status == Status::SUCCESS);
    std::string recovered_msg(dec_res.payload.begin(), dec_res.payload.end());
    assert(recovered_msg == secret_message);
    std::cout << "  ✓ Decrypted successfully! Recovered: \"" << recovered_msg << "\"" << std::endl;

    // ------------------------------------------------------------------------
    // Test 3: High-Level Encrypt / Decrypt across Phased Tiers (Classic & PurePQC)
    // ------------------------------------------------------------------------
    std::cout << "\n[Test 3] Testing Phased Migration Tiers Encrypt / Decrypt..." << std::endl;
    
    // Classic Tier (X25519)
    policy_engine->setActiveTier(SecurityTier::CLASSIC);
    CryptoResult enc_classic = provider.encrypt("default", plaintext);
    assert(enc_classic.status == Status::SUCCESS && enc_classic.resolved_alg == "X25519");
    CryptoResult dec_classic = provider.decrypt("default", enc_classic.payload);
    assert(dec_classic.status == Status::SUCCESS && dec_classic.payload == plaintext);
    std::cout << "  ✓ Classic Tier: Encrypted & Decrypted with X25519" << std::endl;

    // PurePQC Tier (ML-KEM-768)
    policy_engine->setActiveTier(SecurityTier::PURE_PQC);
    CryptoResult enc_pqc = provider.encrypt("default", plaintext);
    assert(enc_pqc.status == Status::SUCCESS && enc_pqc.resolved_alg == "ML-KEM-768");
    CryptoResult dec_pqc = provider.decrypt("default", enc_pqc.payload);
    assert(dec_pqc.status == Status::SUCCESS && dec_pqc.payload == plaintext);
    std::cout << "  ✓ PurePQC Tier: Encrypted & Decrypted with ML-KEM-768" << std::endl;

    // ------------------------------------------------------------------------
    // Test 4: Digital Signatures & Dual Hybrid Composite Verification
    // ------------------------------------------------------------------------
    std::cout << "\n[Test 4] Testing Digital Signatures & Dual Hybrid Verification..." << std::endl;

    // A. Classical ECDSA-P256
    policy_engine->setActiveTier(SecurityTier::CLASSIC);
    CryptoResult sig_ec = provider.sign("default", plaintext);
    assert(sig_ec.status == Status::SUCCESS && sig_ec.resolved_alg == "ECDSA-P256");
    bool verify_ec = provider.verify("default", plaintext, sig_ec.payload);
    assert(verify_ec);
    std::cout << "  ✓ Classic ECDSA-P256: Signature size = " << sig_ec.payload.size() << " bytes (Verified)" << std::endl;

    // B. Hybrid Composite (ECDSA_MLDSA65: Dual Signature)
    policy_engine->setActiveTier(SecurityTier::HYBRID);
    CryptoResult sig_hybrid = provider.sign("default", plaintext);
    assert(sig_hybrid.status == Status::SUCCESS && sig_hybrid.resolved_alg == "ECDSA_MLDSA65");
    bool verify_hybrid = provider.verify("default", plaintext, sig_hybrid.payload);
    assert(verify_hybrid);
    std::cout << "  ✓ Hybrid Composite ECDSA_MLDSA65: Signature size = " << sig_hybrid.payload.size() 
              << " bytes (Dual-Verified)" << std::endl;

    // Verify tamper resistance on hybrid signature
    std::vector<uint8_t> corrupted_hybrid = sig_hybrid.payload;
    corrupted_hybrid[corrupted_hybrid.size() - 5] ^= 0xFF;
    bool verify_corrupted = provider.verify("default", plaintext, corrupted_hybrid);
    assert(!verify_corrupted && "Corrupted signature must fail verification!");
    std::cout << "  ✓ Tamper resistance confirmed: Corrupted hybrid signature rejected." << std::endl;

    // C. PurePQC Signatures (ML-DSA-65 & SLH-DSA-SHA2-128f)
    policy_engine->setActiveTier(SecurityTier::PURE_PQC);
    CryptoResult sig_mldsa = provider.sign("ML-DSA-65", plaintext);
    assert(sig_mldsa.status == Status::SUCCESS);
    assert(provider.verify("ML-DSA-65", plaintext, sig_mldsa.payload));
    std::cout << "  ✓ PurePQC ML-DSA-65: Signature size = " << sig_mldsa.payload.size() << " bytes (Verified)" << std::endl;

    CryptoResult sig_slhdsa = provider.sign("SLH-DSA-SHA2-128f", plaintext);
    assert(sig_slhdsa.status == Status::SUCCESS);
    assert(provider.verify("SLH-DSA-SHA2-128f", plaintext, sig_slhdsa.payload));
    std::cout << "  ✓ PurePQC SLH-DSA-SHA2-128f: Signature size = " << sig_slhdsa.payload.size() << " bytes (Verified)" << std::endl;

    // ------------------------------------------------------------------------
    // Test 5: RFC 7696 Rejection & Candidate List Fallback
    // ------------------------------------------------------------------------
    std::cout << "\n[Test 5] Testing Policy Violations & RFC 7696 Negotiation Fallback..." << std::endl;

    // Requesting blacklisted algorithm
    CryptoResult weak_res = provider.encrypt("RSA-1024", plaintext);
    assert(weak_res.status == Status::POLICY_VIOLATION);
    assert(!weak_res.supported_algs.empty());
    std::cout << "  ✓ Blacklisted 'RSA-1024' rejected with POLICY_VIOLATION. Fallback candidates provided: ";
    for (const auto& a : weak_res.supported_algs) std::cout << a << " ";
    std::cout << std::endl;

    // Requesting Classic algorithm while in PurePQC tier
    CryptoResult tier_mismatch = provider.encrypt("X25519", plaintext);
    assert(tier_mismatch.status == Status::REJECTED_UNSUPPORTED);
    assert(!tier_mismatch.supported_algs.empty());
    std::cout << "  ✓ Classic 'X25519' rejected in PurePQC tier with REJECTED_UNSUPPORTED. Candidates: " 
              << tier_mismatch.supported_algs[0] << std::endl;

    std::cout << "\n============================================================" << std::endl;
    std::cout << " ALL PHASE 3 CRYPTO INTERFACE TESTS PASSED SUCCESSFULLY!    " << std::endl;
    std::cout << "============================================================" << std::endl;
}

int main(int argc, char* argv[]) {
    std::string policy_file = (argc > 1) ? argv[1] : "config/policy.json";
    try {
        runCryptoTests(policy_file);
    } catch (const std::exception& e) {
        std::cerr << "Crypto test failed: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
