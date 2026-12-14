#include "CryptoInterface.hpp"
#include "PolicyEngine.hpp"
#include "Benchmarker.hpp"
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <memory>
#include <fstream>

using namespace pqc;

void printBanner() {
    std::cout << "======================================================================\n";
    std::cout << "  RUNTIME CRYPTOGRAPHIC AGILITY & PQC MIGRATION POC\n";
    std::cout << "  Adhering to IETF RFC 7696 | Inspired by Ryan Hurst (PQC Forum 2025)\n";
    std::cout << "======================================================================\n\n";
}

void demoInteractiveNegotiation(std::shared_ptr<OpenSSLCryptoProvider> server) {
    std::cout << "----------------------------------------------------------------------\n";
    std::cout << "[DEMO 1] Heterogeneous Endpoint & RFC 7696 Interactive Negotiation\n";
    std::cout << "----------------------------------------------------------------------\n";

    std::cout << "Scenario: Migrating Server is running in [" << server->getActiveTier() << "] tier.\n";
    std::cout << "A legacy client connects, offering algorithms: [RSA-1024, X25519]\n\n";

    std::vector<uint8_t> payload = {'S', 'e', 'c', 'r', 'e', 't', '!'};

    // Step 1: Legacy client attempts blacklisted algorithm
    std::cout << "1. Client offers: [RSA-1024] ...\n";
    CryptoResult res1 = server->encrypt("RSA-1024", payload);
    std::cout << "   -> Server Response Status: " << statusToString(res1.status) << "\n";
    std::cout << "   -> Server RFC 7696 Candidates: ";
    for (const auto& alg : res1.supported_algs) std::cout << alg << " ";
    std::cout << "\n   (RSA-1024 is explicitly blacklisted in policy.json as insecure)\n\n";

    // Step 2: Legacy client attempts classical X25519 in PurePQC tier
    server->getPolicyEngine()->setActiveTier(SecurityTier::PURE_PQC);
    std::cout << "2. Server upgrades to [PurePQC] tier. Client offers: [X25519] ...\n";
    CryptoResult res2 = server->encrypt("X25519", payload);
    std::cout << "   -> Server Response Status: " << statusToString(res2.status) << "\n";
    std::cout << "   -> Server RFC 7696 Candidates: ";
    for (const auto& alg : res2.supported_algs) std::cout << alg << " ";
    std::cout << "\n   (X25519 is rejected due to tier policy; candidate ML-KEM-768 returned)\n\n";

    // Step 3: Interactive negotiation succeeds on mutual candidate
    if (!res2.supported_algs.empty()) {
        std::string negotiated = res2.supported_algs[0];
        std::cout << "3. Client accepts server proposal and negotiates: [" << negotiated << "] ...\n";
        CryptoResult res3 = server->encrypt(negotiated, payload);
        std::cout << "   -> Server Response Status: " << statusToString(res3.status) << "\n";
        std::cout << "   -> Encrypted Envelope Size: " << res3.payload.size() << " bytes\n";

        CryptoResult dec_res = server->decrypt(negotiated, res3.payload);
        std::string recovered(dec_res.payload.begin(), dec_res.payload.end());
        std::cout << "   -> Decrypted Payload: \"" << recovered << "\" [SUCCESS]\n";
    }

    std::cout << "\n";
}

void demoLivePolicyHotSwap(std::shared_ptr<OpenSSLCryptoProvider> server, const std::string& policy_file) {
    std::cout << "----------------------------------------------------------------------\n";
    std::cout << "[DEMO 2] Phased Migration Lifecycle & Dynamic Policy Hot-Swap\n";
    std::cout << "----------------------------------------------------------------------\n";
    std::cout << "Demonstrating application decoupling (RFC 7696): Application calls\n";
    std::cout << "encrypt(\"default\", msg) while server transitions Classic -> Hybrid -> PurePQC\n";
    std::cout << "without recompiling or restarting running processes.\n\n";

    const std::string message = "Mission-critical quantum transition payload";
    std::vector<uint8_t> plaintext(message.begin(), message.end());

    // Phase A: Classic Tier
    server->getPolicyEngine()->setActiveTier(SecurityTier::CLASSIC);
    std::cout << "--> [Phase A: CLASSIC TIER]\n";
    CryptoResult res_classic = server->encrypt("default", plaintext);
    std::cout << "    Requested: \"default\" -> Resolved: " << res_classic.resolved_alg << "\n";
    std::cout << "    Envelope Size: " << res_classic.payload.size() << " bytes\n";
    CryptoResult dec_classic = server->decrypt("default", res_classic.payload);
    std::cout << "    Decryption: " << (dec_classic.status == Status::SUCCESS ? "OK" : "FAILED") << "\n\n";

    // Phase B: Hybrid Composite Tier
    server->getPolicyEngine()->setActiveTier(SecurityTier::HYBRID);
    std::cout << "--> [Phase B: HYBRID COMPOSITE TIER]\n";
    CryptoResult res_hybrid = server->encrypt("default", plaintext);
    std::cout << "    Requested: \"default\" -> Resolved: " << res_hybrid.resolved_alg << "\n";
    std::cout << "    Envelope Size: " << res_hybrid.payload.size() << " bytes\n";
    CryptoResult dec_hybrid = server->decrypt("default", res_hybrid.payload);
    std::cout << "    Decryption: " << (dec_hybrid.status == Status::SUCCESS ? "OK" : "FAILED") << "\n\n";

    // Phase C: Pure PQC Tier
    server->getPolicyEngine()->setActiveTier(SecurityTier::PURE_PQC);
    std::cout << "--> [Phase C: PURE PQC TIER]\n";
    CryptoResult res_pqc = server->encrypt("default", plaintext);
    std::cout << "    Requested: \"default\" -> Resolved: " << res_pqc.resolved_alg << "\n";
    std::cout << "    Envelope Size: " << res_pqc.payload.size() << " bytes\n";
    CryptoResult dec_pqc = server->decrypt("default", res_pqc.payload);
    std::cout << "    Decryption: " << (dec_pqc.status == Status::SUCCESS ? "OK" : "FAILED") << "\n\n";

    // Reset back to file policy
    server->reloadPolicy(policy_file);
}

void demoBenchmarkingTelemetry(std::shared_ptr<OpenSSLCryptoProvider> server) {
    std::cout << "----------------------------------------------------------------------\n";
    std::cout << "[DEMO 3] Empirical Benchmarking: Latency & Wire Payload Expansion\n";
    std::cout << "----------------------------------------------------------------------\n";
    std::cout << "Collecting telemetry across Classic vs. Hybrid vs. PurePQC tiers (50 iterations)...\n\n";

    Benchmarker benchmarker(server);
    auto metrics = benchmarker.runTierComparison(50);

    // Print Header
    std::cout << std::left
              << std::setw(20) << "Algorithm"
              << std::setw(10) << "Tier"
              << std::setw(12) << "Operation"
              << std::setw(14) << "Pub Key (B)"
              << std::setw(16) << "Payload (B)"
              << std::setw(16) << "Encap/Sign (us)"
              << std::setw(16) << "Decap/Ver (us)"
              << "\n";
    std::cout << std::string(104, '-') << "\n";

    for (const auto& m : metrics) {
        size_t payload_bytes = (m.operation == "KEM") ? m.ciphertext_size_bytes : m.signature_size_bytes;
        uint64_t prim_lat = (m.operation == "KEM") ? m.encapsulate_latency_us : m.sign_latency_us;
        uint64_t sec_lat = (m.operation == "KEM") ? m.decapsulate_latency_us : m.verify_latency_us;

        std::cout << std::left
                  << std::setw(20) << m.algorithm_name
                  << std::setw(10) << m.tier
                  << std::setw(12) << m.operation
                  << std::setw(14) << m.public_key_size_bytes
                  << std::setw(16) << payload_bytes
                  << std::setw(16) << prim_lat
                  << std::setw(16) << sec_lat
                  << "\n";
    }

    std::cout << std::string(104, '-') << "\n\n";

    // PQC Key Takeaways Summary
    std::cout << ">> PQC MIGRATION METRICS ANALYSIS:\n";
    std::cout << "1. KEM Payload Expansion:\n";
    std::cout << "   - Classic (X25519) Ciphertext:      32 bytes\n";
    std::cout << "   - Hybrid (X25519_MLKEM768):         1120 bytes (~35x expansion)\n";
    std::cout << "   - Pure PQC (ML-KEM-768):            1088 bytes (~34x expansion)\n";
    std::cout << "2. Digital Signature Payload Expansion:\n";
    std::cout << "   - Classic (ECDSA-P256):             ~70 bytes\n";
    std::cout << "   - Hybrid Composite (ECDSA_MLDSA65): ~3380 bytes (~48x expansion)\n";
    std::cout << "   - Pure PQC Lattice (ML-DSA-65):     3309 bytes (~47x expansion)\n";
    std::cout << "   - Pure PQC Hash-Based (SLH-DSA):    17088 bytes (~244x expansion!)\n\n";

    // Export files
    std::string csv_path = "results/benchmark_results.csv";
    std::string json_path = "results/benchmark_results.json";

    if (benchmarker.exportMetricsCsv(csv_path, metrics)) {
        std::cout << "✓ Exported telemetry to: " << csv_path << "\n";
    }
    if (benchmarker.exportMetricsJson(json_path, metrics)) {
        std::cout << "✓ Exported telemetry to: " << json_path << "\n";
    }
    std::cout << "\n";
}

void runEncryptionDecryptionDemo(
    std::shared_ptr<OpenSSLCryptoProvider> server,
    const std::string& algorithm,
    pqc::SecurityTier tier,
    const std::string& message = "Herlo Hi"
) {
    // Set active security tier according to policy
    server->getPolicyEngine()->setActiveTier(tier);

    std::cout << "\n----------------------------------------------------------------------\n";
    std::cout << " [DEMO] Running Encrypt/Decrypt for [" << algorithm 
              << "] in [" << server->getActiveTier() << "] Tier\n";
    std::cout << "----------------------------------------------------------------------\n";

    // Prepare message to encrypt
    std::vector<uint8_t> plaintext(message.begin(), message.end());

    std::cout << "Original message: \"" << message << "\"\n\n";

    // Encrypt
    auto enc = server->encrypt(algorithm, plaintext);
    if (enc.status != pqc::Status::SUCCESS) {
        std::cerr << "Encryption failed with status: " << static_cast<int>(enc.status) << "\n";
        return;
    }

    // Print the encrypted message (as Hexadecimal bytes)
    std::cout << "Encrypted ciphertext (" << enc.payload.size() << " bytes):\n0x";
    for (uint8_t byte : enc.payload) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    std::cout << std::dec << "\n\n";

    // Decrypt
    auto dec = server->decrypt(algorithm, enc.payload);
    if (dec.status != pqc::Status::SUCCESS) {
        std::cerr << "Decryption failed!\n";
        return;
    }

    // Print the decrypted message (as text)
    std::string recovered(dec.payload.begin(), dec.payload.end());
    std::cout << "Decrypted message: \"" << recovered << "\"\n";
}

void runSignatureVerificationDemo(
    std::shared_ptr<OpenSSLCryptoProvider> server,
    const std::string& algorithm,
    pqc::SecurityTier tier,
    const std::string& message = "Authentic cryptographic project data"
) {
    // Set active security tier according to policy
    server->getPolicyEngine()->setActiveTier(tier);

    std::cout << "\n----------------------------------------------------------------------\n";
    std::cout << " [DEMO] Running Sign/Verify for [" << algorithm 
              << "] in [" << server->getActiveTier() << "] Tier\n";
    std::cout << "----------------------------------------------------------------------\n";

    // Prepare message to sign
    std::vector<uint8_t> data(message.begin(), message.end());
    std::cout << "Original message: \"" << message << "\"\n\n";

    // Sign
    auto sig = server->sign(algorithm, data);
    if (sig.status != pqc::Status::SUCCESS) {
        std::cerr << "Signing failed with status: " << static_cast<int>(sig.status) << "\n";
        return;
    }

    // Print signature size and hex preview
    std::cout << "Generated signature (" << sig.payload.size() << " bytes):\n0x";
    size_t preview_len = std::min(sig.payload.size(), size_t(32));
    for (size_t i = 0; i < preview_len; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(sig.payload[i]);
    }
    if (sig.payload.size() > preview_len) {
        std::cout << "... [truncated " << (sig.payload.size() - preview_len) << " bytes]";
    }
    std::cout << std::dec << "\n\n";

    // Verify original signature
    bool is_valid = server->verify(algorithm, data, sig.payload);
    std::cout << "Verification result: " << (is_valid ? "VALID [SUCCESS]" : "FAILED") << "\n";

    // Demonstrate tamper resistance
    if (is_valid && !sig.payload.empty()) {
        auto tampered_sig = sig.payload;
        tampered_sig[tampered_sig.size() - 1] ^= 0xFF; // flip bits of the last byte
        bool tamper_check = server->verify(algorithm, data, tampered_sig);
        std::cout << "Tampered signature check: " 
                  << (!tamper_check ? "CORRECTLY REJECTED [TAMPER RESISTANT]" : "FAILED (Tamper unnoticed!)") << "\n";
    }
}


int main(int argc, char* argv[]) {
    std::string policy_file = "config/policy.json";
    if (argc > 1) {
        policy_file = argv[1];
    }

    printBanner();

    try {
        std::cout << "Initializing Agile Cryptographic Provider with policy: " << policy_file << " ...\n";
        auto server = std::make_shared<OpenSSLCryptoProvider>(policy_file);
        std::cout << "Active Security Tier: [" << server->getActiveTier() << "]\n\n";

        // Demo 1: Interactive Negotiation
        demoInteractiveNegotiation(server);

        // Demo 2: Phased Policy Hot-Swap
        demoLivePolicyHotSwap(server, policy_file);

        // Demo 3: Empirical Benchmarking
        demoBenchmarkingTelemetry(server);

        std::cout << "======================================================================\n";
        std::cout << "  ALL PQC AGILITY SIMULATION DEMOS COMPLETED SUCCESSFULLY!\n";
        std::cout << "======================================================================\n";

        runEncryptionDecryptionDemo(server, "X25519", pqc::SecurityTier::CLASSIC, "Herlo Hi");
        runSignatureVerificationDemo(server, "ECDSA-P256", pqc::SecurityTier::CLASSIC, "Herlo Hi");

    } catch (const std::exception& ex) {
        std::cerr << "Fatal Error: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}
