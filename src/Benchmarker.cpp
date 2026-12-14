#include "Benchmarker.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <numeric>
#include <sstream>

namespace pqc {

/* 
* in the constructor we pass a smart pointer to the OpenSSLCryptoProvider, which is used to perform the actual cryptographic operations
* we try to inject the already existing OpenSSLCryptoProvider to minizime delays from key generation
* if it is null we create a new one
*/
Benchmarker::Benchmarker(std::shared_ptr<OpenSSLCryptoProvider> provider)
    : provider_(std::move(provider)) {
    if (!provider_) {
        provider_ = std::make_shared<OpenSSLCryptoProvider>();
    }
}

// helper function to determine the security tier
std::string Benchmarker::determineTier(const std::string& alg) const {
    if (alg == "X25519" || alg == "ECDSA-P256") return "Classic";
    if (alg == "X25519_MLKEM768" || alg == "ECDSA_MLDSA65") return "Hybrid";
    if (alg == "ML-KEM-768" || alg == "ML-DSA-65" || alg == "SLH-DSA-SHA2-128f") return "PurePQC";
    return "Unknown";
}

/*
* This method measures the two primary trade-off of Post-Quantum Cryptography migration for KEMs
* For time benchmarking we use the chrono::high_resolution_clock (despite the cppreference docs notes :P).
*/
BenchmarkMetrics Benchmarker::benchmarkKem(const std::string& alg, size_t iterations) {
    BenchmarkMetrics metrics;
    metrics.algorithm_name = alg;
    metrics.tier = determineTier(alg);
    metrics.operation = "KEM";

    // prevents division by 0
    if (iterations == 0) iterations = 1;

    // Measure public key size
    metrics.public_key_size_bytes = provider_->getPublicKeySize(alg);

    /* 
    * Warm-up run
    * In the first run OpenSSl algorithms incurs initializations costs (OpenSSL provider setup)
    * to make a good benchmark we have to exclude this initialization delay
    */
    std::vector<uint8_t> warmup_ct;
    std::vector<uint8_t> warmup_ss;
    if (!provider_->encapsulateKey(alg, warmup_ct, warmup_ss)) {
        return metrics;
    }
    std::vector<uint8_t> warmup_decap_ss;
    if (!provider_->decapsulateKey(alg, warmup_ct, warmup_decap_ss)) {
        return metrics;
    }

    metrics.ciphertext_size_bytes = warmup_ct.size();

    /*
    * Benchmark Encapsulation Latency
    * iterations is defined as 100 by default in the header file
    * the total elapsed time is saved in microseconds
    */
    std::vector<uint8_t> ct;
    std::vector<uint8_t> ss;
    auto start_enc = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        provider_->encapsulateKey(alg, ct, ss);
    }
    auto end_enc = std::chrono::high_resolution_clock::now();
    auto total_enc_us = std::chrono::duration_cast<std::chrono::microseconds>(end_enc - start_enc).count();
    metrics.encapsulate_latency_us = total_enc_us / iterations;

    // Benchmark Decapsulation Latency
    std::vector<uint8_t> decap_ss;
    auto start_dec = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        provider_->decapsulateKey(alg, ct, decap_ss);
    }
    auto end_dec = std::chrono::high_resolution_clock::now();
    auto total_dec_us = std::chrono::duration_cast<std::chrono::microseconds>(end_dec - start_dec).count();
    metrics.decapsulate_latency_us = total_dec_us / iterations;

    // check CryptoTypes.hpp to see metrics struct definition
    return metrics;
}

BenchmarkMetrics Benchmarker::benchmarkSignature(
    const std::string& alg,
    size_t message_size_bytes,
    size_t iterations
) {
    BenchmarkMetrics metrics;
    metrics.algorithm_name = alg;
    metrics.tier = determineTier(alg);
    metrics.operation = "SIGNATURE";

    if (iterations == 0) iterations = 1;

    // Generate dummy test message
    std::vector<uint8_t> message(message_size_bytes, 0x42);

    // Measure public key size
    metrics.public_key_size_bytes = provider_->getPublicKeySize(alg);

    // Warm-up run
    CryptoResult warmup_sig = provider_->sign(alg, message);
    if (warmup_sig.status != Status::SUCCESS) {
        return metrics;
    }
    if (!provider_->verify(alg, message, warmup_sig.payload)) {
        return metrics;
    }

    metrics.signature_size_bytes = warmup_sig.payload.size();

    // Benchmark Sign Latency
    CryptoResult sig_res;
    auto start_sign = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        sig_res = provider_->sign(alg, message);
    }
    auto end_sign = std::chrono::high_resolution_clock::now();
    auto total_sign_us = std::chrono::duration_cast<std::chrono::microseconds>(end_sign - start_sign).count();
    metrics.sign_latency_us = total_sign_us / iterations;

    // Benchmark Verify Latency
    auto start_ver = std::chrono::high_resolution_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        provider_->verify(alg, message, sig_res.payload);
    }
    auto end_ver = std::chrono::high_resolution_clock::now();
    auto total_ver_us = std::chrono::duration_cast<std::chrono::microseconds>(end_ver - start_ver).count();
    metrics.verify_latency_us = total_ver_us / iterations;

    return metrics;
}

std::vector<BenchmarkMetrics> Benchmarker::runTierComparison(size_t iterations) {
    std::vector<BenchmarkMetrics> results;

    // Save active tier so we can restore it later
    SecurityTier original_tier = provider_->getPolicyEngine()->getActiveTier();

    // Algorithms to benchmark across migration phases
    std::vector<std::string> kem_algs = {
        "X25519",           // Classic
        "X25519_MLKEM768",  // Hybrid Composite
        "ML-KEM-768"        // Pure PQC
    };

    std::vector<std::string> sig_algs = {
        "ECDSA-P256",        // Classic
        "ECDSA_MLDSA65",     // Hybrid Composite
        "ML-DSA-65",         // Pure PQC (Lattice-based FIPS 204)
        "SLH-DSA-SHA2-128f"  // Pure PQC (Hash-based FIPS 205)
    };

    // Benchmark KEMs
    for (const auto& alg : kem_algs) {
        std::string tier_str = determineTier(alg);
        provider_->getPolicyEngine()->setActiveTier(securityTierFromString(tier_str));
        results.push_back(benchmarkKem(alg, iterations));
    }

    // Benchmark Signatures (1 KB payload)
    for (const auto& alg : sig_algs) {
        std::string tier_str = determineTier(alg);
        provider_->getPolicyEngine()->setActiveTier(securityTierFromString(tier_str));
        results.push_back(benchmarkSignature(alg, 1024, iterations));
    }

    // Restore original tier
    provider_->getPolicyEngine()->setActiveTier(original_tier);

    return results;
}

bool Benchmarker::exportMetricsCsv(
    const std::string& filepath,
    const std::vector<BenchmarkMetrics>& metrics
) const {
    std::filesystem::path p(filepath);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    std::ofstream file(filepath);
    if (!file.is_open()) return false;

    file << "Algorithm,Tier,Operation,PublicKey_Bytes,Payload_Bytes,Primary_Latency_us,Secondary_Latency_us\n";
    for (const auto& m : metrics) {
        size_t payload_bytes = (m.operation == "KEM") ? m.ciphertext_size_bytes : m.signature_size_bytes;
        uint64_t prim_lat = (m.operation == "KEM") ? m.encapsulate_latency_us : m.sign_latency_us;
        uint64_t sec_lat = (m.operation == "KEM") ? m.decapsulate_latency_us : m.verify_latency_us;

        file << m.algorithm_name << ","
             << m.tier << ","
             << m.operation << ","
             << m.public_key_size_bytes << ","
             << payload_bytes << ","
             << prim_lat << ","
             << sec_lat << "\n";
    }

    return true;
}

bool Benchmarker::exportMetricsJson(
    const std::string& filepath,
    const std::vector<BenchmarkMetrics>& metrics
) const {
    std::filesystem::path p(filepath);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    std::ofstream file(filepath);
    if (!file.is_open()) return false;

    file << "{\n  \"benchmark_results\": [\n";
    for (size_t i = 0; i < metrics.size(); ++i) {
        const auto& m = metrics[i];
        file << "    {\n";
        file << "      \"algorithm\": \"" << m.algorithm_name << "\",\n";
        file << "      \"tier\": \"" << m.tier << "\",\n";
        file << "      \"operation\": \"" << m.operation << "\",\n";
        file << "      \"public_key_size_bytes\": " << m.public_key_size_bytes << ",\n";
        if (m.operation == "KEM") {
            file << "      \"ciphertext_size_bytes\": " << m.ciphertext_size_bytes << ",\n";
            file << "      \"encapsulate_latency_us\": " << m.encapsulate_latency_us << ",\n";
            file << "      \"decapsulate_latency_us\": " << m.decapsulate_latency_us << "\n";
        } else {
            file << "      \"signature_size_bytes\": " << m.signature_size_bytes << ",\n";
            file << "      \"sign_latency_us\": " << m.sign_latency_us << ",\n";
            file << "      \"verify_latency_us\": " << m.verify_latency_us << "\n";
        }
        file << "    }" << (i + 1 < metrics.size() ? ",\n" : "\n");
    }
    file << "  ]\n}\n";

    return true;
}

} // namespace pqc
