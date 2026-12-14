#ifndef BENCHMARKER_HPP
#define BENCHMARKER_HPP

#include "CryptoTypes.hpp"
#include "CryptoInterface.hpp"
#include <string>
#include <vector>
#include <memory>

namespace pqc {

/**
 * @brief Abstract interface for benchmarking and metrics collection.
 * Quantifies PQC migration trade-offs: payload expansion (public key, ciphertext, signature)
 * and execution latencies across Classic vs Hybrid vs PurePQC.
 */
class IBenchmarker {
public:
    virtual ~IBenchmarker() = default;

    /**
     * @brief Benchmarks KEM operations (Encapsulate, Decapsulate) for a given algorithm.
     * @param alg Algorithm identifier or "default".
     * @param iterations Number of runs for latency averaging.
     */
    virtual BenchmarkMetrics benchmarkKem(const std::string& alg, size_t iterations = 100) = 0;

    /**
     * @brief Benchmarks Digital Signature operations (Sign, Verify) for a given algorithm.
     * @param alg Algorithm identifier or "default".
     * @param message_size_bytes Size of test payload in bytes.
     * @param iterations Number of runs for latency averaging.
     */
    virtual BenchmarkMetrics benchmarkSignature(
        const std::string& alg,
        size_t message_size_bytes = 1024,
        size_t iterations = 100
    ) = 0;

    /**
     * @brief Executes comprehensive comparative benchmark across all three tiers:
     * Classic (X25519/ECDSA) vs Hybrid (X25519_MLKEM768/ECDSA_MLDSA65) vs PurePQC (ML-KEM-768/ML-DSA-65/SLH-DSA).
     */
    virtual std::vector<BenchmarkMetrics> runTierComparison(size_t iterations = 100) = 0;

    /**
     * @brief Exports benchmark telemetry metrics to a CSV file.
     */
    virtual bool exportMetricsCsv(
        const std::string& filepath,
        const std::vector<BenchmarkMetrics>& metrics
    ) const = 0;

    /**
     * @brief Exports benchmark telemetry metrics to a JSON summary report.
     */
    virtual bool exportMetricsJson(
        const std::string& filepath,
        const std::vector<BenchmarkMetrics>& metrics
    ) const = 0;
};

/**
 * @brief Concrete implementation of IBenchmarker utilizing OpenSSLCryptoProvider.
 */
class Benchmarker : public IBenchmarker {
public:
    explicit Benchmarker(std::shared_ptr<OpenSSLCryptoProvider> provider = nullptr);
    ~Benchmarker() override = default;

    BenchmarkMetrics benchmarkKem(const std::string& alg, size_t iterations = 100) override;

    BenchmarkMetrics benchmarkSignature(
        const std::string& alg,
        size_t message_size_bytes = 1024,
        size_t iterations = 100
    ) override;

    std::vector<BenchmarkMetrics> runTierComparison(size_t iterations = 100) override;

    bool exportMetricsCsv(
        const std::string& filepath,
        const std::vector<BenchmarkMetrics>& metrics
    ) const override;

    bool exportMetricsJson(
        const std::string& filepath,
        const std::vector<BenchmarkMetrics>& metrics
    ) const override;

private:
    std::shared_ptr<OpenSSLCryptoProvider> provider_;

    // Helper to determine the security tier string of an algorithm
    std::string determineTier(const std::string& alg) const;
};

} // namespace pqc

#endif // BENCHMARKER_HPP
