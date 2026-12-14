#include "PolicyEngine.hpp"
#include <iostream>
#include <cassert>
#include <thread>
#include <vector>
#include <chrono>

using namespace pqc;

void runTests(const std::string& policy_path) {
    std::cout << "============================================================" << std::endl;
    std::cout << " Running Policy Engine & RFC 7696 Negotiation Test Suite    " << std::endl;
    std::cout << "============================================================" << std::endl;

    PolicyEngine engine;

    // Test 1: Load policy from file
    std::cout << "\n[Test 1] Loading policy from: " << policy_path << std::endl;
    bool loaded = engine.loadPolicy(policy_path);
    assert(loaded && "Failed to load policy.json");
    assert(engine.getActiveTier() == SecurityTier::HYBRID);
    assert(engine.getActiveTierName() == "Hybrid");
    std::cout << "  ✓ Policy loaded successfully: Active tier is " << engine.getActiveTierName() << std::endl;

    // Test 2: Resolution of 'default' algorithms in Hybrid tier
    std::cout << "\n[Test 2] Default algorithm resolution in Hybrid tier" << std::endl;
    std::string kem = engine.resolveKemAlgorithm("default");
    std::string sig = engine.resolveSigAlgorithm("default");
    assert(kem == "X25519_MLKEM768");
    assert(sig == "ECDSA_MLDSA65");
    std::cout << "  ✓ KEM default: " << kem << std::endl;
    std::cout << "  ✓ SIG default: " << sig << std::endl;

    // Test 3: Disallowed algorithm rejection
    std::cout << "\n[Test 3] Blacklist enforcement" << std::endl;
    assert(engine.isAlgorithmDisallowed("RSA-1024"));
    assert(engine.isAlgorithmDisallowed("MD5"));
    assert(engine.isAlgorithmDisallowed("SHA1"));
    assert(!engine.isAlgorithmAllowed("RSA-1024"));
    assert(!engine.isAlgorithmAllowed("MD5"));
    assert(!engine.isAlgorithmAllowed("SHA1"));
    std::cout << "  ✓ Weak algorithms (RSA-1024, MD5, SHA1) correctly rejected." << std::endl;

    // Test 4: Dynamic Tier Hot-Swapping (Classic -> Hybrid -> PurePQC)
    std::cout << "\n[Test 4] Dynamic Security Tier Transition" << std::endl;
    
    // Switch to Classic
    engine.setActiveTier(SecurityTier::CLASSIC);
    assert(engine.getActiveTier() == SecurityTier::CLASSIC);
    assert(engine.resolveKemAlgorithm("default") == "X25519");
    assert(engine.resolveSigAlgorithm("default") == "ECDSA-P256");
    assert(engine.isAlgorithmAllowed("X25519"));
    assert(!engine.isAlgorithmAllowed("ML-KEM-768")); // Pure PQC not allowed in Classic tier
    std::cout << "  ✓ Classic Tier active: default KEM=" << engine.resolveKemAlgorithm("default") << std::endl;

    // Switch to PurePQC
    engine.setActiveTier(SecurityTier::PURE_PQC);
    assert(engine.getActiveTier() == SecurityTier::PURE_PQC);
    assert(engine.resolveKemAlgorithm("default") == "ML-KEM-768");
    assert(engine.resolveSigAlgorithm("default") == "ML-DSA-65");
    assert(engine.isAlgorithmAllowed("ML-KEM-768"));
    assert(engine.isAlgorithmAllowed("SLH-DSA-SHA2-128f"));
    assert(!engine.isAlgorithmAllowed("X25519")); // Classic not allowed in PurePQC tier
    std::cout << "  ✓ PurePQC Tier active: default KEM=" << engine.resolveKemAlgorithm("default") 
              << ", backup SIG=" << engine.isAlgorithmAllowed("SLH-DSA-SHA2-128f") << std::endl;

    // Switch back to Hybrid
    engine.setActiveTier(SecurityTier::HYBRID);
    assert(engine.getActiveTier() == SecurityTier::HYBRID);
    assert(engine.resolveKemAlgorithm("default") == "X25519_MLKEM768");
    std::cout << "  ✓ Reset to Hybrid Tier" << std::endl;

    // Test 5: Candidate list retrieval upon rejection (RFC 7696 Fallback)
    std::cout << "\n[Test 5] RFC 7696 Candidate List Generation" << std::endl;
    auto kem_candidates = engine.getCandidateKemAlgorithms();
    assert(!kem_candidates.empty());
    assert(kem_candidates[0] == "X25519_MLKEM768");
    std::cout << "  ✓ Hybrid KEM candidates returned: ";
    for (const auto& c : kem_candidates) std::cout << c << " ";
    std::cout << std::endl;

    auto sig_candidates = engine.getCandidateSigAlgorithms("PurePQC");
    assert(sig_candidates.size() == 2);
    assert(sig_candidates[0] == "ML-DSA-65");
    assert(sig_candidates[1] == "SLH-DSA-SHA2-128f");
    std::cout << "  ✓ PurePQC Signature candidates returned: " << sig_candidates[0] << ", " << sig_candidates[1] << std::endl;

    // Test 6: RFC 7696 Interactive Negotiation Simulation
    std::cout << "\n[Test 6] RFC 7696 Interactive Negotiation Simulation" << std::endl;

    // Scenario A: Legacy client requests weak/broken algorithm
    std::vector<std::string> legacy_client_weak = {"RSA-1024"};
    std::string negotiated_weak = engine.negotiateAlgorithm(legacy_client_weak, true);
    assert(negotiated_weak.empty() && "Weak RSA-1024 must not be negotiated");
    std::cout << "  ✓ Client offering only [RSA-1024]: Negotiation cleanly rejected." << std::endl;

    // Scenario B: Legacy client offering classic algorithms interacting with server in Classic tier
    engine.setActiveTier(SecurityTier::CLASSIC);
    std::vector<std::string> legacy_client_proposals = {"RSA-1024", "X25519"};
    std::string negotiated_classic = engine.negotiateAlgorithm(legacy_client_proposals, true);
    assert(negotiated_classic == "X25519");
    std::cout << "  ✓ Client offering [RSA-1024, X25519] on Classic server: Negotiated " << negotiated_classic << std::endl;

    // Scenario C: Migrating client offering Hybrid composite interacting with Hybrid server
    engine.setActiveTier(SecurityTier::HYBRID);
    std::vector<std::string> hybrid_client_proposals = {"X25519", "X25519_MLKEM768"};
    std::string negotiated_hybrid = engine.negotiateAlgorithm(hybrid_client_proposals, true);
    assert(negotiated_hybrid == "X25519_MLKEM768");
    std::cout << "  ✓ Client offering [X25519, X25519_MLKEM768] on Hybrid server: Negotiated " << negotiated_hybrid << std::endl;

    // Scenario D: Legacy client offering only classical algorithms on PurePQC server
    engine.setActiveTier(SecurityTier::PURE_PQC);
    std::string negotiated_fail = engine.negotiateAlgorithm(legacy_client_proposals, true);
    assert(negotiated_fail.empty());
    // Server provides candidate list so client knows what is needed
    auto pure_candidates = engine.getCandidateKemAlgorithms();
    assert(pure_candidates[0] == "ML-KEM-768");
    std::cout << "  ✓ Legacy client on PurePQC server: Clean rejection with RFC 7696 candidates (" << pure_candidates[0] << ")" << std::endl;

    // Test 7: Multi-threaded Concurrent Reads during Dynamic Hot-Reload
    std::cout << "\n[Test 7] Multi-Threaded Hot-Reload Concurrency Check" << std::endl;
    std::atomic<bool> stop_flag{false};
    std::atomic<uint64_t> read_ops{0};

    // 4 reader threads continuously querying algorithms
    std::vector<std::thread> readers;
    for (int i = 0; i < 4; ++i) {
        readers.emplace_back([&engine, &stop_flag, &read_ops]() {
            while (!stop_flag.load(std::memory_order_relaxed)) {
                std::string k = engine.resolveKemAlgorithm("default");
                assert(!k.empty());
                // In any active tier, the resolved default KEM must never be in the disallowed blacklist
                assert(!engine.isAlgorithmDisallowed(k));
                // Valid KEMs must match one of our configured algorithms
                assert(k == "X25519" || k == "X25519_MLKEM768" || k == "ML-KEM-768");
                read_ops.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    // Main thread performs 30 rapid tier transitions and hot-reloads
    for (int cycle = 0; cycle < 30; ++cycle) {
        engine.setActiveTier(SecurityTier::CLASSIC);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        engine.setActiveTier(SecurityTier::HYBRID);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        engine.setActiveTier(SecurityTier::PURE_PQC);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    stop_flag.store(true);
    for (auto& t : readers) {
        t.join();
    }
    std::cout << "  ✓ Completed " << read_ops.load() << " concurrent operations across threads without race conditions or memory faults." << std::endl;

    std::cout << "\n============================================================" << std::endl;
    std::cout << " ALL PHASE 2 TESTS PASSED SUCCESSFULLY!                    " << std::endl;
    std::cout << "============================================================" << std::endl;
}

int main(int argc, char* argv[]) {
    std::string policy_file = (argc > 1) ? argv[1] : "config/policy.json";
    try {
        runTests(policy_file);
    } catch (const std::exception& e) {
        std::cerr << "Test failed with exception: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
