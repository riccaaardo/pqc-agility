OPENSSL_DIR ?= $(shell brew --prefix openssl@4 2>/dev/null || brew --prefix openssl 2>/dev/null || echo "/opt/homebrew/opt/openssl@4")

CXX = clang++
CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -O2 -pthread -Iinclude -I$(OPENSSL_DIR)/include
LDFLAGS = -L$(OPENSSL_DIR)/lib -lcrypto

SRC_CORE = src/PolicyEngine.cpp src/CryptoInterface.cpp
SRC_ALL = $(SRC_CORE) src/Benchmarker.cpp
BUILD_DIR = build

TARGET_POLICY = $(BUILD_DIR)/test_policy_engine
TARGET_CRYPTO = $(BUILD_DIR)/test_crypto_interface
TARGET_DEMO = $(BUILD_DIR)/pqc_demo

.PHONY: all clean test test_policy test_crypto run

all: $(TARGET_POLICY) $(TARGET_CRYPTO) $(TARGET_DEMO)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(TARGET_POLICY): src/PolicyEngine.cpp tests/test_policy_engine.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) src/PolicyEngine.cpp tests/test_policy_engine.cpp -o $(TARGET_POLICY)

$(TARGET_CRYPTO): $(SRC_CORE) tests/test_crypto_interface.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(SRC_CORE) tests/test_crypto_interface.cpp $(LDFLAGS) -o $(TARGET_CRYPTO)

$(TARGET_DEMO): $(SRC_ALL) src/main.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(SRC_ALL) src/main.cpp $(LDFLAGS) -o $(TARGET_DEMO)

test: $(TARGET_POLICY) $(TARGET_CRYPTO)
	@echo ">>> RUNNING POLICY ENGINE TESTS <<<"
	./$(TARGET_POLICY) config/policy.json
	@echo "\n>>> RUNNING CRYPTO INTERFACE TESTS <<<"
	./$(TARGET_CRYPTO) config/policy.json

test_policy: $(TARGET_POLICY)
	./$(TARGET_POLICY) config/policy.json

test_crypto: $(TARGET_CRYPTO)
	./$(TARGET_CRYPTO) config/policy.json

run: $(TARGET_DEMO)
	./$(TARGET_DEMO) config/policy.json

clean:
	rm -rf $(BUILD_DIR) results/ benchmark_results.csv benchmark_results.json
