cmake_minimum_required(VERSION 3.16)
project(pqc_agility_poc VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Find OpenSSL
find_package(OpenSSL REQUIRED)

# Include directories
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${OPENSSL_INCLUDE_DIR}
)

# Core Library target
add_library(pqc_agility_lib STATIC
    src/PolicyEngine.cpp
    src/CryptoInterface.cpp
    src/Benchmarker.cpp
)
target_link_libraries(pqc_agility_lib PUBLIC OpenSSL::Crypto)

# CLI Demo Target
add_executable(pqc_demo src/main.cpp)
target_link_libraries(pqc_demo PRIVATE pqc_agility_lib)

# Test targets
enable_testing()

add_executable(test_policy_engine tests/test_policy_engine.cpp)
target_link_libraries(test_policy_engine PRIVATE pqc_agility_lib)
add_test(NAME PolicyEngineTest COMMAND test_policy_engine ${CMAKE_CURRENT_SOURCE_DIR}/config/policy.json)

add_executable(test_crypto_interface tests/test_crypto_interface.cpp)
target_link_libraries(test_crypto_interface PRIVATE pqc_agility_lib)
add_test(NAME CryptoInterfaceTest COMMAND test_crypto_interface ${CMAKE_CURRENT_SOURCE_DIR}/config/policy.json)
