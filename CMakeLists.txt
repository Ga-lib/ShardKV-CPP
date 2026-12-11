cmake_minimum_required(VERSION 3.20)
project(ShardKV_CPP VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS SSL Crypto)

# TLS contexts support CRL validation and safe gateway certificate reload.

add_library(shardkv
    src/backup/backup.cpp
    src/storage/engine.cpp
    src/network/protocol.cpp
    src/network/client_tls.cpp
    src/network/backend_tls.cpp
    src/replication/replica_log.cpp
    src/replication/outbox.cpp
    src/replication/raft_metadata.cpp
    src/replication/raft_configuration.cpp
    src/replication/raft_configuration_entry.cpp
    src/replication/request_vote.cpp
    src/replication/raft_node.cpp
    src/replication/raft_election_timer.cpp
    src/replication/raft_replication_progress.cpp
    src/replication/raft_tls.cpp
    src/replication/raft_rpc.cpp
    src/replication/raft_runtime.cpp
    src/replication/raft_log.cpp
    src/replication/raft_snapshot.cpp
    src/replication/raft_snapshot_transfer.cpp
    src/replication/raft_commit_index.cpp
    src/replication/raft_state_machine.cpp
    src/replication/append_entries.cpp
    src/replication/leader_node.cpp
    src/replication/transport.cpp
    src/routing/partitioner.cpp
    src/routing/rebalancer.cpp
)
target_include_directories(shardkv PUBLIC include)
target_link_libraries(shardkv PUBLIC Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
target_compile_options(shardkv PRIVATE -Wall -Wextra -Wpedantic)

add_executable(shardkv-backup src/backup/backup_main.cpp)
target_link_libraries(shardkv-backup PRIVATE shardkv)

add_executable(shardkv-server src/network/server.cpp)
target_link_libraries(shardkv-server PRIVATE shardkv)

add_executable(shardkv-replica-node src/replication/replica_server_main.cpp)
add_executable(shardkv-raft-node src/replication/raft_server_main.cpp)
target_link_libraries(shardkv-raft-node PRIVATE shardkv)
add_executable(shardkv-raft-admin src/replication/raft_admin_main.cpp)
target_link_libraries(shardkv-raft-admin PRIVATE Threads::Threads)
target_link_libraries(shardkv-replica-node PRIVATE shardkv)

add_executable(shardkv-gateway src/network/gateway_main.cpp)
target_link_libraries(shardkv-gateway PRIVATE shardkv)

add_executable(shardkv-rebalance src/routing/rebalance_main.cpp)
target_link_libraries(shardkv-rebalance PRIVATE shardkv)

add_executable(shardkv-replicate src/replication/replicate_main.cpp)
target_link_libraries(shardkv-replicate PRIVATE shardkv)

include(CTest)
if(BUILD_TESTING)
    target_compile_definitions(shardkv PRIVATE SHARDKV_ENABLE_TEST_HOOKS)
    add_executable(shardkv-tests tests/storage_tests.cpp)
    target_compile_definitions(shardkv-tests PRIVATE SHARDKV_ENABLE_TEST_HOOKS)
    target_link_libraries(shardkv-tests PRIVATE shardkv)
    add_test(NAME shardkv-tests COMMAND shardkv-tests)
    add_executable(shardkv-raft-tls-tests tests/raft_tls_tests.cpp)
    target_link_libraries(shardkv-raft-tls-tests PRIVATE shardkv)
    add_test(NAME shardkv-raft-tls-tests COMMAND shardkv-raft-tls-tests)
    add_executable(shardkv-client-tls-tests tests/client_tls_tests.cpp)
    target_link_libraries(shardkv-client-tls-tests PRIVATE shardkv)
    add_test(NAME shardkv-client-tls-tests COMMAND shardkv-client-tls-tests)
    add_executable(shardkv-backend-tls-tests tests/backend_tls_tests.cpp)
    target_link_libraries(shardkv-backend-tls-tests PRIVATE shardkv)
    add_test(NAME shardkv-backend-tls-tests COMMAND shardkv-backend-tls-tests)
endif()

option(SHARDKV_BUILD_BENCHMARKS "Build the standalone storage benchmark" OFF)
if(SHARDKV_BUILD_BENCHMARKS)
    add_executable(shardkv-benchmark benchmarks/kv_benchmark.cpp)
    target_link_libraries(shardkv-benchmark PRIVATE shardkv)
endif()
