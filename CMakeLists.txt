cmake_minimum_required(VERSION 3.20)
project(ShardKV_CPP VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

add_library(shardkv
    src/storage/engine.cpp
    src/network/protocol.cpp
    src/replication/replica_log.cpp
)
target_include_directories(shardkv PUBLIC include)
target_link_libraries(shardkv PUBLIC Threads::Threads)
target_compile_options(shardkv PRIVATE -Wall -Wextra -Wpedantic)

add_executable(shardkv-server src/network/server.cpp)
target_link_libraries(shardkv-server PRIVATE shardkv)

include(CTest)
if(BUILD_TESTING)
    add_executable(shardkv-tests tests/storage_tests.cpp)
    target_link_libraries(shardkv-tests PRIVATE shardkv)
    add_test(NAME shardkv-tests COMMAND shardkv-tests)
endif()
