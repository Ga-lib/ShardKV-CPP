#include "shardkv/storage/engine.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    const std::size_t count = argc > 1 ? static_cast<std::size_t>(std::stoull(argv[1])) : 50000;
    const auto directory = std::filesystem::temp_directory_path() / "shardkv-benchmark-data";
    std::filesystem::remove_all(directory);
    try {
        const auto start = std::chrono::steady_clock::now();
        {
            shardkv::Engine engine(directory);
            for (std::size_t i = 0; i < count; ++i)
                engine.put("key-" + std::to_string(i), "value-" + std::to_string(i));
            engine.flush();
        }
        const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
        std::cout << "operations=" << count
                  << " elapsed_seconds=" << elapsed
                  << " operations_per_second=" << (elapsed > 0 ? count/elapsed : 0)
                  << " workload=sequential_put_plus_snapshot"
                  << " build_type=report_from_cmake_configuration\n";
        std::filesystem::remove_all(directory);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "benchmark failed: " << error.what() << '\n';
        std::filesystem::remove_all(directory);
        return 1;
    }
}
